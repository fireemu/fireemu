#include "femu_arena.h"
#include "femu_bytes_decide.h"

#include <stdlib.h>
#include <string.h>

#if FEMU_ARENA_ASAN
#include <sanitizer/asan_interface.h>
#endif

/* PAL-verified bounded zeroing helper preserving outside bytes */
void femu_arena_zero_range(_array uint8_t *buf, uint32_t size, uint32_t first, uint32_t last)
  _requires(buf._length == size && first <= last && last <= size)
  _ensures(_forall(uint32_t k, (k >= first && k < last) ==> buf[k] == 0))
  _ensures(_forall(uint32_t k, (k < first || (k >= last && k < size)) ==> buf[k] == _old(buf[k])))
{
  (void)size;
  uint32_t i = first;
  while (i < last)
    _invariant(i >= first && i <= last)
    _invariant(_forall(uint32_t k, (k >= first && k < i) ==> buf[k] == 0))
    _invariant(_forall(uint32_t k, (k < first || (k >= i && k < size)) ==> buf[k] == _old(buf[k])))
  {
    buf[i] = 0U;
    i = i + 1U;
  }
}

/* The alignments the arena hands out: powers of two up to 16. */
static bool is_valid_align(size_t align)
  _ensures(return == (align == 1 || align == 2 || align == 4 || align == 8 || align == 16))
{
  return align == 1U || align == 2U || align == 4U || align == 8U || align == 16U;
}

/* Whether `count` elements of `elem_size` bytes stay within `limit` bytes (SIZE_MAX for a size_t). */
static bool arena_product_fits(uint64_t count, uint64_t elem_size, uint64_t limit)
  _ensures(return == ((_specint)count * (_specint)elem_size <= (_specint)limit))
{
  if (count == 0U) return true;
  return elem_size <= limit / count;
}

/* Where `req` bytes aligned to `align` would start in a chunk of `cap` bytes with `used` taken whose first byte is
 * at total offset `base`, and whether they fit there under the budget `eff_max`: 0 they fit, ending at
 * `*aligned + req`; 2 they fit the chunk but not the budget although no padding was needed, so no later chunk
 * helps; 1 try the next chunk. */
static uint32_t arena_chunk_fit(uint64_t base, uint64_t used, uint64_t cap, uint64_t align, uint64_t req,
                                uint64_t eff_max, _out uint64_t *aligned)
  _requires((align == 1 || align == 2 || align == 4 || align == 8 || align == 16) && used <= 18446744073709551615 - (align - 1))
  _ensures(*aligned >= used && *aligned - used < align && *aligned % align == 0)
  _ensures(return == ((*aligned <= cap && req <= cap - *aligned &&
                       (_specint)base + (_specint)*aligned + (_specint)req <= (_specint)eff_max) ? 0 :
                      ((*aligned <= cap && req <= cap - *aligned && *aligned == used) ? 2 : 1)))
{
  uint64_t a = femu_align_up_u64(used, align);
  *aligned = a;
  if (a > cap || req > cap - a) return 1U;
  if (base <= eff_max && a <= eff_max - base && req <= eff_max - base - a) return 0U;
  return a == used ? 2U : 1U;
}

#ifndef C2PULSE

static inline uint64_t arena_effective_max_bytes(void) {
  return femu_u64_min((uint64_t)FEMU_ARENA_MAX_TOTAL_BYTES, (uint64_t)(SIZE_MAX - 16U));
}


#if FEMU_ARENA_ASAN
/* ASan builds: each allocation is its own heap block of exactly `size` bytes, so ASan's heap redzones sit right
   before and after it. The chunk offsets are computed as in every other build (same results, budget, checkpoints);
   only the returned pointer differs. The blocks are kept in offset order so a rewind pops the ones it discards. */
static void *arena_asan_block(femu_arena_t *arena, size_t off, size_t size, size_t align) {
  if (arena->asan_count == arena->asan_cap) {
    uint64_t limit = (uint64_t)(SIZE_MAX / sizeof(femu_arena_asan_block_t));
    if ((uint64_t)arena->asan_cap >= limit) {
      return NULL;
    }
    size_t next = (size_t)femu_arena_blocks_next_cap((uint64_t)arena->asan_cap, limit);
    femu_arena_asan_block_t *grown =
        (femu_arena_asan_block_t *)realloc(arena->asan_blocks, next * sizeof(femu_arena_asan_block_t));
    if (grown == NULL) {
      return NULL;
    }
    arena->asan_blocks = grown;
    arena->asan_cap = next;
  }
  void *block = NULL;
  size_t block_align = align < sizeof(void *) ? sizeof(void *) : align;
  /* A size-0 request still reserves one byte of the chunk; its block gets that byte, poisoned (ASan's own
     zero-byte aligned blocks leave a byte addressable). */
  if (posix_memalign(&block, block_align, size == 0U ? 1U : size) != 0 || block == NULL) {
    return NULL;
  }
  if (size == 0U) {
    ASAN_POISON_MEMORY_REGION(block, 1U);
  }
  arena->asan_blocks[arena->asan_count].ptr = block;
  arena->asan_blocks[arena->asan_count].off = off;
  arena->asan_count += 1U;
  return block;
}

/* Frees the blocks that start at or after `target_off` (the ones a rewind to it discards). */
static void arena_asan_drop_from(femu_arena_t *arena, size_t target_off) {
  while (arena->asan_count > 0U && arena->asan_blocks[arena->asan_count - 1U].off >= target_off) {
    arena->asan_count -= 1U;
    void *block = arena->asan_blocks[arena->asan_count].ptr;
    /* Unpoison a size-0 block's byte so free and later reuse of the memory see it as the allocator's. */
    ASAN_UNPOISON_MEMORY_REGION(block, 1U);
    free(block);
  }
}
#endif

static femu_arena_chunk_t *alloc_chunk(size_t cap, size_t base_total) {
  uint64_t eff_max = arena_effective_max_bytes();
  if (!femu_u64_within(cap, 1U, eff_max)) {
    return NULL;
  }
  femu_arena_chunk_t *chunk = (femu_arena_chunk_t *)malloc(sizeof(femu_arena_chunk_t));
  if (chunk == NULL) {
    return NULL;
  }
#if FEMU_ARENA_ASAN
  /* The chunk only carries offsets here; the bytes live in the per-allocation blocks. */
  chunk->raw_alloc = NULL;
  chunk->data = NULL;
#else
  /* ISO C11 7.22.3 guarantees `malloc` satisfies `_Alignof(max_align_t)`.
     Only over-allocate and manually align on targets where `max_align_t` < 16 bytes. */
  if (_Alignof(max_align_t) >= 16U) {
    uint8_t *data = (uint8_t *)malloc(cap);
    if (data == NULL) {
      free(chunk);
      return NULL;
    }
    chunk->raw_alloc = data;
    chunk->data = data;
  } else {
    void *raw = malloc(cap + 15U);
    if (raw == NULL) {
      free(chunk);
      return NULL;
    }
    uintptr_t aligned = ((uintptr_t)raw + 15U) & ~(uintptr_t)15U;
    chunk->raw_alloc = raw;
    chunk->data = (uint8_t *)aligned;
  }
#endif
  chunk->next = NULL;
  chunk->cap = cap;
  chunk->used = 0U;
  chunk->base_total = base_total;
  return chunk;
}

bool femu_arena_init_bounded(femu_arena_t *arena, size_t initial_chunk_cap, size_t max_total_bytes) {
  if (arena == NULL || max_total_bytes == 0U) {
    return false;
  }
  uint64_t hard_max = arena_effective_max_bytes();
  uint64_t eff_max = (uint64_t)max_total_bytes <= hard_max ? (uint64_t)max_total_bytes : hard_max;
  size_t cap = initial_chunk_cap == 0U ? (size_t)FEMU_ARENA_MIN_CHUNK_CAP : initial_chunk_cap;
  if (initial_chunk_cap == 0U && (uint64_t)cap > eff_max) {
    cap = (size_t)eff_max;
  }
  if ((uint64_t)cap > eff_max) {
    return false;
  }
  femu_arena_chunk_t *first = alloc_chunk(cap, 0U);
  if (first == NULL) {
    memset(arena, 0, sizeof(*arena));
    return false;
  }
  arena->head = first;
  arena->curr = first;
  arena->default_chunk_cap = cap;
  arena->max_total_bytes = (size_t)eff_max;
  arena->total_used = 0U;
  arena->baseline_off = 0U;
  arena->epoch = 0ULL;
  arena->allocation_failed = false;
#if FEMU_ARENA_ASAN
  arena->asan_blocks = NULL;
  arena->asan_count = 0U;
  arena->asan_cap = 0U;
#endif
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    arena->checkpoints[i].valid = false;
    arena->checkpoints[i].name_id = 0U;
    arena->checkpoints[i].total_off = 0U;
    arena->checkpoints[i].epoch = 0ULL;
  }
  return true;
}

bool femu_arena_init(femu_arena_t *arena, size_t initial_chunk_cap) {
  return femu_arena_init_bounded(arena, initial_chunk_cap, (size_t)arena_effective_max_bytes());
}

void femu_arena_destroy(femu_arena_t *arena) {
  if (arena == NULL) {
    return;
  }
#if FEMU_ARENA_ASAN
  arena_asan_drop_from(arena, 0U);
  free(arena->asan_blocks);
#endif
  femu_arena_chunk_t *c = arena->head;
  while (c != NULL) {
    femu_arena_chunk_t *next = c->next;
    free(c->raw_alloc);
    free(c);
    c = next;
  }
  memset(arena, 0, sizeof(*arena));
}

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align) {
  if (arena == NULL) return NULL;
  if (arena->curr == NULL || !is_valid_align(align)) goto failed;
  uint64_t hard_max = arena_effective_max_bytes();
  uint64_t eff_max = (uint64_t)arena->max_total_bytes <= hard_max
                         ? (uint64_t)arena->max_total_bytes
                         : hard_max;
  if (eff_max == 0ULL || (uint64_t)size > eff_max) {
    goto failed;
  }
  size_t req_size = size == 0U ? 1U : size;
  if ((uint64_t)req_size > eff_max) {
    goto failed;
  }

  femu_arena_chunk_t *curr = arena->curr;
  size_t cur_base = curr->base_total;
  size_t cur_used = curr->used;
  for (;;) {
    if ((uint64_t)cur_used <= UINT64_MAX - (uint64_t)(align - 1U)) {
      /* `curr->data` is 16-byte aligned in `alloc_chunk`, and `align` divides 16,
         so aligning the intra-chunk offset `cur_used` aligns the returned pointer
         portably on all C11 targets. */
      uint64_t aligned_u64 = 0U;
      uint32_t fit = arena_chunk_fit((uint64_t)cur_base, (uint64_t)cur_used, (uint64_t)curr->cap, (uint64_t)align,
                                     (uint64_t)req_size, eff_max, &aligned_u64);
      if (fit == 0U) {
        size_t aligned_used = (size_t)aligned_u64;
#if FEMU_ARENA_ASAN
        uint8_t *ptr = (uint8_t *)arena_asan_block(arena, cur_base + aligned_used, size, align);
        if (ptr == NULL) {
          goto failed;
        }
#else
        uint8_t *ptr = curr->data + aligned_used;
#endif
        curr->base_total = cur_base;
        curr->used = aligned_used + req_size;
        arena->curr = curr;
        arena->total_used = cur_base + curr->used;
        return ptr;
      }
      if (fit == 2U) {
        goto failed;
      }
    }

    if ((uint64_t)cur_used > eff_max - (uint64_t)cur_base) {
      goto failed;
    }
    size_t next_base = cur_base + cur_used;
    if (curr->next != NULL) {
      curr = curr->next;
      cur_base = next_base;
      cur_used = 0U;
      continue;
    }

    /* A fresh chunk starts at `used = 0` on a 16-byte aligned base, so zero padding is needed. */
    uint64_t min_needed = (uint64_t)req_size;
    if ((uint64_t)next_base > eff_max - min_needed) {
      goto failed;
    }
    uint64_t rem_cap = eff_max - (uint64_t)next_base;
    uint64_t prev_cap = (uint64_t)curr->cap <= FEMU_ARENA_MAX_TOTAL_BYTES
                            ? (uint64_t)curr->cap
                            : FEMU_ARENA_MAX_TOTAL_BYTES;
    uint64_t grown_cap = femu_arena_next_chunk_cap(prev_cap, min_needed);
    if (grown_cap > rem_cap) {
      grown_cap = rem_cap;
    }
    femu_arena_chunk_t *fresh = alloc_chunk((size_t)grown_cap, next_base);
    if (fresh == NULL) {
      goto failed;
    }
    curr->next = fresh;
    curr = fresh;
    cur_base = next_base;
    cur_used = 0U;
  }

failed:
  arena->allocation_failed = true;
  return NULL;
}

void *femu_arena_realloc(femu_arena_t *arena, void *ptr, size_t old_cap, size_t new_cap, size_t align) {
#if !FEMU_ARENA_ASAN
  if (arena != NULL && arena->curr != NULL && ptr != NULL && is_valid_align(align)) {
    femu_arena_chunk_t *curr = arena->curr;
    uint64_t limit = femu_u64_min(arena->max_total_bytes, arena_effective_max_bytes());
    if (femu_arena_can_extend_in_place(curr->base_total, curr->used, curr->cap, old_cap, new_cap, limit) &&
        ptr == curr->data + (curr->used - old_cap) && (uintptr_t)ptr % align == 0U) {
      curr->used += new_cap - old_cap;
      arena->total_used = curr->base_total + curr->used;
      return ptr;
    }
  }
#endif
  void *next = femu_arena_alloc_aligned(arena, new_cap, align);
  if (next != NULL && ptr != NULL && old_cap && new_cap) {
    memcpy(next, ptr, old_cap < new_cap ? old_cap : new_cap);
  }
  return next;
}

void *femu_arena_calloc(femu_arena_t *arena, size_t count, size_t elem_size) {
  if (!arena_product_fits((uint64_t)count, (uint64_t)elem_size, (uint64_t)SIZE_MAX)) {
    if (arena != NULL) arena->allocation_failed = true;
    return NULL;
  }
  size_t total = count * elem_size;
  void *p = femu_arena_alloc_aligned(arena, total, 8U);
  if (p != NULL && total > 0U) {
    memset(p, 0, total);
  }
  return p;
}

static void rewind_to_offset(femu_arena_t *arena, size_t target_off) {
  size_t old_total = arena->total_used;
#if FEMU_ARENA_ASAN
  arena_asan_drop_from(arena, target_off);
#endif
  femu_arena_chunk_t *c = arena->head;
  while (c != NULL) {
    if (target_off >= c->base_total && target_off <= c->base_total + c->used) {
      c->used = target_off - c->base_total;
      arena->curr = c;
      femu_arena_chunk_t *tail = c->next;
      while (tail != NULL) {
        tail->used = 0U;
        tail = tail->next;
      }
      break;
    }
    c = c->next;
  }
  arena->total_used = target_off;
  if (target_off < old_total) {
    arena->epoch += 1ULL;
  }
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    arena->checkpoints[i].valid = femu_ckpt_keep_on_rollback(
        arena->checkpoints[i].valid,
        (uint64_t)arena->checkpoints[i].total_off,
        (uint64_t)target_off);
  }
}

bool femu_arena_checkpoint(femu_arena_t *arena, uint32_t name_id) {
  if (arena == NULL || arena->head == NULL) {
    return false;
  }
  int32_t free_slot = -1;
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    if (arena->checkpoints[i].valid && arena->checkpoints[i].name_id == name_id) {
      arena->checkpoints[i].total_off = arena->total_used;
      arena->checkpoints[i].epoch = arena->epoch;
      return true;
    }
    if (!arena->checkpoints[i].valid && free_slot < 0) {
      free_slot = (int32_t)i;
    }
  }
  if (free_slot < 0) {
    return false;
  }
  arena->checkpoints[(uint32_t)free_slot].valid = true;
  arena->checkpoints[(uint32_t)free_slot].name_id = name_id;
  arena->checkpoints[(uint32_t)free_slot].total_off = arena->total_used;
  arena->checkpoints[(uint32_t)free_slot].epoch = arena->epoch;
  return true;
}

bool femu_arena_restore(femu_arena_t *arena, uint32_t name_id) {
  if (arena == NULL || arena->head == NULL) {
    return false;
  }
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    if (arena->checkpoints[i].valid && arena->checkpoints[i].name_id == name_id) {
      size_t target = arena->checkpoints[i].total_off;
      if (target < arena->baseline_off || target > arena->total_used) {
        return false;
      }
      rewind_to_offset(arena, target);
      return true;
    }
  }
  return false;
}

bool femu_arena_rebaseline(femu_arena_t *arena) {
  if (arena == NULL || arena->head == NULL) {
    return false;
  }
  size_t new_base = arena->total_used;
  arena->baseline_off = new_base;
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    arena->checkpoints[i].valid = femu_ckpt_keep_on_rebaseline(
        arena->checkpoints[i].valid,
        (uint64_t)arena->checkpoints[i].total_off,
        (uint64_t)new_base);
  }
  return true;
}

void femu_arena_reset_state(femu_arena_t *arena) {
  if (arena == NULL || arena->head == NULL) {
    return;
  }
  rewind_to_offset(arena, arena->baseline_off);
  /* A rebaseline can pin multiple chunks. Only the suffix is disposable. */
  femu_arena_chunk_t *chunk = arena->curr->next;
  arena->curr->next = NULL;
  while (chunk != NULL) {
    femu_arena_chunk_t *next = chunk->next;
    free(chunk->raw_alloc);
    free(chunk);
    chunk = next;
  }
}

#endif /* !C2PULSE */
