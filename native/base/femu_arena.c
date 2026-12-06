#include "femu_arena.h"

#include <stdlib.h>
#include <string.h>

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

#ifndef C2PULSE

static bool is_valid_align(size_t align) {
  return align == 1U || align == 2U || align == 4U || align == 8U || align == 16U;
}

static femu_arena_chunk_t *alloc_chunk(size_t cap, size_t base_total) {
  if (cap == 0U || (uint64_t)cap > FEMU_ARENA_MAX_TOTAL_BYTES || cap > SIZE_MAX - 16U) {
    return NULL;
  }
  femu_arena_chunk_t *chunk = (femu_arena_chunk_t *)malloc(sizeof(femu_arena_chunk_t));
  if (chunk == NULL) {
    return NULL;
  }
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
  chunk->next = NULL;
  chunk->cap = cap;
  chunk->used = 0U;
  chunk->base_total = base_total;
  return chunk;
}

bool femu_arena_init(femu_arena_t *arena, size_t initial_chunk_cap) {
  if (arena == NULL) {
    return false;
  }
  size_t cap = initial_chunk_cap == 0U ? (size_t)FEMU_ARENA_MIN_CHUNK_CAP : initial_chunk_cap;
  if ((uint64_t)cap > FEMU_ARENA_MAX_TOTAL_BYTES) {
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
  arena->total_used = 0U;
  arena->baseline_off = 0U;
  arena->epoch = 0ULL;
  for (uint32_t i = 0U; i < FEMU_ARENA_MAX_CHECKPOINTS; i++) {
    arena->checkpoints[i].valid = false;
    arena->checkpoints[i].name_id = 0U;
    arena->checkpoints[i].total_off = 0U;
    arena->checkpoints[i].epoch = 0ULL;
  }
  return true;
}

void femu_arena_destroy(femu_arena_t *arena) {
  if (arena == NULL) {
    return;
  }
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
  if (arena == NULL || arena->curr == NULL || !is_valid_align(align)) {
    return NULL;
  }
  if ((uint64_t)size > FEMU_ARENA_MAX_TOTAL_BYTES) {
    return NULL;
  }
  size_t req_size = size == 0U ? 1U : size;

  femu_arena_chunk_t *curr = arena->curr;
  for (;;) {
    if ((uint64_t)curr->used <= UINT64_MAX - (uint64_t)(align - 1U)) {
      /* `curr->data` is explicitly 16-byte aligned in `alloc_chunk`, and `align` divides 16,
         so aligning the intra-chunk offset `curr->used` aligns the returned pointer
         portably on all C11 targets. */
      size_t aligned_used = (size_t)femu_align_up_u64((uint64_t)curr->used, (uint64_t)align);
      size_t pad = aligned_used - curr->used;
      if (pad <= curr->cap - curr->used && req_size <= curr->cap - curr->used - pad) {
        size_t delta = pad + req_size;
        if ((uint64_t)arena->total_used > FEMU_ARENA_MAX_TOTAL_BYTES - (uint64_t)delta) {
          return NULL;
        }
        uint8_t *ptr = curr->data + aligned_used;
        curr->used += delta;
        arena->curr = curr;
        arena->total_used = curr->base_total + curr->used;
        return ptr;
      }
    }

    size_t next_base = curr->base_total + curr->used;
    if (curr->next != NULL) {
      curr = curr->next;
      curr->base_total = next_base;
      curr->used = 0U;
      continue;
    }

    if ((uint64_t)req_size > FEMU_ARENA_MAX_TOTAL_BYTES - (uint64_t)align) {
      return NULL;
    }
    uint64_t min_needed = (uint64_t)req_size + (uint64_t)(align - 1U);
    if ((uint64_t)next_base > FEMU_ARENA_MAX_TOTAL_BYTES - min_needed) {
      return NULL;
    }
    uint64_t prev_cap = (uint64_t)curr->cap <= FEMU_ARENA_MAX_TOTAL_BYTES
                            ? (uint64_t)curr->cap
                            : FEMU_ARENA_MAX_TOTAL_BYTES;
    size_t new_cap = (size_t)femu_arena_next_chunk_cap(prev_cap, min_needed);
    femu_arena_chunk_t *fresh = alloc_chunk(new_cap, next_base);
    if (fresh == NULL) {
      return NULL;
    }
    curr->next = fresh;
    curr = fresh;
  }
}

void *femu_arena_calloc(femu_arena_t *arena, size_t count, size_t elem_size) {
  if (count != 0U && elem_size > SIZE_MAX / count) {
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
  femu_arena_chunk_t *c = arena->head;
  while (c != NULL) {
    size_t chunk_end = c->base_total + c->cap;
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
    (void)chunk_end;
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
}

#endif /* !C2PULSE */
