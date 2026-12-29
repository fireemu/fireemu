#ifndef FEMU_ARENA_H
#define FEMU_ARENA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#ifndef FEMU_ARENA_MAX_CHECKPOINTS
#define FEMU_ARENA_MAX_CHECKPOINTS 16U
#endif

#ifndef FEMU_ARENA_MIN_CHUNK_CAP
#define FEMU_ARENA_MIN_CHUNK_CAP 4096ULL
#endif

#ifndef FEMU_ARENA_MAX_TOTAL_BYTES
#define FEMU_ARENA_MAX_TOTAL_BYTES 1099511627776ULL /* 1 TiB logical cap (2^40) */
#endif

/* ASan builds back every allocation with its own heap block (see `femu_arena.c`), so ASan's redzones catch a read or
   write just outside an allocation, which inside one shared chunk it cannot see, and a rewind frees what it discards.
   Reallocation always takes a fresh block in this mode and charges its full size. Normal, CBMC and PAL (`C2PULSE`) builds
   compile none of it; define FEMU_ARENA_NO_ASAN_BLOCKS to turn it off in an ASan build. */
#if !defined(C2PULSE) && !defined(FEMU_ARENA_NO_ASAN_BLOCKS) && !defined(FEMU_ARENA_ASAN)
#if defined(__SANITIZE_ADDRESS__)
#define FEMU_ARENA_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define FEMU_ARENA_ASAN 1
#endif
#endif
#endif
#ifndef FEMU_ARENA_ASAN
#define FEMU_ARENA_ASAN 0
#endif

#if FEMU_ARENA_ASAN
typedef struct {
  void *ptr;
  size_t off; /* Logical start offset (`base_total + aligned_used`) */
} femu_arena_asan_block_t;
#endif

typedef struct femu_arena_chunk {
  struct femu_arena_chunk *next;
  void *raw_alloc;
  uint8_t *data;     /* Guaranteed 16-byte aligned across all C11 targets */
  size_t cap;
  size_t used;
  size_t base_total; /* Cumulative bytes in strictly preceding chunks */
} femu_arena_chunk_t;

typedef struct {
  bool valid;
  uint32_t name_id;
  size_t total_off;
  uint64_t epoch;
} femu_arena_ckpt_t;

typedef struct {
  femu_arena_chunk_t *head;
  femu_arena_chunk_t *curr;
  size_t default_chunk_cap;
  size_t max_total_bytes;
  size_t total_used;
  size_t baseline_off;
  uint64_t epoch;
  bool allocation_failed; /* Sticky until destruction; checkpoint rewinds only affect allocations. */
  femu_arena_ckpt_t checkpoints[FEMU_ARENA_MAX_CHECKPOINTS];
#if FEMU_ARENA_ASAN
  femu_arena_asan_block_t *asan_blocks; /* Live blocks in allocation (= offset) order */
  size_t asan_count;
  size_t asan_cap;
#endif
} femu_arena_t;

/* --- C-with-PAL verified arithmetic & state-transition kernels --- */

static inline uint64_t femu_align_up_u64(uint64_t val, uint64_t align)
  _requires((align == 1ULL || align == 2ULL || align == 4ULL || align == 8ULL ||
             align == 16ULL) &&
            val <= UINT64_MAX - (align - 1ULL))
  _ensures(return >= val && return - val < align)
  _ensures(return % align == 0ULL)
{
#ifdef C2PULSE
  uint64_t rem = val % align;
  if (rem == 0ULL) {
    return val;
  }
  return val + (align - rem);
#else
  /* Bitwise fast path proved equivalent to the `%` spec across all 2^64 inputs in Z3 (`verify_arena_align_equiv.smt2`) */
  uint64_t mask = align - 1ULL;
  return (val + mask) & ~mask;
#endif
}

static inline uint64_t femu_arena_next_chunk_cap(uint64_t prev_cap, uint64_t min_needed)
  _requires(min_needed <= FEMU_ARENA_MAX_TOTAL_BYTES && prev_cap <= FEMU_ARENA_MAX_TOTAL_BYTES)
  _ensures(return >= min_needed && return >= FEMU_ARENA_MIN_CHUNK_CAP &&
           return <= FEMU_ARENA_MAX_TOTAL_BYTES)
{
  uint64_t cap = prev_cap < FEMU_ARENA_MIN_CHUNK_CAP ? FEMU_ARENA_MIN_CHUNK_CAP : prev_cap;
  if (cap <= FEMU_ARENA_MAX_TOTAL_BYTES / 2ULL) {
    cap = cap * 2ULL;
  } else {
    cap = FEMU_ARENA_MAX_TOTAL_BYTES;
  }
  if (cap < min_needed) {
    cap = min_needed;
  }
  return cap;
}

/* Growing the last allocation consumes only the difference, including in a noninitial chunk. */
static inline bool femu_arena_can_extend_in_place(uint64_t base, uint64_t used, uint64_t cap,
                                                 uint64_t old_cap, uint64_t new_cap, uint64_t eff_max)
  _ensures(return == (old_cap <= used && old_cap <= new_cap &&
                      (_specint)used - old_cap + new_cap <= cap &&
                      (_specint)base + used - old_cap + new_cap <= eff_max))
{
  if (old_cap > used || new_cap < old_cap || used > cap) return false;
  uint64_t extra = new_cap - old_cap;
  return extra <= cap - used && base <= eff_max && used <= eff_max - base && extra <= eff_max - base - used;
}

static inline bool femu_ckpt_keep_on_rollback(bool was_valid, uint64_t ckpt_off, uint64_t target_off)
  _ensures(return == (was_valid && ckpt_off <= target_off))
{
  return was_valid && ckpt_off <= target_off;
}

static inline bool femu_ckpt_keep_on_rebaseline(bool was_valid, uint64_t ckpt_off, uint64_t new_base_off)
  _ensures(return == (was_valid && ckpt_off >= new_base_off))
{
  return was_valid && ckpt_off >= new_base_off;
}

/* The next capacity of the ASan block list once `cap` entries are full: at least 16, doubling, never past `limit`
   (the most entries whose bytes fit in `size_t`). */
static inline uint64_t femu_arena_blocks_next_cap(uint64_t cap, uint64_t limit)
  _requires(cap < limit)
  _ensures(return > cap && return <= limit)
{
  uint64_t next = 16ULL;
  if (cap >= 16ULL) {
    next = cap <= limit / 2ULL ? cap * 2ULL : limit;
  }
  if (next > limit) {
    next = limit;
  }
  return next;
}

/* --- Public Arena Lifecycle & TestWorld Snapshot API --- */

bool femu_arena_init(femu_arena_t *arena, size_t initial_chunk_cap);
bool femu_arena_init_bounded(femu_arena_t *arena, size_t initial_chunk_cap, size_t max_total_bytes);
void femu_arena_destroy(femu_arena_t *arena);

void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t align);
/* ptr is NULL or a live allocation of old_cap bytes. A moved block remains arena-owned.
 * Rewinding past the resize invalidates the new capacity even if the address did not change. */
void *femu_arena_realloc(femu_arena_t *arena, void *ptr, size_t old_cap, size_t new_cap, size_t align);
void *femu_arena_calloc(femu_arena_t *arena, size_t count, size_t elem_size);

static inline void *femu_arena_alloc(femu_arena_t *arena, size_t size) {
  return femu_arena_alloc_aligned(arena, size, 8U);
}

/* Named checkpoints & baseline management (modeled in `verification/tla/ArenaCheckpointWorld.tla`) */
bool femu_arena_checkpoint(femu_arena_t *arena, uint32_t name_id);
bool femu_arena_restore(femu_arena_t *arena, uint32_t name_id);
bool femu_arena_rebaseline(femu_arena_t *arena);
void femu_arena_reset_state(femu_arena_t *arena);

#endif
