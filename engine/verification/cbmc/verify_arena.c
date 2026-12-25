#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 16ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 64ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"

size_t nondet_size(void);
bool nondet_bool(void);

void proof_arena_lifecycle(void) {
  /* 1. Overflow rejection and an initialized failure indicator. */
  femu_arena_t arena;
  size_t huge = nondet_size();
  __CPROVER_assume(huge > FEMU_ARENA_MAX_TOTAL_BYTES);
  assert(!femu_arena_init(&arena, huge));

  if (!femu_arena_init(&arena, 16U)) {
    assert(arena.head == NULL);
    return;
  }

  assert(!arena.allocation_failed);

  /* 2. Aligned bump allocation + rebaseline */
  size_t s1 = nondet_size();
  __CPROVER_assume(s1 >= 1U && s1 <= 8U);
  uint8_t *p1 = (uint8_t *)femu_arena_alloc_aligned(&arena, s1, 8U);
  assert(arena.allocation_failed == (p1 == NULL));
  if (p1 != NULL) {
    assert((((size_t)(p1 - arena.curr->data)) & 7U) == 0U);
    p1[0U] = 0xAAU;
    p1[s1 - 1U] = 0x55U;
  }

  assert(femu_arena_rebaseline(&arena));
  size_t base_off = arena.total_used;
  assert(femu_arena_checkpoint(&arena, 1U));

  /* 3. Second allocation (may spill to second chunk) + checkpoint 2 + rollback to 1 */
  size_t s2 = nondet_size();
  __CPROVER_assume(s2 >= 1U && s2 <= 20U);
  bool rejected_before_p2 = arena.allocation_failed;
  uint8_t *p2 = (uint8_t *)femu_arena_alloc(&arena, s2);
  assert(arena.allocation_failed == (rejected_before_p2 || p2 == NULL));
  if (p2 != NULL) {
    p2[0U] = 0x11U;
    p2[s2 - 1U] = 0x22U;
    assert(femu_arena_checkpoint(&arena, 2U));
    assert(femu_arena_restore(&arena, 1U));
    assert(arena.total_used == base_off);
    /* Checkpoint 2 was strictly ahead of checkpoint 1 and MUST be invalidated */
    assert(!femu_arena_restore(&arena, 2U));
  } else {
    /* On OOM / cap failure, cursor and checkpoint 1 remain intact */
    assert(arena.total_used == base_off);
  }

  assert(arena.allocation_failed == (rejected_before_p2 || p2 == NULL));

  /* 4. Post-rollback / post-OOM reuse allocation */
  size_t s3 = nondet_size();
  __CPROVER_assume(s3 >= 1U && s3 <= 16U);
  bool rejected_before_p3 = arena.allocation_failed;
  uint8_t *p3 = (uint8_t *)femu_arena_alloc_aligned(&arena, s3, 16U);
  assert(arena.allocation_failed == (rejected_before_p3 || p3 == NULL));
  if (p3 != NULL) {
    p3[0U] = 0x33U;
    p3[s3 - 1U] = 0x44U;
  }

  if (p1 != NULL) {
    assert(p1[0U] == (s1 == 1U ? 0x55U : 0xAAU));
    assert(p1[s1 - 1U] == 0x55U);
  }

  femu_arena_reset_state(&arena);
  assert(arena.total_used == base_off);
  assert(arena.allocation_failed == (rejected_before_p3 || p3 == NULL));

  if (nondet_bool()) {
    size_t bad_align = nondet_size();
    __CPROVER_assume(bad_align != 1U && bad_align != 2U && bad_align != 4U &&
                     bad_align != 8U && bad_align != 16U);
    assert(femu_arena_alloc_aligned(&arena, 4U, bad_align) == NULL);
  } else {
    assert(femu_arena_calloc(&arena, SIZE_MAX, 2U) == NULL);
  }
  assert(arena.allocation_failed);
  femu_arena_destroy(&arena);
  assert(arena.head == NULL && !arena.allocation_failed);
}
