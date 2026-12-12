#include <assert.h>
#include <stdint.h>

#include "../../native/services/femu_wc_target_capacity.h"

uint32_t nondet_u32(void);
size_t nondet_size(void);

void proof_wc_target_capacity(void) {
  size_t width = nondet_size();
  size_t bound = nondet_size();
  assert(femu_wc_target_width_fits(width, bound) == (width != 0U && width <= bound));
  uint32_t capacity = nondet_u32();
  uint32_t next = femu_wc_next_target_capacity(capacity);
  if (capacity >= 1000U) {
    assert(next == 0U);
  } else {
    uint64_t expected = 2ULL * capacity + 1ULL;
    assert(next == (expected < 1000ULL ? expected : 1000ULL));
    assert(capacity < next && next <= 1000U);
  }
}

/* Exercise the production allocator with one byte per slot and both possible allocation failures. */
void proof_wc_target_growth(void) {
  uint32_t capacity = 0U;
  assert(femu_wc_grow_targets(NULL, &capacity, 0U) == NULL && capacity == 0U);
  uint8_t *targets = femu_wc_grow_targets(NULL, &capacity, sizeof(*targets));
  if (targets == NULL) {
    assert(capacity == 0U);
    return;
  }
  assert(capacity == 1U && targets[0] == 0U);
  uint8_t value = (uint8_t)nondet_u32();
  targets[0] = value;
  assert(femu_wc_grow_targets(targets, &capacity, SIZE_MAX) == NULL);
  assert(capacity == 1U && targets[0] == value);
  uint8_t *grown = femu_wc_grow_targets(targets, &capacity, sizeof(*targets));
  if (grown == NULL) {
    assert(capacity == 1U && targets[0] == value);
    free(targets);
  } else {
    assert(capacity == 3U && grown[0] == value);
    assert(grown[1] == 0U && grown[2] == 0U);
    free(grown);
  }
}
