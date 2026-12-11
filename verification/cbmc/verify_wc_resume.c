/* Rotation and exact coverage of bounded connection slots. */
#include <assert.h>
#include <stdbool.h>
#include "../../native/services/femu_wc_resume_policy.h"

size_t nondet_size_t(void);

void proof_wc_resume_cursor(void) {
  size_t total = nondet_size_t(), slot = nondet_size_t();
  __CPROVER_assume(slot < total);
  size_t next = femu_wc_resume_next_slot(slot, total);
  assert(next < total);
  if (slot == total - 1U) assert(next == 0U);
  else assert(next == slot + 1U);
}

void proof_wc_resume_cover(void) {
  size_t total = nondet_size_t(), slot = nondet_size_t();
  __CPROVER_assume(total <= 4U && slot < total);
  bool seen[4] = {false};
  size_t current = slot;
  for (size_t step = 0U; step < total; step++) {
    assert(!seen[current]);
    seen[current] = true;
    current = femu_wc_resume_next_slot(current, total);
  }
  assert(current == slot);
  for (size_t i = 0U; i < total; i++) assert(seen[i]);
}
