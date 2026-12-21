#include <assert.h>
#include "femu_fn_message_ids.h"

void proof_fn_message_ids(uint64_t position, uint64_t step) {
  const uint64_t span = 5000000000000ULL;
  __CPROVER_assume(position < span && step < span);
  uint64_t next = femu_fn_message_advance(position, step);
  assert(next < span);
  assert(next == (position + step) % span);
  uint64_t counter = femu_fn_message_counter(next);
  assert(counter > span && counter <= 2ULL * span);
  assert(counter - span - 1U == next);
}
