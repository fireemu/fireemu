#include <assert.h>
#include "../../native/services/femu_pipeline_pal.h"

void proof_pipeline_window(uint64_t start, uint64_t end, uint64_t amount, uint64_t count) {
  if (start > end) return;
  uint64_t next = femu_pipeline_boundary(start, end, amount);
  assert(start <= next && next <= end);
  uint64_t clipped = count < end ? count : end;
  uint64_t available = start < clipped ? clipped - start : 0U;
  uint64_t remaining = next < clipped ? clipped - next : 0U;
  assert(remaining == (amount > available ? 0U : available - amount));
  uint64_t limit = next < count ? next : count;
  uint64_t taken = start < limit ? limit - start : 0U;
  assert(taken == (amount > available ? available : amount));
}
