/* Initial HTTP body segment, chunk trailer and capacity reservation. */
#include <assert.h>

#include "../../native/io/femu_stream_initial.h"

size_t nondet_size_t(void);
bool nondet_bool(void);

void proof_product_initial_flow(void) {
  size_t offset = nondet_size_t(), len = nondet_size_t(), bound = nondet_size_t();
  bool chunked = nondet_bool();
  __CPROVER_assume(offset <= len && bound > 0U);
  size_t next = femu_stream_initial_next(offset, len, bound);
  bool trailer = femu_stream_initial_trailer(chunked, next, len);
  assert(next <= len && next >= offset);
  assert(next - offset <= bound);
  assert(offset == len || next > offset);
  assert(next - offset == bound || next == len);
  assert(trailer == (chunked && len - offset <= bound));

  size_t used = nondet_size_t(), capacity = nondet_size_t(), budget = nondet_size_t();
  bool room = femu_stream_initial_fits(used, capacity, budget);
  if (room) {
    assert(used + capacity <= budget);
  } else if (used <= budget) {
    assert(capacity > budget - used);
  }
#ifdef FEMU_SSE_FLOW_CBMC_REACH
  if (len > offset && len - offset == bound && chunked && capacity == budget && used == 0U) {
    assert(false);
  }
#endif
}
