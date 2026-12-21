/* Initial HTTP body segment, chunk trailer and capacity reservation. */
#include <assert.h>

#include "../../native/io/femu_stream_initial.h"

size_t nondet_size_t(void);
bool nondet_bool(void);
int64_t nondet_i64(void);
uint64_t nondet_u64(void);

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
  int64_t stream = nondet_i64(), connection = nondet_i64();
  bool pull = femu_h2_can_pull(stream, connection, used, budget);
  bool ten_bytes_fit = budget >= 10U && used <= budget - 10U;
  assert(pull == (ten_bytes_fit && stream >= 1 && connection >= 1));
  bool first_token = nondet_bool(), last_request = nondet_bool(), ended = nondet_bool();
  uint64_t now = nondet_u64(), deadline = nondet_u64();
  bool waiting = femu_write_wait_for_end(first_token, last_request, ended, now, deadline);
  assert(!waiting == (!first_token || !last_request || ended || now >= deadline));
  bool production = nondet_bool(), responded = nondet_bool(), ok = nondet_bool();
  bool empty_write = nondet_bool(), too_big = nondet_bool();
  bool attachment = femu_write_attach_terminal(production, responded, ok, empty_write, too_big);
  assert(!attachment == (!production || !responded || (!ok && !empty_write && !too_big)));
  bool buffered_input = nondet_bool();
  bool poll_buffer = femu_write_poll_buffered_end(empty_write, last_request, buffered_input);
  assert(!poll_buffer == (!empty_write || !last_request || !buffered_input));
#ifdef FEMU_H2_PULL_CBMC_REACH
  if (pull && budget - used == 10U && stream == 1 && connection == 1) assert(false);
#endif
#ifdef FEMU_SSE_FLOW_CBMC_REACH
  if (len > offset && len - offset == bound && chunked && capacity == budget && used == 0U) {
    assert(false);
  }
#endif
}
