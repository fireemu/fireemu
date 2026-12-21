/* Owned-frame admission failure, FIFO metadata, and release against an existing shared charge. */
#include <assert.h>
#include "../../native/io/femu_stream_queue.h"

size_t nondet_size_t(void);

void proof_product_stream_queue(void) {
  femu_stream_queue_t q = {0};
  const uint32_t limit = 4U;
  const size_t budget = 5U;
  size_t existing = nondet_size_t();
  size_t first_cap = nondet_size_t(), second_cap = nondet_size_t();
  __CPROVER_assume(existing <= 3U);
  __CPROVER_assume(first_cap >= 1U && first_cap <= 3U);
  __CPROVER_assume(second_cap >= 1U && second_cap <= 3U);
  size_t retained = existing;
  uint8_t *first = (uint8_t *)malloc(first_cap);
  uint8_t *second = (uint8_t *)malloc(second_cap);
  uint8_t *first_address = first, *second_address = second;
  femu_stream_queue_tick(&q, 30000U, 30000U, limit);
  assert(q.pending == 1U && q.trailing_ticks == 1U);
  bool a = femu_stream_queue_push(&q, limit, &retained, budget, &first, 1U, first_cap);
  if (a) {
    assert(first_address != NULL && first == NULL && q.pending == 2U && q.trailing_ticks == 0U);
    assert(retained == existing + first_cap && retained <= budget);
    assert(q.head == q.tail && q.head->body.bytes == first_address && q.head->ticks_before == 1U);
  } else {
    assert(first == first_address && retained == existing);
    assert(q.head == NULL && q.tail == NULL && q.pending == 1U && q.trailing_ticks == 1U);
  }
  femu_stream_queue_tick(&q, 60000U, 30000U, limit);
  assert(q.pending == (a ? 3U : 2U));
  size_t previous = retained;
  femu_stream_frame_t *previous_tail = q.tail;
  bool b = femu_stream_queue_push(&q, limit, &retained, budget, &second, 1U, second_cap);
  if (b) {
    assert(second == NULL && q.trailing_ticks == 0U && q.tail->body.bytes == second_address);
    assert(q.tail->ticks_before == (a ? 1U : 2U));
    assert(retained == previous + second_cap && retained <= budget);
    assert(a ? q.head->next == q.tail : q.head == q.tail);
  } else {
    assert(second == second_address && retained == previous && q.tail == previous_tail);
    assert(q.trailing_ticks == (a ? 1U : 2U));
  }
  assert(q.pending == 2U + (a ? 1U : 0U) + (b ? 1U : 0U));
  if (a && b) {
    femu_stream_queue_tick(&q, 90000U, 30000U, limit);
    assert(q.exhausted && q.pending == limit && q.trailing_ticks == 0U);
    q.pending -= q.head->ticks_before;
    femu_stream_owned_body_t active = femu_stream_queue_pop(&q);
    assert(active.bytes == first_address && active.capacity == first_cap);
    femu_stream_queue_discard(&q, &retained);
    assert(retained == existing + first_cap);
    femu_stream_owned_body_release(&active, &retained);
#ifdef FEMU_STREAM_QUEUE_CBMC_REACH
    assert(0);
#endif
  }
  femu_stream_queue_discard(&q, &retained);
  assert(retained == existing && q.pending == 0U && q.trailing_ticks == 0U && !q.exhausted);
  assert(q.head == NULL && q.tail == NULL);
  free(first);
  free(second);
}
