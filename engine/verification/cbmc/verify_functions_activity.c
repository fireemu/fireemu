#include <assert.h>
#include "femu_functions_activity.h"

uint32_t nondet_u32(void);
bool nondet_bool(void);

void proof_functions_activity(void) {
  femu_fn_event_record_t records[3];
  femu_fn_outbox_t box = {.active = records, .active_count = nondet_u32()};
  __CPROVER_assume(box.active_count <= 3U);
  uint32_t kinds = 0U, pending = 0U, retries = 0U, events = 0U;
  for (uint32_t i = 0U; i < 3U; i++) {
    uint32_t state = nondet_u32();
    __CPROVER_assume(state <= FEMU_FN_EV_DISCARDED_STALE_EPOCH);
    records[i].task_dispatch = nondet_bool();
    records[i].state = (femu_fn_event_state_t)state;
    if (i < box.active_count) {
      if (!records[i].task_dispatch) events++;
      if (records[i].task_dispatch) kinds |= 1U << i;
      else if (state <= FEMU_FN_EV_LEASED) pending++;
      else if (state == FEMU_FN_EV_RETRY_WAITING) retries++;
    }
  }
  femu_fn_activity_t seen = femu_fn_active_records(&box);
  assert(seen.tasks_in_flight == ((kinds & 1U) + ((kinds >> 1U) & 1U) + (kinds >> 2U)));
  assert(seen.pending == pending);
  assert(seen.retry_waiting == retries);
  assert(seen.tasks_in_flight + seen.pending + seen.retry_waiting <= box.active_count);
  assert(femu_fn_outbox_event_count(box.active_count, seen.tasks_in_flight) == events);
}
