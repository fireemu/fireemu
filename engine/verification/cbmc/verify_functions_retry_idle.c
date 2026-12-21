#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset
#undef snprintf
#undef vsnprintf

#include "FemuFunctionsSpec.c"
#include "femu_functions.c"
#include "femu_functions_activity.h"

bool nondet_bool(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);

void proof_functions_retry_idle(void) {
  femu_fn_event_record_t records[3] = {0};
  femu_fn_outbox_t box = {.active = records, .active_count = nondet_u32()};
  __CPROVER_assume(box.active_count <= 3U);
  const bool all = nondet_bool();
  const uint64_t now = nondet_u64();
  uint32_t pending = 0U, retries = 0U;
  const uint32_t http = nondet_u32();
  bool busy = http != 0U;
  for (uint32_t i = 0U; i < box.active_count; i++) {
    const uint32_t state = nondet_u32();
    __CPROVER_assume(state <= FEMU_FN_EV_RETRY_WAITING);
    const bool task = nondet_bool();
    const bool scheduled = task && nondet_bool();
    const bool released = task && nondet_bool();
    const bool initial = nondet_bool();
    const bool future = nondet_bool();
    const uint64_t due = nondet_u64();
    records[i].state = (femu_fn_event_state_t)state;
    records[i].task_dispatch = task;
    records[i].task_has_schedule = scheduled;
    records[i].task_schedule = femu_i128_from_i64(future ? 1 : 0);
    records[i].task_run_now = released;
    records[i].attempt = initial ? 0U : 1U;
    records[i].next_due_ms = due;
    if (state == FEMU_FN_EV_PENDING) {
      box.pending_count++;
      if (all || !scheduled || released || !initial || !future) pending++;
    } else if (state == FEMU_FN_EV_RETRY_WAITING) {
      box.retry_waiting_count++;
      if (all || !task || due <= now) retries++;
    } else if (state == FEMU_FN_EV_RUNNING) {
      box.running_count++;
      busy = true;
    } else {
      box.leased_count++;
      busy = true;
    }
  }

  femu_fn_outbox_t ready = box;
  if (femu_fn_filter_future_tasks(all, ready.pending_count | ready.retry_waiting_count))
    femu_fn_exclude_future_tasks(&box, &ready, femu_i128_zero(), now);
  assert(ready.pending_count == pending && ready.retry_waiting_count == retries);
  assert(ready.running_count == box.running_count && ready.leased_count == box.leased_count);
  assert(femu_fn_outbox_is_quiescent(&ready, true, http) == (!busy && !pending && !retries));
}
