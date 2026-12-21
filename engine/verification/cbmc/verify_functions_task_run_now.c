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

bool nondet_bool(void);
uint32_t nondet_u32(void);

void proof_functions_task_run_now(void) {
  const bool task = nondet_bool();
  const bool released = nondet_bool();
  const uint32_t state = nondet_u32();
  const uint32_t attempt = nondet_u32();
  const uint32_t selector = nondet_u32();
  __CPROVER_assume(state <= FEMU_FN_EV_RETRY_WAITING && selector <= 3U);
  const char *names[] = {NULL, "a", "bb", "b"};
  const femu_slice_t id = femu_slice_from_cstr(names[selector]);
  const femu_i128_t future = femu_i128_from_i64(9);
  char extended[] = "bb";
  femu_fn_event_record_t records[3] = {
      {.task_dispatch = task, .task_run_now = released, .event_id = "a", .task_has_schedule = true,
       .task_schedule = future, .state = (femu_fn_event_state_t)state, .attempt = attempt, .next_due_ms = 11U},
      {.task_dispatch = true, .event_id = "b", .task_extended_id = extended, .task_has_schedule = true,
       .task_schedule = future, .state = FEMU_FN_EV_PENDING},
      {.task_dispatch = true, .event_id = "a", .task_queue_index = 1U, .task_has_schedule = true,
       .task_schedule = future, .state = FEMU_FN_EV_PENDING},
  };
  femu_fn_outbox_t box = {.active_count = 3U, .active = records};
  const bool first = task && state == FEMU_FN_EV_PENDING && attempt == 0U && !released && selector <= 1U;
  const bool second = selector == 0U || selector == 2U;
  assert(femu_fn_outbox_run_tasks_now(&box, 0U, id) == (uint32_t)first + (uint32_t)second);
  assert(femu_fn_outbox_run_tasks_now(&box, 0U, id) == 0U);
  assert(box.active_count == 3U && records[0].state == state && records[0].attempt == attempt);
  assert(records[0].next_due_ms == 11U && records[0].task_run_now == (released || first));
  assert(records[1].task_run_now == second && records[1].task_extended_id == extended);
  assert(!records[2].task_run_now);
  for (uint32_t i = 0U; i < box.active_count; i++) {
    assert(records[i].task_has_schedule && femu_i128_cmp(records[i].task_schedule, future) == 0);
    assert(!femu_fn_event_waiting_for_schedule(&records[i], future));
    assert(femu_fn_event_waiting_for_schedule(&records[i], femu_i128_zero()) ==
           (records[i].attempt == 0U && !records[i].task_run_now));
  }
}
