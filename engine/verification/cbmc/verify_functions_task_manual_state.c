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

void proof_functions_task_manual_state(void) {
  const bool enabled = nondet_bool();
  const uint32_t kind = nondet_u32();
  __CPROVER_assume(kind >= FEMU_FN_TRIG_FIRESTORE && kind <= FEMU_FN_TRIG_TASKS);
  const bool source = kind != FEMU_FN_TRIG_TASKS && kind != FEMU_FN_TRIG_SCHEDULE;
  const femu_fn_def_t def = {.kind = (femu_fn_trigger_kind_t)kind};
  femu_fn_outbox_t full = {.background_triggers_enabled = enabled, .active_count = FEMU_FN_MAX_ACTIVE_RECORDS};
  uint64_t sequence = 19U;
  /* Only suppressed sources may succeed with a full outbox, without allocating a record. */
  bool ok = femu_fn_outbox_enqueue(&full, &def, "test", "a", "{}", 2U, NULL, 0U, 0U, &sequence);
  assert(ok == (source && !enabled));
  assert(sequence == (ok ? 0U : 19U));
  assert(full.active_count == FEMU_FN_MAX_ACTIVE_RECORDS && full.background_triggers_enabled == enabled);

  const bool all = nondet_bool();
  const bool held = nondet_bool();
  const bool released = nondet_bool();
  const femu_fn_event_record_t task = {.task_dispatch = true, .task_has_schedule = true,
      .task_schedule = femu_i128_from_i64(1), .task_run_now = released};
  femu_fn_outbox_t waiting = {.pending_count = 1U};
  if (femu_fn_filter_future_tasks(all, waiting.pending_count) &&
      femu_fn_event_waiting_for_schedule(&task, femu_i128_zero())) waiting.pending_count--;
  assert(femu_fn_outbox_is_quiescent(&waiting, all, held ? 1U : 0U) == (!held && !all && !released));
  assert(!femu_fn_filter_future_tasks(all, 0U));

  const uint32_t attempt = nondet_u32();
  const uint32_t queue = nondet_u32();
  const uint32_t selected = nondet_u32();
  assert(femu_fn_dispatch_turn(true, false, attempt, queue, selected));
  assert(!femu_fn_dispatch_turn(true, true, attempt, queue, selected));
  assert(!femu_fn_dispatch_turn(false, false, attempt, queue, selected));
  assert(femu_fn_dispatch_turn(false, true, attempt, queue, selected) == (attempt > 0U || queue == selected));
}
