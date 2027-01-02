#include <assert.h>
#include "femu_functions_runtime.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
bool nondet_bool(void);

/* Opaque qsort pointers, borrowed request headers and a phase array embedded in a UI entry. */
void proof_fn_runtime_callbacks(void) {
  femu_fn_def_t a, b;
  a.name[0] = nondet_bool() ? 'a' : 'b';
  b.name[0] = nondet_bool() ? 'a' : 'b';
  a.name[1] = b.name[1] = 0;
  a.region[0] = nondet_bool() ? 'x' : 'y';
  b.region[0] = nondet_bool() ? 'x' : 'y';
  a.region[1] = b.region[1] = 0;
  int order = rt_task_definition_order(&a, &b);
  int expected = a.name[0] == b.name[0] ? a.region[0] - b.region[0] : a.name[0] - b.name[0];
  assert((order < 0) == (expected < 0) && (order > 0) == (expected > 0));

  uint8_t x = nondet_u8(), y = nondet_u8();
  femu_slice_t left = femu_slice_from_bytes(&x, nondet_bool() ? 1U : 0U);
  femu_slice_t right = femu_slice_from_bytes(&y, nondet_bool() ? 1U : 0U);
  order = rt_mask_order(&left, &right);
  expected = left.len && right.len ? x - y : (int)left.len - (int)right.len;
  assert((order < 0) == (expected < 0) && (order > 0) == (expected > 0));

  femu_http1_req_t request;
  request.header_count = nondet_u32();
  __CPROVER_assume(request.header_count <= 2U);
  bool seen = false, accepts = false;
  for (size_t i = 0U; i < request.header_count; ++i) {
    bool match = nondet_bool(), exact = nondet_bool();
    request.headers[i].name = match ? femu_slice_from_bytes(RT_LIT("AcCePt")) : femu_slice_from_bytes(RT_LIT("Origin"));
    request.headers[i].value = exact ? femu_slice_from_bytes(RT_LIT("text/event-stream"))
                                      : femu_slice_from_bytes(RT_LIT("text/event-streaM"));
    if (match && !seen) {
      accepts = exact;
      seen = true;
    }
  }
  assert(rt_accepts_callable_stream(&request) == accepts);

  femu_fn_runtime_t rt;
  uint64_t suffix = nondet_u64(), next = nondet_u64();
  __CPROVER_assume(suffix < 10000000000000000ULL);
  rt.schedule_suffix = suffix;
  rt.next_ui_event_id = next;
  uint64_t id = rt_ui_next_event(&rt);
  assert(id == (next == UINT64_MAX ? next : next + 1U));
  assert(rt.next_ui_event_id == (next == UINT64_MAX ? next : next + 1U));
  uint64_t incremented = suffix + 4136223846793003ULL;
  assert(rt.schedule_suffix == (incremented >= 10000000000000000ULL ? incremented - 10000000000000000ULL : incremented));

  rt_causal_entry_t entry;
  uint32_t count = nondet_u32(), attempt = nondet_u32();
  __CPROVER_assume(count <= RT_CAUSAL_PHASE_LIMIT);
  bool terminal = nondet_bool(), done = nondet_bool();
  uint64_t dropped = nondet_u64();
  femu_i128_t when = {.hi = nondet_i64(), .lo = nondet_u64()};
  const char *phase = "completed";
  entry.terminal = done;
  entry.phase_count = count;
  entry.phases_dropped = dropped;
  uint32_t watch = nondet_u32(), prior = nondet_u32();
  __CPROVER_assume(watch < RT_CAUSAL_PHASE_LIMIT);
  entry.phases[watch].attempt = prior;
  rt_causal_add_phase(&entry, phase, attempt, when, terminal);
  assert(entry.terminal == (done || terminal));
  if (watch != count) assert(entry.phases[watch].attempt == prior);
  if (count == RT_CAUSAL_PHASE_LIMIT) {
    assert(entry.phase_count == count && entry.phases_dropped == (dropped == UINT64_MAX ? dropped : dropped + 1U));
  } else {
    assert(entry.phase_count == count + 1U && entry.phases_dropped == dropped);
    assert(entry.phases[count].name == phase && entry.phases[count].attempt == attempt);
    assert(entry.phases[count].at.hi == when.hi && entry.phases[count].at.lo == when.lo);
  }
}

/* Any active record blocks skip and reject. In-flight checks count only running records and late callbacks. */
void proof_fn_runtime_overlap(void) {
  femu_fn_runtime_t rt;
  femu_fn_event_record_t events[2];
  bool target = nondet_bool();
  femu_fn_def_t selected;
  selected.name[0] = target ? 'b' : 'a';
  selected.name[1] = 0;
  selected.region[0] = 'x';
  selected.region[1] = 0;
  rt.outbox.active = events;
  rt.outbox.active_count = nondet_u32();
  rt.outbox.running_count = 0U;
  rt.late_event_count = nondet_u32();
  __CPROVER_assume(rt.outbox.active_count <= 2U && rt.late_event_count <= 2U);
  bool active = false, running = false, late = false;
  for (uint32_t i = 0U; i < rt.outbox.active_count; ++i) {
    bool owner = nondet_bool(), in_flight = nondet_bool();
    events[i].function_name[0] = owner ? 'b' : 'a';
    events[i].function_name[1] = 0;
    bool same_region = nondet_bool();
    events[i].region[0] = same_region ? 'x' : 'y';
    events[i].region[1] = 0;
    events[i].state = in_flight ? FEMU_FN_EV_RUNNING : FEMU_FN_EV_PENDING;
    if (in_flight) rt.outbox.running_count++;
    if (owner == target && same_region) {
      active = true;
      running |= in_flight;
    }
  }
  for (uint32_t i = 0U; i < rt.late_event_count; ++i) {
    bool owner = nondet_bool();
    rt.late_events[i].name[0] = owner ? 'b' : 'a';
    rt.late_events[i].name[1] = 0;
    bool same_region = nondet_bool();
    rt.late_events[i].region[0] = same_region ? 'x' : 'y';
    rt.late_events[i].region[1] = 0;
    late |= owner == target && same_region;
  }
  assert(rt_schedule_handler_busy(&rt, &selected, true) == (running || late));
  assert(rt_schedule_handler_busy(&rt, &selected, false) == (active || late));
  uint32_t policy = nondet_u32();
  __CPROVER_assume(policy <= 5U);
  uint64_t rejected = nondet_u64(), dead = nondet_u64();
  rt.schedule_overlap_rejected = rejected;
  rt.outbox.dead_lettered_events_total = dead;
  bool refuse = (active || late) && (policy == 2U || policy == 4U);
  bool count = refuse && policy == 4U;
  bool answer = rt_schedule_rejects_overlap(&rt, &selected, (femu_scheduler_overlap_t)policy);
  assert(answer == refuse);
  assert(rt.schedule_overlap_rejected == (!count ? rejected : rejected == UINT64_MAX ? 0U : rejected + 1U));
  assert(rt.outbox.dead_lettered_events_total == (count && dead != UINT64_MAX ? dead + 1U : dead));
}
