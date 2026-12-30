#include <assert.h>
#define FEMU_TEST_ALLOC_COUNTERS 1
#include "femu_functions_runtime.c"

uint32_t nondet_u32(void);
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
bool nondet_bool(void);

/* Test the pointer wiring and the first matching route for at most two definitions with one-byte names and regions. */
void proof_fn_runtime_registry(void) {
  femu_fn_runtime_t rt;
  femu_server_t srv;
  rt.srv = &srv;
  rt.hello_received = nondet_bool();
  rt.recovering = nondet_bool();
  rt.shutting_down = nondet_bool();
  srv.stop_requested = nondet_bool();
  assert(femu_fn_runtime_registry(&rt) == &rt.registry);
  assert(femu_fn_test_registry(&rt) == &rt.registry);
  assert(femu_fn_test_outbox(&rt) == &rt.outbox);
  assert(rt_current_worker_log_input(&rt) == ((rt.hello_received || rt.recovering) ? &rt.worker_logs : &rt.starting_worker_logs));
  assert(rt_is_stopping(NULL));
  assert(rt_is_stopping(&rt) == (rt.shutting_down || srv.stop_requested));
  rt.srv = NULL;
  assert(rt_is_stopping(&rt) == rt.shutting_down);
  rt.srv = &srv;

  bool strict = nondet_bool(), exact = nondet_bool(), configured = nondet_bool();
  uint64_t duration = nondet_u64();
  srv.services.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
  srv.services.profile.production_exact = exact;
  srv.functions_task_name_hold_configured = configured;
  srv.functions_task_name_hold_ms = duration;
  assert(rt_strict(&rt) == strict);
  assert(rt_task_name_hold_ms(&rt) == (configured ? duration : !strict ? UINT64_MAX : exact ? 3600000U : 0U));
  uint32_t overlap = nondet_u32();
  __CPROVER_assume(overlap <= 5U);
  srv.scheduler.overlap = (femu_scheduler_overlap_t)overlap;
  assert(rt_scheduler_overlap(&rt) == (overlap ? overlap : strict ? 5U : 1U));

  femu_fn_event_record_t record;
  uint64_t wanted = nondet_u64();
  record.seq_id = nondet_u64();
  assert(rt_same_schedule_run(&record, &wanted) == (record.seq_id == wanted));

  femu_fn_def_t defs[2], target;
  rt.registry.defs = defs;
  rt.registry.count = nondet_u32();
  __CPROVER_assume(rt.registry.count <= 2U);
  rt.is_python = nondet_bool();
  rt.worker_http_port = nondet_u16();
  rt.outbox.background_triggers_enabled = nondet_bool();
  srv.services.profile.functions_isolation_function = nondet_bool();
  target.name[0] = 'a';
  target.name[1] = 0;
  const femu_fn_def_t *first = NULL, *http = NULL;
  uint16_t isolated = 0U;
  bool database = false;
  for (uint32_t i = 0U; i < rt.registry.count; ++i) {
    bool matches = nondet_bool(), region = nondet_bool();
    defs[i].name[0] = matches ? 'a' : 'b';
    defs[i].name[1] = 0;
    defs[i].region[0] = region ? 'x' : 'y';
    defs[i].region[1] = 0;
    defs[i].kind = nondet_bool() ? FEMU_FN_TRIG_TASKS :
                   nondet_bool() ? FEMU_FN_TRIG_DATABASE : (nondet_bool() ? FEMU_FN_TRIG_HTTPS : FEMU_FN_TRIG_CALLABLE);
    defs[i].invoker_restricted = nondet_bool();
    rt.python_ports[i] = nondet_u16();
    if (defs[i].kind == FEMU_FN_TRIG_DATABASE) database = true;
    if (first == NULL && matches) {
      first = &defs[i];
      isolated = rt.python_ports[i];
    }
    if (http == NULL && matches && region && defs[i].kind != FEMU_FN_TRIG_DATABASE &&
        (strict || defs[i].kind != FEMU_FN_TRIG_TASKS)) http = &defs[i];
  }
  femu_slice_t name = femu_slice_from_bytes((const uint8_t *)"a", 1U);
  femu_slice_t region = femu_slice_from_bytes((const uint8_t *)"x", 1U);
  assert(!femu_fn_database_enabled(NULL));
  assert(femu_fn_database_enabled(&rt) == (rt.outbox.background_triggers_enabled && database));
  assert(femu_fn_ui_lookup(&rt, name) == first);
  assert(rt_find_http_def(&rt.registry, strict, region, name) == http);
  assert(rt_function_port(&rt, &target) == (rt.is_python && srv.services.profile.functions_isolation_function
                                               ? isolated : rt.worker_http_port));
}
