#include <assert.h>
#include "../../native/services/femu_services.c"

bool nondet_bool(void);
int64_t nondet_int64(void);
uint64_t nondet_uint64(void);
uint32_t nondet_uint32(void);
uint16_t nondet_uint16(void);

static femu_fault_t injected;

/* The plan interpreter is outside this check. Its entire result consumed by the caller is symbolic. */
femu_fault_t femu_fault_decide(femu_services_t *svc, femu_slice_t project, const char *operation, const char *function, const char *event) {
  (void)svc;
  (void)project;
  (void)operation;
  (void)function;
  (void)event;
  return injected;
}

void proof_fs_grpc_fault(void) {
  femu_services_t svc;
  bool previous_drop = nondet_bool();
  bool webchannel = nondet_bool();
  uint32_t previous_status = nondet_uint32();
  const char *previous_message = nondet_bool() ? "previous" : NULL;
  svc.fault_drop = previous_drop;
  uint32_t status = previous_status;
  const char *message = previous_message;

  femu_i128_t previous_time = (femu_i128_t){nondet_int64(), nondet_uint64()};
  femu_i128_t now = previous_time;
  injected.delayed_commit = nondet_bool();
  injected.after = (femu_i128_t){nondet_int64(), nondet_uint64()};
  injected.http = nondet_uint16();
  injected.grpc = nondet_uint32();
  injected.drop = nondet_bool();
  injected.message = nondet_bool() ? "injected" : NULL;

  femu_slice_t project = {0};
  bool hit = fs_grpc_fault(&svc, project, "firestore.read", webchannel, &now, &status, &message);
  femu_i128_t expected = injected.delayed_commit ? injected.after : previous_time;
  assert(now.hi == expected.hi && now.lo == expected.lo);
  assert(hit == (injected.http != 0U));
  assert(svc.fault_drop == (hit ? injected.drop && !webchannel : previous_drop));
  assert(status == (hit ? injected.grpc : previous_status));
  assert(message == (hit ? injected.message : previous_message));
}
