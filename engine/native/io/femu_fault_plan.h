#ifndef FEMU_FAULT_PLAN_H
#define FEMU_FAULT_PLAN_H
#include "femu_services_internal.h"
static const char *const femu_fault_codes[] = {"OK","CANCELLED","UNKNOWN","INVALID_ARGUMENT","DEADLINE_EXCEEDED",
    "NOT_FOUND","ALREADY_EXISTS","PERMISSION_DENIED","RESOURCE_EXHAUSTED","FAILED_PRECONDITION","ABORTED",
    "OUT_OF_RANGE","UNIMPLEMENTED","INTERNAL","UNAVAILABLE","DATA_LOSS","UNAUTHENTICATED"};
struct femu_session_registry;

typedef struct femu_fault_plan femu_fault_plan_t;
typedef struct {
  unsigned grpc, copies;
  uint64_t delay;
  bool delayed_commit;
  femu_i128_t after;
  uint16_t http;
  const char *status, *message;
  bool drop, dead_letter, crash;
} femu_fault_t;

uint64_t femu_fault_increment(uint64_t value);
/* Input is the validated, normalized plan from the session control route. */
femu_fault_plan_t *femu_fault_create(const char *json);
/* A missing plan clones successfully to NULL. The caller owns the result. */
bool femu_fault_clone(const femu_fault_plan_t *source, femu_fault_plan_t **out);
uint64_t femu_fault_snapshot_bytes(const femu_fault_plan_t *plan);
void femu_fault_replace(struct femu_session_registry *reg, femu_slice_t session, femu_fault_plan_t *owned);
void femu_fault_destroy(femu_fault_plan_t *plan);
void femu_fault_report(const femu_fault_plan_t *plan, femu_sbuf_t *buf);
femu_fault_plan_t *femu_fault_lookup(struct femu_session_registry *reg, femu_slice_t project);
femu_fault_t femu_fault_decide(femu_services_t *svc, femu_slice_t project, const char *operation,
                               const char *function, const char *event);
#endif
