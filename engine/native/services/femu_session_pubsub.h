#ifndef FEMU_SESSION_PUBSUB_H
#define FEMU_SESSION_PUBSUB_H

#include "femu_ps_registry.h"
#include "femu_session_scope.h"

/* Control-server variants. The caller serializes access to the borrowed Pub/Sub registry through the transition.
 * rtdb_bytes reserves the database image in the budget before the caller transfers ownership.
 * A NULL registry means the listener is closed. A byte-budget refusal returns its projected total in
 * `*out_projected_bytes`; other outcomes leave it zero. Pub/Sub failures report their details in `ps_error`. */
uint16_t femu_session_scope_capture_with_pubsub(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session,
                                               femu_slice_t name, const char *clock, femu_ps_registry_t *pubsub,
                                               femu_ps_error_t *ps_error, bool *out_replaced, size_t *out_retained,
                                               uint64_t rtdb_bytes, uint64_t *out_projected_bytes);
uint16_t femu_session_scope_restore_with_pubsub(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session,
                                               femu_slice_t name, femu_ps_registry_t *pubsub, femu_ps_error_t *ps_error,
                                               const char **out_clock);

#endif
