#ifndef FEMU_FUNCTIONS_CONTROL_TEST_H
#define FEMU_FUNCTIONS_CONTROL_TEST_H

#ifdef FEMU_TEST_ALLOC_COUNTERS
#include "femu_functions.h"
#include "femu_functions_runtime.h"

typedef struct {
  uint16_t port, first, second;
  bool local_jwks, clock_ack, clock_ok;
} femu_fn_test_python_state_t;

bool femu_fn_test_python_hellos(const char **frames, size_t count, bool timers, bool isolated,
                                femu_fn_test_python_state_t *states);
femu_fn_runtime_t *femu_fn_test_database_create(femu_server_t *srv, const char *manifest);
void femu_fn_test_database_destroy(femu_fn_runtime_t *rt);
void femu_fn_test_log_frame(femu_server_t *srv, femu_slice_t frame);

/* Borrow the runtime state for the current reactor turn only. */
const femu_fn_registry_t *femu_fn_test_registry(const femu_fn_runtime_t *rt);
const femu_fn_outbox_t *femu_fn_test_outbox(const femu_fn_runtime_t *rt);
#endif

#endif
