#ifndef FEMU_FUNCTIONS_CONTROL_TEST_H
#define FEMU_FUNCTIONS_CONTROL_TEST_H

#ifdef FEMU_TEST_ALLOC_COUNTERS
#include "femu_functions.h"
#include "femu_functions_runtime.h"

bool femu_fn_test_python_hellos(const char **frames, size_t count, bool timers, uint16_t *ports);

/* Borrow the runtime state for the current reactor turn only. */
const femu_fn_registry_t *femu_fn_test_registry(const femu_fn_runtime_t *rt);
const femu_fn_outbox_t *femu_fn_test_outbox(const femu_fn_runtime_t *rt);
#endif

#endif
