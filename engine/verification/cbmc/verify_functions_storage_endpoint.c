#include <assert.h>
#include "pal.h"

#define C2PULSE
#include "femu_functions_runtime.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);

void proof_functions_storage_endpoint(void) {
  const bool disabled = nondet_bool();
  const uint16_t dedicated = nondet_u16();
  const uint16_t shared = nondet_u16();
  const uint16_t port = femu_fn_worker_storage_port(disabled, dedicated, shared);

  if (disabled) {
    assert(port == 0U);
  } else if (dedicated != 0U) {
    assert(port == dedicated);
  } else {
    assert(port == shared);
  }
}
