#include <assert.h>
#include "femu_ui_selection.h"

bool nondet_bool(void);
uint16_t nondet_u16(void);

void proof_ui_service_selection(void) {
  const bool selected = nondet_bool();
  const uint16_t dedicated = nondet_u16();
  const uint16_t shared = nondet_u16();
  const uint16_t storage = femu_ui_service_port(selected, dedicated, shared);
  assert((storage != 0U) == (selected && (dedicated != 0U || shared != 0U)));
  if (storage != 0U) {
    assert(storage == (dedicated != 0U ? dedicated : shared));
  }

  /* A product slot without the registered handlers must not advertise another service's port. */
  const bool registered = nondet_bool();
  const uint16_t product = femu_ui_service_port(registered, dedicated, 0U);
  assert(product == (registered ? dedicated : 0U));
}
