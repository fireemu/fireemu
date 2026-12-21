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

  /* Auth can use its control listener when the shared data listener is absent. */
  const bool auth_disabled = nondet_bool();
  const bool use_control = femu_ui_auth_uses_control(auth_disabled, shared);
  assert(use_control == (shared == 0U && !auth_disabled));
  const uint16_t control = nondet_u16();
  const uint16_t auth_proxy = use_control ? control : shared;
  if (shared != 0U) assert(auth_proxy == shared);
  if (!auth_disabled && control != 0U) assert(auth_proxy != 0U);
  if (auth_disabled && shared == 0U) assert(auth_proxy == 0U);

  const bool listing = nondet_bool(), rules = nondet_bool();
  const bool get = nondet_bool(), put = nondet_bool(), change = nondet_bool();
  const bool allowed = femu_ui_database_method(listing, rules, get, put, change);
  if (listing) assert(allowed == get);
  else if (rules) assert(allowed == (get || put));
  else assert(allowed == (get || put || change));
}
