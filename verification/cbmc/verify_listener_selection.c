#include <assert.h>
#include "femu_config_port_source.h"

_Bool nondet_bool(void);
uint16_t nondet_port(void);

void proof_listener_selection(void) {
  bool disabled = nondet_bool();
  uint16_t configured = nondet_port(), actual = nondet_port();
  uint16_t reserve = femu_selected_port(disabled, configured);
  uint16_t publish = femu_selected_port(disabled, actual);
  assert(disabled ? reserve == 0U && publish == 0U : reserve == configured && publish == actual);
  assert(publish == 0U || (!disabled && actual != 0U));
  assert(!disabled || femu_selected_port(disabled, reserve) == 0U);
}
