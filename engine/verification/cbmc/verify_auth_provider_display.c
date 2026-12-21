#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

_Bool nondet_bool(void);
void proof_auth_provider_display(void) {
  uint8_t byte = 'x';
  bool supplied = nondet_bool(), string = nondet_bool(), empty = nondet_bool();
  femu_json_val_t member = {0};
  member.kind = string ? FEMU_JSON_STRING : FEMU_JSON_NULL;
  member.u.str_val = (femu_slice_t){&byte, empty ? 0U : 1U};
  bool marked = nondet_bool();
  femu_slice_t result = auth_provider_display_member(supplied ? &member : NULL, &marked);
  assert(marked == (supplied && string && empty));
  assert(result.len == (supplied && string && !empty ? 1U : 0U));
  assert(result.ptr == (supplied && string ? &byte : NULL));
}
