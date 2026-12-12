#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_cli_auth_phone(void) {
  uint8_t text[17];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(text));
  bool digits = true;
  for (size_t i = 0; i < len; i++) {
    text[i] = nondet_byte();
    if (i > 0 && (text[i] < '0' || text[i] > '9')) digits = false;
  }
  bool expected = len >= 8 && len <= 16 && text[0] == '+' && digits;
  assert(auth_phone_is_e164(femu_slice_from_bytes(text, len)) == expected);
}
