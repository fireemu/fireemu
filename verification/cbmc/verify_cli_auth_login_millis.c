#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_u8(void);
_Bool nondet_bool(void);

void proof_cli_auth_login_millis(void) {
  bool negative = nondet_bool();
  uint8_t text[] = "+9223372036854775800";
  text[0] = negative ? '-' : '+';
  uint8_t digit = nondet_u8();
  text[19] = digit;
  uint8_t max_digit = negative ? '8' : '7';
  bool valid = digit >= '0' && digit <= max_digit;
  int64_t got = 0;
  bool accepted = auth_parse_login_millis(femu_slice_from_bytes(text, sizeof(text) - 1U), &got);
  assert(accepted == valid);
  if (accepted) {
    int64_t remaining = (int64_t)(max_digit - digit);
    assert(got == (negative ? INT64_MIN + remaining : INT64_MAX - remaining));
  }
}
