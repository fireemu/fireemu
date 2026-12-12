#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_byte(void);
bool nondet_bool(void);

void proof_auth_batch_millis(void) {
  bool strict = nondet_bool();
  assert(femu_auth_batch_byte_count(strict) == (strict ? 2U : 0U));

  uint8_t text[3] = {nondet_byte(), nondet_byte(), nondet_byte()};
  uint8_t count = nondet_byte();
  __CPROVER_assume(count <= 3U);
  /* Compare the actual timestamp parser with the grammar of all zero to three byte strings. */
  bool sign = count > 0U && (text[0] == '-' || text[0] == '+');
  bool valid = count > (sign ? 1U : 0U);
  int64_t expected = 0;
  for (size_t i = sign ? 1U : 0U; i < count; i++) {
    if ('0' <= text[i] && text[i] <= '9') expected = expected * 10 + (text[i] - '0');
    else valid = false;
  }
  if (sign && text[0] == '-') expected = -expected;
  int64_t result = -1234;
  bool accepted = auth_text_i64(femu_slice_from_bytes(text, count), &result);
  assert(accepted == valid);
  assert(result == (valid ? expected : -1234));
}
