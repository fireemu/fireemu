#include "../../native/json/femu_serde_json.c"
#include <assert.h>

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_rest_json_positions(void) {
  uint8_t bytes[4];
  for (size_t k = 0; k < sizeof(bytes); ++k) bytes[k] = nondet_byte();
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  size_t prefix = sj_utf8_valid_up_to(bytes, len);
  assert(prefix <= len);
  assert(sj_utf8_valid_up_to(bytes, prefix) == prefix);
  sj_t parser = {.p = bytes, .n = len};
  sj_ws(&parser);
  assert(parser.i <= len);
  assert(!sj_peek_error(&parser, FEMU_SERDE_EXPECTED_SOME_VALUE));
  assert(parser.code == FEMU_SERDE_EXPECTED_SOME_VALUE);
  assert(parser.at <= len);
  assert(parser.at == parser.i + (parser.i < len));
}
