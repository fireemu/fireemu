#include "../../native/json/femu_json.c"
#include <assert.h>

bool nondet_bool(void);
uint8_t nondet_digit(void);

void proof_json_single_digit_number_kind(void) {
  bool negative = nondet_bool();
  bool preserve_negative_zero = nondet_bool();
  uint8_t digit = nondet_digit();
  __CPROVER_assume(digit <= 9U);
  const uint8_t text[2] = {'-', (uint8_t)('0' + digit)};
  json_parser_t parser = {.src = text + !negative,
                          .len = negative ? 2U : 1U,
                          .preserve_unsigned = nondet_bool(),
                          .preserve_negative_zero = preserve_negative_zero};
  femu_json_val_t value;
  assert(parse_number_value(&parser, &value) == FEMU_JSON_OK);
  assert(parser.pos == parser.len);
  if (negative && preserve_negative_zero && digit == 0U) {
    assert(value.kind == FEMU_JSON_DOUBLE);
    assert(value.u.double_val == 0.0 && signbit(value.u.double_val));
  } else {
    assert(value.kind == FEMU_JSON_INT64);
    assert(value.u.int64_val == (negative ? -(int64_t)digit : (int64_t)digit));
  }
}
