#include <assert.h>
#include "femu_json_attributes.h"

_Bool nondet_bool(void);
int64_t nondet_i64(void);
uint8_t nondet_u8(void);

void proof_cli_auth_attribute_numbers(void) {
  bool attributes = nondet_bool();
  int64_t exponent = nondet_i64();
  uint8_t digit = nondet_u8();
  bool candidate = femu_attributes_tie_candidate(attributes, exponent, digit);
  assert(candidate == (attributes && exponent <= -1 && digit == '2'));

  /* Twice a fractional midpoint in last-place units ends in 5.
   * Rounding the midpoint to even either rounds up already or selects a final 2. */
  unsigned twice = (unsigned)nondet_u8();
  __CPROVER_assume(twice % 10U == 5U);
  unsigned lower = twice / 2U;
  unsigned even = lower + (lower % 2U);
  uint8_t last = (uint8_t)('0' + even % 10U);
  assert(!femu_attributes_tie_candidate(false, exponent, last));
  if (exponent < 0) {
    unsigned rounded = even + femu_attributes_tie_candidate(true, exponent, last);
    assert(rounded == lower + 1U);
  }
}
