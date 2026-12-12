#include <assert.h>
#include "femu_calendar_duration.h"

uint64_t nondet_u64(void);
uint8_t nondet_u8(void);

void proof_calendar_duration(void) {
  uint32_t month = nondet_u8();
  __CPROVER_assume(month >= 1U && month <= 12U);
  assert(femu_calendar_next_month(month) == month % 12U + 1U);
  bool forward = nondet_u8() != 0U, allow = nondet_u8() != 0U;
  assert(femu_calendar_can_rewind(forward, allow) == (forward ? false : allow));
  uint64_t value = nondet_u64();
  uint8_t digit = nondet_u8();
  __CPROVER_assume(digit <= 9U);
  assert(femu_calendar_digit_fits(value, digit) == (value <= (UINT64_MAX - digit) / 10U));
  uint8_t bytes[8];
  for (size_t i = 0; i < sizeof(bytes); ++i) bytes[i] = nondet_u8();
  size_t len = nondet_u8();
  __CPROVER_assume(len <= sizeof(bytes));
  femu_calendar_duration_t out;
  if (!femu_calendar_parse(femu_slice_from_bytes(bytes, len), &out)) {
    assert(len >= 3);
    assert(bytes[out.negative ? 1U : 0U] == 'P');
  }
}
