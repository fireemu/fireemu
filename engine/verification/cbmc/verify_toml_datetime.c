#include <assert.h>
#include "../../native/io/femu_toml_datetime.h"

/* The month lengths against the proleptic Gregorian calendar, for every year and month, and the digit runs against
 * a byte-by-byte check. */
void proof_toml_datetime(uint32_t year, uint32_t month, size_t len, size_t at, size_t n, uint32_t prefix, uint32_t digit) {
  __CPROVER_assume(prefix <= 99999999U && digit <= 9U);
  uint32_t fraction = femu_toml_fraction_step(prefix, digit);
  assert(fraction <= 999999999U && fraction / 10U == prefix && fraction % 10U == digit);
  __CPROVER_assume(year <= 9999U && 1U <= month && month <= 12U);
  uint32_t days = femu_toml_month_days(year, month);
  bool leap = (year % 4U == 0U && year % 100U != 0U) || year % 400U == 0U;
  static const uint32_t k_days[12] = {31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U};
  assert(days == k_days[month - 1U] + (month == 2U && leap ? 1U : 0U));
  assert(femu_toml_leap_year(year) == leap);
  uint8_t text[6];
  __CPROVER_assume(len <= sizeof(text));
  bool all = at <= len && n <= len - at;
  for (size_t i = 0U; i < sizeof(text); i++) {
    if (all && i >= at && i < at + n && (text[i] < '0' || text[i] > '9')) all = false;
  }
  assert(femu_toml_digit_run(text, len, at, n) == all);
}
