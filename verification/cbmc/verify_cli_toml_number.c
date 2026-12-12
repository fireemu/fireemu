#include <assert.h>
#include "femu_toml_number.h"

static uint32_t expected_digit(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  uint8_t lower = ch | 32U;
  return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10U : 16U;
}

/* A prefix ends at its last digit. A separator needs a digit on each side. */
static void check_digits(const uint8_t *s, size_t len, size_t start, uint32_t radix) {
  size_t expected = start;
  while (expected < len && expected_digit(s[expected]) < radix) {
    ++expected;
    if (expected + 1U < len && s[expected] == '_' && expected_digit(s[expected + 1U]) < radix) ++expected;
  }
  assert(femu_toml_digits_end(s, len, start, radix) == expected);
}

static void check_append(uint64_t value, uint32_t radix, uint32_t digit) {
  uint64_t next = 0;
  bool fits = femu_toml_append(value, radix, digit, &next);
  unsigned __int128 wide = (unsigned __int128)value * radix + digit;
  assert(fits == (wide <= UINT64_MAX));
  assert(next == (fits ? (uint64_t)wide : value));
}

#ifdef __CPROVER__
uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

void proof_cli_toml_number(void) {
  uint8_t ch = nondet_u8();
  assert(femu_toml_digit(ch) == expected_digit(ch));
  uint8_t s[5];
  for (size_t i = 0; i < sizeof(s); ++i) s[i] = nondet_u8();
  size_t len = nondet_size();
  size_t start = nondet_size();
  __CPROVER_assume(start <= len && len <= sizeof(s));
  uint32_t radix = nondet_u8();
  __CPROVER_assume(radix == 2 || radix == 8 || radix == 10 || radix == 16);
  check_digits(s, len, start, radix);
  uint32_t digit = nondet_u8();
  __CPROVER_assume(digit < radix);
  uint64_t value = nondet_u64();
  if (radix == 2) check_append(value, 2, digit);
  if (radix == 8) check_append(value, 8, digit);
  if (radix == 10) check_append(value, 10, digit);
  if (radix == 16) check_append(value, 16, digit);
}
#else
int main(void) {
  static const uint32_t bases[] = {2, 8, 10, 16};
  for (uint32_t ch = 0; ch <= UINT8_MAX; ++ch) {
    assert(femu_toml_digit((uint8_t)ch) == expected_digit((uint8_t)ch));
    uint8_t s[] = {'1', '_', (uint8_t)ch, '_', '0'};
    for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); ++i) {
      for (size_t len = 0; len <= sizeof(s); ++len) {
        for (size_t start = 0; start <= len; ++start) check_digits(s, len, start, bases[i]);
      }
    }
  }
  for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); ++i) {
    uint32_t radix = bases[i];
    for (uint32_t digit = 0; digit < radix; ++digit) {
      uint64_t last = (UINT64_MAX - digit) / radix;
      check_append(0, radix, digit);
      check_append(last, radix, digit);
      check_append(last + 1, radix, digit);
      check_append(UINT64_MAX, radix, digit);
    }
  }
}
#endif
