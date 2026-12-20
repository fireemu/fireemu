#ifndef FEMU_PS_REST_SCAN_H
#define FEMU_PS_REST_SCAN_H
/* Pub/Sub REST decisions over request bytes, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_PS_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_PS_HEX(c) (FEMU_PS_DIGIT(c) || ((c) >= 97 && (c) <= 102) || ((c) >= 65 && (c) <= 70))
#define FEMU_PS_HEX_VALUE(c) (FEMU_PS_DIGIT(c) ? (c) - 48 : (((c) >= 97 && (c) <= 102) ? (c) - 87 : (c) - 55))
#define FEMU_PS_LOWER(c) (((c) >= 65 && (c) <= 90) ? c + 32 : c)

/* The value of a hexadecimal digit, or -1. */
static inline int femu_ps_hex_value(uint8_t ch)
  _ensures(return == (FEMU_PS_DIGIT(ch) ? ch - 48 : ((ch >= 97 && ch <= 102) ? ch - 87 : ((ch >= 65 && ch <= 70) ? ch - 55 : -1))))
{
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

/* Whether the `%` at `at` is followed by two hexadecimal digits. */
static inline bool femu_ps_percent_escape_at(_array const uint8_t *s, size_t n, size_t at)
  _requires(at < n && n <= s._length)
  _ensures(at + 2 >= n ==> !return)
  _ensures(at + 2 < n ==> (return == (FEMU_PS_HEX(s[at + 1]) && FEMU_PS_HEX(s[at + 2]))))
{
  if (n - at <= 2U) return false;
  return femu_ps_hex_value(s[at + 1U]) >= 0 && femu_ps_hex_value(s[at + 2U]) >= 0;
}

/* The byte a percent escape at `at` stands for. */
static inline uint8_t femu_ps_percent_byte(_array const uint8_t *s, size_t at)
  _requires(at < s._length && s._length - at > 2 && FEMU_PS_HEX(s[at + 1]) && FEMU_PS_HEX(s[at + 2]))
  _ensures(return == FEMU_PS_HEX_VALUE(s[at + 1]) * 16 + FEMU_PS_HEX_VALUE(s[at + 2]))
{
  return (uint8_t)(femu_ps_hex_value(s[at + 1U]) * 16 + femu_ps_hex_value(s[at + 2U]));
}

/* The first `stop` byte at or after `start`, or `n`: the end of a query pair (`&`) or of its name (`=`). */
static inline size_t femu_ps_byte_end(_array const uint8_t *s, size_t n, size_t start, uint8_t stop)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> s[return] == stop)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> s[j] != stop))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] != stop))
    _decreases(n - i)
  {
    if (s[i] == stop) return i;
    i++;
  }
  return i;
}

/* One decimal digit appended to `value`, refused when the result passes `limit`. */
static inline bool femu_ps_decimal_step(uint64_t value, uint8_t digit, uint64_t limit, _out uint64_t *next)
  _requires(digit <= 9 && limit >= 9)
  _ensures(return == ((_specint)value * 10 + (_specint)digit <= (_specint)limit))
  _ensures((_specint)*next == (return ? (_specint)value * 10 + (_specint)digit : (_specint)value))
{
  *next = value;
  if (value > (limit - digit) / 10U) return false;
  *next = value * 10U + digit;
  return true;
}

/* An `i32` from a sign and a magnitude of at most 2^31; refused when it does not fit. */
static inline bool femu_ps_signed_i32(bool negative, uint64_t magnitude, _out int32_t *out)
  _requires(magnitude <= 2147483648ULL)
  _ensures(return == (negative || magnitude <= 2147483647ULL))
  _ensures(return ==> ((_specint)*out == (negative ? 0 - (_specint)magnitude : (_specint)magnitude)))
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  if (negative) {
    if (magnitude == 2147483648ULL) {
      *out = -2147483647 - 1;
      return true;
    }
    *out = 0 - (int32_t)magnitude;
    return true;
  }
  if (magnitude > 2147483647ULL) return false;
  *out = (int32_t)magnitude;
  return true;
}

#define FEMU_PS_SIGN(c) ((c) == 43 || (c) == 45)
#define FEMU_PS_I32_SHAPE(s, n) (n > 0 && (FEMU_PS_DIGIT(s[0]) || (FEMU_PS_SIGN(s[0]) && n > 1)) && \
  _forall(size_t j, (1 <= j && j < n) ==> FEMU_PS_DIGIT(s[j])))
/* The value of the `k` decimal digits at `s[z..)`, for `k` up to ten (Horner's rule written out). */
#define FEMU_PS_DV(s, k) ((_specint)s[k] - 48)
#define FEMU_PS_D1(s, z) FEMU_PS_DV(s, z)
#define FEMU_PS_D2(s, z) (FEMU_PS_D1(s, z) * 10 + FEMU_PS_DV(s, z + 1))
#define FEMU_PS_D3(s, z) (FEMU_PS_D2(s, z) * 10 + FEMU_PS_DV(s, z + 2))
#define FEMU_PS_D4(s, z) (FEMU_PS_D3(s, z) * 10 + FEMU_PS_DV(s, z + 3))
#define FEMU_PS_D5(s, z) (FEMU_PS_D4(s, z) * 10 + FEMU_PS_DV(s, z + 4))
#define FEMU_PS_D6(s, z) (FEMU_PS_D5(s, z) * 10 + FEMU_PS_DV(s, z + 5))
#define FEMU_PS_D7(s, z) (FEMU_PS_D6(s, z) * 10 + FEMU_PS_DV(s, z + 6))
#define FEMU_PS_D8(s, z) (FEMU_PS_D7(s, z) * 10 + FEMU_PS_DV(s, z + 7))
#define FEMU_PS_D9(s, z) (FEMU_PS_D8(s, z) * 10 + FEMU_PS_DV(s, z + 8))
#define FEMU_PS_D10(s, z) (FEMU_PS_D9(s, z) * 10 + FEMU_PS_DV(s, z + 9))
#define FEMU_PS_DEC(s, z, k) (k == 1 ? FEMU_PS_D1(s, z) : k == 2 ? FEMU_PS_D2(s, z) : k == 3 ? FEMU_PS_D3(s, z) : \
  k == 4 ? FEMU_PS_D4(s, z) : k == 5 ? FEMU_PS_D5(s, z) : k == 6 ? FEMU_PS_D6(s, z) : k == 7 ? FEMU_PS_D7(s, z) : \
  k == 8 ? FEMU_PS_D8(s, z) : k == 9 ? FEMU_PS_D9(s, z) : k == 10 ? FEMU_PS_D10(s, z) : 0)
/* `z` is where the significant digits of `page_size` text start: after the sign and the leading zeros. */
#define FEMU_PS_I32_FIRST(s) (FEMU_PS_SIGN(s[0]) ? 1 : 0)
#define FEMU_PS_SIGNIFICANT_AT(s, n, z) (n > 0 && FEMU_PS_I32_FIRST(s) <= z && z <= n && \
  _forall(size_t j, (FEMU_PS_I32_FIRST(s) <= j && j < z) ==> s[j] == 48) && (z == n || s[z] != 48))

/* The end of the leading zeros at `start`. */
static inline size_t femu_ps_zeros_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> s[j] == 48))
  _ensures(return == n || s[return] != 48)
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] == 48))
    _decreases(n - i)
  {
    if (s[i] != '0') return i;
    i++;
  }
  return i;
}

/* `page_size` text: an optional sign and decimal digits, as an `i32`. Refused when the shape is wrong or the value
 * does not fit; `*out` is the value, or 0 when refused. Leading zeros do not count towards the ten digits. */
static inline bool femu_ps_parse_i32(_array const uint8_t *s, size_t n, _out int32_t *out)
  _requires(n <= s._length)
  _ensures(return ==> FEMU_PS_I32_SHAPE(s, n))
  _ensures(!return ==> *out == 0)
  _ensures(_forall(size_t z, FEMU_PS_SIGNIFICANT_AT(s, n, z) ==>
    (return == (FEMU_PS_I32_SHAPE(s, n) && n - z <= 10 &&
                FEMU_PS_DEC(s, z, n - z) <= (s[0] == 45 ? 2147483648 : 2147483647)))))
  _ensures(_forall(size_t z, (return && FEMU_PS_SIGNIFICANT_AT(s, n, z)) ==>
    (_specint)*out == (s[0] == 45 ? 0 - FEMU_PS_DEC(s, z, n - z) : FEMU_PS_DEC(s, z, n - z))))
{
  *out = 0;
  if (n == 0U) return false;
  bool negative = s[0] == '-';
  size_t first = (s[0] == '+' || s[0] == '-') ? 1U : 0U;
  if (first == n) return false;
  size_t z = femu_ps_zeros_end(s, n, first);
  /* Eleven significant digits or more never fit, whatever else the text holds. */
  if (n - z > 10U) return false;
  uint64_t v = 0U;
  size_t i = z;
  while (i < n)
    _invariant(first <= z && z <= i && i <= n && n <= s._length && n - z <= 10)
    _invariant(first == FEMU_PS_I32_FIRST(s) && negative == (s[0] == 45) && first < n)
    _invariant(_forall(size_t j, (first <= j && j < z) ==> s[j] == 48) && (z == n || s[z] != 48))
    _invariant(_forall(size_t j, (z <= j && j < i) ==> FEMU_PS_DIGIT(s[j])))
    _invariant(i == z ==> v == 0)
    _invariant(i > z ==> (_specint)v == FEMU_PS_DEC(s, z, i - z))
    _decreases(n - i)
  {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10U + (uint64_t)(s[i] - '0');
    i++;
  }
  if (v > 2147483648ULL) return false;
  return femu_ps_signed_i32(negative, v, out);
}

/* Whether a header name is `want` (lower case) in any ASCII letter case. */
static inline bool femu_ps_lower_equals(_array const uint8_t *s, size_t n, _array const uint8_t *want, size_t wn)
  _requires(n <= s._length && wn <= want._length)
  _ensures(return == (n == wn && _forall(size_t j, j < n ==> FEMU_PS_LOWER(s[j]) == want[j])))
{
  if (n != wn) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == wn && n <= s._length && wn <= want._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_PS_LOWER(s[j]) == want[j]))
    _decreases(n - i)
  {
    uint8_t a = s[i];
    if (a >= 'A' && a <= 'Z') a = (uint8_t)(a - 'A' + 'a');
    if (a != want[i]) return false;
    i++;
  }
  return true;
}

/* A constant-time comparison of a credential with `Bearer <token>`: once the lengths agree, every byte is read and
 * the differences are only counted, with no branch on the bytes. Outside the proof an empty `asm` makes the count
 * opaque after each byte, so the compiler cannot turn the loop into an early exit (the old `diff |=` loop relied on
 * the compiler not doing so). */
#ifndef C2PULSE
#define FEMU_PS_CT_BARRIER(x) __asm__ volatile("" : "+r"(x))
#else
#define FEMU_PS_CT_BARRIER(x) ((void)0)
#endif

static inline bool femu_ps_bearer_matches(_array const uint8_t *value, size_t n, _array const uint8_t *token, size_t tn)
  _requires(n <= value._length && tn <= token._length)
  _ensures(return == (n >= 7 && n - 7 == tn && value[0] == 66 && value[1] == 101 && value[2] == 97 && value[3] == 114 &&
                      value[4] == 101 && value[5] == 114 && value[6] == 32 &&
                      _forall(size_t j, j < tn ==> value[7 + j] == token[j])))
{
  if (n < 7U || n - 7U != tn) return false;
  size_t prefix = (size_t)(value[0] != 'B') + (size_t)(value[1] != 'e') + (size_t)(value[2] != 'a') +
                  (size_t)(value[3] != 'r') + (size_t)(value[4] != 'e') + (size_t)(value[5] != 'r') +
                  (size_t)(value[6] != ' ');
  size_t count = prefix;
  size_t i = 0U;
  while (i < tn)
    _invariant(i <= tn && n == tn + 7 && n <= value._length && tn <= token._length && prefix <= 7 && count <= prefix + i)
    _invariant((prefix == 0) == (value[0] == 66 && value[1] == 101 && value[2] == 97 && value[3] == 114 &&
                                 value[4] == 101 && value[5] == 114 && value[6] == 32))
    _invariant((count == 0) == (prefix == 0 && _forall(size_t j, j < i ==> value[7 + j] == token[j])))
    _decreases(tn - i)
  {
    FEMU_PS_CT_BARRIER(count);
    count = count + (size_t)(value[7U + i] != token[i]);
    i++;
  }
  FEMU_PS_CT_BARRIER(count);
  return count == 0U;
}

#endif
