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
/* The magnitude read so far is below 10^k after k digits, up to nine. */
#define FEMU_PS_BELOW_POWER(v, k) ((k == 1 ==> v < 10) && (k == 2 ==> v < 100) && (k == 3 ==> v < 1000) && \
  (k == 4 ==> v < 10000) && (k == 5 ==> v < 100000) && (k == 6 ==> v < 1000000) && (k == 7 ==> v < 10000000) && \
  (k == 8 ==> v < 100000000) && (k == 9 ==> v < 1000000000))

/* `page_size` text: an optional sign and decimal digits, as an `i32`. Refused when the shape is wrong or the value
 * does not fit; nine digits or fewer always fit. The value is built by femu_ps_decimal_step. */
static inline bool femu_ps_parse_i32(_array const uint8_t *s, size_t n, _out int32_t *out)
  _requires(n <= s._length)
  _ensures(return ==> FEMU_PS_I32_SHAPE(s, n))
  _ensures((FEMU_PS_I32_SHAPE(s, n) && n - (FEMU_PS_SIGN(s[0]) ? 1 : 0) <= 9) ==> return)
{
  *out = 0;
  size_t i = 0U;
  bool negative = false;
  if (n > 0U && (s[0] == '+' || s[0] == '-')) {
    negative = s[0] == '-';
    i = 1U;
  }
  size_t first = i;
  if (first == n) return false;
  uint64_t v = 0U;
  while (i < n)
    _invariant(first <= i && i <= n && n <= s._length && n > 0 && v <= 2147483648ULL)
    _invariant(first == (FEMU_PS_SIGN(s[0]) ? 1 : 0) && negative == (s[0] == 45))
    _invariant(i >= 1 ==> _forall(size_t j, (1 <= j && j < i) ==> FEMU_PS_DIGIT(s[j])))
    _invariant(i >= 1 ==> (FEMU_PS_DIGIT(s[0]) || (FEMU_PS_SIGN(s[0]) && n > 1)))
    _invariant(FEMU_PS_BELOW_POWER(v, i - first))
    _invariant(i == first ==> v == 0)
    _decreases(n - i)
  {
    if (s[i] < '0' || s[i] > '9') return false;
    uint64_t next = 0U;
    if (!femu_ps_decimal_step(v, (uint8_t)(s[i] - '0'), 2147483648ULL, &next)) return false;
    v = next;
    i++;
  }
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

/* How many of the `n` bytes at `a[from_a..)` and `b[from_b..)` differ, read without a branch on their values. */
static inline size_t femu_ps_mismatches(_array const uint8_t *a, size_t from_a, _array const uint8_t *b, size_t from_b, size_t n)
  _requires(from_a <= a._length && n <= a._length - from_a && from_b <= b._length && n <= b._length - from_b)
  _ensures(return <= n)
  _ensures((return == 0) == _forall(size_t j, j < n ==> a[from_a + j] == b[from_b + j]))
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && count <= i)
    _invariant(from_a <= a._length && n <= a._length - from_a && from_b <= b._length && n <= b._length - from_b)
    _invariant((count == 0) == _forall(size_t j, j < i ==> a[from_a + j] == b[from_b + j]))
    _decreases(n - i)
  {
    count = count + (size_t)(a[from_a + i] != b[from_b + i]);
    i++;
  }
  return count;
}

/* A constant-time comparison of a credential with `Bearer <token>`. */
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
  size_t rest = femu_ps_mismatches(value, 7U, token, 0U, tn);
  return prefix + rest == 0U;
}

#endif
