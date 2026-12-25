#ifndef FEMU_RTBDATA_DECIMAL_H
#define FEMU_RTBDATA_DECIMAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define RTBDATA_ASCII_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* End of a digit run in the unsigned shortest representation, before the point or exponent marker. */
static inline size_t rtbdata_digit_end(_array const char *text, size_t n, size_t start)
  _requires(start <= n && n <= text._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !RTBDATA_ASCII_DIGIT(text[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> RTBDATA_ASCII_DIGIT(text[j])))
{
  size_t at = start;
  while (at < n && text[at] >= '0' && text[at] <= '9')
    _invariant(start <= at && at <= n && n <= text._length)
    _invariant(_forall(size_t j, (start <= j && j < at) ==> RTBDATA_ASCII_DIGIT(text[j])))
    _decreases(n - at)
  {
    at++;
  }
  return at;
}

/* Remove the decimal point without changing the order of either digit run. */
static inline size_t rtbdata_decimal_digits(_array const char *text, size_t point, size_t end, _array char *digits)
  _requires(point <= end && end <= text._length && end <= digits._length)
  _requires(point == end || text[point] == 46)
  _ensures(return == (point == end ? end : end - 1) && point <= return && return <= end)
  _ensures(digits._length == _old(digits._length))
  _ensures(_forall(size_t j, j < point ==> digits[j] == text[j]))
  _ensures(_forall(size_t j, (point <= j && j < return) ==> digits[j] == text[j + 1]))
  _ensures(_forall(size_t j, (return <= j && j < digits._length) ==> digits[j] == _old(digits[j])))
{
  size_t count = point == end ? end : end - 1U;
  for (size_t i = 0U; i < count; i++)
    _invariant(i <= count && count == (point == end ? end : end - 1) && point <= count && count <= end && end <= digits._length && end <= text._length)
    _invariant(point == count || count < end)
    _invariant(digits._length == _old(digits._length))
    _invariant(_forall(size_t j, (j < i && j < point) ==> digits[j] == text[j]))
    _invariant(_forall(size_t j, (point <= j && j < i) ==> digits[j] == text[j + 1]))
    _invariant(_forall(size_t j, (count <= j && j < digits._length) ==> digits[j] == _old(digits[j])))
    _decreases(count - i)
  {
    digits[i] = i < point ? text[i] : text[i + 1U];
  }
  return count;
}

/* Only zeros are dropped. The new interval is empty exactly when every digit was zero. */
static inline size_t rtbdata_decimal_trim(_array const char *digits, size_t count, _out size_t *start)
  _requires(count <= digits._length)
  _ensures(*start <= count && return <= count - *start)
  _ensures((return == 0) == (*start == count))
  _ensures(return > 0 ==> (digits[*start] != 48 && digits[*start + return - 1] != 48))
  _ensures(_forall(size_t j, (j < count && (j < *start || j >= *start + return)) ==> digits[j] == 48))
{
  size_t lo = 0U;
  while (lo < count && digits[lo] == '0')
    _invariant(lo <= count && count <= digits._length)
    _invariant(_forall(size_t j, j < lo ==> digits[j] == 48))
    _decreases(count - lo)
  {
    lo++;
  }
  *start = lo;
  size_t hi = count;
  while (hi > lo && digits[hi - 1U] == '0')
    _invariant(lo == *start && lo <= hi && hi <= count && count <= digits._length)
    _invariant(lo == count || (lo < hi && digits[lo] != 48))
    _invariant(_forall(size_t j, (j < count && (j < lo || j >= hi)) ==> digits[j] == 48))
    _decreases(hi - lo)
  {
    hi--;
  }
  return hi - lo;
}

#define RTBDATA_EXP_START(t, at) ((at) + (((t)[(at) + 1] == 43 || (t)[(at) + 1] == 45) ? 2 : 1))
#define RTBDATA_EXP_VALUE(t, n, first) \
  ((n) == (first) + 1 ? (t)[(first)] - 48 : ((n) == (first) + 2 ? \
   10 * ((t)[(first)] - 48) + ((t)[(first) + 1] - 48) : \
   100 * ((t)[(first)] - 48) + 10 * ((t)[(first) + 1] - 48) + ((t)[(first) + 2] - 48)))

/* A binary64 decimal exponent has one to three digits, with an optional sign. A plain number has exponent zero. */
static inline bool rtbdata_read_exponent(_array const char *text, size_t n, size_t at, _out int32_t *value)
  _requires(at <= n && n <= text._length)
  _ensures(return == (at == n || (at + 1 < n && text[at] == 101 && RTBDATA_EXP_START(text, at) < n &&
                      n <= RTBDATA_EXP_START(text, at) + 3 &&
                      _forall(size_t i, (RTBDATA_EXP_START(text, at) <= i && i < n) ==> RTBDATA_ASCII_DIGIT(text[i])))))
  _ensures(!return || at == n ==> *value == 0)
  _ensures(*value >= -999 && *value <= 999)
  _ensures(return && at < n ==> *value == (text[at + 1] == 45 ?
           -RTBDATA_EXP_VALUE(text, n, RTBDATA_EXP_START(text, at)) : RTBDATA_EXP_VALUE(text, n, RTBDATA_EXP_START(text, at))))
{
  *value = 0;
  if (at == n) return true;
  if (text[at] != 'e' || at + 1U == n) return false;
  size_t next = at + 1U;
  bool negative = text[next] == '-';
  bool has_sign = negative || text[next] == '+';
  size_t first = has_sign ? at + 2U : next;
  if (first == n || n - first > 3U) return false;
  if (rtbdata_digit_end(text, n, first) != n) return false;
  int32_t d0 = (int32_t)text[first] - 48;
  int32_t result = d0;
  if (n - first == 2U) {
    result = d0 * 10 + ((int32_t)text[first + 1U] - 48);
  } else if (n - first == 3U) {
    result = d0 * 100 + ((int32_t)text[first + 1U] - 48) * 10 + ((int32_t)text[first + 2U] - 48);
  }
  *value = negative ? -result : result;
  return true;
}

/* Shift the radix point to the first nonzero digit and establish the input bounds for the Java layout. */
static inline bool rtbdata_java_exponent(size_t point, size_t leading, size_t count, int32_t written,
                                         _out int32_t *exponent)
  _requires(point <= 40 && leading <= 40 && written >= -999 && written <= 999)
  _ensures(*exponent == (_specint)point - (_specint)leading - 1 + written)
  _ensures(return == (count >= 1 && count <= 17 && *exponent >= -400 && *exponent <= 400))
{
  int32_t adjusted = (int32_t)point - (int32_t)leading - 1 + written;
  *exponent = adjusted;
  return count >= 1U && count <= 17U && adjusted >= -400 && adjusted <= 400;
}

#endif
