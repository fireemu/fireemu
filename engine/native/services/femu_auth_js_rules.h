#ifndef FEMU_AUTH_JS_RULES_H
#define FEMU_AUTH_JS_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The shortest round-tripping decimal has k significant digits. Its decimal point would follow n digits. */
static inline uint32_t femu_auth_js_notation(int32_t n, size_t k)
  _requires(k > 0 && k <= 20)
  _ensures(return == ((_specint)k <= (_specint)n && n <= 21 ? 0 : (n > 0 && n <= 21 ? 1 : (n > -6 && n <= 0 ? 2 : 3))))
{
  if (n > 0 && n <= 21) return k <= (size_t)n ? 0U : 1U;
  return n > -6 && n <= 0 ? 2U : 3U;
}

/* Omit a trailing decimal point in exponential notation. The exponent itself is written separately. */
static inline size_t femu_auth_js_digits_len(int32_t n, size_t k, uint32_t notation)
  _requires(k > 0 && k <= 20 && notation <= 3)
  _requires(notation == 0 ==> (_specint)k <= (_specint)n && n <= 21)
  _requires(notation == 1 ==> 0 < n && (_specint)n < (_specint)k)
  _requires(notation == 2 ==> -6 < n && n <= 0)
  _ensures(return > 0 && return <= 27)
  _ensures((_specint)return == (notation == 0 ? (_specint)n : (notation == 1 ? (_specint)k + 1 :
                               (notation == 2 ? (_specint)k + 2 - (_specint)n : (k > 1 ? (_specint)k + 1 : 1)))))
{
  if (notation == 0U) return (size_t)n;
  if (notation == 1U) return k + 1U;
  if (notation == 2U) return k + 2U + (size_t)(-n);
  return k > 1U ? k + 1U : 1U;
}

/* Fetch one digit, a zero pad or the decimal point. The sign is outside this range. */
static inline uint8_t femu_auth_js_digit(_array const uint8_t *digits, size_t k, int32_t n, uint32_t notation, size_t at)
  _requires(k > 0 && k <= 20 && k <= digits._length && notation <= 3)
  _requires(notation == 0 ==> (_specint)k <= (_specint)n && n <= 21 && (_specint)at < (_specint)n)
  _requires(notation == 1 ==> 0 < n && (_specint)n < (_specint)k && at <= k)
  _requires(notation == 2 ==> -6 < n && n <= 0 && (_specint)at < (_specint)k + 2 - (_specint)n)
  _requires(notation == 3 ==> at <= k && (k == 1 ==> at == 0))
  _ensures(notation == 0 ==> return == (at < k ? digits[at] : 48))
  _ensures(notation == 1 ==> return == ((_specint)at == (_specint)n ? 46 : ((_specint)at < (_specint)n ? digits[at] : digits[at - 1])))
  _ensures(notation == 2 ==> return == (at == 1 ? 46 : ((_specint)at < 2 - (_specint)n ? 48 : digits[(_specint)at - 2 + (_specint)n])))
  _ensures(notation == 3 ==> return == (at == 0 ? digits[0] : (at == 1 ? 46 : digits[at - 1])))
{
  if (notation == 0U) return at < k ? digits[at] : 48U;
  if (notation == 2U) {
    if (at == 1U) return 46U;
    size_t start = 2U + (size_t)(-n);
    return at < start ? 48U : digits[at - start];
  }
  size_t point = notation == 1U ? (size_t)n : 1U;
  if (at == point) return 46U;
  return at < point ? digits[at] : digits[at - 1U];
}

/* The brackets and commas of a compact array or object. Zero signals overflow. */
static inline size_t femu_auth_js_container(size_t count, size_t limit)
  _ensures((_specint)return == (limit < 2 || count >= limit ? 0 : (count == 0 ? 2 : (_specint)count + 1)))
{
  if (limit < 2U || count >= limit) return 0U;
  return count == 0U ? 2U : count + 1U;
}

/* A pre-counted container needs only the colon. A merge adds its comma with each surviving member. */
static inline size_t femu_auth_js_member(size_t used, size_t key, size_t value, bool comma, size_t limit)
  _ensures((_specint)return == ((_specint)used + (_specint)key + (_specint)value + (comma ? 2 : 1) > (_specint)limit ?
                                0 : (_specint)used + (_specint)key + (_specint)value + (comma ? 2 : 1)))
{
  size_t punctuation = comma ? 2U : 1U;
  if (used > limit || key > limit - used || value > limit - used - key) return 0U;
  size_t length = used + key + value;
  if (punctuation > limit - length) return 0U;
  return length + punctuation;
}

/* The tag and value together determine the override. Nulls and containers clear the string. */
static inline uint32_t femu_auth_hook_text(uint32_t kind, bool boolean)
  _ensures(return == (kind == 1 ? (boolean ? 1 : 2) : (kind == 2 ? 3 : (kind == 3 ? 4 : (kind == 4 ? 5 : 0)))))
{
  if (kind == 1U) return boolean ? 1U : 2U;
  if (kind == 2U) return 3U;
  if (kind == 3U) return 4U;
  return kind == 4U ? 5U : 0U;
}

#endif
