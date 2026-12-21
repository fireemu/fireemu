#ifndef FEMU_SVC_SAME_H
#define FEMU_SVC_SAME_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_decimal.h"

/* Exact comparisons of text, and numbers as Rust's `u64::from_str` reads them. */

/* The same bytes. */
static inline bool femu_svc_same(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < a_len)
    _invariant(i <= a_len && a_len == b_len && a_len <= a._length && b_len <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(a_len - i)
  {
    if (a[i] != b[i]) return false;
    i++;
  }
  return true;
}

/* The text that ends at the first zero of `s` is the `len` bytes of `word`.
 * Reads no byte past that zero. */
static inline bool femu_svc_text_is(_array const uint8_t *s, _array const uint8_t *word, size_t len)
  _requires(len <= word._length)
  _requires(_exists(size_t e, e < s._length && s[e] == 0))
  _requires(_forall(size_t j, j < len ==> word[j] != 0))
  _ensures(return == (len < s._length && s[len] == 0 && _forall(size_t j, j < len ==> s[j] == word[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= word._length && i < s._length)
    _invariant(_exists(size_t e, e < s._length && s[e] == 0))
    _invariant(_forall(size_t j, j < len ==> word[j] != 0))
    _invariant(_forall(size_t j, j < i ==> s[j] == word[j]))
    _decreases(len - i)
  {
    if (s[i] != word[i]) return false;
    i++;
  }
  return s[len] == 0U;
}

/* Decimal digits after an optional `+`, as a 64-bit number; false, with `*value` 0, for anything else. */
static inline bool femu_svc_u64(_array const uint8_t *s, size_t len, _out uint64_t *value)
  _requires(len <= s._length)
  _ensures((len > 0 && s[0] == 43) ==>
           return == (len > 1 && _forall(size_t j, (1 <= j && j < len) ==> FEMU_SVC_DIGIT(s[j])) &&
                      FEMU_SVC_DECIMAL(s, 1, len) <= 18446744073709551615))
  _ensures((len == 0 || s[0] != 43) ==>
           return == (len > 0 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
                      FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615))
  _ensures(!return ==> *value == 0)
  _ensures(return ==> (_specint)*value == (s[0] == 43 ? FEMU_SVC_DECIMAL(s, 1, len) : FEMU_SVC_DECIMAL(s, 0, len)))
{
  *value = 0U;
  if (len == 0U) return false;
  size_t first = s[0] == 43U ? 1U : 0U;
  return femu_svc_decimal_bounded(s, first, len, 18446744073709551615ULL, value);
}

#endif
