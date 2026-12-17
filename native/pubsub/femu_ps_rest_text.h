#ifndef FEMU_PS_REST_TEXT_H
#define FEMU_PS_REST_TEXT_H
/* Pub/Sub REST decisions over request text: path prefixes and duration fractions, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_ps_rest_scan.h"

/* Whether `s[0..n)` starts with `p[0..pn)`. */
static inline bool femu_ps_starts_with(_array const uint8_t *s, size_t n, _array const uint8_t *p, size_t pn)
  _requires(n <= s._length && pn <= p._length)
  _ensures(return == (pn <= n && _forall(size_t j, j < pn ==> s[j] == p[j])))
{
  if (pn > n) return false;
  size_t i = 0U;
  while (i < pn)
    _invariant(i <= pn && pn <= n && n <= s._length && pn <= p._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == p[j]))
    _decreases(pn - i)
  {
    if (s[i] != p[i]) return false;
    i++;
  }
  return true;
}

#define FEMU_PS_P10(k) (k == 0 ? 1 : k == 1 ? 10 : k == 2 ? 100 : k == 3 ? 1000 : k == 4 ? 10000 : k == 5 ? 100000 : \
  k == 6 ? 1000000 : k == 7 ? 10000000 : k == 8 ? 100000000 : 1000000000)

/* The nanoseconds of a duration's fraction: its `k` digits at `from` (up to nine), padded with zeros to nine. */
static inline int32_t femu_ps_fraction_nanos(_array const uint8_t *s, size_t from, size_t k)
  _requires(k <= 9 && from <= s._length && k <= s._length - from)
  _requires(_forall(size_t j, (from <= j && j < from + k) ==> FEMU_PS_DIGIT(s[j])))
  _ensures(k == 0 ==> return == 0)
  _ensures(k > 0 ==> (_specint)return == FEMU_PS_DEC(s, from, k) * FEMU_PS_P10(9 - k))
{
  int32_t v = 0;
  size_t i = 0U;
  while (i < k)
    _invariant(i <= k && k <= 9 && from <= s._length && k <= s._length - from)
    _invariant(_forall(size_t j, (from <= j && j < from + k) ==> FEMU_PS_DIGIT(s[j])))
    _invariant(i == 0 ==> v == 0)
    _invariant(0 <= v && (_specint)v < FEMU_PS_P10(i))
    _invariant(i > 0 ==> (_specint)v == FEMU_PS_DEC(s, from, i))
    _decreases(k - i)
  {
    v = v * 10 + (int32_t)(s[from + i] - '0');
    i++;
  }
  size_t pad = k;
  while (pad < 9U)
    _invariant(k <= pad && pad <= 9)
    _invariant(k == 0 ==> v == 0)
    _invariant(0 <= v && (_specint)v < FEMU_PS_P10(pad))
    _invariant(k > 0 ==> (_specint)v == FEMU_PS_DEC(s, from, k) * FEMU_PS_P10(pad - k))
    _decreases(9 - pad)
  {
    v = v * 10;
    pad++;
  }
  return v;
}

#endif
