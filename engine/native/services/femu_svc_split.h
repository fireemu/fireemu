#ifndef FEMU_SVC_SPLIT_H
#define FEMU_SVC_SPLIT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Steps over separated text, and the growth of a byte buffer. */

/* The piece of `s` that starts at `at` ends at `end`, the next separator or `len`. Returns where the next one starts. */
static inline size_t femu_svc_split_next(_array const uint8_t *s, size_t at, size_t len, uint8_t separator, _out size_t *end)
  _requires(at <= len && len <= s._length)
  _ensures(at <= *end && *end <= len)
  _ensures(*end < len ==> s[*end] == separator)
  _ensures(_forall(size_t j, (at <= j && j < *end) ==> s[j] != separator))
  _ensures((_specint)return == (*end < len ? (_specint)*end + 1 : (_specint)len))
{
  size_t stop = femu_svc_find(s, at, len, separator);
  *end = stop;
  return stop < len ? stop + 1U : len;
}

/* The capacity of a byte buffer of `cap` bytes, `used` of them taken, that must take `more`: the same when they fit, else
 * twice the old one, the new bytes and 64. 0 when that would pass `most`. */
static inline size_t femu_svc_buffer_capacity(size_t cap, size_t used, size_t more, size_t most)
  _requires(used <= cap && most >= 256)
  _ensures(more <= cap - used ==> return == cap)
  _ensures((more > cap - used && return == 0) ==>
           (4 * (_specint)cap > (_specint)most - 4 || 4 * (_specint)more > (_specint)most - 4))
  _ensures((more > cap - used && return > 0) ==>
           ((_specint)return == 2 * (_specint)cap + (_specint)more + 64 && return <= most))
{
  if (more <= cap - used) return cap;
  size_t quarter = most / 4U;
  if (cap > quarter || more > quarter) return 0U;
  return cap + cap + more + 64U;
}

/* The two dots of a token of three parts: the middle part goes from `lo` to `hi`. False for any other number of dots. */
static inline bool femu_svc_token_middle(_array const uint8_t *s, size_t len, _out size_t *lo, _out size_t *hi)
  _requires(len <= s._length)
  _ensures(!return ==> (*lo == 0 && *hi == 0))
  _ensures(return ==> (0 < *lo && *lo <= *hi && *hi < len && s[*lo - 1] == 46 && s[*hi] == 46))
  _ensures(return ==> _forall(size_t j, (j < len && (_specint)j != (_specint)*lo - 1 && j != *hi) ==> s[j] != 46))
  _ensures(!return ==> _forall(size_t p, _forall(size_t q, (p < q && q < len && s[p] == 46 && s[q] == 46) ==>
                                                 _exists(size_t r, r < len && r != p && r != q && s[r] == 46))))
{
  *lo = 0U;
  *hi = 0U;
  size_t first = femu_svc_find(s, 0U, len, 46U);
  if (first == len) return false;
  size_t second = femu_svc_find(s, first + 1U, len, 46U);
  if (second == len) return false;
  size_t third = femu_svc_find(s, second + 1U, len, 46U);
  if (third != len) return false;
  *lo = first + 1U;
  *hi = second;
  return true;
}

#endif
