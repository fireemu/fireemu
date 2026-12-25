#ifndef FEMU_STORAGE_PERCENT_H
#define FEMU_STORAGE_PERCENT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Percent-encoding of names in headers, URLs and signed text (femu_storage.c, femu_storage_xml.c), and the characters of
 * a bare JSON word. */

#define FEMU_STORAGE_ALNUM(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57))
#define FEMU_STORAGE_HEX_UPPER(d) ((d) < 10 ? 48 + (d) : 55 + (d))

/* RFC 3986 unreserved characters. */
static inline bool femu_storage_unreserved(uint8_t c)
  _ensures(return == (FEMU_STORAGE_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 126))
{
  return (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U || c == 95U || c == 46U ||
         c == 126U;
}

/* What Storage leaves as it is in `filename*=utf-8''...`: letters, digits and `-_.!~|` with the backquote and caret. */
static inline bool femu_storage_rfc5987_keeps(uint8_t c)
  _ensures(return == (FEMU_STORAGE_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 126 || c == 33 || c == 124 || c == 96 ||
                      c == 94))
{
  return femu_storage_unreserved(c) || c == 33U || c == 124U || c == 96U || c == 94U;
}

/* `%XX` in upper-case hex. */
static inline void femu_storage_percent_put(uint8_t c, _array uint8_t *out)
  _requires(out._length == 3)
  _ensures(out._length == 3)
  _ensures(out[0] == 37 && (_specint)out[1] == FEMU_STORAGE_HEX_UPPER((_specint)c / 16) &&
           (_specint)out[2] == FEMU_STORAGE_HEX_UPPER((_specint)c % 16))
{
  uint8_t hi = (uint8_t)(c / 16U);
  uint8_t lo = (uint8_t)(c % 16U);
  out[0] = 37U;
  out[1] = (uint8_t)(hi < 10U ? 48U + hi : 55U + hi);
  out[2] = (uint8_t)(lo < 10U ? 48U + lo : 55U + lo);
}

/* Every byte from `lo` to `hi` is a letter, a digit, `-` or `_`. */
static inline bool femu_storage_bare_word(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == _forall(size_t j, (lo <= j && j < hi) ==> (FEMU_STORAGE_ALNUM(s[j]) || s[j] == 45 || s[j] == 95)))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (FEMU_STORAGE_ALNUM(s[j]) || s[j] == 45 || s[j] == 95)))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U || c == 95U)) return false;
    i++;
  }
  return true;
}

#endif
