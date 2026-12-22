#ifndef FEMU_STORAGE_PART_SPLIT_H
#define FEMU_STORAGE_PART_SPLIT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Where the headers of a multipart part end and its body starts (femu_storage.c, parse_multipart_two_parts). */

/* A blank line at `h` after a CRLF line, and after an LF line. */
#define FEMU_STORAGE_CRLF2(s, hi, h) \
  ((_specint)(h) + 4 <= (_specint)(hi) && s[h] == 13 && s[(h) + 1] == 10 && s[(h) + 2] == 13 && s[(h) + 3] == 10)
#define FEMU_STORAGE_LF2(s, hi, h) ((_specint)(h) + 2 <= (_specint)(hi) && s[h] == 10 && s[(h) + 1] == 10)

/* 1 when a part starts with CRLF, 2 with LF: it has no headers; else 0. */
static inline uint8_t femu_storage_part_bare(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return <= 2)
  _ensures((return == 1) == (hi - lo >= 2 && s[lo] == 13 && s[lo + 1] == 10))
  _ensures((return == 2) == (hi - lo >= 1 && s[lo] == 10))
{
  if (hi - lo < 1U) return 0U;
  uint8_t c = s[lo];
  if (c == 10U) return 2U;
  if (c != 13U || hi - lo < 2U) return 0U;
  uint8_t d = s[lo + 1U];
  return d == 10U ? 1U : 0U;
}

/* The first position from `lo` where CRLFCRLF or LFLF starts, `hi` when there is none before it. */
static inline size_t femu_storage_blank_line(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (FEMU_STORAGE_CRLF2(s, hi, return) || FEMU_STORAGE_LF2(s, hi, return)))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> (!FEMU_STORAGE_CRLF2(s, hi, k) && !FEMU_STORAGE_LF2(s, hi, k))))
{
  size_t h = lo;
  while (h < hi)
    _invariant(lo <= h && h <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < h) ==> (!FEMU_STORAGE_CRLF2(s, hi, k) && !FEMU_STORAGE_LF2(s, hi, k))))
    _decreases(hi - h)
  {
    uint8_t c = s[h];
    if (c == 10U && hi - h >= 2U) {
      uint8_t d = s[h + 1U];
      if (d == 10U) return h;
    }
    if (c == 13U && hi - h >= 4U) {
      uint8_t d1 = s[h + 1U], d2 = s[h + 2U], d3 = s[h + 3U];
      if (d1 == 10U && d2 == 13U && d3 == 10U) return h;
    }
    h++;
  }
  return hi;
}

/* The end of a part's content that ends at `hi`, without its mandatory line break (CRLF or LF); `none` when it has none.
 * `none` is past every position. */
static inline size_t femu_storage_part_content_end(_array const uint8_t *s, size_t lo, size_t hi, size_t none)
  _requires(lo <= hi && hi <= s._length && none > hi)
  _ensures((hi - lo >= 2 && s[hi - 2] == 13 && s[hi - 1] == 10) ==> return == hi - 2)
  _ensures((hi - lo >= 1 && s[hi - 1] == 10 && !(hi - lo >= 2 && s[hi - 2] == 13)) ==> return == hi - 1)
  _ensures(!(hi - lo >= 1 && s[hi - 1] == 10) ==> return == none)
{
  if (hi - lo < 1U) return none;
  uint8_t last = s[hi - 1U];
  if (last != 10U) return none;
  if (hi - lo < 2U) return hi - 1U;
  uint8_t before = s[hi - 2U];
  return before == 13U ? hi - 2U : hi - 1U;
}

#endif
