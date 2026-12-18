#ifndef FEMU_STORAGE_GLOB_SCAN_H
#define FEMU_STORAGE_GLOB_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Set members of a `matchGlob` pattern (reference glob.rs `read_member`), over the pattern's code points: a character,
 * `\` and the character it escapes, or two of them around a `-` that does not end the set (`a-z`). */

/* Where the first character of the member at `at` ends, and what it is. */
#define FEMU_ST_GLOB_FIRST_END(c, at) ((c)[at] == 92 ? (at) + 2 : (at) + 1)
#define FEMU_ST_GLOB_FIRST(c, at) ((c)[at] == 92 ? (c)[(at) + 1] : (c)[at])
/* Whether a range follows at `a`: `-` and a character other than `]`. */
#define FEMU_ST_GLOB_RANGE(c, len, a) ((a) + 1 < (len) && (c)[a] == 45 && (c)[(a) + 1] != 93)

/* The index after the member at `at`, with its lowest and highest character, or `none` (above any index) when the
 * pattern ends inside it. */
static inline size_t femu_storage_glob_member(_array const uint32_t *chars, size_t len, size_t at, size_t none, uint32_t *low,
                                              uint32_t *high)
  _requires(len <= chars._length && none > len)
  _ensures(return == none || (at < return && return <= len))
  _ensures((at >= len || (chars[at] == 92 && at + 1 >= len)) ==> return == none)
  _ensures((at < len && !(chars[at] == 92 && at + 1 >= len) && !FEMU_ST_GLOB_RANGE(chars, len, FEMU_ST_GLOB_FIRST_END(chars, at))) ==>
           (return == FEMU_ST_GLOB_FIRST_END(chars, at) && *low == FEMU_ST_GLOB_FIRST(chars, at) &&
            *high == FEMU_ST_GLOB_FIRST(chars, at)))
  _ensures((at < len && !(chars[at] == 92 && at + 1 >= len) && FEMU_ST_GLOB_RANGE(chars, len, FEMU_ST_GLOB_FIRST_END(chars, at)) &&
            chars[FEMU_ST_GLOB_FIRST_END(chars, at) + 1] != 92) ==>
           (return == FEMU_ST_GLOB_FIRST_END(chars, at) + 2 && *low == FEMU_ST_GLOB_FIRST(chars, at) &&
            *high == chars[FEMU_ST_GLOB_FIRST_END(chars, at) + 1]))
  _ensures((at < len && !(chars[at] == 92 && at + 1 >= len) && FEMU_ST_GLOB_RANGE(chars, len, FEMU_ST_GLOB_FIRST_END(chars, at)) &&
            chars[FEMU_ST_GLOB_FIRST_END(chars, at) + 1] == 92) ==>
           (FEMU_ST_GLOB_FIRST_END(chars, at) + 2 >= len ? return == none
                                                         : (return == FEMU_ST_GLOB_FIRST_END(chars, at) + 3 &&
                                                            *low == FEMU_ST_GLOB_FIRST(chars, at) &&
                                                            *high == chars[FEMU_ST_GLOB_FIRST_END(chars, at) + 2])))
{
  if (at >= len) return none;
  uint32_t lo = chars[at];
  size_t next = at + 1U;
  if (lo == 92U) {
    if (len - at <= 1U) return none;
    lo = chars[at + 1U];
    next = at + 2U;
  }
  uint32_t hi = lo;
  if (len - next >= 2U) {
    uint32_t dash = chars[next], end = chars[next + 1U];
    if (dash == 45U && end != 93U) {
      hi = end;
      next += 2U;
      if (hi == 92U) {
        if (next >= len) return none;
        hi = chars[next];
        next += 1U;
      }
    }
  }
  *low = lo;
  *high = hi;
  return next;
}

#endif
