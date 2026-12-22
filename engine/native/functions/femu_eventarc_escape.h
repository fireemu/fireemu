#ifndef FEMU_EVENTARC_ESCAPE_H
#define FEMU_EVENTARC_ESCAPE_H

#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* How `femu_ea_buf_put_json_str` writes byte `ch`: 0 as itself, a letter after a backslash (`"`, `\`, b, f, n, r,
 * t), or `u` for `\u00XX`. */
static inline uint8_t femu_ea_json_escape(uint8_t ch)
  _ensures(ch == 34 ==> return == 34)
  _ensures(ch == 92 ==> return == 92)
  _ensures(ch == 8 ==> return == 98)
  _ensures(ch == 12 ==> return == 102)
  _ensures(ch == 10 ==> return == 110)
  _ensures(ch == 13 ==> return == 114)
  _ensures(ch == 9 ==> return == 116)
  _ensures((ch < 32 && ch != 8 && ch != 9 && ch != 10 && ch != 12 && ch != 13) ==> return == 117)
  _ensures((ch >= 32 && ch != 34 && ch != 92) ==> return == 0)
{
  if (ch == 34U || ch == 92U) return ch;
  if (ch == 8U) return 98U;
  if (ch == 12U) return 102U;
  if (ch == 10U) return 110U;
  if (ch == 13U) return 114U;
  if (ch == 9U) return 116U;
  if (ch < 32U) return 117U;
  return 0U;
}

#define FEMU_EA_JSON_DIRECT(ch) ((ch) >= 32 && (ch) != 34 && (ch) != 92)
#define FEMU_EA_JSON_SHORT(ch) ((ch) == 34 || (ch) == 92 || (ch) == 8 || (ch) == 9 || (ch) == 10 || (ch) == 12 || (ch) == 13)

/* Locate the next escape and encode it. The caller can append the preceding literal span directly. */
static inline size_t femu_ea_json_piece(_array const uint8_t *s, size_t n, size_t at, _out size_t *end, _array uint8_t *escape)
  _requires(at <= n && n <= s._length && 6 <= escape._length)
  _ensures(at <= *end && *end <= n)
  _ensures(_forall(size_t k, (at <= k && k < *end) ==> FEMU_EA_JSON_DIRECT(s[k])))
  _ensures(*end < n ==> !FEMU_EA_JSON_DIRECT(s[*end]))
  _ensures(return == (*end == n ? 0 : FEMU_EA_JSON_SHORT(s[*end]) ? 2 : 6))
  _ensures(return > 0 ==> escape[0] == 92)
  _ensures(return == 2 ==> escape[1] == (s[*end] == 8 ? 98 : s[*end] == 9 ? 116 : s[*end] == 10 ? 110 :
                                         s[*end] == 12 ? 102 : s[*end] == 13 ? 114 : s[*end]))
  _ensures(return == 6 ==> (escape[1] == 117 && escape[2] == 48 && escape[3] == 48 &&
                            escape[4] == 48 + s[*end] / 16 && escape[5] == s[*end] % 16 + (s[*end] % 16 < 10 ? 48 : 87)))
{
  *end = n;
  size_t i = at;
  while (i < n)
    _invariant(*end == n && at <= i && i <= n && n <= s._length && 6 <= escape._length)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_EA_JSON_DIRECT(s[k])))
    _decreases(n - i)
  {
    uint8_t ch = s[i];
    if (!FEMU_EA_JSON_DIRECT(ch)) {
      *end = i;
      uint8_t code = femu_ea_json_escape(ch);
      escape[0] = 92U;
      escape[1] = code;
      if (code != 117U) return 2U;
      escape[2] = 48U;
      escape[3] = 48U;
      escape[4] = (uint8_t)(48U + ch / 16U);
      uint8_t low = (uint8_t)(ch % 16U);
      escape[5] = (uint8_t)(low + (low < 10U ? 48U : 87U));
      return 6U;
    }
    i++;
  }
  return 0U;
}

#endif
