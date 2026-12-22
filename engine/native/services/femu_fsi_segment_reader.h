#ifndef FEMU_FSI_SEGMENT_READER_H
#define FEMU_FSI_SEGMENT_READER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuFsiDots,
  let rec dots (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0 else dots s (i - 1) + (if FStar.UInt8.v (Seq.index s (i - 1)) = 46 then 1 else 0)

  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures dots s (i + 1) == dots s i + (if FStar.UInt8.v (Seq.index s i) = 46 then 1 else 0)) = ()
)

#define FEMU_FSI_DOTS(s, i) ((_specint)_inline_pulse(FemuFsiDots.dots (reveal val_##s) $((_specint)(i))))

/* Counting all dots, including quoted ones, gives an upper bound on the number of separators. */
static inline size_t femu_fsi_dot_count(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((_specint)return == FEMU_FSI_DOTS(s, len) && return <= len)
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && count <= i)
    _invariant((_specint)count == FEMU_FSI_DOTS(s, i))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsiDots.step (reveal val_s) (SizeT.v $(i)));
    count += s[i] == 46U ? 1U : 0U;
    i++;
  }
  return count;
}

/* Decode one segment byte. An unchanged cursor signals the closing delimiter. A dangling backslash is literal. */
static inline size_t femu_fsi_segment_step(_array const uint8_t *s, size_t i, size_t len, bool quoted, _out uint8_t *byte)
  _requires(i < len && len <= s._length)
  _ensures(i <= return && return <= len)
  _ensures((return == i) == (s[i] == (quoted ? 96 : 46)))
  _ensures(return == i ==> *byte == 0)
  _ensures(return > i ==> (*byte == s[return - 1] && return == i + (quoted && s[i] == 92 && i + 1 < len ? 2 : 1)))
{
  if (s[i] == (quoted ? 96U : 46U)) {
    *byte = 0U;
    return i;
  }
  size_t at = quoted && s[i] == 92U && i + 1U < len ? i + 1U : i;
  *byte = s[at];
  return at + 1U;
}

/* Skip the closing quote and at most one dot, including after an empty segment. */
static inline size_t femu_fsi_segment_next(_array const uint8_t *s, size_t i, size_t len, bool quoted)
  _requires(i <= len && len <= s._length)
  _ensures(i <= return && return <= len)
  _ensures(i == len ==> return == len)
  _ensures(i < len && !quoted ==> return == (s[i] == 46 ? i + 1 : i))
  _ensures(i < len && quoted ==> return == (i + 1 < len && s[i + 1] == 46 ? i + 2 : i + 1))
{
  size_t at = quoted && i < len ? i + 1U : i;
  if (at < len && s[at] == 46U) return at + 1U;
  return at;
}

#endif
