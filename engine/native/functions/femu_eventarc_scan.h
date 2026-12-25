#ifndef FEMU_EVENTARC_SCAN_H
#define FEMU_EVENTARC_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_EA_WS(c) (c == 32 || c == 9 || c == 13 || c == 10)

/* Skip exactly the JSON whitespace at the cursor. A zero byte in the input is distinguished from EOF by the new cursor. */
static inline uint8_t ea_peek(_array const uint8_t *s, size_t n, size_t start, _out size_t *at)
  _requires(start <= n && n <= s._length)
  _ensures(start <= *at && *at <= n)
  _ensures(*at == n ==> return == 0)
  _ensures(*at < n ==> (return == s[*at] && !FEMU_EA_WS(s[*at])))
  _ensures(_forall(size_t k, (start <= k && k < *at) ==> FEMU_EA_WS(s[k])))
{
  *at = n;
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length && *at == n)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> FEMU_EA_WS(s[k])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_EA_WS(c)) {
      *at = i;
      return c;
    }
    i++;
  }
  return 0U;
}

/* Where the run of spaces, tabs, CRs and LFs that ends `s[lo..n)` starts. */
static inline size_t femu_ea_trim_ws_end(_array const uint8_t *s, size_t lo, size_t n)
  _requires(lo <= n && n <= s._length)
  _ensures(lo <= return && return <= n)
  _ensures(_forall(size_t k, (return <= k && k < n) ==> FEMU_EA_WS(s[k])))
  _ensures(return == lo || !FEMU_EA_WS(s[return - 1]))
{
  size_t t = n;
  while (t > lo && FEMU_EA_WS(s[t - 1U]))
    _invariant(lo <= t && t <= n && n <= s._length)
    _invariant(_forall(size_t k, (t <= k && k < n) ==> FEMU_EA_WS(s[k])))
    _decreases(t)
  {
    t--;
  }
  return t;
}

_include_pulse(EaQuoted,
  let rec stop (s: FStar.Seq.seq FStar.UInt8.t) (i n: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= FStar.Seq.length s then n
    else
      let c = FStar.UInt8.v (FStar.Seq.index s i) in
      if c = 34 then i
      else if c = 92 && i + 1 < n then stop s (i + 2) n
      else stop s (i + 1) n
)

/* Find the first unescaped closing quote after the opening quote, or n. The JSON parser checks escape validity. */
static inline size_t femu_ea_quoted_end(_array const uint8_t *s, size_t start, size_t n)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> s[return] == 34)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == EaQuoted.stop (reveal val_s) (SizeT.v $(start)) (SizeT.v $(n))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(EaQuoted.stop (reveal val_s) (SizeT.v $(start)) (SizeT.v $(n)) ==
                                    EaQuoted.stop (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n))))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (c == 34U) return i;
    if (c == 92U && n - i > 1U) i += 2U;
    else i++;
  }
  return n;
}

#define FEMU_EA_NUMBER_CHAR(c) ((c >= 48 && c <= 57) || c == 45 || c == 43 || c == 46 || c == 101 || c == 69)

/* A number candidate ends at the first character outside the JSON numeric alphabet. */
static inline size_t femu_ea_number_end(_array const uint8_t *s, size_t start, size_t n)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_EA_NUMBER_CHAR(s[return]))
  _ensures(_forall(size_t k, (start <= k && k < return) ==> FEMU_EA_NUMBER_CHAR(s[k])))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> FEMU_EA_NUMBER_CHAR(s[k])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_EA_NUMBER_CHAR(c)) return i;
    i++;
  }
  return n;
}

/* Return the byte count of a complete literal at the cursor. A following byte belongs to the enclosing container. */
static inline size_t femu_ea_literal(_array const uint8_t *s, size_t i, size_t n)
  _requires(i <= n && n <= s._length)
  _ensures(return <= n - i)
  _ensures(return == (n - i >= 4 && s[i] == 110 && s[i + 1] == 117 && s[i + 2] == 108 && s[i + 3] == 108 ? 4 :
                      n - i >= 4 && s[i] == 116 && s[i + 1] == 114 && s[i + 2] == 117 && s[i + 3] == 101 ? 4 :
                      n - i >= 5 && s[i] == 102 && s[i + 1] == 97 && s[i + 2] == 108 && s[i + 3] == 115 && s[i + 4] == 101 ? 5 : 0))
{
  if (n - i < 4U) return 0U;
  if (s[i] == 'n' && s[i + 1U] == 'u' && s[i + 2U] == 'l' && s[i + 3U] == 'l') return 4U;
  if (s[i] == 't' && s[i + 1U] == 'r' && s[i + 2U] == 'u' && s[i + 3U] == 'e') return 4U;
  if (n - i >= 5U && s[i] == 'f' && s[i + 1U] == 'a' && s[i + 2U] == 'l' && s[i + 3U] == 's' && s[i + 4U] == 'e') return 5U;
  return 0U;
}

#endif
