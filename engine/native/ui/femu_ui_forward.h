#ifndef FEMU_UI_FORWARD_H
#define FEMU_UI_FORWARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only escaped dots and slashes change segment boundaries or dot counts. Every other valid escape consists of three ordinary bytes and decodes to one ordinary byte. */
_include_pulse(UiForward,
  module S = FStar.Seq
  let at (s:S.seq FStar.UInt8.t) (i:nat) : nat =
    if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  let token (s:S.seq FStar.UInt8.t) (n i:nat) : nat =
    if i + 3 <= n && at s i = 37 && at s (i+1) = 50 then
      let c = at s (i+2) in
      if c = 69 || c = 101 then 46 else if c = 70 || c = 102 then 47 else 37
    else at s i
  let rec accept (s:S.seq FStar.UInt8.t) (n i k:nat) : Tot _ (decreases (if i < n then n-i else 0)) =
    if i >= n then not (k = 1 || k = 2)
    else
      let c = token s n i in
      let next = i + (if c = at s i then 1 else 3) in
      if c = 47 then not (k = 1 || k = 2) && accept s n next 0
      else accept s n next (if c = 46 && k < 3 then k+1 else 3)
)

/* State 0 is empty, 1 and 2 count dots, and 3 is any other segment. */
static inline bool femu_ui_forward_valid(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) = UiForward.accept (reveal val_s) (SizeT.v $(n)) 0 0))
{
  size_t i = 0U;
  uint32_t state = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && state <= 3U)
    _invariant((_Bool)_inline_pulse(UiForward.accept (reveal val_s) (SizeT.v $(n)) 0 0 =
                                     UiForward.accept (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)) (UInt32.v $(state))))
    _decreases(n - i)
  {
    uint8_t raw = s[i];
    uint8_t c = raw;
    if (raw == '%' && n - i >= 3U && s[i + 1U] == '2') {
      uint8_t last = s[i + 2U];
      if (last == 'E' || last == 'e') c = '.';
      else if (last == 'F' || last == 'f') c = '/';
    }
    _assert((_Bool)_inline_pulse(UInt8.v $(c) = UiForward.token (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))));
    i += c == raw ? 1U : 3U;
    if (c == '/') {
      if (state == 1U || state == 2U) return false;
      state = 0U;
    } else {
      state = c == '.' && state < 3U ? state + 1U : 3U;
    }
  }
  return state != 1U && state != 2U;
}

#endif
