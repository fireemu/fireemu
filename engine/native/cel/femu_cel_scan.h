#ifndef FEMU_CEL_SCAN_H
#define FEMU_CEL_SCAN_H

#include "femu_slice.h"
#include "femu_cel_text.h"

/* UTF-8 extended by the surrogate code points ED A0..BF 80..BF. A missing byte is 256 and cannot be a continuation. */
_include_pulse(CelWtf16,
  module S = FStar.Seq
  type bytes = S.seq FStar.UInt8.t
  let byte (s:bytes) (i:nat) = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let cont (b:int) = b >= 128 && b <= 191
  let width (s:bytes) (i:nat) =
    let a = byte s i in
    let b = byte s (i+1) in
    if a < 128 then 1
    else if not (cont b) then 0
    else if a >= 194 && a <= 223 then 2
    else if not (cont (byte s (i+2))) then 0
    else if a >= 224 && a <= 239 && (a <> 224 || b >= 160) then 3
    else if a >= 240 && a <= 244 && (a <> 240 || b >= 144) && (a <> 244 || b <= 143) && cont (byte s (i+3)) then 4
    else 0
  let rec count (s:bytes) (i acc:nat) : Tot nat (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then acc
    else let w = width s i in
         if w = 0 then 0 else count s (i+w) (acc + (if w = 4 then 2 else 1))
)

/* Width of the character or lone surrogate at the given offset, or zero for an invalid sequence. */
static inline size_t cel_text_step(_array const uint8_t *s, size_t n, size_t at)
  _requires(s._length == n && at < n)
  _ensures(return <= 4 && return <= n - at)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == CelWtf16.width (reveal val_s) (SizeT.v $(at))))
{
  if (femu_cel_lone_unit_at(s, n, at)) return 3U;
  return femu_utf8_step(s, n, at);
}

/* Count UTF-16 units, including a lone surrogate as one. Preserve the output on malformed input. */
static inline bool cel_text_utf16_units(_array const uint8_t *s, size_t n, size_t *out_units)
  _requires(s._length == n)
  _ensures((_Bool)_inline_pulse($(return) == (SizeT.v $(n) = 0 || CelWtf16.count (reveal val_s) 0 0 > 0)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*out_units) == CelWtf16.count (reveal val_s) 0 0))
  _ensures(return ==> *out_units <= n)
  _ensures(!return ==> *out_units == _old(*out_units))
{
  size_t units = 0U;
  size_t at = 0U;
  while (at < n)
    _invariant(at <= n && units <= at && (at == 0 || units > 0))
    _invariant(*out_units == _old(*out_units))
    _invariant((_Bool)_inline_pulse(CelWtf16.count (reveal val_s) 0 0 == CelWtf16.count (reveal val_s) (SizeT.v $(at)) (SizeT.v $(units))))
    _decreases(n - at)
  {
    size_t w = cel_text_step(s, n, at);
    if (w == 0U) return false;
    units += (w == 4U) ? 2U : 1U;
    at += w;
  }
  _assert(at == n && (n == 0 || units > 0));
  *out_units = units;
  return true;
}

static inline bool cel_text_has_lone_unit(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == !_forall(size_t j, j < n ==> !FEMU_CEL_LONE(s, n, j)))
{
  return femu_cel_lone_unit_find(s, n) < n;
}

#endif
