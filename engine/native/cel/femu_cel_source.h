#ifndef FEMU_CEL_SOURCE_H
#define FEMU_CEL_SOURCE_H

#include "femu_cel_scan.h"

#define CEL_ALLOWED_BYTE(b) (((b) >= 32 && (b) != 127) || (b) == 9 || (b) == 10 || (b) == 13)

/* The first forbidden ASCII control, or n if all bytes are permitted. Only tab, LF and CR are legal below space. */
static inline size_t femu_cel_control_at(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return <= n)
  _ensures(return < n ==> !CEL_ALLOWED_BYTE(s[return]))
  _ensures(_forall(size_t j, j < return ==> CEL_ALLOWED_BYTE(s[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n)
    _invariant(_forall(size_t j, j < i ==> CEL_ALLOWED_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    if ((b < 0x20U && b != '\t' && b != '\n' && b != '\r') || b == 0x7FU) return i;
    i++;
  }
  return i;
}
#undef CEL_ALLOWED_BYTE

/* Twice the byte offset, plus one if the boundary splits a supplementary character. Invalid text or a short suffix yields the end. */
_include_pulse(CelUtf16Offset,
  module S = FStar.Seq
  let rec locate (s:CelWtf16.bytes) (i units:nat) : Tot nat (decreases units) =
    if i >= S.length s then 2 * S.length s
    else if units = 0 then 2 * i
    else let w = CelWtf16.width s i in
         if w <= 0 then 2 * S.length s
         else if w = 4 && units = 1 then 2 * i + 1
         else locate s (i+w) (units - (if w = 4 then 2 else 1))
);
#define CEL_LOCATE(i, u) ((_specint)_inline_pulse(CelUtf16Offset.locate (reveal val_s) (SizeT.v $(i)) (SizeT.v $(u))))

/* Find a UTF-16 boundary in an already validated WTF-8 string. A split points to the first byte of the four-byte character. */
static inline size_t femu_cel_utf16_edge(_array const uint8_t *s, size_t n, size_t start, size_t units, _out bool *cut)
  _requires(s._length == n && start <= n)
  _ensures(start <= return && return <= n)
  _ensures((_specint)return * 2 + (*cut ? 1 : 0) == CEL_LOCATE(start, units))
  _ensures(*cut ==> (units > 0 && n - return >= 4 && FEMU_CEL_CP4(s, return) >= 65536))
{
  size_t at = start;
  size_t left = units;
  *cut = false;
  while (at < n && left > 0U)
    _invariant(start <= at && at <= n && left <= units && !*cut)
    _invariant(CEL_LOCATE(start, units) == CEL_LOCATE(at, left))
    _decreases(left)
  {
    size_t w = cel_text_step(s, n, at);
    if (w == 0U) return n;
    if (w == 4U && left == 1U) {
      *cut = true;
      return at;
    }
    left -= w == 4U ? 2U : 1U;
    at += w;
  }
  return at;
}
#undef CEL_LOCATE

#endif
