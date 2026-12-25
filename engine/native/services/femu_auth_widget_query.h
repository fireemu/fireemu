#ifndef FEMU_AUTH_WIDGET_QUERY_H
#define FEMU_AUTH_WIDGET_QUERY_H

#include "femu_auth_pair_scan.h"

/* The widget keeps malformed percent escapes verbatim and maps plus to a space. The cursor after n decoded bytes is uniquely determined by the input. */
_include_pulse(FemuAuthWidgetQuery,
  let escape (s: Seq.seq FStar.UInt8.t) (len i: nat) : int =
    if i + 3 > len || len > Seq.length s then -1
    else if FStar.UInt8.v (Seq.index s i) <> 37 then -1
    else
      let h = FemuAuthPairScan.hexv (Seq.index s (i + 1)) in
      let l = FemuAuthPairScan.hexv (Seq.index s (i + 2)) in
      if h < 0 || l < 0 then -1 else 16 * h + l

  let rec cursor (s: Seq.seq FStar.UInt8.t) (len n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else let i = cursor s len (n - 1) in
         if escape s len i < 0 then i + 1 else i + 3

  let byte_at (s: Seq.seq FStar.UInt8.t) (len n: nat) : int =
    let i = cursor s len n in
    if i >= len || len > Seq.length s then -1
    else let v = FStar.UInt8.v (Seq.index s i) in
         let decoded = escape s len i in
         if decoded >= 0 then decoded else if v = 43 then 32 else v

  let step (s: Seq.seq FStar.UInt8.t) (len n i: nat)
    : Lemma (requires i == cursor s len n /\ i < len /\ len <= Seq.length s)
            (ensures (cursor s len (n + 1) == (if escape s len i < 0 then i + 1 else i + 3))
                     /\ (byte_at s len n == (if escape s len i >= 0 then escape s len i
                                          else if FStar.UInt8.v (Seq.index s i) = 43 then 32
                                          else FStar.UInt8.v (Seq.index s i)))) = ()
);

#define FEMU_WIDGET_POSITION(n) ((_specint)_inline_pulse(FemuAuthWidgetQuery.cursor (reveal val_raw) $((_specint)length) $((_specint)n)))
#define FEMU_WIDGET_BYTE(n) ((_specint)_inline_pulse(FemuAuthWidgetQuery.byte_at (reveal val_raw) $((_specint)length) $((_specint)n)))

static inline size_t femu_auth_widget_decode(_array const uint8_t *raw, size_t length, _array uint8_t *decoded, size_t capacity)
  _requires(length <= raw._length && capacity == decoded._length && capacity > length)
  _ensures(decoded._length == capacity && return <= length && (return == 0) == (length == 0))
  _ensures(FEMU_WIDGET_POSITION(return) == length && decoded[return] == 0)
  _ensures(_forall(size_t k, k < return ==> (_specint)decoded[k] == FEMU_WIDGET_BYTE(k)))
{
#ifndef C2PULSE
  (void)capacity;
#endif
  size_t i = 0U;
  size_t used = 0U;
  while (i < length)
    _invariant(length <= raw._length && capacity == decoded._length && capacity > length)
    _invariant(used <= i && i <= length && (used == 0) == (i == 0) && FEMU_WIDGET_POSITION(used) == i)
    _invariant(_forall(size_t k, k < used ==> (_specint)decoded[k] == FEMU_WIDGET_BYTE(k)))
    _decreases(length - i)
  {
    _ghost_stmt(FemuAuthWidgetQuery.step (reveal val_raw) (SizeT.v $(length)) (SizeT.v $(used)) (SizeT.v $(i)));
    uint16_t escape = femu_auth_pct_at(raw, length, i);
    if (escape < 256U) {
      decoded[used] = (uint8_t)escape;
      i += 3U;
    } else {
      uint8_t c = raw[i];
      decoded[used] = c == '+' ? 32U : c;
      i++;
    }
    used++;
  }
  decoded[used] = 0U;
  return used;
}

#undef FEMU_WIDGET_BYTE
#undef FEMU_WIDGET_POSITION

#endif
