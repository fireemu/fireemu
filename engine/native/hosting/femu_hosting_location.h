#ifndef FEMU_HOSTING_LOCATION_H
#define FEMU_HOSTING_LOCATION_H

#include "femu_hosting_decide.h"

/* Reserve the two worst-case encoded strings, the response prefix, the separator and the final NUL. */
static inline size_t hosting_location_capacity(size_t target, size_t query, size_t limit)
  _ensures(((_specint)target + (_specint)query) * 3 + 32 > (_specint)limit ==> return == 0)
  _ensures(((_specint)target + (_specint)query) * 3 + 32 <= (_specint)limit ==>
           (_specint)return == ((_specint)target + (_specint)query) * 3 + 32)
  _ensures(return <= limit)
{
  if (limit < 32U) return 0U;
  size_t room = (limit - 32U) / 3U;
  if (target > room || query > room - target) return 0U;
  return (target + query) * 3U + 32U;
}

_include_pulse(FemuHostingLocation,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : nat = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  let esc (b t: nat) : nat =
    if t = 0 || (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
       b = 59 || b = 47 || b = 63 || b = 58 || b = 64 || b = 38 || b = 61 || b = 43 || b = 36 || b = 44 ||
       b = 35 || b = 45 || b = 95 || b = 46 || b = 33 || b = 126 || b = 42 || b = 39 || b = 40 || b = 41 then 0 else 1
  let hex (v: nat) : nat = if v < 10 then 48 + v else 55 + v
  let width (b t: nat) : nat = 1 + 2 * esc b t
  (* Byte j of the encoding of b. *)
  let ch (b t j: nat) : nat = if esc b t = 0 then b else if j = 0 then 37 else if j = 1 then hex (b / 16) else hex (b % 16)
  (* The length of the first `i` bytes encoded. *)
  [@@"opaque_to_smt"]
  let rec plen (s: S.seq FStar.UInt8.t) (t: nat) (i: nat) : nat = if i = 0 then 0 else plen s t (i - 1) + width (byte s (i - 1)) t
  (* Byte `k` of the first `i` bytes encoded. *)
  [@@"opaque_to_smt"]
  let rec out (s: S.seq FStar.UInt8.t) (t: nat) (i: nat) (k: nat) : nat =
    if i = 0 then 0
    else let p = plen s t (i - 1) in
         if k < p then out s t (i - 1) k else ch (byte s (i - 1)) t (k - p)
  let start (s: S.seq FStar.UInt8.t) (t: nat) : Lemma (plen s t 0 = 0) = reveal_opaque (`%plen) (plen s t 0)
  let next (s: S.seq FStar.UInt8.t) (t: nat) (i: nat)
    : Lemma (plen s t (i + 1) = plen s t i + width (byte s i) t
             /\ (forall (k: FStar.SizeT.t). FStar.SizeT.v k < plen s t i ==> out s t (i + 1) (FStar.SizeT.v k) = out s t i (FStar.SizeT.v k))
             /\ (forall (k: FStar.SizeT.t). FStar.SizeT.v k >= plen s t i ==>
                  out s t (i + 1) (FStar.SizeT.v k) = ch (byte s i) t (FStar.SizeT.v k - plen s t i))) =
    reveal_opaque (`%plen) (plen s t (i + 1));
    let one (k: FStar.SizeT.t) : Lemma (out s t (i + 1) (FStar.SizeT.v k) =
        (if FStar.SizeT.v k < plen s t i then out s t i (FStar.SizeT.v k) else ch (byte s i) t (FStar.SizeT.v k - plen s t i))) =
      reveal_opaque (`%out) (out s t (i + 1) (FStar.SizeT.v k)) in
    FStar.Classical.forall_intro one
);

/* Write one literal byte or its uppercase percent escape. */
static inline size_t hosting_location_byte(_array uint8_t *dst, size_t pos, uint8_t b, bool encode)
  _requires(pos <= dst._length && dst._length - pos >= 3)
  _ensures(dst._length == _old(dst._length) && (return == 1 || return == 3))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = FemuHostingLocation.width (UInt8.v $(b)) (if $(encode) then 1 else 0)))
  _ensures(_forall(size_t k, (k >= pos && k - pos < return) ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuHostingLocation.ch (UInt8.v $(b)) (if $(encode) then 1 else 0) (if SizeT.v $(k) >= SizeT.v $(pos) then SizeT.v $(k) - SizeT.v $(pos) else 0))))
  _ensures(_forall(size_t k, (k < dst._length && (k < pos || k - pos >= return)) ==> dst[k] == _old(dst[k])))
{
  if (hosting_redirect_keeps(b, encode, false, false)) {
    dst[pos] = b;
    return 1U;
  }
  uint8_t hi = (uint8_t)(b / 16U);
  uint8_t lo = (uint8_t)(b % 16U);
  dst[pos] = 37U;
  dst[pos + 1U] = (uint8_t)(hi < 10U ? 48U + hi : 55U + hi);
  dst[pos + 2U] = (uint8_t)(lo < 10U ? 48U + lo : 55U + lo);
  return 3U;
}

/* Write the target or query with exactly the bytes that the redirect policy keeps. Return the byte count without a terminator. */
static inline size_t put_location(_array uint8_t *dst, _array const uint8_t *s, size_t len, bool configured, bool query, bool strict)
  _requires(len <= s._length && (_specint)len * 3 <= (_specint)dst._length)
  _ensures(dst._length == _old(dst._length) && len <= return && (_specint)return <= (_specint)len * 3)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = FemuHostingLocation.plen (reveal val_s) (if $(configured) && not ($(query) && $(strict)) then 1 else 0) (SizeT.v $(len))))
  _ensures(_forall(size_t k, k < return ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuHostingLocation.out (reveal val_s) (if $(configured) && not ($(query) && $(strict)) then 1 else 0) (SizeT.v $(len)) (SizeT.v $(k)))))
  _ensures(_forall(size_t k, (return <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  bool encode = configured && !(query && strict);
  size_t pos = 0U;
  size_t i = 0U;
  _ghost_stmt(FemuHostingLocation.start (reveal val_s) (if $(encode) then 1 else 0));
  while (i < len)
    _invariant(encode == (configured && !(query && strict)))
    _invariant(i <= len && len <= s._length && i <= pos && (_specint)pos <= (_specint)i * 3)
    _invariant(dst._length == _old(dst._length) && (_specint)len * 3 <= (_specint)dst._length)
    _invariant((_Bool)_inline_pulse(SizeT.v $(pos) = FemuHostingLocation.plen (reveal val_s) (if $(encode) then 1 else 0) (SizeT.v $(i))))
    _invariant(_forall(size_t k, k < pos ==>
                        (_Bool)_inline_pulse(UInt8.v $(dst[k]) = FemuHostingLocation.out (reveal val_s) (if $(encode) then 1 else 0) (SizeT.v $(i)) (SizeT.v $(k)))))
    _invariant(_forall(size_t k, (pos <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    _ghost_stmt(FemuHostingLocation.next (reveal val_s) (if $(encode) then 1 else 0) (SizeT.v $(i)));
    pos = pos + hosting_location_byte(dst, pos, s[i], encode);
    i = i + 1U;
  }
  return pos;
}

#endif
