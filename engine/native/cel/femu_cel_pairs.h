#ifndef FEMU_CEL_PAIRS_H
#define FEMU_CEL_PAIRS_H

#include "femu_cel_text.h"

/* Adjacent high and low surrogate encodings form one scalar. Every other byte stays in place relative to its neighbors. The value 256 marks the end of the normalized text. */
_include_pulse(CelPairs,
  module S = FStar.Seq
  type bytes = S.seq FStar.UInt8.t
  let b (s:bytes) (i:nat) = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let cont (x:int) = x >= 128 && x <= 191
  let pair (s:bytes) (i:nat) =
    i + 6 <= S.length s && b s i = 237 && b s (i+1) >= 160 && b s (i+1) <= 175 && cont (b s (i+2)) &&
    b s (i+3) = 237 && b s (i+4) >= 176 && b s (i+4) <= 191 && cont (b s (i+5))
  let unit_value (s:bytes) (i:nat) : int = 53248 + (b s (i+1) - 128) * 64 + (b s (i+2) - 128)
  let scalar (s:bytes) (i:nat) = 65536 + (unit_value s i - 55296) * 1024 + (unit_value s (i+3) - 56320)
  let octet (v k:int) : int =
    if k = 0 then 240 + v / 262144 else if k = 1 then 128 + (v / 4096) % 64
    else if k = 2 then 128 + (v / 64) % 64 else 128 + v % 64
  let rec byte_at (s:bytes) (i:nat) (j:int) : Tot int (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then 256
    else if pair s i then (if j < 4 then octet (scalar s i) j else byte_at s (i+6) (j-4))
    else if j = 0 then b s i else byte_at s (i+1) (j-1)
  let suffix (s:bytes) (i used:nat) : prop =
    forall (k:int). {:pattern (byte_at s 0 k)} k >= used ==> byte_at s 0 k == byte_at s i (k-used)
  let start (s:bytes) : Lemma (suffix s 0 0) = ()
  let step_pair (s:bytes) (i used:nat) : Lemma
    (requires i < S.length s /\ pair s i /\ suffix s i used)
    (ensures suffix s (i+6) (used+4) /\ (forall (k:int). {:pattern (byte_at s 0 k)} used <= k /\ k < used + 4 ==> byte_at s 0 k == octet (scalar s i) (k-used))) =
    let aux (k:int{k >= used+4}) : Lemma (byte_at s 0 k == byte_at s (i+6) (k-used-4)) = () in
    FStar.Classical.forall_intro aux
  let step_copy (s:bytes) (i used:nat) : Lemma
    (requires i < S.length s /\ not (pair s i) /\ suffix s i used)
    (ensures suffix s (i+1) (used+1) /\ byte_at s 0 used == b s i) =
    let aux (k:int{k >= used+1}) : Lemma (byte_at s 0 k == byte_at s (i+1) (k-used-1)) = () in
    FStar.Classical.forall_intro aux
  let finish (s:bytes) (used:nat) : Lemma
    (requires suffix s (S.length s) used) (ensures byte_at s 0 used == 256) = ()
);

#define CEL_NORMAL_BYTE(j) ((_specint)_inline_pulse(CelPairs.byte_at (reveal val_s) 0 $(j)))

/* Write exactly the normalized WTF-8 bytes, without a terminator. A pair consumes six input bytes and writes four. */
static inline size_t femu_cel_pair_units(_array const uint8_t *s, size_t n, _array uint8_t *out)
  _requires(s._length == n && n <= out._length)
  _ensures(out._length == _old(out._length) && return <= n)
  _ensures(_forall(_specint j, 0 <= j && j < return ==> (_specint)out[j] == CEL_NORMAL_BYTE(j)))
  _ensures((_Bool)_inline_pulse(CelPairs.byte_at (reveal val_s) 0 (SizeT.v $(return)) == 256))
{
  size_t at = 0U;
  size_t used = 0U;
  _ghost_stmt(CelPairs.start (reveal val_s));
  while (at < n)
    _invariant(used <= at && at <= n && n == s._length && n <= out._length && out._length == _old(out._length))
    _invariant(_forall(_specint j, 0 <= j && j < used ==> (_specint)out[j] == CEL_NORMAL_BYTE(j)))
    _invariant((_Bool)_inline_pulse(CelPairs.suffix (reveal val_s) (SizeT.v $(at)) (SizeT.v $(used))))
    _decreases(n - at)
  {
    if (femu_cel_split_pair_at(s, n, at)) {
      _ghost_stmt(CelPairs.step_pair (reveal val_s) (SizeT.v $(at)) (SizeT.v $(used)));
      uint32_t hi = femu_cel_lone_unit_value(s, at);
      uint32_t lo = femu_cel_lone_unit_value(s, at + 3U);
      uint32_t scalar = femu_cel_surrogate_pair(hi, lo);
      size_t width = femu_cel_utf8_put(out + used, scalar);
      at += 6U;
      used += width;
    } else {
      _ghost_stmt(CelPairs.step_copy (reveal val_s) (SizeT.v $(at)) (SizeT.v $(used)));
      out[used] = s[at];
      at++;
      used++;
    }
  }
  _ghost_stmt(CelPairs.finish (reveal val_s) (SizeT.v $(used)));
  return used;
}

#undef CEL_NORMAL_BYTE
#endif
