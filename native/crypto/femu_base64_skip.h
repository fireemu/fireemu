#ifndef FEMU_BASE64_SKIP_H
#define FEMU_BASE64_SKIP_H
/* The lenient base64 decoder of femu_crypto.c, which passes over white space and `=`, proved with C-with-PAL
 * (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuB64Skip,
  module S = FStar.Seq
  (* The characters the decoder passes over: =, space, tab, line feed, carriage return and form feed. *)
  let skipped (c: int) = c = 61 || c = 32 || c = 9 || c = 10 || c = 13 || c = 12
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  let value (t s: S.seq FStar.UInt8.t) (i: nat) : int = let c = byte s i in if c >= 0 then byte t c else 0
  (* The digits of the first n characters, without the ones passed over. *)
  let rec digits (t s: S.seq FStar.UInt8.t) (n: nat) : Tot (S.seq int) (decreases n) =
    if n = 0 then S.empty
    else if skipped (byte s (n - 1)) then digits t s (n - 1)
    else S.snoc (digits t s (n - 1)) (value t s (n - 1))
  let rec digits_len (t s: S.seq FStar.UInt8.t) (n: nat)
    : Lemma (ensures S.length (digits t s n) <= n) (decreases n) = if n = 0 then () else digits_len t s (n - 1)
  let at (d: S.seq int) (i: int) : int = if i >= 0 && i < S.length d then S.index d i else 0
  let size (n: nat) : nat = n / 4 * 3 + (if n % 4 = 0 then 0 else n % 4 - 1)
  (* Byte k of the decoded digits d, six bits each, high bits first. *)
  let out_byte (d: S.seq int) (k: nat) : int =
    let p = k / 3 * 4 in
    if k % 3 = 0 then at d p * 4 + at d (p + 1) / 16
    else if k % 3 = 1 then at d (p + 1) % 16 * 16 + at d (p + 2) / 4
    else at d (p + 2) % 4 * 64 + at d (p + 3)
  (* The digits among the first n characters, kept closed so that a proof uses only the two lemmas below. *)
  [@@"opaque_to_smt"]
  let kept (t s: S.seq FStar.UInt8.t) (n: nat) : S.seq int = digits t s n
  let count (t s: S.seq FStar.UInt8.t) (n: nat) : nat = S.length (kept t s n)
  let start (t s: S.seq FStar.UInt8.t) : Lemma (ensures count t s 0 = 0) = reveal_opaque (`%kept) kept
  (* Plain arithmetic, apart from the sequences: n = 4q + r and k = 3a + b. *)
  let size_next (m n: nat)
    : Lemma (requires m < n)
            (ensures size (m + 1) <= size n /\ size (m + 1) = (if m % 4 = 0 then size m else size m + 1)) = ()
  let within (m k: nat) : Lemma (requires k < size m) (ensures k / 3 * 4 + k % 3 + 1 < m) = ()
  let place (m: nat) : Lemma (requires m % 4 <> 0) (ensures size m / 3 * 4 = m - m % 4 /\ size m % 3 = m % 4 - 1) = ()
  let at_snoc (d: S.seq int) (v: int) (j: int)
    : Lemma (ensures at (S.snoc d v) j == (if j = S.length d then v else at d j)) = ()
  let push (d: S.seq int) (v: int) (k: nat)
    : Lemma (requires k < size (S.length d)) (ensures out_byte (S.snoc d v) k == out_byte d k) =
    within (S.length d) k;
    let p = k / 3 * 4 in
    at_snoc d v p; at_snoc d v (p + 1); at_snoc d v (p + 2); at_snoc d v (p + 3)
  let fresh (d: S.seq int) (v: int)
    : Lemma (requires S.length d % 4 <> 0)
            (ensures (let m = S.length d in let b = out_byte (S.snoc d v) (size m) in
                      (m % 4 = 1 ==> b == at d (m - 1) * 4 + v / 16)
                      /\ (m % 4 = 2 ==> b == at d (m - 1) % 16 * 16 + v / 4)
                      /\ (m % 4 = 3 ==> b == at d (m - 1) % 4 * 64 + v))) =
    let m = S.length d in
    place m;
    at_snoc d v m; at_snoc d v (m - 1)
  (* Character i either adds nothing or adds its digit v, which completes a byte unless it is the first of four. *)
  let advance (t s: S.seq FStar.UInt8.t) (i n: nat)
    : Lemma (requires i < n)
            (ensures (let d = kept t s i in let e = kept t s (i + 1) in let m = S.length d in let v = value t s i in
                      if skipped (byte s i) then e == d
                      else S.length e = m + 1 /\ at e m == v /\ size (m + 1) <= size n
                           /\ size (m + 1) = (if m % 4 = 0 then size m else size m + 1)
                           /\ (forall (k: nat). {:pattern (out_byte e k)} k < size m ==> out_byte e k == out_byte d k)
                           /\ (m % 4 = 1 ==> out_byte e (size m) == at d (m - 1) * 4 + v / 16)
                           /\ (m % 4 = 2 ==> out_byte e (size m) == at d (m - 1) % 16 * 16 + v / 4)
                           /\ (m % 4 = 3 ==> out_byte e (size m) == at d (m - 1) % 4 * 64 + v))) =
    reveal_opaque (`%kept) kept;
    let d = digits t s i in
    let v = value t s i in
    digits_len t s i;
    if not (skipped (byte s i)) then (
      size_next (S.length d) n;
      at_snoc d v (S.length d);
      if S.length d % 4 <> 0 then fresh d v;
      FStar.Classical.forall_intro (FStar.Classical.move_requires (push d v)))
  (* The same under closed names, so that the proof of the loop uses the lemma below and not the arithmetic. *)
  [@@"opaque_to_smt"]
  let room (n: nat) : nat = size n
  [@@"opaque_to_smt"]
  let nth (d: S.seq int) (i: int) : int = at d i
  [@@"opaque_to_smt"]
  let decoded (d: S.seq int) (k: nat) : int = out_byte d k
  let begin_ (t s: S.seq FStar.UInt8.t) : Lemma (ensures S.length (kept t s 0) = 0 /\ room 0 = 0) =
    start t s; reveal_opaque (`%room) room
  let next (t s: S.seq FStar.UInt8.t) (i n: nat)
    : Lemma (requires i < n)
            (ensures (let d = kept t s i in let e = kept t s (i + 1) in let m = S.length d in let v = value t s i in
                      if skipped (byte s i) then e == d
                      else S.length e = m + 1 /\ nth e m == v /\ room (m + 1) <= room n
                           /\ room (m + 1) = (if m % 4 = 0 then room m else room m + 1)
                           /\ (forall (k: nat). {:pattern (decoded e k)} k < room m ==> decoded e k == decoded d k)
                           /\ (m % 4 = 1 ==> decoded e (room m) == nth d (m - 1) * 4 + v / 16)
                           /\ (m % 4 = 2 ==> decoded e (room m) == nth d (m - 1) % 16 * 16 + v / 4)
                           /\ (m % 4 = 3 ==> decoded e (room m) == nth d (m - 1) % 4 * 64 + v))) =
    advance t s i n;
    reveal_opaque (`%room) room;
    reveal_opaque (`%nth) nth;
    reveal_opaque (`%decoded) decoded
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_B64_SKIPPED(c) ((c) == 61 || (c) == 32 || ((c) >= 9 && (c) <= 10) || ((c) >= 12 && (c) <= 13))
#define FEMU_B64_KEPT(i) FemuB64Skip.kept (reveal val_inverse) (reveal val_s) (SizeT.v $(i))

/* The byte that digit `v` completes after the digit `last` of its group: the second, third or fourth of four. */
static inline uint8_t femu_b64_join(uint32_t place, uint32_t last, uint32_t v)
  _requires(place >= 1 && place <= 3 && last < 64 && v < 64)
  _ensures(return == (place == 1 ? last * 4 + v / 16 : place == 2 ? last % 16 * 16 + v / 4 : last % 4 * 64 + v))
{
  if (place == 1U) return (uint8_t)(last * 4U + v / 16U);
  if (place == 2U) return (uint8_t)(last % 16U * 16U + v / 4U);
  return (uint8_t)(last % 4U * 64U + v);
}

/* Take digit `v`, the one at `phase` of its group of four, after the digit `last`: all but the first complete a byte,
 * which goes to `o`. Answers where the next byte goes. */
static inline size_t femu_b64_skip_step(_array uint8_t *dst, size_t o, uint32_t phase, uint32_t last, uint32_t v)
  _requires(phase < 4 && last < 64 && v < 64 && (phase != 0 ==> o < dst._length))
  _ensures(dst._length == _old(dst._length))
  _ensures(phase == 0 ==> return == o)
  _ensures(phase != 0 ==> (return == o + 1 && o < dst._length))
  _ensures(phase == 1 ==> dst[o] == last * 4 + v / 16)
  _ensures(phase == 2 ==> dst[o] == last % 16 * 16 + v / 4)
  _ensures(phase == 3 ==> dst[o] == last % 4 * 64 + v)
  _ensures(_forall(size_t k, (k < dst._length && (k != o || phase == 0)) ==> dst[k] == _old(dst[k])))
{
  if (phase == 0U) return o;
  dst[o] = femu_b64_join(phase, last, v);
  return o + 1U;
}

/* Decode the base64 digits among the `n` characters of `s`, passing over `=` and white space wherever they are, and
 * dropping the bits that do not fill a byte. `*out` is the number of bytes written. False when any other character is
 * outside the alphabet of `inverse`. */
static inline bool femu_b64_decode_skipping(_array const uint8_t *inverse, _array const uint8_t *s, size_t n, _array uint8_t *dst,
                                            _out size_t *out)
  _requires(inverse._length == 256 && s._length == n)
  _requires((_Bool)_inline_pulse(FemuB64Skip.room (SizeT.v $(n)) <= Seq.length (reveal val_dst)))
  _ensures(dst._length == _old(dst._length))
  _ensures(return == _forall(size_t j, j < n ==> (FEMU_B64_SKIPPED(s[j]) || inverse[s[j]] < 64)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*out) = FemuB64Skip.room (Seq.length (FEMU_B64_KEPT(n)))))
  _ensures(return ==> _forall(size_t k, k < *out ==> (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuB64Skip.decoded (FEMU_B64_KEPT(n)) (SizeT.v $(k)))))
  _ensures(return ==> _forall(size_t k, (k >= *out && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t o = 0U;
  uint32_t phase = 0U;
  uint32_t last = 0U;
  size_t i = 0U;
  *out = 0U;
  _ghost_stmt(FemuB64Skip.begin_ (reveal val_inverse) (reveal val_s));
  while (i < n)
    _invariant(i <= n && s._length == n && inverse._length == 256 && dst._length == _old(dst._length) && *out == 0)
    _invariant(phase < 4 && last < 64)
    _invariant((_Bool)_inline_pulse(UInt32.v $(phase) = Seq.length (FEMU_B64_KEPT(i)) % 4))
    _invariant((_Bool)_inline_pulse(SizeT.v $(o) = FemuB64Skip.room (Seq.length (FEMU_B64_KEPT(i)))))
    _invariant(phase != 0 ==> (_Bool)_inline_pulse(UInt32.v $(last) == FemuB64Skip.nth (FEMU_B64_KEPT(i)) (Seq.length (FEMU_B64_KEPT(i)) - 1)))
    _invariant(_forall(size_t j, j < i ==> (FEMU_B64_SKIPPED(s[j]) || inverse[s[j]] < 64)))
    _invariant(_forall(size_t k, k < o ==> (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuB64Skip.decoded (FEMU_B64_KEPT(i)) (SizeT.v $(k)))))
    _invariant(_forall(size_t k, (k >= o && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    _ghost_stmt(FemuB64Skip.next (reveal val_inverse) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)));
    uint8_t c = s[i];
    bool skip = c == 61U || c == 32U || (c >= 9U && c <= 10U) || (c >= 12U && c <= 13U);
    uint32_t v = inverse[c];
    if (!skip && v >= 64U) return false;
    /* A character passed over steps like a first digit, which writes nothing. */
    o = femu_b64_skip_step(dst, o, skip ? 0U : phase, last, skip ? 0U : v);
    phase = skip ? phase : (phase + 1U) % 4U;
    last = skip ? last : v;
    i += 1U;
  }
  *out = o;
  return true;
}

#endif
