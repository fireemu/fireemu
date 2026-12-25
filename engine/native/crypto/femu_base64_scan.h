#ifndef FEMU_BASE64_SCAN_H
#define FEMU_BASE64_SCAN_H
/* The base64 scans of femu_crypto.c for text without padding inside, proved with C-with-PAL (scripts/verify-pal.sh). The caller allocates
 * the output and picks the alphabet; the kernels decide which text is accepted and state every byte they write. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuB64,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: nat) : (v: nat{v < 256}) = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  (* The digit value of character i of s by the inverse table t. *)
  let dig (t s: S.seq FStar.UInt8.t) (i: nat) : int = let c = at s i in if c >= 0 then at t c else 0
  (* How many bytes n unpadded digits hold: 3 for each 4, then 1 for 2 or 2 for 3. *)
  let size (n: nat) : nat = n / 4 * 3 + (if n % 4 = 0 then 0 else n % 4 - 1)
  (* Byte k of the decoded text: bits 8k to 8k + 7 of the digits, six bits each, high bits first. Closed, like the
     other specs marked so: a proof opens it only through the lemma of its group. *)
  [@@"opaque_to_smt"]
  let out_byte (t s: S.seq FStar.UInt8.t) (k: nat) : int =
    let p = k / 3 * 4 in
    if k % 3 = 0 then dig t s p * 4 + dig t s (p + 1) / 16
    else if k % 3 = 1 then dig t s (p + 1) % 16 * 16 + dig t s (p + 2) / 4
    else dig t s (p + 2) % 4 * 64 + dig t s (p + 3)
  module U = FStar.UInt
  module U32 = FStar.UInt32
  let or_small (a b: U32.t)
    : Lemma (ensures (U32.v (U32.logor a b) < 64 <==> (U32.v a < 64 /\ U32.v b < 64))) =
    U.logor_ge #32 (U32.v a) (U32.v b);
    if U32.v a < 64 && U32.v b < 64 then (
      U.shift_right_logor_lemma #32 (U32.v a) (U32.v b) 6;
      U.shift_right_value_lemma #32 (U32.v a) 6;
      U.shift_right_value_lemma #32 (U32.v b) 6;
      U.shift_right_value_lemma #32 (U32.v (U32.logor a b)) 6;
      assert_norm (pow2 6 = 64);
      U.logor_self #32 0)
  (* The bitwise or of four values is below 64 exactly when each of them is. *)
  let or4 (a b c d: U32.t)
    : Lemma (ensures (U32.v (U32.logor (U32.logor (U32.logor a b) c) d) < 64 <==>
                      (U32.v a < 64 /\ U32.v b < 64 /\ U32.v c < 64 /\ U32.v d < 64))) =
    or_small a b;
    or_small (U32.logor a b) c;
    or_small (U32.logor (U32.logor a b) c) d
  let out_group (t s: S.seq FStar.UInt8.t) (i o: nat)
    : Lemma (requires i % 4 = 0 /\ o * 4 = i * 3)
            (ensures out_byte t s o == dig t s i * 4 + dig t s (i + 1) / 16
                     /\ out_byte t s (o + 1) == dig t s (i + 1) % 16 * 16 + dig t s (i + 2) / 4
                     /\ out_byte t s (o + 2) == dig t s (i + 2) % 4 * 64 + dig t s (i + 3)) =
    reveal_opaque (`%out_byte) out_byte
  (* Whether the characters from a up to n are digits. *)
  [@@"opaque_to_smt"]
  let all (t s: S.seq FStar.UInt8.t) (a n: nat) : prop = forall (j: nat). a <= j /\ j < n ==> dig t s j < 64
  (* Whether the decoder takes the characters from a up to n: digits, and when strict no bit left over at the end. *)
  let taken (t s: S.seq FStar.UInt8.t) (a n: nat) (strict: int) : prop =
    all t s a n /\ (strict = 0 \/ n % 4 = 0 \/ n <= a \/ (if n > 0 then dig t s (n - 1) % (if n % 4 = 2 then 16 else 4) = 0 else (0 = 0)))
  let none (t s: S.seq FStar.UInt8.t) (a: nat) : Lemma (ensures all t s a a) = reveal_opaque (`%all) all
  let four (t s: S.seq FStar.UInt8.t) (a i n: nat)
    : Lemma (requires all t s a i /\ a <= i /\ i + 4 <= n)
            (ensures (let ok = dig t s i < 64 /\ dig t s (i + 1) < 64 /\ dig t s (i + 2) < 64 /\ dig t s (i + 3) < 64 in
                      (ok ==> all t s a (i + 4)) /\ (~ok ==> ~(all t s a n)))) =
    reveal_opaque (`%all) all
  let rest (t s: S.seq FStar.UInt8.t) (a i n: nat)
    : Lemma (requires all t s a i /\ a <= i /\ (n = i + 2 \/ n = i + 3))
            (ensures all t s a n <==> (dig t s i < 64 /\ dig t s (i + 1) < 64 /\ (n = i + 3 ==> dig t s (i + 2) < 64))) =
    reveal_opaque (`%all) all
  (* How many digits n bytes make, without padding. *)
  let digits (n: nat) : nat = n / 3 * 4 + (if n % 3 = 0 then 0 else n % 3 + 1)
  (* Digit k of the text of s: bits 6k to 6k + 5 of its bytes, as if zero bytes followed. *)
  let sextet (s: S.seq FStar.UInt8.t) (k: nat) : int =
    let p = k / 4 * 3 in
    if k % 4 = 0 then at s p / 4
    else if k % 4 = 1 then at s p % 4 * 16 + at s (p + 1) / 16
    else if k % 4 = 2 then at s (p + 1) % 16 * 4 + at s (p + 2) / 64
    else at s (p + 2) % 64
  [@@"opaque_to_smt"]
  let digit_of (t s: S.seq FStar.UInt8.t) (k: nat) : int = let v = sextet s k in if v >= 0 then at t v else 0
  let in_group (t s: S.seq FStar.UInt8.t) (i o: nat)
    : Lemma (requires i % 3 = 0 /\ o * 3 = i * 4 /\ S.length t >= 64)
            (ensures digit_of t s o == at t (at s i / 4)
                     /\ digit_of t s (o + 1) == at t (at s i % 4 * 16 + at s (i + 1) / 16)
                     /\ digit_of t s (o + 2) == at t (at s (i + 1) % 16 * 4 + at s (i + 2) / 64)
                     /\ digit_of t s (o + 3) == at t (at s (i + 2) % 64)) =
    reveal_opaque (`%digit_of) digit_of
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_B64_OUT(k) (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuB64.out_byte (reveal val_inverse) (reveal val_s) (SizeT.v $(k)))
#define FEMU_B64_DIGIT(k) (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuB64.digit_of (reveal val_alphabet) (reveal val_s) (SizeT.v $(k)))
#define FEMU_B64_BEFORE(k, size) (_Bool)_inline_pulse(SizeT.v $(k) < size)

#define FEMU_B64_ALIGNED_DECODE (_Bool)_inline_pulse(SizeT.v $(i) % 4 = 0 && SizeT.v $(o) * 4 = SizeT.v $(i) * 3)
#define FEMU_B64_ALIGNED_ENCODE (_Bool)_inline_pulse(SizeT.v $(i) % 3 = 0 && SizeT.v $(o) * 3 = SizeT.v $(i) * 4)

/* Decode the four digits at `i`, a multiple of four, into the three bytes at `o`. False when one is no digit. */
static inline bool femu_b64_decode_group(_array const uint8_t *inverse, _array const uint8_t *s, size_t i, _array uint8_t *dst, size_t o)
  _requires(inverse._length == 256 && s._length >= 4 && i <= s._length - 4 && dst._length >= 3 && o <= dst._length - 3)
  _requires(FEMU_B64_ALIGNED_DECODE)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (inverse[s[i]] < 64 && inverse[s[i + 1]] < 64 && inverse[s[i + 2]] < 64 && inverse[s[i + 3]] < 64))
  _ensures(return ==> _forall(size_t k, (k >= o && k < o + 3) ==> FEMU_B64_OUT(k)))
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + 3)) ==> dst[k] == _old(dst[k])))
{
  uint32_t s0 = inverse[s[i]];
  uint32_t s1 = inverse[s[i + 1U]];
  uint32_t s2 = inverse[s[i + 2U]];
  uint32_t s3 = inverse[s[i + 3U]];
  _ghost_stmt(FemuB64.or4 $(s0) $(s1) $(s2) $(s3));
  if ((s0 | s1 | s2 | s3) >= 64U) return false;
  _ghost_stmt(FemuB64.out_group (reveal val_inverse) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(o)));
  dst[o] = (uint8_t)(s0 * 4U + s1 / 16U);
  dst[o + 1U] = (uint8_t)(s1 % 16U * 16U + s2 / 4U);
  dst[o + 2U] = (uint8_t)(s2 % 4U * 64U + s3);
  _assert(FEMU_B64_OUT(o));
  _assert(FEMU_B64_OUT(o + 1U));
  _assert(FEMU_B64_OUT(o + 2U));
  return true;
}

/* Decode the last `left` digits at `i`, two or three, into one byte less at `o`. False when one is no digit or, with
 * `strict`, when the bits after the last byte are not zero. */
static inline bool femu_b64_decode_tail(_array const uint8_t *inverse, _array const uint8_t *s, size_t i, size_t left, _array uint8_t *dst,
                                        size_t o, bool strict)
  _requires(inverse._length == 256 && (left == 2 || left == 3) && left <= s._length && i <= s._length - left)
  _requires(dst._length >= left - 1 && o <= dst._length - (left - 1))
  _requires(FEMU_B64_ALIGNED_DECODE)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (inverse[s[i]] < 64 && inverse[s[i + 1]] < 64 &&
                      (left == 2 ? (!strict || inverse[s[i + 1]] % 16 == 0)
                                 : (inverse[s[i + 2]] < 64 && (!strict || inverse[s[i + 2]] % 4 == 0)))))
  _ensures(return ==> _forall(size_t k, (k >= o && k < o + (left - 1)) ==> FEMU_B64_OUT(k)))
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + (left - 1))) ==> dst[k] == _old(dst[k])))
{
  uint32_t s0 = inverse[s[i]];
  uint32_t s1 = inverse[s[i + 1U]];
  if (s0 >= 64U || s1 >= 64U) return false;
  _ghost_stmt(FemuB64.out_group (reveal val_inverse) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(o)));
  if (left == 2U) {
    if (strict && s1 % 16U != 0U) return false;
    dst[o] = (uint8_t)(s0 * 4U + s1 / 16U);
    return true;
  }
  uint32_t s2 = inverse[s[i + 2U]];
  if (s2 >= 64U || (strict && s2 % 4U != 0U)) return false;
  dst[o] = (uint8_t)(s0 * 4U + s1 / 16U);
  dst[o + 1U] = (uint8_t)(s1 % 16U * 16U + s2 / 4U);
  return true;
}

/* Decode the `n` unpadded base64 digits of `s` from digit `at`, a multiple of four, into `dst` from byte `out`, three
 * quarters of `at`. `inverse` gives each character its value, 64 or more for one outside the alphabet. False when a
 * character is outside it or, with `strict`, when the bits after the last byte are not zero. Bytes of `dst` before
 * `out` and past the decoded size stay as they were. */
static inline bool femu_b64_decode(_array const uint8_t *inverse, _array const uint8_t *s, size_t n, size_t at, _array uint8_t *dst,
                                   size_t out, bool strict)
  _requires(inverse._length == 256 && s._length >= n && at <= n && n % 4 != 1)
  _requires((_Bool)_inline_pulse(SizeT.v $(at) % 4 = 0 && SizeT.v $(out) * 4 = SizeT.v $(at) * 3))
  _requires((_Bool)_inline_pulse(FemuB64.size (SizeT.v $(n)) <= Seq.length (reveal val_dst)))
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (_Bool)_inline_pulse(FemuB64.taken (reveal val_inverse) (reveal val_s) (SizeT.v $(at)) (SizeT.v $(n)) (if $(strict) then 1 else 0)))
  _ensures(return ==> _forall(size_t k, (k >= out && FEMU_B64_BEFORE(k, FemuB64.size (SizeT.v $(n)))) ==> FEMU_B64_OUT(k)))
  _ensures(_forall(size_t k, (k < dst._length && (k < out || !FEMU_B64_BEFORE(k, FemuB64.size (SizeT.v $(n))))) ==> dst[k] == _old(dst[k])))
{
  size_t i = at;
  size_t o = out;
  _ghost_stmt(FemuB64.none (reveal val_inverse) (reveal val_s) (SizeT.v $(at)));
  while (n - i >= 4U)
    _invariant(i <= n && i >= at && o >= out && dst._length == _old(dst._length))
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) % 4 = 0 && SizeT.v $(o) * 4 = SizeT.v $(i) * 3))
    _invariant((_Bool)_inline_pulse(FemuB64.all (reveal val_inverse) (reveal val_s) (SizeT.v $(at)) (SizeT.v $(i))))
    _invariant(_forall(size_t k, (k >= out && k < o) ==> FEMU_B64_OUT(k)))
    _invariant(_forall(size_t k, (k < dst._length && (k < out || k >= o)) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    _ghost_stmt(FemuB64.four (reveal val_inverse) (reveal val_s) (SizeT.v $(at)) (SizeT.v $(i)) (SizeT.v $(n)));
    if (!femu_b64_decode_group(inverse, s, i, dst, o)) return false;
    i += 4U;
    o += 3U;
  }
  if (i == n) return true;
  _ghost_stmt(FemuB64.rest (reveal val_inverse) (reveal val_s) (SizeT.v $(at)) (SizeT.v $(i)) (SizeT.v $(n)));
  return femu_b64_decode_tail(inverse, s, i, n - i, dst, o, strict);
}

/* Write the four digits of the three bytes at `i`, a multiple of three, to `o`. */
static inline void femu_b64_encode_group(_array const uint8_t *alphabet, _array const uint8_t *s, size_t i, _array uint8_t *dst, size_t o)
  _requires(alphabet._length >= 64 && s._length >= 3 && i <= s._length - 3 && dst._length >= 4 && o <= dst._length - 4)
  _requires(FEMU_B64_ALIGNED_ENCODE)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, (k >= o && k < o + 4) ==> FEMU_B64_DIGIT(k)))
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + 4)) ==> dst[k] == _old(dst[k])))
{
  _ghost_stmt(FemuB64.in_group (reveal val_alphabet) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(o)));
  uint32_t a = s[i];
  uint32_t b = s[i + 1U];
  uint32_t c = s[i + 2U];
  dst[o] = alphabet[a / 4U];
  dst[o + 1U] = alphabet[a % 4U * 16U + b / 16U];
  dst[o + 2U] = alphabet[b % 16U * 4U + c / 64U];
  dst[o + 3U] = alphabet[c % 64U];
  _assert(FEMU_B64_DIGIT(o));
  _assert(FEMU_B64_DIGIT(o + 1U));
  _assert(FEMU_B64_DIGIT(o + 2U));
  _assert(FEMU_B64_DIGIT(o + 3U));
}

/* Write the digits of the last byte or two of `s`, from `i`: one digit more than bytes, then `=` up to four digits
 * when `pad`. */
static inline void femu_b64_encode_tail(_array const uint8_t *alphabet, _array const uint8_t *s, size_t n, size_t i, _array uint8_t *dst,
                                        size_t o, bool pad)
  _requires(alphabet._length >= 64 && s._length == n && i < n && n - i <= 2)
  _requires(dst._length >= (pad ? 4 : n - i + 1) && o <= dst._length - (pad ? 4 : n - i + 1))
  _requires(FEMU_B64_ALIGNED_ENCODE)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, (k >= o && k < o + (n - i + 1)) ==> FEMU_B64_DIGIT(k)))
  _ensures(pad ==> _forall(size_t k, (k >= o + (n - i + 1) && k < o + 4) ==> dst[k] == 61))
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + (pad ? 4 : n - i + 1))) ==> dst[k] == _old(dst[k])))
{
  _ghost_stmt(FemuB64.in_group (reveal val_alphabet) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(o)));
  uint32_t a = s[i];
  dst[o] = alphabet[a / 4U];
  if (n - i == 1U) {
    dst[o + 1U] = alphabet[a % 4U * 16U];
    if (pad) {
      dst[o + 2U] = 61U;
      dst[o + 3U] = 61U;
    }
    return;
  }
  uint32_t b = s[i + 1U];
  dst[o + 1U] = alphabet[a % 4U * 16U + b / 16U];
  dst[o + 2U] = alphabet[b % 16U * 4U];
  if (pad) dst[o + 3U] = 61U;
}

/* Write the base64 digits of the `n` bytes of `s` from byte `at`, a multiple of three, into `dst` from digit `out`,
 * four thirds of `at`, then `=` up to a multiple of four when `pad`. Other bytes of `dst` stay as they were. */
static inline void femu_b64_encode(_array const uint8_t *alphabet, _array const uint8_t *s, size_t n, size_t at, _array uint8_t *dst,
                                   size_t out, bool pad)
  _requires(alphabet._length >= 64 && s._length == n && at <= n)
  _requires((_Bool)_inline_pulse(SizeT.v $(at) % 3 = 0 && SizeT.v $(out) * 3 = SizeT.v $(at) * 4))
  _requires((_Bool)_inline_pulse(FemuB64.digits (SizeT.v $(n)) <= Seq.length (reveal val_dst)))
  _requires(pad ==> (_Bool)_inline_pulse((SizeT.v $(n) + 2) / 3 * 4 <= Seq.length (reveal val_dst)))
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, (k >= out && FEMU_B64_BEFORE(k, FemuB64.digits (SizeT.v $(n)))) ==> FEMU_B64_DIGIT(k)))
  _ensures(pad ==> _forall(size_t k, (!FEMU_B64_BEFORE(k, FemuB64.digits (SizeT.v $(n))) && FEMU_B64_BEFORE(k, (SizeT.v $(n) + 2) / 3 * 4)) ==> dst[k] == 61))
  _ensures(_forall(size_t k, (k < dst._length && (k < out || !FEMU_B64_BEFORE(k, (SizeT.v $(n) + 2) / 3 * 4))) ==> dst[k] == _old(dst[k])))
  _ensures(!pad ==> _forall(size_t k, (k < dst._length && !FEMU_B64_BEFORE(k, FemuB64.digits (SizeT.v $(n)))) ==> dst[k] == _old(dst[k])))
{
  size_t i = at;
  size_t o = out;
  while (n - i >= 3U)
    _invariant(i <= n && i >= at && o >= out && dst._length == _old(dst._length))
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) % 3 = 0 && SizeT.v $(o) * 3 = SizeT.v $(i) * 4))
    _invariant(_forall(size_t k, (k >= out && k < o) ==> FEMU_B64_DIGIT(k)))
    _invariant(_forall(size_t k, (k < dst._length && (k < out || k >= o)) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    femu_b64_encode_group(alphabet, s, i, dst, o);
    i += 3U;
    o += 4U;
  }
  if (i >= n) return;
  femu_b64_encode_tail(alphabet, s, n, i, dst, o, pad);
}

#endif
