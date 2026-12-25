#ifndef FEMU_BASE32_SCAN_H
#define FEMU_BASE32_SCAN_H
/* The base32 encoder of femu_crypto.c, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuB32,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: nat) : (v: nat{v < 256}) = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  (* How many symbols n bytes make, without padding: their bits in fives, rounded up. *)
  let symbols (n: nat) : nat = (n * 8 + 4) / 5
  (* Symbol k of the text of s: bits 5k to 5k + 4 of its bytes, as if zero bytes followed. *)
  let five (s: S.seq FStar.UInt8.t) (k: nat) : (v: nat{v < 32}) =
    let p = k / 8 * 5 in
    let r = k % 8 in
    if r = 0 then at s p / 8
    else if r = 1 then at s p % 8 * 4 + at s (p + 1) / 64
    else if r = 2 then at s (p + 1) / 2 % 32
    else if r = 3 then at s (p + 1) % 2 * 16 + at s (p + 2) / 16
    else if r = 4 then at s (p + 2) % 16 * 2 + at s (p + 3) / 128
    else if r = 5 then at s (p + 3) / 4 % 32
    else if r = 6 then at s (p + 3) % 4 * 8 + at s (p + 4) / 32
    else at s (p + 4) % 32
  [@@"opaque_to_smt"]
  let symbol (t s: S.seq FStar.UInt8.t) (k: nat) : nat = at t (five s k)
  let group (t s: S.seq FStar.UInt8.t) (i o: nat)
    : Lemma (requires i % 5 = 0 /\ o * 5 = i * 8)
            (ensures symbol t s o == at t (at s i / 8)
                     /\ symbol t s (o + 1) == at t (at s i % 8 * 4 + at s (i + 1) / 64)
                     /\ symbol t s (o + 2) == at t (at s (i + 1) / 2 % 32)
                     /\ symbol t s (o + 3) == at t (at s (i + 1) % 2 * 16 + at s (i + 2) / 16)
                     /\ symbol t s (o + 4) == at t (at s (i + 2) % 16 * 2 + at s (i + 3) / 128)
                     /\ symbol t s (o + 5) == at t (at s (i + 3) / 4 % 32)
                     /\ symbol t s (o + 6) == at t (at s (i + 3) % 4 * 8 + at s (i + 4) / 32)
                     /\ symbol t s (o + 7) == at t (at s (i + 4) % 32)) =
    reveal_opaque (`%symbol) symbol
  (* From one group to the next, and the length of the whole text. *)
  let step (n i o size: nat)
    : Lemma (requires size = (n + 4) / 5 * 8 /\ i % 5 = 0 /\ o * 5 = i * 8 /\ o < size)
            (ensures i < n /\ o + 8 <= size /\ i + 5 <= size /\ (i + 5) % 5 = 0) = ()
  let whole (n size: nat)
    : Lemma (requires size = (n + 4) / 5 * 8)
            (ensures symbols n <= size /\ symbols n = n / 5 * 8 + (n % 5 * 8 + 4) / 5) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_B32_BEFORE(k, size) (_Bool)_inline_pulse(SizeT.v $(k) < size)
#define FEMU_B32_SYMBOL(k) (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuB32.symbol (reveal val_alphabet) (reveal val_s) (SizeT.v $(k)))

/* Byte `k` of `s`, or zero past its end. */
static inline uint32_t femu_byte_or_zero(_array const uint8_t *s, size_t n, size_t k)
  _requires(s._length == n)
  _ensures(return == (k < n ? s[k] : 0))
{
  if (k < n) return s[k];
  return 0U;
}

/* Four bytes at `o`. */
static inline void femu_put4(_array uint8_t *dst, size_t o, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3)
  _requires(dst._length >= 4 && o <= dst._length - 4)
  _ensures(dst._length == _old(dst._length))
  _ensures(dst[o] == b0 && dst[o + 1] == b1 && dst[o + 2] == b2 && dst[o + 3] == b3)
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + 4)) ==> dst[k] == _old(dst[k])))
{
  dst[o] = b0;
  dst[o + 1U] = b1;
  dst[o + 2U] = b2;
  dst[o + 3U] = b3;
}

/* Write the eight symbols of the group of five bytes at `i`, as if zero bytes followed `s`. */
static inline void femu_b32_group(_array const uint8_t *alphabet, _array const uint8_t *s, size_t n, size_t i, _array uint8_t *dst, size_t o)
  _requires(alphabet._length >= 32 && s._length == n && i < n && dst._length >= 8 && o <= dst._length - 8)
  _requires((_Bool)_inline_pulse(SizeT.v $(i) % 5 = 0 && SizeT.v $(o) * 5 = SizeT.v $(i) * 8 && SizeT.v $(i) + 5 <= Seq.length (reveal val_dst)))
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, (k >= o && k < o + 8) ==> FEMU_B32_SYMBOL(k)))
  _ensures(_forall(size_t k, (k < dst._length && (k < o || k >= o + 8)) ==> dst[k] == _old(dst[k])))
{
  _ghost_stmt(FemuB32.group (reveal val_alphabet) (reveal val_s) (SizeT.v $(i)) (SizeT.v $(o)));
  uint32_t a = s[i];
  uint32_t b = femu_byte_or_zero(s, n, i + 1U);
  uint32_t c = femu_byte_or_zero(s, n, i + 2U);
  uint32_t d = femu_byte_or_zero(s, n, i + 3U);
  uint32_t e = femu_byte_or_zero(s, n, i + 4U);
  femu_put4(dst, o, alphabet[a / 8U], alphabet[a % 8U * 4U + b / 64U], alphabet[b / 2U % 32U], alphabet[b % 2U * 16U + c / 16U]);
  femu_put4(dst, o + 4U, alphabet[c % 16U * 2U + d / 128U], alphabet[d / 4U % 32U], alphabet[d % 4U * 8U + e / 32U], alphabet[e % 32U]);
  _assert(FEMU_B32_SYMBOL(o));
  _assert(FEMU_B32_SYMBOL(o + 1U));
  _assert(FEMU_B32_SYMBOL(o + 2U));
  _assert(FEMU_B32_SYMBOL(o + 3U));
  _assert(FEMU_B32_SYMBOL(o + 4U));
  _assert(FEMU_B32_SYMBOL(o + 5U));
  _assert(FEMU_B32_SYMBOL(o + 6U));
  _assert(FEMU_B32_SYMBOL(o + 7U));
}

/* Write the base32 symbols of the `n` bytes of `s` to `dst`, then `=` up to `total`, a multiple of eight. */
static inline void femu_b32_encode(_array const uint8_t *alphabet, _array const uint8_t *s, size_t n, _array uint8_t *dst, size_t total)
  _requires(alphabet._length >= 32 && s._length == n && dst._length == total)
  _requires((_Bool)_inline_pulse(SizeT.v $(total) = (SizeT.v $(n) + 4) / 5 * 8))
  _ensures(dst._length == total)
  _ensures(_forall(size_t k, FEMU_B32_BEFORE(k, FemuB32.symbols (SizeT.v $(n))) ==> FEMU_B32_SYMBOL(k)))
  _ensures(_forall(size_t k, (k < total && !FEMU_B32_BEFORE(k, FemuB32.symbols (SizeT.v $(n)))) ==> dst[k] == 61))
{
  size_t i = 0U;
  size_t o = 0U;
  while (o < total)
    _invariant(s._length == n && dst._length == total && alphabet._length >= 32 && o <= total)
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) % 5 = 0 && SizeT.v $(o) * 5 = SizeT.v $(i) * 8))
    _invariant(_forall(size_t k, k < o ==> FEMU_B32_SYMBOL(k)))
    _decreases(total - o)
  {
    _ghost_stmt(FemuB32.step (SizeT.v $(n)) (SizeT.v $(i)) (SizeT.v $(o)) (SizeT.v $(total)));
    femu_b32_group(alphabet, s, n, i, dst, o);
    i += 5U;
    o += 8U;
  }
  _ghost_stmt(FemuB32.whole (SizeT.v $(n)) (SizeT.v $(total)));
  size_t used = n / 5U * 8U + (n % 5U * 8U + 4U) / 5U;
  while (used < total)
    _invariant(dst._length == total && used <= total)
    _invariant((_Bool)_inline_pulse(FemuB32.symbols (SizeT.v $(n)) <= SizeT.v $(used)))
    _invariant(_forall(size_t k, FEMU_B32_BEFORE(k, FemuB32.symbols (SizeT.v $(n))) ==> FEMU_B32_SYMBOL(k)))
    _invariant(_forall(size_t k, (k < used && !FEMU_B32_BEFORE(k, FemuB32.symbols (SizeT.v $(n)))) ==> dst[k] == 61))
    _decreases(total - used)
  {
    dst[used] = 61U;
    used += 1U;
  }
}

#endif
