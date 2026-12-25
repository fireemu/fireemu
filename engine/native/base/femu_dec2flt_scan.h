#ifndef FEMU_DEC2FLT_SCAN_H
#define FEMU_DEC2FLT_SCAN_H
/* Decimal text to binary64 or binary32, correctly rounded (round half to even), the same as Rust's
 * `str::parse::<f64>` and `str::parse::<f32>`. Integer kernels only: the result is the float's bit pattern.
 *
 * The algorithm follows Rust core's `num/dec2flt` (MIT OR Apache-2.0): the Eisel-Lemire algorithm with the 128-bit
 * powers of five (`lemire.rs`), and for the inputs it cannot decide, the decimal shifting of Nigel Tao's "simple
 * decimal conversion" (`decimal_seq.rs`, `slow.rs`). It differs in form, not in result:
 * - no floating-point fast path (Clinger): Eisel-Lemire decides those inputs as well;
 * - shifts by a variable amount are divisions and products by a power of two, and masks are remainders;
 * - the number of digits that a left shift adds is counted by a first pass instead of Rust's table;
 * - the digits are read in one pass for the first 19 significant digits, and in a second pass, only when
 *   Eisel-Lemire cannot decide, into at most 768 digits plus a flag for the nonzero digits past them.
 * Both passes are linear in the text, and the decimal shifting works on at most 768 digits, so the whole is linear.
 * Positions past 2^21 digits and exponents past Rust's saturation (65535 * 10 + 9) cannot change the result, so the
 * counts saturate. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_decimal_scan.h"

/* The digits kept for the slow path. 768 decide the rounding of any binary64 (Rust's `DecimalSeq::MAX_DIGITS`). */
#define FEMU_DEC2FLT_DIGITS 768U
/* Counts of digits past this cannot change the result: with a saturated exponent below 655360, 2^21 extra integer
 * digits give infinity and 2^21 leading or kept fraction digits give zero. */
#define FEMU_DEC2FLT_COUNT_LIMIT 2097152U

_include_pulse(FemuDec2flt,
  let rec pow10 (k: nat) : Tot pos = if k = 0 then 1 else 10 * pow10 (k - 1)

  let pow2_step (i: nat) : Lemma (pow2 (i + 1) == 2 * pow2 i) = ()

  let pow2_below (i: nat) (k: nat) : Lemma (requires i < k /\ k <= 63) (ensures pow2 i <= pow2 62) =
    FStar.Math.Lemmas.pow2_le_compat 62 i

  let pow2_small (u: unit) : Lemma (pow2 0 == 1 /\ pow2 1 == 2 /\ pow2 2 == 4 /\ pow2 4 == 16 /\ pow2 8 == 256
                                    /\ pow2 16 == 65536 /\ pow2 32 == 4294967296) =
    assert_norm (pow2 0 == 1 /\ pow2 1 == 2 /\ pow2 2 == 4 /\ pow2 4 == 16 /\ pow2 8 == 256);
    assert_norm (pow2 16 == 65536);
    assert_norm (pow2 32 == 4294967296)

  let scaled_step (w x: int) (lz k: nat)
    : Lemma (requires x == w * pow2 lz) (ensures x * pow2 k == w * pow2 (lz + k)) =
    FStar.Math.Lemmas.pow2_plus lz k;
    FStar.Math.Lemmas.paren_mul_right w (pow2 lz) (pow2 k)

  let part_bound (x y: nat) : Lemma (requires x < 4294967296 /\ y < 4294967296)
                                    (ensures x * y <= 18446744065119617025) =
    FStar.Math.Lemmas.lemma_mult_le_left x y 4294967295;
    FStar.Math.Lemmas.lemma_mult_le_right 4294967295 x 4294967295

  (* A 64-bit product from the 32-bit halves of its factors. *)
  let mul_parts (a0 a1 b0 b1: nat)
    : Lemma (requires a0 < 4294967296 /\ a1 < 4294967296 /\ b0 < 4294967296 /\ b1 < 4294967296)
            (ensures a0 * b0 <= 18446744065119617025 /\ a0 * b1 <= 18446744065119617025
                     /\ a1 * b0 <= 18446744065119617025 /\ a1 * b1 <= 18446744065119617025
                     /\ (a1 * 4294967296 + a0) * (b1 * 4294967296 + b0) ==
                         a1 * b1 * 18446744073709551616 + (a0 * b1 + a1 * b0) * 4294967296 + a0 * b0) =
    part_bound a0 b0;
    part_bound a0 b1;
    part_bound a1 b0;
    part_bound a1 b1;
    FStar.Math.Lemmas.distributivity_add_left (a1 * 4294967296) a0 (b1 * 4294967296 + b0);
    FStar.Math.Lemmas.distributivity_add_right (a1 * 4294967296) (b1 * 4294967296) b0;
    FStar.Math.Lemmas.distributivity_add_right a0 (b1 * 4294967296) b0;
    FStar.Math.Lemmas.swap_mul a0 (b1 * 4294967296);
    FStar.Math.Lemmas.paren_mul_right b1 4294967296 a0;
    FStar.Math.Lemmas.swap_mul 4294967296 a0;
    FStar.Math.Lemmas.paren_mul_right a1 4294967296 b0;
    FStar.Math.Lemmas.swap_mul 4294967296 b0;
    FStar.Math.Lemmas.paren_mul_right a1 4294967296 (b1 * 4294967296);
    FStar.Math.Lemmas.paren_mul_right 4294967296 b1 4294967296;
    FStar.Math.Lemmas.swap_mul 4294967296 b1

  (* The limit of the explicit significand bits, and the exponent of infinity, of binary32 (single) and binary64. *)
  unfold let sig_limit (single: nat) : nat = if single = 0 then 4503599627370496 else 8388608
  unfold let infinite (single: nat) : nat = if single = 0 then 2047 else 255

  unfold let two (k: nat) : nat = pow2 k

  let pow10_step (k: nat) : Lemma (pow10 (k + 1) == 10 * pow10 k) = ()

  let pow10_zero (u: unit) : Lemma (pow10 0 == 1) = ()

  let rec pow10_mono (j k: nat) : Lemma (requires j <= k) (ensures pow10 j <= pow10 k) (decreases k) =
    if j = k then () else pow10_mono j (k - 1)

  let pow10_18 (u: unit) : Lemma (pow10 18 == 1000000000000000000 /\ pow10 19 == 10000000000000000000) =
    assert_norm (pow10 18 == 1000000000000000000);
    assert_norm (pow10 19 == 10000000000000000000)

  (* A power of ten below 2^62 has an exponent below 19. *)
  let pow10_small (k: nat) : Lemma (requires pow10 k <= 4611686018427387904) (ensures k < 19) =
    pow10_18 ();
    if k >= 19 then pow10_mono 19 k else ()

  (* The byte at i, or -1 past the end. *)
  let at (s: Seq.seq FStar.UInt8.t) (i: nat) : int =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else (-1)

  let low (c: int) : int = if c >= 65 && c <= 90 then c + 32 else c

  (* Where the run of decimal digits from i ends, within n. *)
  let rec dend (s: Seq.seq FStar.UInt8.t) (n i: nat)
    : Tot (r: nat{r >= i /\ (i <= n ==> r <= n)}) (decreases (if i < n then n - i else 0)) =
    if i < n && at s i >= 48 && at s i <= 57 then dend s n (i + 1) else i

  (* 1 for "inf" and "infinity", 2 for "nan", in any case, filling a to n; else 0. *)
  let special (s: Seq.seq FStar.UInt8.t) (a n: nat) : int =
    if n - a = 3 && low (at s a) = 105 && low (at s (a + 1)) = 110 && low (at s (a + 2)) = 102 then 1
    else if n - a = 3 && low (at s a) = 110 && low (at s (a + 1)) = 97 && low (at s (a + 2)) = 110 then 2
    else if n - a = 8 && low (at s a) = 105 && low (at s (a + 1)) = 110 && low (at s (a + 2)) = 102
            && low (at s (a + 3)) = 105 && low (at s (a + 4)) = 110 && low (at s (a + 5)) = 105
            && low (at s (a + 6)) = 116 && low (at s (a + 7)) = 121 then 1
    else 0

  (* Where the fraction of a decimal ends when its integer digits end at ie: at ie itself without a point. *)
  let frac_end (s: Seq.seq FStar.UInt8.t) (n ie: nat) : nat =
    if ie < n && at s ie = 46 then dend s n (ie + 1) else ie

  (* Where the digits of an exponent whose letter is at fe start. *)
  let exp_start (s: Seq.seq FStar.UInt8.t) (n fe: nat) : nat =
    if fe + 1 < n && (at s (fe + 1) = 43 || at s (fe + 1) = 45) then fe + 2 else fe + 1

  (* Whether nothing or a whole exponent is left at fe. *)
  let tail (s: Seq.seq FStar.UInt8.t) (n fe: nat) : int =
    if fe >= n then 1
    else if at s fe = 101 || at s fe = 69 then
      let ea = exp_start s n fe in
      if dend s n ea > ea && dend s n ea >= n then 1 else 0
    else 0

  (* Where the digits start after a sign. *)
  let unsigned_at (s: Seq.seq FStar.UInt8.t) : nat = if at s 0 = 43 || at s 0 = 45 then 1 else 0

  (* The float grammar of Rust on the first n bytes: 0 not a float, 1 a decimal, 2 an infinity, 3 nan. *)
  let shape (s: Seq.seq FStar.UInt8.t) (n: nat) : int =
    let a = unsigned_at s in
    if a >= n then 0
    else
      let ie = dend s n a in
      let fe = frac_end s n ie in
      if ie = a && fe <= ie + 1 then (let k = special s a n in if k = 0 then 0 else k + 1)
      else tail s n fe

  (* The exponent as Rust reads it: each digit is taken while the value is below 0x10000. *)
  let rec esat (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot int (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else
      let e = esat s lo (hi - 1) in
      if e < 65536 then e * 10 + (FStar.UInt8.v (Seq.index s (hi - 1)) - 48) else e

  (* A product of two 64-bit numbers leaves room for one carry above its upper half. *)
  let high_bound (a b hi lo: nat)
    : Lemma (requires a < 18446744073709551616 /\ b < 18446744073709551616 /\ hi * 18446744073709551616 + lo == a * b)
            (ensures hi <= 18446744073709551614) =
    FStar.Math.Lemmas.lemma_mult_le_left a b 18446744073709551615;
    FStar.Math.Lemmas.lemma_mult_le_right 18446744073709551615 a 18446744073709551615

  (* c without its last k decimal digits. *)
  let shifted_down (c k: nat) : nat = c / pow10 k

  let shifted_down_step (c k: nat)
    : Lemma (requires c < 10000000000000000000 /\ shifted_down c k > 0)
            (ensures k < 19 /\ shifted_down c (k + 1) == shifted_down c k / 10 /\ c * 10 >= pow10 (k + 1)) =
    FStar.Math.Lemmas.lemma_div_mod c (pow10 k);
    pow10_18 ();
    (if k >= 19 then pow10_mono 19 k else ());
    pow10_step k;
    FStar.Math.Lemmas.swap_mul 10 (pow10 k);
    FStar.Math.Lemmas.division_multiplication_lemma c (pow10 k) 10

  let shifted_down_zero (c k: nat) : Lemma (requires shifted_down c k == 0) (ensures c < pow10 k) =
    FStar.Math.Lemmas.lemma_div_mod c (pow10 k)

  let digit_at (s: Seq.seq FStar.UInt8.t) (i: nat) : int = at s i - 48

  (* The digits of s from lo to hi taken into the first 19 significant digits after k0 of them: how many are then held, their
     value, the digits that move the decimal exponent (in a fraction the ones held and the zeros before them, in an
     integer part the ones not held; saturated), and whether a nonzero digit was not held. *)
  let rec kept (s: Seq.seq FStar.UInt8.t) (lo hi: nat) (k0: int) : Tot int (decreases hi) =
    if hi <= lo then k0
    else
      let k = kept s lo (hi - 1) k0 in
      if k = 0 && digit_at s (hi - 1) = 0 then 0 else if k < 19 then k + 1 else k

  let rec held (s: Seq.seq FStar.UInt8.t) (lo hi: nat) (k0 w0: int) : Tot int (decreases hi) =
    if hi <= lo then w0
    else if kept s lo (hi - 1) k0 < 19 then held s lo (hi - 1) k0 w0 * 10 + digit_at s (hi - 1)
    else held s lo (hi - 1) k0 w0

  let rec moved (s: Seq.seq FStar.UInt8.t) (lo hi: nat) (frac: nat) (k0 m0: int) : Tot int (decreases hi) =
    if hi <= lo then m0
    else
      let m = moved s lo (hi - 1) frac k0 m0 in
      if m < 2097152 && (kept s lo (hi - 1) k0 < 19) = (frac <> 0) then m + 1 else m

  let rec dropped (s: Seq.seq FStar.UInt8.t) (lo hi: nat) (k0 d0: int) : Tot int (decreases hi) =
    if hi <= lo then d0
    else if kept s lo (hi - 1) k0 >= 19 && digit_at s (hi - 1) <> 0 then 1
    else dropped s lo (hi - 1) k0 d0

  let fold_step (s: Seq.seq FStar.UInt8.t) (lo i frac: nat) (k0 w0 m0 d0: int)
    : Lemma (requires lo <= i)
            (ensures (let k = kept s lo i k0 in let m = moved s lo i frac k0 m0 in let c = digit_at s i in
                      kept s lo (i + 1) k0 == (if k = 0 && c = 0 then 0 else if k < 19 then k + 1 else k)
                      /\ held s lo (i + 1) k0 w0 == (if k < 19 then held s lo i k0 w0 * 10 + c else held s lo i k0 w0)
                      /\ moved s lo (i + 1) frac k0 m0 == (if m < 2097152 && (k < 19) = (frac <> 0) then m + 1 else m)
                      /\ dropped s lo (i + 1) k0 d0 == (if k >= 19 && c <> 0 then 1 else dropped s lo i k0 d0))) = ()

  (* A digit comes out of a division of n < 10 p by p. *)
  let quotient_digit (n p: nat) : Lemma (requires p > 0 /\ n < p * 10) (ensures n / p <= 9 /\ n % p < p) =
    FStar.Math.Lemmas.lemma_div_mod n p;
    (if n / p >= 10 then FStar.Math.Lemmas.lemma_mult_le_left p 10 (n / p) else ());
    FStar.Math.Lemmas.swap_mul p (n / p)

  let digit_times (d p: nat) : Lemma (requires d <= 9) (ensures d * p <= 9 * p) =
    FStar.Math.Lemmas.lemma_mult_le_right p d 9

  let shift_bound (k: nat) : Lemma (requires k >= 1 /\ k <= 60) (ensures pow2 k >= 2 /\ pow2 k <= 1152921504606846976) =
    FStar.Math.Lemmas.pow2_le_compat k 1;
    FStar.Math.Lemmas.pow2_le_compat 60 k;
    assert_norm (pow2 60 == 1152921504606846976);
    assert_norm (pow2 1 == 2)

  let esat_step (s: Seq.seq FStar.UInt8.t) (lo k: nat)
    : Lemma (requires lo <= k /\ k < Seq.length s)
            (ensures esat s lo (k + 1) ==
                     (let e = esat s lo k in
                      if e < 65536 then e * 10 + (FStar.UInt8.v (Seq.index s k) - 48) else e)) = ()
)

/* 2^k for k < 64 as a specification integer. */
/* Named through FemuDec2flt so that a contract and its body open the same modules (the plan compares them). */
#define FEMU_DEC2FLT_POW2(k) ((_specint)_inline_pulse(FemuDec2flt.two (UInt32.v $(k))))

/* 10^k. */
#define FEMU_DEC2FLT_POW10(k) ((_specint)_inline_pulse(FemuDec2flt.pow10 (UInt32.v $(k))))
/* The specifications of a parameter `s` of the function, as FemuDec2flt names them. */
#define FEMU_DEC2FLT_DEND(s, n, i) \
  ((_specint)_inline_pulse(FemuDec2flt.dend (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i))))
#define FEMU_DEC2FLT_FRAC_END(s, n, ie) \
  ((_specint)_inline_pulse(FemuDec2flt.frac_end (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(ie))))
#define FEMU_DEC2FLT_TAIL(s, n, fe) \
  ((_specint)_inline_pulse(FemuDec2flt.tail (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(fe))))
#define FEMU_DEC2FLT_SPECIAL(s, a, n) \
  ((_specint)_inline_pulse(FemuDec2flt.special (reveal val_##s) (SizeT.v $(a)) (SizeT.v $(n))))
#define FEMU_DEC2FLT_SHAPE(s, n) ((_specint)_inline_pulse(FemuDec2flt.shape (reveal val_##s) (SizeT.v $(n))))
#define FEMU_DEC2FLT_ESAT(s, lo, hi) \
  ((_specint)_inline_pulse(FemuDec2flt.esat (reveal val_##s) (SizeT.v $(lo)) (SizeT.v $(hi))))
#define FEMU_DEC2FLT_SIG_LIMIT(single) ((_specint)_inline_pulse(FemuDec2flt.sig_limit (UInt32.v $(single))))
#define FEMU_DEC2FLT_INFINITE(single) ((_specint)_inline_pulse(FemuDec2flt.infinite (UInt32.v $(single))))
#define FEMU_DEC2FLT_DIGIT(c) ((c) >= 48 && (c) <= 57)


/* 2^k. */
static inline uint64_t femu_dec2flt_pow2(uint32_t k)
  _requires(k <= 63)
  _ensures((_specint)return == FEMU_DEC2FLT_POW2(k))
{
  uint64_t p = 1U;
  uint32_t i = 0U;
  while (i < k)
    _invariant(i <= k && k <= 63 && (_specint)p == FEMU_DEC2FLT_POW2(i))
    _decreases(k - i)
  {
    _ghost_stmt(FemuDec2flt.pow2_below (UInt32.v $(i)) (UInt32.v $(k)));
    _ghost_stmt(FemuDec2flt.pow2_step (UInt32.v $(i)));
    p = p * 2U;
    i++;
  }
  return p;
}

/* The 128-bit product of a and b: the upper 64 bits in *hi, the lower 64 bits returned. */
static inline uint64_t femu_dec2flt_mul(uint64_t a, uint64_t b, _out uint64_t *hi)
  _ensures((_specint)*hi * 18446744073709551616 + (_specint)return == (_specint)a * (_specint)b)
{
  uint64_t a0 = a % 4294967296U;
  uint64_t a1 = a / 4294967296U;
  uint64_t b0 = b % 4294967296U;
  uint64_t b1 = b / 4294967296U;
  _ghost_stmt(FemuDec2flt.mul_parts (UInt64.v $(a0)) (UInt64.v $(a1)) (UInt64.v $(b0)) (UInt64.v $(b1)));
  uint64_t p00 = a0 * b0;
  uint64_t p01 = a0 * b1;
  uint64_t p10 = a1 * b0;
  uint64_t p11 = a1 * b1;
  uint64_t mid = p00 / 4294967296U + p01 % 4294967296U + p10 % 4294967296U;
  *hi = p11 + p01 / 4294967296U + p10 / 4294967296U + mid / 4294967296U;
  return p00 % 4294967296U + (mid % 4294967296U) * 4294967296U;
}

/* Shifts w > 0 left until its top bit is set: *norm = w * 2^return. */
static inline uint32_t femu_dec2flt_normalize(uint64_t w, _out uint64_t *norm)
  _requires(w > 0)
  _ensures(return <= 63 && *norm >= 9223372036854775808)
  _ensures((_specint)*norm == (_specint)w * FEMU_DEC2FLT_POW2(return))
{
  uint64_t x = w;
  uint32_t lz = 0U;
  _ghost_stmt(FemuDec2flt.pow2_small ());
  if (x < 4294967296U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 32);
    x = x * 4294967296U;
    lz = lz + 32U;
  }
  if (x < 281474976710656U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 16);
    x = x * 65536U;
    lz = lz + 16U;
  }
  if (x < 72057594037927936U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 8);
    x = x * 256U;
    lz = lz + 8U;
  }
  if (x < 1152921504606846976U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 4);
    x = x * 16U;
    lz = lz + 4U;
  }
  if (x < 4611686018427387904U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 2);
    x = x * 4U;
    lz = lz + 2U;
  }
  if (x < 9223372036854775808U) {
    _ghost_stmt(FemuDec2flt.scaled_step (UInt64.v $(w)) (UInt64.v $(x)) (UInt32.v $(lz)) 1);
    x = x * 2U;
    lz = lz + 1U;
  }
  *norm = x;
  return lz;
}

/* Rust's `power(q)`: floor(q * 217706 / 2^16) + 63, a binary exponent for 10^q. */
static inline int32_t femu_dec2flt_power(int32_t q)
  _requires(q >= -342 && q <= 308)
  _ensures((_specint)return == ((_specint)q * 217706) / 65536 + 63)
  _ensures(return >= -1074 && return <= 1086)
{
  /* 1200 * 2^16 makes the dividend nonnegative, so the truncating division is the floor. */
  int32_t biased = q * 217706 + 78643200;
  return biased / 65536 - 1200 + 63;
}

/* Rust's `compute_product_approx`: the product of w and the 128-bit power of five (hi5, lo5), the upper 64 bits in
 * *hi and the next 64 returned. The low half of the power is used only when the bits of *hi under `below` are all
 * ones, where a carry could change the rounding. */
static inline uint64_t femu_dec2flt_product(uint64_t w, uint64_t hi5, uint64_t lo5, uint32_t single, _out uint64_t *hi)
  /* Never below the product with the upper half alone, and above it by less than one unit of *hi. */
  _ensures((_specint)*hi * 18446744073709551616 + (_specint)return >= (_specint)w * (_specint)hi5)
  _ensures((_specint)*hi * 18446744073709551616 + (_specint)return <
           (_specint)w * (_specint)hi5 + 18446744073709551616)
{
  uint64_t up = 0U;
  uint64_t lo = femu_dec2flt_mul(w, hi5, &up);
  uint64_t under = single != 0U ? up % 274877906944U : up % 512U;
  uint64_t ones = single != 0U ? 274877906943U : 511U;
  *hi = up;
  if (under != ones) return lo;
  uint64_t second = 0U;
  uint64_t rest = femu_dec2flt_mul(w, lo5, &second);
  (void)rest;
  _ghost_stmt(FemuDec2flt.high_bound (UInt64.v $(w)) (UInt64.v $(hi5)) (UInt64.v $(up)) (UInt64.v $(lo)));
  if (lo > 18446744073709551615U - second) {
    *hi = up + 1U;
    return lo - (18446744073709551615U - second) - 1U;
  }
  return lo + second;
}

/* hi without the bits below the significand and its rounding bit (SIG + 3 bits kept with the top bit of hi set,
 * SIG + 2 otherwise); *exact is 1 when only zeros were cut. */
static inline void femu_dec2flt_cut(uint64_t hi, uint32_t upper, uint32_t single, _out uint64_t *mant,
                                    _out uint32_t *exact)
  _requires(upper <= 1 && single <= 1)
  _ensures(*mant == hi / (single != 0 ? (upper != 0 ? 549755813888 : 274877906944) : (upper != 0 ? 1024U : 512U)))
  _ensures(*exact ==
           (hi % (single != 0 ? (upper != 0 ? 549755813888 : 274877906944) : (upper != 0 ? 1024U : 512U)) == 0 ? 1 : 0))
  _ensures(*mant <= 36028797018963967)
{
  uint64_t rest = 0U;
  if (single != 0U) {
    if (upper != 0U) {
      *mant = hi / 549755813888U;
      rest = hi % 549755813888U;
    } else {
      *mant = hi / 274877906944U;
      rest = hi % 274877906944U;
    }
  } else if (upper != 0U) {
    *mant = hi / 1024U;
    rest = hi % 1024U;
  } else {
    *mant = hi / 512U;
    rest = hi % 512U;
  }
  *exact = rest == 0U ? 1U : 0U;
}

/* A subnormal (power2 <= 0): the significand with its rounding bit, shifted down to the subnormal unit and rounded.
 * The result can be the smallest normal (exponent 1). */
static inline int32_t femu_dec2flt_subnormal(uint64_t mant, int32_t power2, uint64_t hidden, _out uint64_t *m)
  _requires(power2 <= 0 && power2 >= -100000 && (hidden == 8388608 || hidden == 4503599627370496))
  _requires(mant < 18446744073709551615)
  _ensures((return == 0 || return == 1) && *m < hidden)
  _ensures(power2 <= -63 ==> (return == 0 && *m == 0))
{
  *m = 0U;
  if (power2 <= -63) return 0;
  uint64_t cut = femu_dec2flt_pow2((uint32_t)(1 - power2));
  uint64_t kept = mant / cut;
  uint64_t half = kept / 2U + kept % 2U;
  *m = half % hidden;
  return half >= hidden ? 1 : 0;
}

/* Rust's `compute_float`: w * 10^q as a biased exponent (returned) and the explicit significand bits (*m). The
 * exponent is 0 for zero and subnormals, the format's infinite exponent for infinity, and -1 when the 128-bit
 * approximation cannot decide the rounding. hi5 and lo5 are the powers of five of femu_dec2flt_table.inc. */
static inline int32_t femu_dec2flt_lemire(int64_t q, uint64_t w, uint32_t single, _array const uint64_t *hi5,
                                          _array const uint64_t *lo5, _out uint64_t *m)
  _requires(hi5._length == 651 && lo5._length == 651 && single <= 1)
  _ensures(return >= -1 && (_specint)return <= FEMU_DEC2FLT_INFINITE(single))
  _ensures((_specint)*m < FEMU_DEC2FLT_SIG_LIMIT(single))
  _ensures((return == -1 || (_specint)return == FEMU_DEC2FLT_INFINITE(single)) ==> *m == 0)
  _ensures((w == 0 || q < (single != 0 ? -65 : -342)) ==> (return == 0 && *m == 0))
  _ensures((w != 0 && q > (single != 0 ? 38 : 308)) ==> (_specint)return == FEMU_DEC2FLT_INFINITE(single))
{
  *m = 0U;
  int64_t p10_min = single != 0U ? -65 : -342;
  int64_t p10_max = single != 0U ? 38 : 308;
  int32_t inf = single != 0U ? 255 : 2047;
  if (w == 0U || q < p10_min) return 0;
  if (q > p10_max) return inf;
  uint64_t wn = 0U;
  uint32_t lz = femu_dec2flt_normalize(w, &wn);
  int32_t q32 = (int32_t)q;
  uint64_t five = hi5[(size_t)(q32 + 342)];
  uint64_t five_low = lo5[(size_t)(q32 + 342)];
  uint64_t hi = 0U;
  uint64_t lo = femu_dec2flt_product(wn, five, five_low, single, &hi);
  if (lo == 18446744073709551615U && (q < -27 || q > 55)) return -1;
  int32_t power2 = femu_dec2flt_power(q32) - (int32_t)lz + (single != 0U ? 127 : 1023);
  uint32_t upper = hi >= 9223372036854775808U ? 1U : 0U;
  if (upper != 0U) power2 = power2 + 1;
  /* hi >> (upper + 64 - SIG - 3); exact when no bit was cut. */
  uint64_t mant = 0U;
  uint32_t exact = 0U;
  femu_dec2flt_cut(hi, upper, single, &mant, &exact);
  uint64_t hidden = single != 0U ? 8388608U : 4503599627370496U;
  if (power2 <= 0) return femu_dec2flt_subnormal(mant, power2, hidden, m);
  /* An exact tie rounds to even: the significand is odd, nothing was cut below the rounding bit, and the product is
   * exact (5^q fits in 64 bits). */
  int64_t tie_min = single != 0U ? -17 : -4;
  int64_t tie_max = single != 0U ? 10 : 23;
  if (lo <= 1U && q >= tie_min && q <= tie_max && mant % 4U == 1U && exact != 0U) mant = mant - 1U;
  uint64_t half = mant / 2U + mant % 2U;
  if (half >= hidden * 2U) {
    half = hidden;
    power2 = power2 + 1;
  }
  if (power2 >= inf) return inf;
  *m = half % hidden;
  return power2;
}

/* One digit run folded into the first 19 significant digits. `*w` holds them and `*kept` counts them; `*moved`
 * counts the digits that move the decimal exponent: in the fraction (frac != 0), the leading zeros and the kept
 * digits (each one place down); in the integer part, the digits past the 19 kept (each one place up). It saturates
 * at FEMU_DEC2FLT_COUNT_LIMIT. `*dropped` becomes 1 when a nonzero digit is past the 19 kept. */
#define FEMU_DEC2FLT_FOLDED(i)                                                                                        \
  ((_specint)*kept == (_specint)_inline_pulse(FemuDec2flt.kept (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i))        \
                                                  (UInt32.v (reveal val_kept))) &&                                    \
   (_specint)*w == (_specint)_inline_pulse(FemuDec2flt.held (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i))           \
                                               (UInt32.v (reveal val_kept)) (UInt64.v (reveal val_w))) &&             \
   (_specint)*moved == (_specint)_inline_pulse(FemuDec2flt.moved (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i))      \
                                                   (UInt32.v $(frac)) (UInt32.v (reveal val_kept))                    \
                                                   (UInt32.v (reveal val_moved))) &&                                  \
   (_specint)*dropped == (_specint)_inline_pulse(FemuDec2flt.dropped (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i))  \
                                                     (UInt32.v (reveal val_kept)) (UInt32.v (reveal val_dropped))))
static inline void femu_dec2flt_fold(_array const uint8_t *s, size_t from, size_t to, uint32_t frac, uint64_t *w,
                                     uint32_t *kept, uint32_t *moved, uint32_t *dropped)
  _requires(from <= to && to <= s._length)
  _requires(_forall(size_t j, (from <= j && j < to) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _requires(*kept <= 19 && *moved <= 2097152 && *dropped <= 1)
  _requires((_specint)*w < FEMU_DEC2FLT_POW10(*kept))
  _requires((*kept == 0) == (*w == 0) && (*dropped != 0 ==> *kept == 19))
  _ensures(FEMU_DEC2FLT_FOLDED(to))
  _ensures(*kept <= 19 && *kept >= _old(*kept) && *moved >= _old(*moved) && *moved <= 2097152 && *dropped <= 1)
  _ensures((_specint)*w < FEMU_DEC2FLT_POW10(*kept))
  _ensures((*kept == 0) == (*w == 0) && (*dropped != 0 ==> *kept == 19))
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length && *kept <= 19 && *moved <= 2097152 && *dropped <= 1)
    _invariant(FEMU_DEC2FLT_FOLDED(i))
    _invariant(*kept >= _old(*kept) && *moved >= _old(*moved))
    _invariant((_specint)*w < FEMU_DEC2FLT_POW10(*kept))
    _invariant((*kept == 0) == (*w == 0) && (*dropped != 0 ==> *kept == 19))
    _decreases(to - i)
  {
    uint32_t d = (uint32_t)s[i] - 48U;
    _ghost_stmt(FemuDec2flt.fold_step (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)) (UInt32.v $(frac))
                    (UInt32.v (reveal val_kept)) (UInt64.v (reveal val_w)) (UInt32.v (reveal val_moved))
                    (UInt32.v (reveal val_dropped)));
    _ghost_stmt(FemuDec2flt.pow10_18 ());
    if (*kept == 0U && d == 0U) {
      if (frac != 0U && *moved < FEMU_DEC2FLT_COUNT_LIMIT) *moved = *moved + 1U;
    } else if (*kept < 19U) {
      _ghost_stmt(FemuDec2flt.pow10_step (UInt32.v $(*kept)));
      _ghost_stmt(FemuDec2flt.pow10_mono (UInt32.v $(*kept)) 18);
      *w = *w * 10U + (uint64_t)d;
      *kept = *kept + 1U;
      if (frac != 0U && *moved < FEMU_DEC2FLT_COUNT_LIMIT) *moved = *moved + 1U;
    } else {
      if (d != 0U) *dropped = 1U;
      if (frac == 0U && *moved < FEMU_DEC2FLT_COUNT_LIMIT) *moved = *moved + 1U;
    }
    i++;
  }
}

/* Rust's exponent digits: each digit is taken while the value is below 0x10000, so it saturates below 655360. */
static inline uint32_t femu_dec2flt_exponent(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _requires(_forall(size_t j, (from <= j && j < to) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _ensures((_specint)return == FEMU_DEC2FLT_ESAT(s, from, to))
  _ensures(return < 655360)
{
  uint32_t e = 0U;
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length && e < 655360)
    _invariant((_specint)e == FEMU_DEC2FLT_ESAT(s, from, i))
    _decreases(to - i)
  {
    _ghost_stmt(FemuDec2flt.esat_step (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)));
    uint32_t d = (uint32_t)s[i] - 48U;
    if (e < 65536U) e = e * 10U + d;
    i++;
  }
  return e;
}

/* Appends a digit to the slow path's digits unless it is a leading zero; a nonzero digit that does not fit sets
 * *trunc. */
static inline void femu_dec2flt_push(_array uint8_t *dig, uint32_t *nd, uint32_t *trunc, uint32_t d)
  _requires(dig._length == 768 && *nd <= 768 && d <= 9 && *trunc <= 1)
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(dig._length == 768 && *nd <= 768 && *trunc <= 1)
  _ensures(*nd == ((_old(*nd) == 0 && d == 0) ? 0 : (_old(*nd) < 768 ? _old(*nd) + 1 : 768)))
  _ensures(*trunc == ((_old(*nd) >= 768 && d != 0) ? 1 : _old(*trunc)))
  _ensures(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(_forall(size_t j, (j < 768 && (_specint)j != (_specint)_old(*nd)) ==> dig[j] == _old(dig[j])))
  _ensures((_old(*nd) < 768 && (_old(*nd) != 0 || d != 0)) ==>
           _forall(size_t j, (j < 768 && (_specint)j == (_specint)_old(*nd)) ==> (_specint)dig[j] == (_specint)d))
{
  if (*nd == 0U && d == 0U) return;
  if (*nd < FEMU_DEC2FLT_DIGITS) {
    dig[*nd] = (uint8_t)d;
    *nd = *nd + 1U;
    return;
  }
  if (d != 0U) *trunc = 1U;
}

/* Drops the trailing zero digits. */
static inline void femu_dec2flt_trim(_array const uint8_t *dig, uint32_t *nd)
  _requires(dig._length == 768 && *nd <= 768)
  _ensures(*nd <= _old(*nd))
  _ensures(*nd == 0 || _forall(size_t j, (_specint)j == (_specint)*nd - 1 ==> dig[j] != 0))
  _ensures(_forall(size_t j, ((_specint)*nd <= (_specint)j && (_specint)j < (_specint)_old(*nd)) ==> dig[j] == 0))
{
  while (*nd > 0U && dig[*nd - 1U] == 0U)
    _invariant(*nd <= _old(*nd) && _old(*nd) <= 768 && dig._length == 768)
    _invariant(_forall(size_t j, ((_specint)*nd <= (_specint)j && (_specint)j < (_specint)_old(*nd)) ==> dig[j] == 0))
    _decreases(*nd)
  {
    *nd = *nd - 1U;
  }
}

/* Rust's `parse_decimal_seq` for the digit runs s[ia..ie) and s[fa..fe): at most 768 significant digits from the
 * first nonzero one, *trunc set when a nonzero digit did not fit, trailing zeros trimmed. Returns the decimal point
 * before the exponent: the significant integer digits, or minus the fraction's leading zeros when there are none,
 * each count saturated at FEMU_DEC2FLT_COUNT_LIMIT. */
static inline int32_t femu_dec2flt_decimal(_array const uint8_t *s, size_t ia, size_t ie, size_t fa, size_t fe,
                                           _array uint8_t *dig, _out uint32_t *nd, _out uint32_t *trunc)
  _requires(ia <= ie && ie <= s._length && fa <= fe && fe <= s._length && dig._length == 768)
  _requires(_forall(size_t j, (ia <= j && j < ie) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _requires(_forall(size_t j, (fa <= j && j < fe) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(dig._length == 768 && *nd <= 768 && *trunc <= 1)
  _ensures(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(*nd == 0 || _forall(size_t j, (_specint)j == (_specint)*nd - 1 ==> dig[j] != 0))
  _ensures(return >= -2097152 && return <= 2097152)
{
  *nd = 0U;
  *trunc = 0U;
  uint32_t whole = 0U;
  uint32_t zeros = 0U;
  size_t i = ia;
  while (i < ie)
    _invariant(ia <= i && i <= ie && ie <= s._length && whole <= 2097152)
    _invariant(dig._length == 768 && *nd <= 768 && *trunc <= 1)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(ie - i)
  {
    uint32_t d = (uint32_t)s[i] - 48U;
    femu_dec2flt_push(dig, nd, trunc, d);
    if (*nd != 0U && whole < FEMU_DEC2FLT_COUNT_LIMIT) whole = whole + 1U;
    i++;
  }
  size_t k = fa;
  while (k < fe)
    _invariant(fa <= k && k <= fe && fe <= s._length && whole <= 2097152 && zeros <= 2097152)
    _invariant(dig._length == 768 && *nd <= 768 && *trunc <= 1)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(fe - k)
  {
    uint32_t d = (uint32_t)s[k] - 48U;
    femu_dec2flt_push(dig, nd, trunc, d);
    if (*nd == 0U && zeros < FEMU_DEC2FLT_COUNT_LIMIT) zeros = zeros + 1U;
    k++;
  }
  femu_dec2flt_trim(dig, nd);
  return (int32_t)whole - (int32_t)zeros;
}

/* Rust's `DecimalSeq::right_shift`: the decimal divided by 2^shift, 1 <= shift <= 60. A decimal point below -2047
 * makes the decimal zero. */
static inline void femu_dec2flt_right_shift(_array uint8_t *dig, uint32_t *nd, int32_t *dp, uint32_t *trunc,
                                            uint32_t shift)
  _requires(dig._length == 768 && *nd <= 768 && *trunc <= 1 && shift >= 1 && shift <= 60)
  _requires(*dp >= -1000000 && *dp <= 1000000)
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(dig._length == 768 && *nd <= 768 && *trunc <= 1)
  _ensures(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures((*dp <= _old(*dp) && *dp >= _old(*dp) - 800) || (*dp == 0 && *nd == 0))
{
  uint64_t p = femu_dec2flt_pow2(shift);
  _ghost_stmt(FemuDec2flt.shift_bound (UInt32.v $(shift)));
  uint32_t read = 0U;
  uint64_t n = 0U;
  while (read < *nd && n < p)
    _invariant(read <= *nd && *nd <= 768 && n < p * 10U && dig._length == 768 && (n == 0 || read >= 1))
    _invariant(*dp == _old(*dp) && *trunc <= 1)
    _invariant((_specint)p == FEMU_DEC2FLT_POW2(shift) && p <= 1152921504606846976 && p >= 2)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(*nd - read)
  {
    n = n * 10U + (uint64_t)dig[read];
    read++;
  }
  if (n == 0U) return;
  uint32_t extra = 0U;
  while (n < p)
    _invariant(n > 0 && n < p * 10U && read <= *nd && *nd <= 768 && extra <= 19 && dig._length == 768)
    _invariant(*dp == _old(*dp) && *trunc <= 1 && read >= 1 && (n >= p || read == *nd))
    _invariant((_specint)p == FEMU_DEC2FLT_POW2(shift) && p <= 1152921504606846976 && p >= 2)
    _invariant((_specint)n >= FEMU_DEC2FLT_POW10(extra))
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  {
    _ghost_stmt(FemuDec2flt.pow10_small (UInt32.v $(extra)));
    _ghost_stmt(FemuDec2flt.pow10_step (UInt32.v $(extra)));
    n = n * 10U;
    extra++;
  }
  int32_t point = *dp - ((int32_t)(read + extra) - 1);
  if (point < -2047) {
    *nd = 0U;
    *dp = 0;
    *trunc = 0U;
    return;
  }
  *dp = point;
  uint32_t write = 0U;
  while (read < *nd)
    _invariant(write < read && read <= *nd && *nd <= 768 && n < p * 10U && dig._length == 768)
    _invariant(*dp <= _old(*dp) && *dp >= _old(*dp) - 800 && *trunc <= 1)
    _invariant((_specint)p == FEMU_DEC2FLT_POW2(shift) && p <= 1152921504606846976 && p >= 2)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(*nd - read)
  {
    _ghost_stmt(FemuDec2flt.quotient_digit (UInt64.v $(n)) (UInt64.v $(p)));
    uint64_t digit = n / p;
    uint64_t rest = n % p;
    n = rest * 10U + (uint64_t)dig[read];
    read++;
    dig[write] = (uint8_t)digit;
    write++;
  }
  while (n > 0U)
    _invariant(write <= 768 && n < p * 10U && *nd <= 768 && dig._length == 768 && *trunc <= 1)
    _invariant(*dp <= _old(*dp) && *dp >= _old(*dp) - 800)
    _invariant((_specint)p == FEMU_DEC2FLT_POW2(shift) && p <= 1152921504606846976 && p >= 2)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  {
    _ghost_stmt(FemuDec2flt.quotient_digit (UInt64.v $(n)) (UInt64.v $(p)));
    uint64_t digit = n / p;
    uint64_t rest = n % p;
    n = rest * 10U;
    if (write < FEMU_DEC2FLT_DIGITS) {
      dig[write] = (uint8_t)digit;
      write++;
    } else if (digit > 0U) {
      *trunc = 1U;
    }
  }
  *nd = write;
  femu_dec2flt_trim(dig, nd);
}

/* The number of decimal digits of c < 10^19; 0 for 0. */
static inline uint32_t femu_dec2flt_digit_count(uint64_t c)
  _requires(c < 10000000000000000000)
  _ensures(return <= 19)
  _ensures((_specint)c < FEMU_DEC2FLT_POW10(return))
  _ensures(return == 0 || (_specint)c * 10 >= FEMU_DEC2FLT_POW10(return))
{
  uint32_t count = 0U;
  uint64_t rest = c;
  while (rest > 0U)
    _invariant(count <= 19)
    _invariant((_specint)rest == (_specint)_inline_pulse(FemuDec2flt.shifted_down (UInt64.v $(c)) (UInt32.v $(count))))
    _invariant(count == 0 || (_specint)c * 10 >= FEMU_DEC2FLT_POW10(count))
  {
    _ghost_stmt(FemuDec2flt.shifted_down_step (UInt64.v $(c)) (UInt32.v $(count)));
    rest = rest / 10U;
    count++;
  }
  _ghost_stmt(FemuDec2flt.shifted_down_zero (UInt64.v $(c)) (UInt32.v $(count)));
  return count;
}

/* Rust's `DecimalSeq::left_shift`: the decimal multiplied by 2^shift, 1 <= shift <= 60. A first pass finds the carry
 * out of the top digit, whose decimal digits are the new ones. */
static inline void femu_dec2flt_left_shift(_array uint8_t *dig, uint32_t *nd, int32_t *dp, uint32_t *trunc,
                                           uint32_t shift)
  _requires(dig._length == 768 && *nd <= 768 && *trunc <= 1 && shift >= 1 && shift <= 60)
  _requires(*dp >= -1000000 && *dp <= 1000000)
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(dig._length == 768 && *nd <= 768 && *trunc <= 1)
  _ensures(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(*dp >= _old(*dp) && *dp <= _old(*dp) + 19)
{
  if (*nd == 0U) return;
  uint64_t p = femu_dec2flt_pow2(shift);
  _ghost_stmt(FemuDec2flt.shift_bound (UInt32.v $(shift)));
  uint64_t carry = 0U;
  uint32_t r = *nd;
  while (r > 0U)
    _invariant(r <= *nd && *nd <= 768 && carry < p && p <= 1152921504606846976 && dig._length == 768)
    _invariant(*trunc <= 1 && *dp == _old(*dp))
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(r)
  {
    r--;
    _ghost_stmt(FemuDec2flt.digit_times (UInt8.v $(dig[r])) (UInt64.v $(p)));
    carry = (carry + (uint64_t)dig[r] * p) / 10U;
  }
  uint32_t added = femu_dec2flt_digit_count(carry);
  uint32_t read = *nd;
  uint32_t write = *nd + added;
  uint64_t n = 0U;
  while (read > 0U)
    _invariant(write == read + added && read <= *nd && *nd <= 768 && added <= 19 && n < p)
    _invariant(p <= 1152921504606846976 && dig._length == 768 && *trunc <= 1 && *dp == _old(*dp))
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(read)
  {
    read--;
    write--;
    _ghost_stmt(FemuDec2flt.digit_times (UInt8.v $(dig[read])) (UInt64.v $(p)));
    n = n + (uint64_t)dig[read] * p;
    uint64_t quotient = n / 10U;
    uint64_t remainder = n % 10U;
    if (write < FEMU_DEC2FLT_DIGITS) {
      dig[write] = (uint8_t)remainder;
    } else if (remainder > 0U) {
      *trunc = 1U;
    }
    n = quotient;
  }
  while (n > 0U && write > 0U)
    _invariant(write <= added && added <= 19 && *nd <= 768 && dig._length == 768 && *trunc <= 1 && *dp == _old(*dp))
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _decreases(write)
  {
    write--;
    uint64_t quotient = n / 10U;
    uint64_t remainder = n % 10U;
    dig[write] = (uint8_t)remainder;
    n = quotient;
  }
  uint32_t total = *nd + added;
  *nd = total < FEMU_DEC2FLT_DIGITS ? total : FEMU_DEC2FLT_DIGITS;
  *dp = *dp + (int32_t)added;
  femu_dec2flt_trim(dig, nd);
}

/* Whether the digits from `point` on round the digits before them up: above a half, or exactly a half (a final 5 with
 * no nonzero digit cut) after an odd digit. */
static inline uint32_t femu_dec2flt_round_up(_array const uint8_t *dig, uint32_t nd, uint32_t point, uint32_t trunc)
  _requires(dig._length == 768 && nd <= 768)
  _ensures(return <= 1 && (point >= nd ==> return == 0))
  _ensures(point < nd ==>
           (return == 1) == (dig[point] > 5 ||
                             (dig[point] == 5 && ((_specint)point + 1 != nd || trunc != 0 ||
                                                  (point != 0 && dig[(_specint)point - 1] % 2 == 1)))))
{
  if (point >= nd) return 0U;
  uint8_t half = dig[point];
  if (half > 5U) return 1U;
  if (half < 5U) return 0U;
  if (point + 1U != nd || trunc != 0U) return 1U;
  if (point == 0U) return 0U;
  uint8_t last = dig[point - 1U];
  return (uint32_t)(last % 2U);
}

/* Rust's `DecimalSeq::round`: the integer part rounded half to even, all ones for 19 or more integer digits. */
static inline uint64_t femu_dec2flt_round(_array const uint8_t *dig, uint32_t nd, int32_t dp, uint32_t trunc)
  _requires(dig._length == 768 && nd <= 768)
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures((nd == 0 || dp < 0) ==> return == 0)
  _ensures((nd != 0 && dp >= 19) ==> return == 18446744073709551615)
  _ensures((nd != 0 && dp >= 0 && dp < 19) ==> return <= 1000000000000000000)
{
  if (nd == 0U || dp < 0) return 0U;
  if (dp >= 19) return 18446744073709551615U;
  uint32_t point = (uint32_t)dp;
  uint64_t n = 0U;
  uint32_t i = 0U;
  _ghost_stmt(FemuDec2flt.pow10_18 ());
  while (i < point)
    _invariant(i <= point && point <= 18 && nd <= 768 && dig._length == 768)
    _invariant((_specint)n < FEMU_DEC2FLT_POW10(i))
    _decreases(point - i)
  {
    _ghost_stmt(FemuDec2flt.pow10_step (UInt32.v $(i)));
    _ghost_stmt(FemuDec2flt.pow10_mono (UInt32.v $(i)) 18);
    uint64_t d = 0U;
    if (i < nd) d = (uint64_t)dig[i];
    n = n * 10U + d;
    i++;
  }
  _ghost_stmt(FemuDec2flt.pow10_mono (UInt32.v $(point)) 18);
  uint32_t up = femu_dec2flt_round_up(dig, nd, point, trunc);
  return n + (uint64_t)up;
}

/* Rust's `get_shift`: floor(n * log2(10)) below 19, else 60. */
static inline uint32_t femu_dec2flt_shift_for(uint32_t n)
  _ensures(return == (n >= 19 ? 60 : n * 217706 / 65536))
  _ensures(return <= 60 && (n >= 1 ==> return >= 3))
{
  if (n >= 19U) return 60U;
  return n * 217706U / 65536U;
}

/* The left shift that brings the decimal 0.d1d2... * 10^dp with dp <= 0 closer to [1/2, 1), given its first digit d1:
 * 0 when it is there. */
static inline uint32_t femu_dec2flt_left_by(int32_t dp, uint8_t first)
  _requires(dp <= 0 && dp >= -100000)
  _ensures(dp == 0 ==> return == (first >= 5 ? 0 : (first < 2 ? 2 : 1)))
  _ensures(dp < 0 ==> (_specint)return == (dp <= -19 ? 60 : (0 - (_specint)dp) * 217706 / 65536))
  _ensures(return <= 60)
{
  if (dp < 0) return femu_dec2flt_shift_for((uint32_t)(0 - dp));
  if (first >= 5U) return 0U;
  if (first < 2U) return 2U;
  return 1U;
}

/* Rust's `parse_long_mantissa` after `parse_decimal_seq`: the biased exponent (returned) and the explicit
 * significand bits (*m) of the decimal. The loops take at most about 40 rounds; FEMU_DEC2FLT_ROUNDS bounds them far
 * above that, so the exponent arithmetic provably stays in range (and a fault in the shifts could not loop). */
#define FEMU_DEC2FLT_ROUNDS 1000U
static inline int32_t femu_dec2flt_slow(_array uint8_t *dig, uint32_t *nd, int32_t dp0, uint32_t *trunc,
                                        uint32_t single, _out uint64_t *m)
  _requires(dig._length == 768 && *nd <= 768 && *trunc <= 1 && single <= 1)
  _requires(_forall(size_t j, j < 768 ==> dig[j] <= 9))
  _ensures(dig._length == 768)
  _ensures(return >= 0 && (_specint)return <= FEMU_DEC2FLT_INFINITE(single))
  _ensures((_specint)*m < FEMU_DEC2FLT_SIG_LIMIT(single))
  _ensures((_specint)return == FEMU_DEC2FLT_INFINITE(single) ==> *m == 0)
  _ensures((_old(*nd) == 0 || dp0 < -324) ==> (return == 0 && *m == 0))
  _ensures((_old(*nd) != 0 && dp0 >= 310) ==> (_specint)return == FEMU_DEC2FLT_INFINITE(single))
{
  *m = 0U;
  int32_t inf = single != 0U ? 255 : 2047;
  if (*nd == 0U || dp0 < -324) return 0;
  if (dp0 >= 310) return inf;
  int32_t dp = dp0;
  int32_t exp_min = single != 0U ? -126 : -1022;
  uint32_t sig = single != 0U ? 23U : 52U;
  int32_t exp2 = 0;
  uint32_t rounds = 0U;
  while (dp > 0 && rounds < FEMU_DEC2FLT_ROUNDS)
    _invariant(dig._length == 768 && *nd <= 768 && *trunc <= 1 && rounds <= 1000)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _invariant(single <= 1 && *m == 0 && inf == (single != 0 ? 255 : 2047) && sig == (single != 0 ? 23 : 52))
    _invariant(exp_min == (single != 0 ? -126 : -1022))
    _invariant(dp >= -2047 - 800 && dp <= 310 && exp2 >= 0 && (_specint)exp2 <= 60 * (_specint)rounds)
  {
    uint32_t shift = femu_dec2flt_shift_for((uint32_t)dp);
    femu_dec2flt_right_shift(dig, nd, &dp, trunc, shift);
    exp2 = exp2 + (int32_t)shift;
    rounds++;
  }
  if (*nd == 0U || dp < -2047) return 0;
  uint32_t steps = 0U;
  while (dp <= 0 && steps < FEMU_DEC2FLT_ROUNDS)
    _invariant(dig._length == 768 && *nd <= 768 && *trunc <= 1 && steps <= 1000)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _invariant(single <= 1 && *m == 0 && inf == (single != 0 ? 255 : 2047) && sig == (single != 0 ? 23 : 52))
    _invariant(exp_min == (single != 0 ? -126 : -1022))
    _invariant(dp >= -2047 - 800 && (_specint)dp <= 19 * (_specint)steps + 310)
    _invariant(exp2 <= 60000 && (_specint)exp2 >= 0 - 60 * (_specint)steps)
  {
    uint8_t first = dig[0];
    uint32_t shift = femu_dec2flt_left_by(dp, first);
    if (shift == 0U) break;
    femu_dec2flt_left_shift(dig, nd, &dp, trunc, shift);
    if (dp > 2047) return inf;
    exp2 = exp2 - (int32_t)shift;
    steps++;
  }
  exp2 = exp2 - 1;
  uint32_t cuts = 0U;
  while (exp_min > exp2 && cuts < FEMU_DEC2FLT_ROUNDS)
    _invariant(dig._length == 768 && *nd <= 768 && *trunc <= 1 && cuts <= 1000)
    _invariant(_forall(size_t j, j < 768 ==> dig[j] <= 9))
    _invariant(single <= 1 && *m == 0 && inf == (single != 0 ? 255 : 2047) && sig == (single != 0 ? 23 : 52))
    _invariant(exp_min == (single != 0 ? -126 : -1022))
    _invariant((_specint)dp >= 0 - 3000 - 800 * (_specint)cuts && dp <= 20000 && exp2 >= -60001 && exp2 <= 60000)
  {
    int32_t gap = exp_min - exp2;
    uint32_t n = gap > 60 ? 60U : (uint32_t)gap;
    femu_dec2flt_right_shift(dig, nd, &dp, trunc, n);
    exp2 = exp2 + (int32_t)n;
    cuts++;
  }
  if (exp2 < exp_min) return 0;
  if (exp2 - exp_min + 1 >= inf) return inf;
  femu_dec2flt_left_shift(dig, nd, &dp, trunc, sig + 1U);
  uint64_t hidden = single != 0U ? 8388608U : 4503599627370496U;
  uint64_t mant = femu_dec2flt_round(dig, *nd, dp, *trunc);
  if (mant >= hidden * 2U) {
    femu_dec2flt_right_shift(dig, nd, &dp, trunc, 1U);
    exp2 = exp2 + 1;
    mant = femu_dec2flt_round(dig, *nd, dp, *trunc);
    if (exp2 - exp_min + 1 >= inf) return inf;
  }
  int32_t power2 = exp2 - exp_min + 1;
  if (mant < hidden) power2 = power2 - 1;
  *m = mant % hidden;
  return power2;
}

/* Where the run of decimal digits of s[0..n) from i ends. */
static inline size_t femu_dec2flt_digits_end(_array const uint8_t *s, size_t n, size_t i)
  _requires(i <= n && n <= s._length)
  _ensures((_specint)return == FEMU_DEC2FLT_DEND(s, n, i))
  _ensures(i <= return && return <= n)
  _ensures(_forall(size_t j, (i <= j && j < return) ==> FEMU_DEC2FLT_DIGIT(s[j])))
{
  size_t k = i;
  while (k < n)
    _invariant(i <= k && k <= n && n <= s._length)
    _invariant(FEMU_DEC2FLT_DEND(s, n, i) == FEMU_DEC2FLT_DEND(s, n, k))
    _invariant(_forall(size_t j, (i <= j && j < k) ==> FEMU_DEC2FLT_DIGIT(s[j])))
    _decreases(n - k)
  {
    uint8_t c = s[k];
    if (c < 48U || c > 57U) return k;
    k++;
  }
  return k;
}

/* Whether s[a..n) spells "inf" or "infinity" (1) or "nan" (2) in any case; else 0. */
static inline uint32_t femu_dec2flt_special(_array const uint8_t *s, size_t a, size_t n)
  _requires(a <= n && n <= s._length)
  _ensures((_specint)return == FEMU_DEC2FLT_SPECIAL(s, a, n))
  _ensures(return <= 2)
{
  size_t len = n - a;
  if (len == 3U) {
    uint8_t c0 = s[a];
    uint8_t c1 = s[a + 1U];
    uint8_t c2 = s[a + 2U];
    if ((c0 == 105U || c0 == 73U) && (c1 == 110U || c1 == 78U) && (c2 == 102U || c2 == 70U)) return 1U;
    if ((c0 == 110U || c0 == 78U) && (c1 == 97U || c1 == 65U) && (c2 == 110U || c2 == 78U)) return 2U;
    return 0U;
  }
  if (len == 8U) {
    /* "infinity" */
    if (s[a] != 105U && s[a] != 73U) return 0U;
    if (s[a + 1U] != 110U && s[a + 1U] != 78U) return 0U;
    if (s[a + 2U] != 102U && s[a + 2U] != 70U) return 0U;
    if (s[a + 3U] != 105U && s[a + 3U] != 73U) return 0U;
    if (s[a + 4U] != 110U && s[a + 4U] != 78U) return 0U;
    if (s[a + 5U] != 105U && s[a + 5U] != 73U) return 0U;
    if (s[a + 6U] != 116U && s[a + 6U] != 84U) return 0U;
    if (s[a + 7U] != 121U && s[a + 7U] != 89U) return 0U;
    return 1U;
  }
  return 0U;
}

/* Where the fraction ends when the integer digits end at ie: after the digits behind a point at ie, or ie itself. */
static inline size_t femu_dec2flt_frac_end(_array const uint8_t *s, size_t n, size_t ie)
  _requires(ie <= n && n <= s._length)
  _ensures((_specint)return == FEMU_DEC2FLT_FRAC_END(s, n, ie))
  _ensures(ie <= return && return <= n)
  _ensures(_forall(size_t j, (ie < j && j < return) ==> FEMU_DEC2FLT_DIGIT(s[j])))
{
  if (ie == n) return ie;
  if (s[ie] != 46U) return ie;
  return femu_dec2flt_digits_end(s, n, ie + 1U);
}

/* The exponent with its letter at fe: false unless a letter, an optional sign and at least one digit fill s[fe..n). */
static inline bool femu_dec2flt_tail(_array const uint8_t *s, size_t n, size_t fe, _out int32_t *e)
  _requires(fe <= n && n <= s._length)
  _ensures(return == (FEMU_DEC2FLT_TAIL(s, n, fe) != 0))
  _ensures(*e > -655360 && *e < 655360)
{
  *e = 0;
  if (fe == n) return true;
  if (s[fe] != 101U && s[fe] != 69U) return false;
  size_t ea = fe + 1U;
  if (ea == n) return false;
  uint8_t c = s[ea];
  if (c == 45U) {
    ea = ea + 1U;
    size_t minus_end = femu_dec2flt_digits_end(s, n, ea);
    if (minus_end == ea || minus_end != n) return false;
    uint32_t below = femu_dec2flt_exponent(s, ea, minus_end);
    *e = 0 - (int32_t)below;
    return true;
  }
  if (c == 43U) ea = ea + 1U;
  size_t end = femu_dec2flt_digits_end(s, n, ea);
  if (end == ea || end != n) return false;
  uint32_t above = femu_dec2flt_exponent(s, ea, end);
  *e = (int32_t)above;
  return true;
}

/* The fast path: the exponent and *m when w (and w + 1 when digits were dropped after it) decides them, else -1. */
static inline int32_t femu_dec2flt_fast(int32_t q, uint64_t w, uint32_t dropped, uint32_t single,
                                        _array const uint64_t *hi5, _array const uint64_t *lo5, _out uint64_t *m)
  _requires(hi5._length == 651 && lo5._length == 651 && single <= 1 && w < 10000000000000000000)
  _ensures(return >= -1 && (_specint)return <= FEMU_DEC2FLT_INFINITE(single))
  _ensures((_specint)*m < FEMU_DEC2FLT_SIG_LIMIT(single))
{
  int32_t p = femu_dec2flt_lemire((int64_t)q, w, single, hi5, lo5, m);
  if (dropped == 0U || p < 0) return p;
  uint64_t next = 0U;
  int32_t after = femu_dec2flt_lemire((int64_t)q, w + 1U, single, hi5, lo5, &next);
  if (after != p || next != *m) return -1;
  return p;
}

/* Zeros for the slow path's digits. Only the decimals that need them pay for it. */
static inline void femu_dec2flt_clear(_array uint8_t *dig)
  _requires(dig._length == 768)
  _ensures(dig._length == 768 && _forall(size_t j, j < 768 ==> dig[j] == 0))
{
  uint32_t k = 0U;
  while (k < FEMU_DEC2FLT_DIGITS)
    _invariant(k <= 768 && dig._length == 768)
    _invariant(_forall(size_t j, (_specint)j < (_specint)k ==> dig[j] == 0))
    _decreases(768 - k)
  {
    dig[k] = 0U;
    k++;
  }
}

/* The exponent and significand of the decimal with the integer digits s[ia..ie), the fraction digits s[fa..fe) and
 * the exponent e. */
static inline int32_t femu_dec2flt_value(_array const uint8_t *s, size_t ia, size_t ie, size_t fa, size_t fe, int32_t e,
                                         uint32_t single, _array const uint64_t *hi5, _array const uint64_t *lo5,
                                         _array uint8_t *dig, _out uint64_t *m)
  _requires(ia <= ie && ie <= s._length && fa <= fe && fe <= s._length && dig._length == 768)
  _requires(_forall(size_t j, (ia <= j && j < ie) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _requires(_forall(size_t j, (fa <= j && j < fe) ==> FEMU_DEC2FLT_DIGIT(s[j])))
  _requires(hi5._length == 651 && lo5._length == 651 && single <= 1 && e > -655360 && e < 655360)
  _ensures(dig._length == 768)
  _ensures(return >= 0 && (_specint)return <= FEMU_DEC2FLT_INFINITE(single))
  _ensures((_specint)*m < FEMU_DEC2FLT_SIG_LIMIT(single))
{
  uint64_t w = 0U;
  uint32_t kept = 0U;
  uint32_t up = 0U;
  uint32_t down = 0U;
  uint32_t dropped = 0U;
  _ghost_stmt(FemuDec2flt.pow10_zero ());
  femu_dec2flt_fold(s, ia, ie, 0U, &w, &kept, &up, &dropped);
  femu_dec2flt_fold(s, fa, fe, 1U, &w, &kept, &down, &dropped);
  _ghost_stmt(FemuDec2flt.pow10_mono (UInt32.v $(kept)) 19);
  _ghost_stmt(FemuDec2flt.pow10_18 ());
  int32_t p = femu_dec2flt_fast(e + (int32_t)up - (int32_t)down, w, dropped, single, hi5, lo5, m);
  if (p >= 0) return p;
  femu_dec2flt_clear(dig);
  uint32_t nd = 0U;
  uint32_t trunc = 0U;
  int32_t point = femu_dec2flt_decimal(s, ia, ie, fa, fe, dig, &nd, &trunc);
  return femu_dec2flt_slow(dig, &nd, point + e, &trunc, single, m);
}

/* The bit pattern of a finite float or an infinity from its biased exponent and significand bits. */
static inline uint64_t femu_dec2flt_pack(uint32_t minus, int32_t p, uint64_t m, uint32_t single)
  _requires(p >= 0 && (_specint)p <= FEMU_DEC2FLT_INFINITE(single) && (_specint)m < FEMU_DEC2FLT_SIG_LIMIT(single))
  _requires(minus <= 1 && single <= 1)
  _ensures((_specint)return == (_specint)minus * (single != 0 ? 2147483648 : 9223372036854775808) +
                               (_specint)p * (single != 0 ? 8388608 : 4503599627370496) + (_specint)m)
{
  if (single != 0U) return (uint64_t)minus * 2147483648U + (uint64_t)(uint32_t)p * 8388608U + m;
  return (uint64_t)minus * 9223372036854775808U + (uint64_t)(uint32_t)p * 4503599627370496U + m;
}

/* Rust's `dec2flt` on s[0..n): false when the text is not a float. Otherwise *bits is the float's bit pattern
 * (binary32 in the low 32 bits when single). dig is scratch for the slow path; its contents do not matter. */
static inline bool femu_dec2flt_bits(_array const uint8_t *s, size_t n, uint32_t single, _array const uint64_t *hi5,
                                     _array const uint64_t *lo5, _array uint8_t *dig, _out uint64_t *bits)
  _requires(n <= s._length && hi5._length == 651 && lo5._length == 651 && dig._length == 768 && single <= 1)
  _ensures(return == (FEMU_DEC2FLT_SHAPE(s, n) != 0))
  _ensures(!return ==> *bits == 0)
  _ensures(single != 0 ==> *bits < 4294967296)
  /* A minus sign, and nothing else, sets the sign bit. */
  _ensures(return ==> (*bits >= (single != 0 ? 2147483648 : 9223372036854775808)) == (s[0] == 45))
  /* Infinity and nan are exact bit patterns (nan as Rust's f64::NAN, its sign bit set by a minus). */
  _ensures(FEMU_DEC2FLT_SHAPE(s, n) == 2 ==>
           (_specint)*bits == (s[0] == 45 ? (single != 0 ? 2147483648 : 9223372036854775808) : 0) +
                              (single != 0 ? 2139095040 : 9218868437227405312))
  _ensures(FEMU_DEC2FLT_SHAPE(s, n) == 3 ==>
           (_specint)*bits == (s[0] == 45 ? (single != 0 ? 2147483648 : 9223372036854775808) : 0) +
                              (single != 0 ? 2143289344 : 9221120237041090560))
{
  *bits = 0U;
  if (n == 0U) return false;
  uint8_t c0 = s[0];
  uint32_t minus = c0 == 45U ? 1U : 0U;
  size_t a = (c0 == 45U || c0 == 43U) ? 1U : 0U;
  if (a == n) return false;
  size_t ie = femu_dec2flt_digits_end(s, n, a);
  size_t fe = femu_dec2flt_frac_end(s, n, ie);
  if (ie == a && fe - ie <= 1U) {
    uint32_t special = femu_dec2flt_special(s, a, n);
    if (special == 0U) return false;
    uint64_t quiet = single != 0U ? 4194304U : 2251799813685248U;
    uint64_t low = special == 2U ? quiet : 0U;
    *bits = femu_dec2flt_pack(minus, single != 0U ? 255 : 2047, low, single);
    return true;
  }
  int32_t e = 0;
  if (!femu_dec2flt_tail(s, n, fe, &e)) return false;
  size_t fa = fe == ie ? ie : ie + 1U;
  uint64_t m = 0U;
  int32_t p = femu_dec2flt_value(s, a, ie, fa, fe, e, single, hi5, lo5, dig, &m);
  *bits = femu_dec2flt_pack(minus, p, m, single);
  return true;
}

#endif
