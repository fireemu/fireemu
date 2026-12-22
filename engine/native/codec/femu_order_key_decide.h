#ifndef FEMU_ORDER_KEY_DECIDE_H
#define FEMU_ORDER_KEY_DECIDE_H
/* Decisions of the Firestore Value conversion (femu_order_key.c) over scalars, proved with C-with-PAL
 * (scripts/verify-pal.sh). The conversion keeps the arena and the linked lists. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The class of a google.firestore.v1.Value by its active field number: 0 missing, 1 null (11), 2 boolean (1),
 * 3 integer (2), 4 double (3), 5 string (17), 6 bytes (18), 7 reference (5), 8 timestamp (10), 9 geo point (8),
 * 10 array (9), 11 map (6), 12 unsupported (19..22). */
static inline uint8_t femu_ok_value_class(uint32_t fno)
  _ensures(return <= 12)
  _ensures(return == (fno == 11 ? 1 : (fno == 1 ? 2 : (fno == 2 ? 3 : (fno == 3 ? 4 : (fno == 17 ? 5 : (fno == 18 ? 6 :
                      (fno == 5 ? 7 : (fno == 10 ? 8 : (fno == 8 ? 9 : (fno == 9 ? 10 : (fno == 6 ? 11 :
                      ((fno >= 19 && fno <= 22) ? 12 : 0)))))))))))))
{
  if (fno == 11U) return 1U;
  if (fno == 1U) return 2U;
  if (fno == 2U) return 3U;
  if (fno == 3U) return 4U;
  if (fno == 17U) return 5U;
  if (fno == 18U) return 6U;
  if (fno == 5U) return 7U;
  if (fno == 10U) return 8U;
  if (fno == 8U) return 9U;
  if (fno == 9U) return 10U;
  if (fno == 6U) return 11U;
  if (fno >= 19U && fno <= 22U) return 12U;
  return 0U;
}

/* Whether a Timestamp lies in 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59.999999999Z. */
static inline bool femu_ok_timestamp_ok(int64_t sec, int32_t ns)
  _ensures(return == (sec >= -62135596800 && sec <= 253402300799 && ns >= 0 && ns < 1000000000))
{
  return sec >= -62135596800LL && sec <= 253402300799LL && ns >= 0 && ns < 1000000000;
}

/* One element of a vector's value array by its active field number: 0 missing (0), 1 a double (3), 2 an integer (2),
 * 3 anything else (invalid vector). */
static inline uint8_t femu_ok_vector_dim(uint32_t fno)
  _ensures(return == (fno == 0 ? 0 : (fno == 3 ? 1 : (fno == 2 ? 2 : 3))))
{
  if (fno == 0U) return 0U;
  if (fno == 3U) return 1U;
  if (fno == 2U) return 2U;
  return 3U;
}

/* The end of encoding a key into a buffer measured beforehand: 0 written in full, 1 no buffer (out of memory),
 * 2 the encoder wrote another length than measured (invalid input). */
static inline uint8_t femu_ok_emit_outcome(bool allocated, size_t written, size_t exact)
  _ensures(return == (!allocated ? 1 : (written != exact ? 2 : 0)))
{
  if (!allocated) return 1U;
  if (written != exact) return 2U;
  return 0U;
}

_include_pulse(FemuI64Key,
  (* The 80-bit key of an int64 with magnitude m >= 1 whose top bit is msb. E is the IEEE 754 double with the same
     exponent and the first 52 bits after the top one; the bits below them are the rest. *)
  let exponent (msb: nat) : int = (msb + 1023) * pow2 52
  let fraction (m msb: nat) : int =
    (if msb <= 52 then m * pow2 (52 - msb) else m / pow2 (msb - 52)) - pow2 52
  let rest (m msb: nat) : int = if msb <= 52 then 0 else m % pow2 (msb - 52)
  (* Positive: the sign bit set above E, then the rest. Negative: the complement, so a larger magnitude sorts lower. *)
  let high_pos (m msb: nat) : int = pow2 63 + exponent msb + fraction m msb
  let high_neg (m msb: nat) : int = pow2 63 - 1 - exponent msb - fraction m msb - (if rest m msb = 0 then 0 else 1)
  let low_neg (m msb: nat) : int = if rest m msb = 0 then 0 else pow2 (msb - 52) - rest m msb
  (* n is m scaled so that its top bit is bit 63. *)
  let normal (m msb: nat) : Lemma (requires msb <= 63 /\ m < pow2 (msb + 1) /\ pow2 msb <= m)
      (ensures (let u = pow2 (63 - msb) in let n = m * u in
                u >= 1 /\ n < pow2 64 /\ n >= pow2 63
                /\ n / 2048 == fraction m msb + pow2 52 /\ n / 2048 >= pow2 52 /\ n / 2048 < pow2 53
                /\ (n % 2048) / u == rest m msb
                /\ (n % 2048 = 0 <==> rest m msb = 0)
                /\ (n % 2048 <> 0 ==> (2048 - n % 2048) / u == low_neg m msb)
                /\ rest m msb < 2048 /\ low_neg m msb <= 2048
                /\ pow2 63 == 9223372036854775808
                /\ (msb + 1022) * 4503599627370496 < 4895412794951729152
                /\ (msb + 1022) * 4503599627370496 + n / 2048 == exponent msb + fraction m msb
                /\ exponent msb + fraction m msb < 4899916394579099648
                /\ exponent msb + fraction m msb > 0)) =
    assert_norm (pow2 52 = 4503599627370496);
    assert_norm (pow2 53 = 9007199254740992);
    let u = pow2 (63 - msb) in
    FStar.Math.Lemmas.pow2_plus (msb + 1) (63 - msb);
    FStar.Math.Lemmas.pow2_plus msb (63 - msb);
    FStar.Math.Lemmas.lemma_mult_lt_right u m (pow2 (msb + 1));
    FStar.Math.Lemmas.lemma_mult_le_right u (pow2 msb) m;
    assert_norm (pow2 11 = 2048);
    assert_norm (pow2 63 = 2048 * pow2 52);
    assert_norm (pow2 64 = 2048 * pow2 53);
    if msb <= 52 then begin
      let e = m * pow2 (52 - msb) in
      FStar.Math.Lemmas.pow2_plus (52 - msb) 11;
      FStar.Math.Lemmas.paren_mul_right m (pow2 (52 - msb)) 2048;
      FStar.Math.Lemmas.cancel_mul_div e 2048;
      FStar.Math.Lemmas.cancel_mul_mod e 2048;
      FStar.Math.Lemmas.small_div 0 u
    end else begin
      let v = pow2 (msb - 52) in
      let r = m % v in
      FStar.Math.Lemmas.pow2_plus (msb - 52) (63 - msb);
      FStar.Math.Lemmas.pow2_le_compat 11 (msb - 52);
      FStar.Math.Lemmas.modulo_scale_lemma m u v;
      FStar.Math.Lemmas.division_multiplication_lemma (m * u) u v;
      FStar.Math.Lemmas.cancel_mul_div m u;
      FStar.Math.Lemmas.cancel_mul_div r u;
      FStar.Math.Lemmas.distributivity_sub_left v r u;
      FStar.Math.Lemmas.cancel_mul_div (v - r) u
    end
  let shift_one (k: nat) : Lemma (requires k < 64) (ensures FStar.UInt.shift_left #64 1 k == pow2 k /\ pow2 k < pow2 64) =
    FStar.UInt.shift_left_value_lemma #64 1 k;
    FStar.Math.Lemmas.pow2_lt_compat 64 k;
    FStar.Math.Lemmas.small_mod (pow2 k) (pow2 64)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_I64_KEY(f, m, msb) ((_specint)_inline_pulse(FemuI64Key.f (UInt64.v $(m)) (UInt32.v $(msb))))
#define FEMU_I64_TOP(m, msb) (_Bool)_inline_pulse(UInt32.v $(msb) <= 63 && pow2 (UInt32.v $(msb)) <= UInt64.v $(m) && UInt64.v $(m) < pow2 (UInt32.v $(msb) + 1))

/* 2^k. */
static inline uint64_t femu_pow2_u64(uint32_t k)
  _requires(k <= 63)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) = pow2 (UInt32.v $(k))))
{
  _ghost_stmt(FemuI64Key.shift_one (UInt32.v $(k)));
  return 1ULL << k;
}

/* The number key of an int64 of magnitude `mag` with top bit `msb`: returns bits 79..16 (2^63 for zero), with bits 15..0
 * (the magnitude bits below the 53 of the return value, complemented when negative) in `*low`. */
static inline uint64_t femu_i64_key(bool negative, uint64_t mag, uint32_t msb, _out uint16_t *low)
  _requires(mag == 0 || FEMU_I64_TOP(mag, msb))
  _ensures(mag == 0 ==> (return == 9223372036854775808ULL && *low == 0))
  _ensures((mag != 0 && !negative) ==> (_specint)return == FEMU_I64_KEY(high_pos, mag, msb))
  _ensures((mag != 0 && !negative) ==> (_specint)*low == FEMU_I64_KEY(rest, mag, msb))
  _ensures((mag != 0 && negative) ==> (_specint)return == FEMU_I64_KEY(high_neg, mag, msb))
  _ensures((mag != 0 && negative) ==> (_specint)*low == FEMU_I64_KEY(low_neg, mag, msb))
  _ensures((mag != 0 && !negative) ==> return > 9223372036854775808ULL)
  _ensures((mag != 0 && negative) ==> return < 9223372036854775808ULL)
{
  *low = 0U;
  if (mag == 0ULL) return 9223372036854775808ULL;
  /* The magnitude with its top bit moved to bit 63: the first 53 bits make the number, the last 11 the rest. */
  _ghost_stmt(FemuI64Key.normal (UInt64.v $(mag)) (UInt32.v $(msb)));
  uint64_t unit = femu_pow2_u64(63U - msb);
  uint64_t normal = mag * unit;
  uint64_t dropped = normal % 2048ULL;
  /* (msb + 1023) * 2^52 plus the fraction: the top bit of normal / 2048 is the last 1 of the exponent. */
  uint64_t number = ((uint64_t)msb + 1022ULL) * 4503599627370496ULL + normal / 2048ULL;
  if (!negative) {
    *low = (uint16_t)(dropped / unit);
    return 9223372036854775808ULL + number;
  }
  if (dropped == 0ULL) return 9223372036854775807ULL - number;
  *low = (uint16_t)((2048ULL - dropped) / unit);
  return 9223372036854775806ULL - number;
}

/* --- Numeric document IDs --- */

/* The order of a reference puts the numeric IDs, written `__id<int64>__`, before every string ID and in the order of
 * their numbers. `value` is the number of the digits in `i..e` (once it passes 2^63 it is kept). */
_include_pulse(OrderNumericId,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (i e: nat) (acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if acc > 9223372036854775808 || i >= e || i >= S.length s then acc
    else value s (i + 1) e (acc * 10 + FStar.UInt8.v (S.index s i) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The segment starts with `__id`, ends with `__` and has a byte between them. */
#define FEMU_OK_ID_FRAME(s, n) \
  (n >= 7 && s[0] == 95 && s[1] == 95 && s[2] == 105 && s[3] == 100 && s[n - 2] == 95 && s[n - 1] == 95)
#define FEMU_OK_ID_NEGATIVE(s, n) (n >= 7 && s[4] == 45)
/* Where the digits start: after the `-` of a negative number. */
#define FEMU_OK_ID_FIRST(s, n) (FEMU_OK_ID_NEGATIVE(s, n) ? 5 : 4)
#define FEMU_OK_ID_VALUE(s, n) \
  ((_specint)_inline_pulse(OrderNumericId.value (reveal val_s) (if SizeT.v $(n) >= 5 && Seq.length (reveal val_s) > 4 && UInt8.v (Seq.index (reveal val_s) 4) = 45 then 5 else 4) (if SizeT.v $(n) >= 2 then SizeT.v $(n) - 2 else 0) 0))

/* Whether the path segment `s[0..n)` is a numeric ID in its one canonical spelling: `__id`, an int64 in decimal
 * without `+`, leading zeros or `-0`, and `__`. `*key` is then the number plus 2^63, whose unsigned order is the order
 * of the numbers. Any other spelling is a string ID, so two different segments never share a key. */
static inline bool femu_ok_numeric_id(_array const uint8_t *s, size_t n, _out uint64_t *key)
  _requires(n <= s._length)
  _ensures(return == (FEMU_OK_ID_FRAME(s, n) && FEMU_OK_ID_FIRST(s, n) < n - 2 &&
                      _forall(size_t j, (FEMU_OK_ID_FIRST(s, n) <= j && j < n - 2) ==> (s[j] >= 48 && s[j] <= 57)) &&
                      (s[FEMU_OK_ID_FIRST(s, n)] == 48 ==> (n == 7)) &&
                      FEMU_OK_ID_VALUE(s, n) <= (FEMU_OK_ID_NEGATIVE(s, n) ? 9223372036854775808ULL : 9223372036854775807ULL)))
  _ensures(return ==> (_specint)*key == (FEMU_OK_ID_NEGATIVE(s, n) ? 9223372036854775808ULL - FEMU_OK_ID_VALUE(s, n)
                                                                   : 9223372036854775808ULL + FEMU_OK_ID_VALUE(s, n)))
  _ensures(!return ==> *key == 0)
{
  *key = 0U;
  if (n < 7U) return false;
  if (s[0] != 95U || s[1] != 95U || s[2] != 105U || s[3] != 100U || s[n - 2U] != 95U || s[n - 1U] != 95U) return false;
  bool negative = s[4] == 45U;
  size_t first = negative ? 5U : 4U;
  size_t end = n - 2U;
  if (first >= end) return false;
  if (s[first] == 48U && n != 7U) return false;
  uint64_t limit = negative ? 9223372036854775808ULL : 9223372036854775807ULL;
  uint64_t acc = 0U;
  size_t i = first;
  while (i < end)
    _invariant(n >= 7 && n <= s._length && end == n - 2 && first <= i && i <= end && first < end)
    _invariant(first == FEMU_OK_ID_FIRST(s, n) && negative == FEMU_OK_ID_NEGATIVE(s, n))
    _invariant(limit == (negative ? 9223372036854775808ULL : 9223372036854775807ULL) && acc <= limit && *key == 0)
    _invariant(_forall(size_t j, (first <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _invariant(FEMU_OK_ID_VALUE(s, n) ==
               (_specint)_inline_pulse(OrderNumericId.value (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (UInt64.v $(acc))))
    _decreases(end - i)
  {
    uint8_t c = s[i];
    if (c < 48U || c > 57U) return false;
    uint64_t d = (uint64_t)(c - 48U);
    if (acc > (limit - d) / 10U) return false;
    acc = acc * 10U + d;
    i++;
  }
  *key = negative ? 9223372036854775808ULL - acc : 9223372036854775808ULL + acc;
  return true;
}

/* The end of the path segment that starts at `at`: the next slash, or `n`. The search stops after 27 bytes, one more
 * than the longest numeric ID, because only numeric IDs need the end. */
static inline size_t femu_ok_numeric_id_end(_array const uint8_t *s, size_t n, size_t at)
  _requires(n <= s._length && at <= n)
  _ensures(at <= return && return <= n && return - at <= 27)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> s[j] != 47))
  _ensures(return == n || return - at == 27 || s[return] == 47)
{
  size_t stop = n - at > 27U ? at + 27U : n;
  size_t i = at;
  while (i < stop)
    _invariant(n <= s._length && at <= i && i <= stop && stop <= n)
    _invariant(stop - at <= 27 && (stop == n || stop - at == 27))
    _invariant(_forall(size_t j, (at <= j && j < i) ==> s[j] != 47))
    _decreases(stop - i)
  {
    if (s[i] == 47U) return i;
    i++;
  }
  return stop;
}

#endif
