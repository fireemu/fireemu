#ifndef FEMU_CEL_JAVA_H
#define FEMU_CEL_JAVA_H
/* Decisions of Security Rules values that follow the Java runtime production evaluates them with: `String.trim`,
 * `Math.round`, the double to long conversion, the text `Double.parseDouble` reads and comparisons with NaN, proved with
 * C-with-PAL (scripts/verify-pal.sh). PAL has no conversion between double and int64_t, so doubles are their bits. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Where the text left by `String.trim` starts: past the leading bytes up to U+0020, or `n` when there is no other. */
static inline size_t femu_cel_trim_start(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> s[j] <= 32))
  _ensures(return < n ==> s[return] > 32)
{
  size_t at = 0U;
  while (at < n)
    _invariant(s._length == n && at <= n)
    _invariant(_forall(size_t j, j < at ==> s[j] <= 32))
    _decreases(n - at)
  {
    if (s[at] > 32U) return at;
    at = at + 1U;
  }
  return n;
}

/* Where the text left by `String.trim` ends: before the trailing bytes up to U+0020, but not before `start`. */
static inline size_t femu_cel_trim_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(s._length == n && start <= n)
  _ensures(start <= return && return <= n)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> s[j] <= 32))
  _ensures(return > start ==> s[return - 1] > 32)
{
  size_t at = n;
  while (at > start)
    _invariant(s._length == n && start <= at && at <= n)
    _invariant(_forall(size_t j, (at <= j && j < n) ==> s[j] <= 32))
    _decreases(at)
  {
    if (s[at - 1U] > 32U) return at;
    at = at - 1U;
  }
  return start;
}

/* Whether `<` (0), `<=` (1), `>` (2) or `>=` (3) holds for a comparison result; none holds for `unordered` values. */
static inline bool femu_cel_order_holds(uint32_t relation, bool unordered, int cmp)
  _requires(relation <= 3)
  _ensures(return == (!unordered && (relation == 0 ? cmp < 0 : relation == 1 ? cmp <= 0 : relation == 2 ? cmp > 0 : cmp >= 0)))
{
  if (unordered) return false;
  if (relation == 0U) return cmp < 0;
  if (relation == 1U) return cmp <= 0;
  if (relation == 2U) return cmp > 0;
  return cmp >= 0;
}

_include_pulse(CelJavaLong,
  module M = FStar.Math.Lemmas
  (* A double with bits b is the sign times mant b * 2^(scale b - 1075), infinities included (their scale is past every
     finite one). *)
  let expo (b: nat) : nat = (b / 4503599627370496) % 2048
  let frac (b: nat) : nat = b % 4503599627370496
  let scale (b: nat) : nat = if expo b = 0 then 1 else expo b
  let mant (b: nat) : nat = if expo b = 0 then frac b else frac b + 4503599627370496
  let negative (b: nat) = b >= 9223372036854775808
  let nan (b: nat) = expo b = 2047 && frac b > 0
  let signed neg (m: int) : int = if neg then 0 - m else m
  let clamp (x: int) : int =
    if x > 9223372036854775807 then 9223372036854775807
    else if x < (0 - 9223372036854775808) then (0 - 9223372036854775808) else x
  (* The value held within long, after dropping its fraction toward zero, or when `near` after taking the floor of the
     value plus one half. *)
  let whole neg (m e: nat) near : int =
    if e >= 1075 then clamp (signed neg (m * pow2 (e - 1075)))
    else if near then (if e = 0 then 0 else clamp ((signed neg m + pow2 (1074 - e)) / pow2 (1075 - e)))
    else clamp (signed neg (m / pow2 (1075 - e)))
  (* Java: Math.round (`near`) and the narrowing cast d2l; both take NaN to 0. *)
  let to_long (b: nat) near : int = if nan b then 0 else whole (negative b) (mant b) (scale b) near
  (* The floor of a negative quotient, through the quotient of its magnitude. *)
  let floor_neg (m h: nat) : Lemma (requires h >= 1)
    (ensures (0 - m + h) / (2 * h) == 0 - ((m + h - 1) / (2 * h))) =
    let d : pos = 2 * h in
    let a : nat = m + h - 1 in
    let q = a / d in
    let r = a % d in
    M.lemma_div_mod a d;
    M.lemma_div_plus (d - 1 - r) (0 - q) d;
    M.small_div (d - 1 - r) d;
    FStar.Pervasives.assert_spinoff (0 - m + h == (d - 1 - r) + (0 - q) * d)
  let large neg (m e: nat) near : Lemma (requires m >= 4503599627370496 /\ e >= 1086)
    (ensures whole neg m e near == (if neg then (0 - 9223372036854775808) else 9223372036854775807)) =
    M.pow2_le_compat (e - 1075) 11;
    assert_norm (4503599627370496 * pow2 11 == 9223372036854775808);
    M.lemma_mult_le_right (pow2 (e - 1075)) 4503599627370496 m;
    M.lemma_mult_le_left 4503599627370496 (pow2 11) (pow2 (e - 1075))
  let left neg (m e: nat) near : Lemma (requires m < 9007199254740992 /\ e >= 1075 /\ e <= 1085)
    (ensures m * pow2 (e - 1075) < 9223372036854775808 /\ whole neg m e near == signed neg (m * pow2 (e - 1075))) =
    M.pow2_le_compat 10 (e - 1075);
    assert_norm (9007199254740992 * pow2 10 == 9223372036854775808);
    M.lemma_mult_le_left m (pow2 (e - 1075)) (pow2 10);
    M.lemma_mult_lt_right (pow2 10) m 9007199254740992
  let tiny neg (m e: nat) near : Lemma (requires m < 9007199254740992 /\ e >= 1 /\ e <= 1020)
    (ensures whole neg m e near == 0) =
    let s : pos = 1075 - e in
    M.pow2_le_compat (s - 1) 54;
    assert_norm (pow2 54 == 18014398509481984);
    M.pow2_double_mult (s - 1);
    M.small_div m (pow2 s);
    M.small_div (m + pow2 (s - 1)) (pow2 s);
    M.small_div (0 - m + pow2 (s - 1)) (pow2 s)
  let bias neg near (h: nat) : int = if near then (if neg then h - 1 else h) else 0
  let right neg (m e: nat) near : Lemma (requires m < 9007199254740992 /\ e >= 1021 /\ e <= 1074)
    (ensures pow2 (1074 - e) >= 1 /\ pow2 (1074 - e) <= 9007199254740992 /\ bias neg near (pow2 (1074 - e)) >= 0
             /\ (m + bias neg near (pow2 (1074 - e))) / pow2 (1075 - e) < 9223372036854775808
             /\ whole neg m e near == signed neg ((m + bias neg near (pow2 (1074 - e))) / pow2 (1075 - e))) =
    let h : pos = pow2 (1074 - e) in
    M.pow2_le_compat 53 (1074 - e);
    assert_norm (pow2 53 == 9007199254740992);
    M.pow2_double_mult (1074 - e);
    M.lemma_div_le (m + bias neg near h) 18014398509481984 (2 * h);
    M.lemma_div_le 18014398509481984 18014398509481984 (2 * h);
    M.lemma_div_le (m + bias neg near h) ((m + bias neg near h) * (2 * h)) (2 * h);
    M.cancel_mul_div (m + bias neg near h) (2 * h);
    floor_neg m h
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_CEL_JAVA_WHOLE(neg, m, e, near) \
  ((_specint)_inline_pulse(CelJavaLong.whole $(neg) (UInt64.v $(m)) (UInt32.v $(e)) $(near)))

/* A long from its sign and a magnitude below 2^63. */
static inline int64_t femu_cel_signed_i64(bool negative, uint64_t magnitude)
  _requires(magnitude < 9223372036854775808ULL)
  _ensures((_specint)return == (negative ? 0 - (_specint)magnitude : (_specint)magnitude))
{
  int64_t v = (int64_t)magnitude;
  if (negative) return -v;
  return v;
}

/* The long of a value below 2^53 with a fraction: `mant` * 2^(`scale` - 1075) for a scale of 1021 to 1074. */
static inline int64_t femu_cel_fraction_to_i64(bool negative, uint64_t mant, uint32_t scale, bool to_nearest)
  _requires(mant < 9007199254740992ULL && scale >= 1021 && scale <= 1074)
  _ensures((_specint)return == FEMU_CEL_JAVA_WHOLE(negative, mant, scale, to_nearest))
{
  _ghost_stmt(CelJavaLong.right $(negative) (UInt64.v $(mant)) (UInt32.v $(scale)) $(to_nearest));
  uint64_t half = 1ULL << (1074U - scale);
  uint64_t bias = 0U;
  if (to_nearest) {
    if (negative) bias = half - 1U;
    else bias = half;
  }
  uint64_t magnitude = (mant + bias) >> (1075U - scale);
  return femu_cel_signed_i64(negative, magnitude);
}

/* The long of the value `mant` * 2^(`scale` - 1075), the mantissa having its leading bit when the scale is past 1. */
static inline int64_t femu_cel_scaled_to_i64(bool negative, uint64_t mant, uint32_t scale, bool to_nearest)
  _requires(mant < 9007199254740992ULL && scale >= 1 && scale <= 2047 && (scale > 1 ==> mant >= 4503599627370496ULL))
  _ensures((_specint)return == FEMU_CEL_JAVA_WHOLE(negative, mant, scale, to_nearest))
{
  if (scale >= 1086U) {
    _ghost_stmt(CelJavaLong.large $(negative) (UInt64.v $(mant)) (UInt32.v $(scale)) $(to_nearest));
    if (negative) return -9223372036854775807LL - 1LL;
    return 9223372036854775807LL;
  }
  if (scale >= 1075U) {
    _ghost_stmt(CelJavaLong.left $(negative) (UInt64.v $(mant)) (UInt32.v $(scale)) $(to_nearest));
    uint64_t magnitude = mant << (scale - 1075U);
    return femu_cel_signed_i64(negative, magnitude);
  }
  if (scale <= 1020U) {
    _ghost_stmt(CelJavaLong.tiny $(negative) (UInt64.v $(mant)) (UInt32.v $(scale)) $(to_nearest));
    return 0;
  }
  return femu_cel_fraction_to_i64(negative, mant, scale, to_nearest);
}

/* The long Java's `Math.round` (`to_nearest`) or its narrowing cast gives for the double with these bits. */
static inline int64_t femu_cel_f64_to_i64(uint64_t bits, bool to_nearest)
  _ensures((_specint)return == (_specint)_inline_pulse(CelJavaLong.to_long (UInt64.v $(bits)) $(to_nearest)))
{
  bool negative = bits >= 9223372036854775808ULL;
  uint32_t expo = (uint32_t)((bits / 4503599627370496ULL) % 2048ULL);
  uint64_t frac = bits % 4503599627370496ULL;
  if (expo == 2047U && frac > 0U) return 0;
  if (expo == 0U) return femu_cel_scaled_to_i64(negative, frac, 1U, to_nearest);
  return femu_cel_scaled_to_i64(negative, frac + 4503599627370496ULL, expo, to_nearest);
}

_include_pulse(CelJavaText,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let dec (c: int) = c >= 48 && c <= 57
  let hex (c: int) = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
  let rec run (s: S.seq FStar.UInt8.t) (n: nat) h (i: nat) : Tot (r: nat{r >= i}) (decreases (if i < n then n - i else 0)) =
    if i < n && (if h then hex (at s i) else dec (at s i)) then run s n h (i + 1) else i
  let rec run_at (s: S.seq FStar.UInt8.t) (n: nat) h (i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k
              /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==>
                    (if h then hex (at s (FStar.SizeT.v j)) else dec (at s (FStar.SizeT.v j))))
              /\ (k = n \/ not (if h then hex (at s k) else dec (at s k))))
    (ensures run s n h i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (if h then hex (at s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))
                                                    else dec (at s (FStar.SizeT.v (FStar.SizeT.uint_to_t i))));
                   run_at s n h (i + 1) k)
  (* 0x, hexadecimal digits with at most one point and at least one digit, then the exponent, which is not optional:
     p, a sign or none, and decimal digits up to the end. *)
  let hex_float (s: S.seq FStar.UInt8.t) (n: nat) =
    n >= 2 && at s 0 = 48 && (at s 1 = 120 || at s 1 = 88) &&
    (let whole = run s n (0 = 0) 2 in
     let point = whole < n && at s whole = 46 in
     let last = (if point then run s n (0 = 0) (whole + 1) else whole) in
     let digits = (if point then last - 3 else last - 2) in
     digits >= 1 && last < n && (at s last = 112 || at s last = 80) &&
     (let e = (if last + 1 < n && (at s (last + 1) = 43 || at s (last + 1) = 45) then last + 2 else last + 1) in
      e < n && run s n (0 = 1) e = n))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Where the run of digits from `start` ends: hexadecimal digits when `hex`, else decimal ones. */
static inline size_t femu_cel_digit_run(_array const uint8_t *s, size_t n, bool hex, size_t start)
  _requires(s._length == n && start <= n)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = CelJavaText.run (reveal val_s) (SizeT.v $(n)) $(hex) (SizeT.v $(start))))
{
  size_t at = start;
  while (at < n && ((s[at] >= 48U && s[at] <= 57U) ||
                    (hex && ((s[at] >= 65U && s[at] <= 70U) || (s[at] >= 97U && s[at] <= 102U)))))
    _invariant(s._length == n && start <= at && at <= n)
    _invariant(_forall(size_t j, (start <= j && j < at) ==> ((s[j] >= 48 && s[j] <= 57) ||
               (hex && ((s[j] >= 65 && s[j] <= 70) || (s[j] >= 97 && s[j] <= 102))))))
    _decreases(n - at)
  {
    at = at + 1U;
  }
  _ghost_stmt(CelJavaText.run_at (reveal val_s) (SizeT.v $(n)) $(hex) (SizeT.v $(start)) (SizeT.v $(at)));
  return at;
}

/* Whether an unsigned text without a type suffix is a hexadecimal floating-point literal of Java. */
static inline bool femu_cel_hex_float(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures((_Bool)_inline_pulse($(return) == CelJavaText.hex_float (reveal val_s) (SizeT.v $(n))))
{
  if (n < 2U) return false;
  if (s[0] != 48U) return false;
  if (s[1] != 120U && s[1] != 88U) return false;
  size_t last = femu_cel_digit_run(s, n, true, 2U);
  size_t digits = last - 2U;
  if (last < n && s[last] == 46U) {
    last = femu_cel_digit_run(s, n, true, last + 1U);
    digits = last - 3U;
  }
  if (digits == 0U || last == n) return false;
  if (s[last] != 112U && s[last] != 80U) return false;
  size_t exponent = last + 1U;
  if (exponent < n && (s[exponent] == 43U || s[exponent] == 45U)) exponent = exponent + 1U;
  if (exponent == n) return false;
  size_t end = femu_cel_digit_run(s, n, false, exponent);
  return end == n;
}

#define FEMU_CEL_JAVA_NAN(s, n) (n == 3 && s[0] == 78 && s[1] == 97 && s[2] == 78)
#define FEMU_CEL_JAVA_INFINITY(s, n) (n == 8 && s[0] == 73 && s[1] == 110 && s[2] == 102 && s[3] == 105 && s[4] == 110 && \
                                      s[5] == 105 && s[6] == 116 && s[7] == 121)

/* What `Double.parseDouble` reads in an unsigned trimmed text: 1 `NaN`, 2 `Infinity`, 3 a text that must be a decimal
 * literal (it starts with a digit or a point), 0 nothing. The names are case sensitive. */
static inline uint8_t femu_cel_java_double_kind(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return == (FEMU_CEL_JAVA_NAN(s, n) ? 1 : FEMU_CEL_JAVA_INFINITY(s, n) ? 2 :
                      (n > 0 && ((s[0] >= 48 && s[0] <= 57) || s[0] == 46)) ? 3 : 0))
{
  if (n == 0U) return 0U;
  if (n == 3U && s[0] == 78U && s[1] == 97U && s[2] == 78U) return 1U;
  if (n == 8U && s[0] == 73U && s[1] == 110U && s[2] == 102U && s[3] == 105U && s[4] == 110U && s[5] == 105U &&
      s[6] == 116U && s[7] == 121U) return 2U;
  if ((s[0] >= 48U && s[0] <= 57U) || s[0] == 46U) return 3U;
  return 0U;
}

/* The length of a floating-point literal without its type suffix, one of `f`, `F`, `d` and `D`. */
static inline size_t femu_cel_java_suffix_start(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return == ((n > 0 && (s[n - 1] == 102 || s[n - 1] == 70 || s[n - 1] == 100 || s[n - 1] == 68)) ? n - 1 : n))
{
  if (n == 0U) return 0U;
  uint8_t c = s[n - 1U];
  if (c == 102U || c == 70U || c == 100U || c == 68U) return n - 1U;
  return n;
}

/* Append a digit to the mantissa of a hexadecimal literal. Once 57 bits are held a further digit only marks the lowest
 * bit when it is not zero, which keeps the rounding of the whole literal; the caller then scales the value instead. */
static inline uint64_t femu_cel_hex_append(uint64_t mant, uint8_t digit)
  _requires(mant < 1152921504606846976ULL && digit < 16)
  _ensures(return < 1152921504606846976ULL)
  _ensures(mant < 72057594037927936ULL ==> (_specint)return == 16 * (_specint)mant + digit)
  _ensures(mant >= 72057594037927936ULL ==> return == ((digit != 0 && mant % 2 == 0) ? mant + 1 : mant))
{
  if (mant < 72057594037927936ULL) return mant * 16U + digit;
  if (digit != 0U && mant % 2U == 0U) return mant + 1U;
  return mant;
}

/* The bits a double cannot hold of `mant` * 2^`exponent`: the fewest that leave 53 bits and no unit below 2^-1074, or 61
 * when that takes as many, where nothing is left. */
static inline uint32_t femu_cel_hex_excess(uint64_t mant, int64_t exponent)
  _requires(mant < 1152921504606846976ULL && exponent >= -4000000000000000000LL && exponent <= 4000000000000000000LL)
  _ensures(return <= 61)
  _ensures(return < 61 ==> ((mant >> return) < 9007199254740992ULL && exponent + return >= -1074))
  _ensures(return > 0 ==> ((mant >> (return - 1)) >= 9007199254740992ULL || exponent + return - 1 < -1074))
{
  uint32_t excess = 0U;
  while (excess < 61U && ((mant >> excess) >= 9007199254740992ULL || exponent + (int64_t)excess < -1074))
    _invariant(excess <= 61)
    _invariant(excess > 0 ==> ((mant >> (excess - 1)) >= 9007199254740992ULL || exponent + excess - 1 < -1074))
    _decreases(61 - excess)
  {
    excess = excess + 1U;
  }
  return excess;
}

/* `value` / `unit` to the nearest integer, a tie going to the even one. */
static inline uint64_t femu_cel_nearest_even(uint64_t value, uint64_t unit)
  _requires(value < 1152921504606846976ULL && unit >= 1 && unit <= 2305843009213693952ULL)
  _ensures(2 * ((_specint)value - (_specint)return * (_specint)unit) <= (_specint)unit)
  _ensures(2 * ((_specint)return * (_specint)unit - (_specint)value) <= (_specint)unit)
  _ensures((2 * ((_specint)value - (_specint)return * (_specint)unit) == (_specint)unit ||
            2 * ((_specint)return * (_specint)unit - (_specint)value) == (_specint)unit) ==> return % 2 == 0)
{
  uint64_t whole = value / unit;
  uint64_t rest = value % unit;
  _ghost_stmt(FStar.Math.Lemmas.lemma_div_mod (UInt64.v $(value)) (UInt64.v $(unit)));
  _ghost_stmt(FStar.Math.Lemmas.distributivity_add_left (UInt64.v $(value) / UInt64.v $(unit)) 1 (UInt64.v $(unit)));
  if (rest > unit - rest) return whole + 1U;
  if (rest == unit - rest && whole % 2U == 1U) return whole + 1U;
  return whole;
}

/* The value of a hexadecimal digit, or 16 for any other byte. */
static inline uint8_t femu_cel_hex_digit(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : (c >= 65 && c <= 70) ? c - 55 : (c >= 97 && c <= 102) ? c - 87 : 16))
{
  if (c >= 48U && c <= 57U) return (uint8_t)(c - 48U);
  if (c >= 65U && c <= 70U) return (uint8_t)(c - 55U);
  if (c >= 97U && c <= 102U) return (uint8_t)(c - 87U);
  return 16U;
}

/* Append a decimal digit to the magnitude of an exponent, which stays at 10^17 once it reaches it: no literal is long
 * enough to bring such an exponent back into the range of a double. */
static inline int64_t femu_cel_exponent_append(int64_t magnitude, uint8_t digit)
  _requires(magnitude >= 0 && magnitude <= 100000000000000000LL && digit < 10)
  _ensures(return == (10 * magnitude + digit > 100000000000000000LL ? 100000000000000000LL : 10 * magnitude + digit))
{
  int64_t next = magnitude * 10 + (int64_t)digit;
  if (next > 100000000000000000LL) return 100000000000000000LL;
  return next;
}

#endif
