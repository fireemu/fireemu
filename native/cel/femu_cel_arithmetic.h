#ifndef FEMU_CEL_ARITHMETIC_H
#define FEMU_CEL_ARITHMETIC_H

#include "femu_clock.h"
#include "femu_dec2flt_scan.h"

_include_pulse(CelSignedProduct,
  module M = FStar.Math.Lemmas
  let magnitude (x:int) : nat = if x < 0 then -x else x
  let product (a b:int) : Lemma
    (requires -9223372036854775808 <= a /\ a <= 9223372036854775807
              /\ -9223372036854775808 <= b /\ b <= 9223372036854775807)
    (ensures (let p = magnitude a * magnitude b in
       p <= 85070591730234615865843651857942052864
       /\ a * b == (if (a < 0) = (b < 0) then p else -p))) =
    M.lemma_mult_le_right (magnitude b) (magnitude a) 9223372036854775808;
    M.lemma_mult_le_left 9223372036854775808 (magnitude b) 9223372036854775808;
    M.neg_mul_left a b;
    M.neg_mul_right a b;
    M.neg_mul_right (-a) b
);

/* Both operands may be INT64_MIN. Form their magnitudes in unsigned arithmetic and negate the full product at most once. */
static inline femu_i128_t femu_cel_product(int64_t a, int64_t b)
  _ensures((_specint)return.hi * 18446744073709551616 + (_specint)return.lo == (_specint)a * (_specint)b)
{
  uint64_t x = a < 0 ? 0ULL - (uint64_t)a : (uint64_t)a;
  uint64_t y = b < 0 ? 0ULL - (uint64_t)b : (uint64_t)b;
  uint64_t hi = 0U;
  uint64_t lo = femu_dec2flt_mul(x, y, &hi);
  _ghost_stmt(CelSignedProduct.product (Int64.v $(a)) (Int64.v $(b)));
  if ((a < 0) != (b < 0)) {
    _ghost_stmt(FemuClockLimbs.neg_limbs (UInt64.v $(hi)) (UInt64.v $(lo)));
    femu_i128_t negative = {(lo == 0U ? 0LL : -1LL) - (int64_t)hi, 0ULL - lo};
    return negative;
  }
  femu_i128_t positive = {(int64_t)hi, lo};
  return positive;
}

#define CEL_ARITH_RESULT(op, a, b) ((op) == 9 ? (_specint)a + (_specint)b : ((op) == 10 ? (_specint)a - (_specint)b : (_specint)a * (_specint)b))

/* Add, subtract or multiply two integers. An out-of-range result is a CEL soft error. */
static inline bool femu_cel_integer_calc(uint32_t op, int64_t a, int64_t b, _out int64_t *out)
  _requires(9 <= op && op <= 11)
  _ensures(return == (-9223372036854775808 <= CEL_ARITH_RESULT(op, a, b) && CEL_ARITH_RESULT(op, a, b) <= 9223372036854775807))
  _ensures(*out == (return ? CEL_ARITH_RESULT(op, a, b) : 0))
{
  *out = 0LL;
  if (op == 9U) {
    if (b > 0) {
      if (a > INT64_MAX - b) return false;
    } else if (a < INT64_MIN - b) {
      return false;
    }
    *out = a + b;
    return true;
  }
  if (op == 10U) {
    if (b > 0) {
      if (a < INT64_MIN + b) return false;
    } else if (a > INT64_MAX + b) {
      return false;
    }
    *out = a - b;
    return true;
  }
  femu_i128_t p = femu_cel_product(a, b);
  if (p.hi == 0 && p.lo <= INT64_MAX) {
    *out = (int64_t)p.lo;
    return true;
  }
  if (p.hi == -1 && p.lo > INT64_MAX) {
    *out = -1LL - (int64_t)(UINT64_MAX - p.lo);
    return true;
  }
  return false;
}
#undef CEL_ARITH_RESULT

/* Nanoseconds per unit accepted by duration.value. Zero rejects the unit, including the unsupported "us". */
static inline int64_t femu_cel_duration_scale(_array const uint8_t *unit, size_t n)
  _requires(n <= unit._length)
  _ensures(return == (n == 2 && unit[1] == 115 ? (unit[0] == 110 ? 1 : (unit[0] == 109 ? 1000000 : 0)) :
    (n != 1 ? 0 : (unit[0] == 115 ? 1000000000 : (unit[0] == 109 ? 60000000000 :
    (unit[0] == 104 ? 3600000000000 : (unit[0] == 100 ? 86400000000000 : (unit[0] == 119 ? 604800000000000 : 0))))))))
{
  if (n == 2U && unit[1] == 's') {
    if (unit[0] == 'n') return 1LL;
    if (unit[0] == 'm') return 1000000LL;
  }
  if (n != 1U) return 0LL;
  if (unit[0] == 's') return 1000000000LL;
  if (unit[0] == 'm') return 60000000000LL;
  if (unit[0] == 'h') return 3600000000000LL;
  if (unit[0] == 'd') return 86400000000000LL;
  if (unit[0] == 'w') return 604800000000000LL;
  return 0LL;
}

/* The full sum fits in the two clock limbs for every combination of signed 64-bit arguments. */
static inline femu_i128_t femu_cel_duration_time(int64_t h, int64_t m, int64_t s, int64_t ns)
  _ensures((_specint)return.hi * 18446744073709551616 + (_specint)return.lo ==
      (_specint)h * 3600000000000 + (_specint)m * 60000000000 + (_specint)s * 1000000000 + (_specint)ns)
{
  femu_i128_t hours = femu_cel_product(h, 3600000000000LL);
  femu_i128_t minutes = femu_cel_product(m, 60000000000LL);
  femu_i128_t seconds = femu_i128_from_sec_nanos(s, 0U);
  femu_i128_t nanos = femu_i128_from_i64(ns);
  femu_i128_t hm = hours, sn = seconds, result = nanos;
  (void)femu_i128_checked_add(hours, minutes, &hm);
  (void)femu_i128_checked_add(seconds, nanos, &sn);
  (void)femu_i128_checked_add(hm, sn, &result);
  return result;
}

#endif
