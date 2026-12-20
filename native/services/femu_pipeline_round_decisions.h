#ifndef FEMU_PIPELINE_ROUND_DECISIONS_H
#define FEMU_PIPELINE_ROUND_DECISIONS_H

#include <stdbool.h>
#include <stdint.h>
#include "femu_fs_scalar.h"

/* Finite Java spelling, strict refusal, NaN, positive infinity or negative infinity. */
static inline uint32_t femu_float_format(bool finite, bool strict, bool nan, bool positive)
  _ensures(return == (finite ? 1 : strict ? 2 : nan ? 3 : positive ? 4 : 5))
{
  if (finite) return 1U;
  if (strict) return 2U;
  if (nan) return 3U;
  return positive ? 4U : 5U;
}

/* Finite inputs with infinite or zero output are errors. A subnormal result has a separate refusal. */
static inline uint32_t femu_float_exp(bool finite, bool infinite, bool zero, bool small)
  _ensures(return == (!finite ? 0 : infinite || zero ? 1 : small ? 2 : 0))
{
  if (!finite) return 0U;
  if (infinite || zero) return 1U;
  return small ? 2U : 0U;
}

/* Nonpositive finite values produce the input diagnostic. NaN and negative infinity produce a NaN result. */
static inline uint32_t femu_float_log(bool nonpositive, bool infinite, bool nan, bool negative)
  _ensures(return == (nonpositive && !infinite ? 1 : nan || negative ? 2 : 0))
{
  if (nonpositive && !infinite) return 1U;
  return nan || negative ? 2U : 0U;
}

/* An unobserved combination takes precedence over a NaN result, then a domain error. */
static inline uint32_t femu_float_base(bool special_number, bool bad_base, bool nonpositive, bool special_base)
  _ensures(return == ((special_number && bad_base) || (nonpositive && special_base) ? 1 :
                      special_number || special_base ? 2 : nonpositive || bad_base ? 3 : 0))
{
  if ((special_number && bad_base) || (nonpositive && special_base)) return 1U;
  if (special_number || special_base) return 2U;
  return nonpositive || bad_base ? 3U : 0U;
}

/* Compute, refuse a nonfinite value, refuse the places, return the input or return zero. */
static inline uint32_t femu_round_mode(bool strict, bool whole, bool finite, int64_t places)
  _ensures(return == (strict && !whole && !finite ? 1 :
                      strict && (whole ? places < -18 : places < -15 || (places > 15 && places < 309)) ? 2 :
                      (whole ? places >= 0 : places > 308) ? 3 : (whole ? places < -18 : places < -308) ? 4 : 0))
  _ensures(return == 0 && whole ==> places >= -18 && places < 0)
  _ensures(return == 0 && !whole ==> places >= -308 && places <= 308)
{
  if (strict) {
    if (!whole && !finite) return 1U;
    if (whole ? places < -18 : places < -15 || (places > 15 && places < 309)) return 2U;
  }
  if (whole ? places >= 0 : places > 308) return 3U;
  return (whole ? places < -18 : places < -308) ? 4U : 0U;
}

_include_pulse(PipelineDecimal,
  let step (i: int)
    : Lemma (requires 0 <= i /\ i < 18)
            (ensures FemuFsScalar.pow10 (i + 1) == 10 * FemuFsScalar.pow10 i
                     /\ 10 <= FemuFsScalar.pow10 (i + 1) /\ FemuFsScalar.pow10 (i + 1) <= 1000000000000000000) =
    FemuFsScalar.pow10_mono (i + 1) 18;
    assert_norm (FemuFsScalar.pow10 18 == 1000000000000000000)
)

static inline int64_t femu_round_unit(int64_t places)
  _requires(places >= -18 && places < 0)
  _ensures(return >= 10 && return <= 1000000000000000000)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuFsScalar.pow10 (0 - Int64.v $(places))))
{
  int64_t i = 0, unit = 1;
  while (i < -places)
    _invariant(i >= 0 && i <= -places && places >= -18 && places < 0)
    _invariant(i > 0 ==> unit >= 10 && unit <= 1000000000000000000)
    _invariant((_specint)unit == (_specint)_inline_pulse(FemuFsScalar.pow10 (Int64.v $(i))))
    _decreases(-places - i)
  {
    _ghost_stmt(PipelineDecimal.step (Int64.v $(i)));
    unit *= 10;
    ++i;
  }
  return unit;
}

/* Ties round away from zero. Comparing the signed remainder avoids taking the absolute value of INT64_MIN. */
static inline int64_t femu_round_adjust(int64_t rest, int64_t unit)
  _requires(unit >= 2)
  _ensures(return == (rest >= unit / 2 ? unit : rest <= -(unit / 2) ? -unit : 0))
{
  int64_t half = unit / 2;
  if (rest >= half) return unit;
  if (rest <= -half) return -unit;
  return 0;
}

#endif
