#ifndef FEMU_PIPELINE_MATH_DECISIONS_H
#define FEMU_PIPELINE_MATH_DECISIONS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Numeric kinds share an order except when exactly one of the operands is NaN. */
static inline bool comparable(bool lhs_numeric, bool rhs_numeric, bool lhs_nan, bool rhs_nan, bool same_kind)
  _ensures(return == (lhs_numeric && rhs_numeric ? lhs_nan == rhs_nan : same_kind))
{
  if (lhs_numeric && rhs_numeric) return lhs_nan == rhs_nan;
  return same_kind;
}

/* Reject signed overflow before evaluating the sum or difference. */
static inline bool femu_math_sum(int64_t x, int64_t y, bool subtract, _out int64_t *result)
  _ensures(subtract ==> return == ((_specint)x - (_specint)y >= -9223372036854775808 && (_specint)x - (_specint)y <= 9223372036854775807))
  _ensures(!subtract ==> return == ((_specint)x + (_specint)y >= -9223372036854775808 && (_specint)x + (_specint)y <= 9223372036854775807))
  _ensures(!return ==> *result == 0)
  _ensures(return ==> (_specint)*result == (subtract ? (_specint)x - (_specint)y : (_specint)x + (_specint)y))
{
  *result = 0;
  if (subtract) {
    if ((y > 0 && x < INT64_MIN + y) || (y < 0 && x > INT64_MAX + y)) return false;
    *result = x - y;
  } else {
    if ((y < 0 && x < INT64_MIN - y) || (y > 0 && x > INT64_MAX - y)) return false;
    *result = x + y;
  }
  return true;
}

/* Zero rejects the divisor, one returns the exceptional result and two permits native division. */
static inline uint32_t femu_math_division(int64_t x, int64_t y, bool modulo, _out int64_t *result)
  _ensures(return == (y == 0 ? 0 : x == -9223372036854775808 && y == -1 ? 1 : 2))
  _ensures(*result == (return == 1 && !modulo ? -9223372036854775808 : 0))
  _ensures(return == 2 ==> y != 0 && (x != -9223372036854775808 || y != -1))
{
  *result = 0;
  if (!y) return 0U;
  if (x == INT64_MIN && y == -1) {
    if (!modulo) *result = INT64_MIN;
    return 1U;
  }
  return 2U;
}

/* For a floating division by zero, select NaN, positive infinity or negative infinity. */
static inline int32_t femu_math_zero(bool zero, bool nan, bool negative, bool negative_zero)
  _ensures(return == (zero || nan ? 0 : negative == negative_zero ? 1 : -1))
{
  if (zero || nan) return 0;
  return negative == negative_zero ? 1 : -1;
}

#endif
