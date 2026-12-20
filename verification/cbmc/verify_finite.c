/* Check the classifier used by the double-precision harnesses for every binary64 representation. */
#include <assert.h>
#include <float.h>
#include "cbmc_finite.h"
#include <stdint.h>

double nondet_double(void);

void proof_finite_binary64(void) {
  _Static_assert(sizeof(double) == sizeof(uint64_t) && FLT_RADIX == 2 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024,
                 "binary64 required");
  union { double d; uint64_t u; } v = {nondet_double()};
  uint64_t exponent = (v.u >> 52U) & 2047U;
  assert((isfinite(v.d) != 0) == (exponent != 2047U));
}
