#include <assert.h>
#include <math.h>
#include "../../native/services/femu_pipeline_pal.h"

double nondet_double(void);

#if defined(__CPROVER__) && defined(__linux__)
/* glibc's isfinite is this builtin, and CBMC 6.6.0 has no body for it, so it would return any value. */
int __builtin_isfinite(double value) { return __CPROVER_isfinited(value); }
#endif

void proof_pipeline_percent(void) {
  double size = nondet_double();
  bool in_range = isfinite(size) && !(size < 0.0 || size > 1.0);
  assert(femu_pipeline_percent_valid(size) == in_range);
}
