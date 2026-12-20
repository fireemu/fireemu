#include <assert.h>
#include "cbmc_finite.h"
#include "../../native/services/femu_pipeline_pal.h"

double nondet_double(void);

void proof_pipeline_percent(void) {
  double size = nondet_double();
  bool in_range = isfinite(size) && !(size < 0.0 || size > 1.0);
  assert(femu_pipeline_percent_valid(size) == in_range);
}
