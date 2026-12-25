#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_clock_mode(int64_t budget, bool oom, bool empty, bool failed) {
  assert(femu_fn_timer_budget(budget) == !(budget < 1 || budget > 10000));
  assert(femu_fn_timer_success(oom, empty, failed) == (!oom && !empty && !failed));
}
