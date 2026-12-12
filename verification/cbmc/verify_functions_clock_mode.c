#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_clock_mode(int64_t budget) {
  assert(femu_fn_timer_budget(budget) == !(budget < 1 || budget > 10000));
}
