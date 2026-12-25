#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_retry_gaps(bool production, uint32_t gap, uint64_t declared) {
  uint64_t result = femu_fn_task_retry_gap(production, gap, declared);
  uint64_t minimum = !production ? 0U : gap >= 17U ? 10000U : gap >= 15U ? 8000U : gap >= 12U ? 4000U : 0U;
  assert(result >= minimum && result >= declared);
  assert(result == minimum || result == declared);
}
