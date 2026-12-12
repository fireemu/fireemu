#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_retry_defaults(bool production, bool specified, uint32_t value) {
  uint32_t attempts = femu_fn_task_attempts(production, specified, value);
  assert(attempts == (specified ? value : (production ? 100U : 3U)));
  assert((attempts == 0U) == (specified && value == 0U));
}
