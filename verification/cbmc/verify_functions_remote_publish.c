#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_remote_publish(bool first, bool second, bool v1, bool v2) {
  assert(femu_fn_remote_ready(first, second, v1, v2) == !((first && !v1) || (second && !v2)));
}
