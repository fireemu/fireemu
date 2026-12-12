#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_remote_publish(bool first, bool second, bool v1, bool v2, size_t members) {
  assert(femu_fn_remote_ready(first, second, v1, v2) == !((first && !v1) || (second && !v2)));
  size_t count = femu_fn_remote_fields(first, members);
  assert(count <= 7U);
  assert((count != 0U) == (first && members <= 6U));
  if (count) assert(count - 1U == members);
}
