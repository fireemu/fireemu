#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_remote_publish(bool first, bool second, bool v1, bool v2, size_t members, uint32_t name, uint32_t type, uint32_t project) {
  assert(femu_fn_remote_ready(first, second, v1, v2) == !((first && !v1) || (second && !v2)));
  assert(femu_fn_remote_metadata(name, type, project) == sizeof("projects/") - 1ULL + name + type + project);
  size_t count = femu_fn_remote_fields(first, members);
  assert(count <= 7U);
  assert((count != 0U) == (first && members <= 6U));
  if (count) assert(count - 1U == members);
}
