#include <assert.h>
#include "femu_auth_artifact_providers.h"

void proof_cli_auth_file_providers(bool supported, bool derived, size_t used, size_t capacity) {
  uint32_t action = femu_auth_artifact_provider(supported, derived, used, capacity);
  assert((action == 0U) == (!supported || (!derived && used >= capacity)));
  assert((action == 1U) == (supported && derived));
  assert((action == 2U) == (supported && !derived && used < capacity));
  if (action == 2U) assert(used + 1U <= capacity);
}
