#include <assert.h>
#include "femu_auth_artifact_diagnostic.h"

void proof_cli_auth_mfa_diagnostic(bool valid_time, bool phone, bool totp) {
  uint32_t result = femu_auth_artifact_diagnostic(valid_time, phone, totp);
  assert((result == 0U) == (valid_time && (phone || totp)));
  assert((result == 1U) == !valid_time);
  assert((result == 2U) == (valid_time && !phone && !totp));
}
