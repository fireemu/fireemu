#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth_config.c"
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_auth.c"

/* An empty declaration disables every factor and marks the source explicit. */
void proof_auth_mfa_seed_empty(void) {
  femu_json_val_t object = {0};
  object.kind = FEMU_JSON_OBJECT;
  femu_profile_t profile = {0};
  char err[128];
  assert(femu_auth_parse_mfa_seed(&object, &profile, err, sizeof(err)));
  assert(profile.auth_mfa_configured == FEMU_MFA_STATE_DISABLED);
  assert(profile.auth_mfa_seed_from_file);
  assert(!profile.auth_mfa_phone_sms && !profile.auth_mfa_has_totp);
  assert((profile.explicit_keys & (1U << (unsigned)FEMU_DEVDEF_AUTH_MFA_STATE)) != 0U);
}
