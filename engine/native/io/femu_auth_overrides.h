#ifndef FEMU_AUTH_OVERRIDES_H
#define FEMU_AUTH_OVERRIDES_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* Project and tenant IDs in `auth.configOverrides` and `auth.passwordPolicyOverrides` must not contain `/`. */
static inline bool femu_auth_override_id_byte_ok(uint8_t b)
  _ensures(return == (b != 47U))
{
  return b != 47U;
}

/* Each `auth.configOverrides[*].config` must specify at least `client.permissions` or `improvedEmailPrivacy`. */
static inline bool femu_auth_override_config_nonempty(bool has_client_perms, bool has_privacy)
  _ensures(return == (has_client_perms || has_privacy))
{
  return has_client_perms || has_privacy;
}

/* Default-project (non-tenant) configOverride cannot duplicate explicitly configured root settings. */
static inline bool femu_auth_override_duplicates_root(bool is_default_project,
                                                      bool has_tenant,
                                                      bool root_client,
                                                      bool ov_client,
                                                      bool root_privacy,
                                                      bool ov_privacy)
  _ensures(return == (is_default_project && !has_tenant && ((root_client && ov_client) || (root_privacy && ov_privacy))))
{
  return is_default_project && !has_tenant && ((root_client && ov_client) || (root_privacy && ov_privacy));
}

/* Default-project (non-tenant) passwordPolicyOverride is ambiguous with root `auth.passwordPolicy`. */
static inline bool femu_auth_pw_override_ambiguous(bool is_default_project, bool has_tenant, bool root_pw)
  _ensures(return == (is_default_project && !has_tenant && root_pw))
{
  return is_default_project && !has_tenant && root_pw;
}

#endif
