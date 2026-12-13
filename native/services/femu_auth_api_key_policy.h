#ifndef FEMU_AUTH_API_KEY_POLICY_H
#define FEMU_AUTH_API_KEY_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* Refusal policy for an Auth request carrying an API key.
 * Matches Rust `declared_api_key_check` + `api_key_project` (identity_toolkit.rs:3478-3499):
 * - A key declared in `auth.apiKeys` or on any registered named session is accepted.
 * - Any other key is refused when `auth.apiKeys` is non-empty, or when named sessions are
 *   registered and the route does not explicitly scope a project in its path. */
static inline bool femu_auth_api_key_refused(bool has_key,
                                             bool default_keys_declared,
                                             bool in_default_keys,
                                             bool in_session_keys,
                                             bool has_named_sessions,
                                             bool has_path_project)
  _ensures(return == (has_key && !in_default_keys && !in_session_keys &&
                      (default_keys_declared || (has_named_sessions && !has_path_project))))
{
  if (!has_key) return false;
  if (in_default_keys || in_session_keys) return false;
  if (default_keys_declared) return true;
  if (has_named_sessions && !has_path_project) return true;
  return false;
}

#endif
