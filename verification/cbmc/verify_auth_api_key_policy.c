#include <assert.h>
#include <stdbool.h>

#include "femu_auth_api_key_policy.h"

bool nondet_bool(void);

void proof_auth_api_key_policy(void) {
  bool has_key = nondet_bool();
  bool default_keys_declared = nondet_bool();
  bool in_default_keys = nondet_bool();
  bool in_session_keys = nondet_bool();
  bool has_named_sessions = nondet_bool();
  bool has_path_project = nondet_bool();

  bool refused = femu_auth_api_key_refused(has_key, default_keys_declared, in_default_keys, in_session_keys,
                                           has_named_sessions, has_path_project);
  bool expected = has_key && !in_default_keys && !in_session_keys &&
                  (default_keys_declared || (has_named_sessions && !has_path_project));
  assert(refused == expected);
}
