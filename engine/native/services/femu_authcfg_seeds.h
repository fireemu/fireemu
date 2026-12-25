#ifndef FEMU_AUTHCFG_SEEDS_H
#define FEMU_AUTHCFG_SEEDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The inherited tenant switch can initialize a missing member. Only an explicit setting replaces a stored one. */
static inline uint32_t femu_authcfg_seed_tenant(uint32_t seed, bool present, bool configured)
  _ensures(return == (seed == 0 || (present && !configured) ? 0 : (seed == 2 ? 2 : 1)))
{
  if (seed == 0U || (present && !configured)) return 0U;
  return seed == 2U ? 2U : 1U;
}

typedef struct {
  bool write;
  bool signup;
  bool deletion;
} femu_authcfg_permissions_t;

/* A project override replaces the pair together. A fallback supplies both values when the project has none. */
static inline femu_authcfg_permissions_t femu_authcfg_permission_values(bool project, bool project_signup, bool project_deletion,
                                                                       bool fallback, bool signup, bool deletion)
  _ensures(return.write == (project || fallback))
  _ensures(return.signup == (project ? project_signup : (fallback && signup)))
  _ensures(return.deletion == (project ? project_deletion : (fallback && deletion)))
{
  femu_authcfg_permissions_t selected = {false, false, false};
  if (project) {
    selected.write = true;
    selected.signup = project_signup;
    selected.deletion = project_deletion;
  } else if (fallback) {
    selected.write = true;
    selected.signup = signup;
    selected.deletion = deletion;
  }
  return selected;
}

typedef struct {
  bool write;
  bool email;
  bool password;
  bool anonymous;
  bool phone;
  bool numbers;
} femu_authcfg_seed_providers_t;

/* A named project has its own provider values. The default project's document omits unset switches. */
static inline femu_authcfg_seed_providers_t femu_authcfg_seed_providers(bool include, bool named, uint32_t email, uint32_t password,
                                                                      uint32_t anonymous, uint32_t phone, bool numbers)
  _ensures(return.email == (include && !named && email != 0))
  _ensures(return.password == (include && !named && password != 0))
  _ensures(return.anonymous == (include && !named && anonymous != 0))
  _ensures(return.phone == (include && !named && phone != 0))
  _ensures(return.numbers == (include && !named && numbers))
  _ensures(return.write == (return.email || return.password || return.anonymous || return.phone || return.numbers))
{
  femu_authcfg_seed_providers_t seed = {false, false, false, false, false, false};
  if (!include || named) return seed;
  seed.email = email != 0U;
  seed.password = password != 0U;
  seed.anonymous = anonymous != 0U;
  seed.phone = phone != 0U;
  seed.numbers = numbers;
  seed.write = seed.email || seed.password || seed.anonymous || seed.phone || numbers;
  return seed;
}

typedef enum { FEMU_AUTHCFG_NO_POLICY, FEMU_AUTHCFG_PROFILE_POLICY, FEMU_AUTHCFG_PROJECT_POLICY } femu_authcfg_policy_source_t;
typedef struct {
  femu_authcfg_policy_source_t policy;
  bool temporary;
} femu_authcfg_seed_options_t;

/* Project password overrides also apply to named projects. Temporary quotas belong to the default project. */
static inline femu_authcfg_seed_options_t femu_authcfg_seed_options(bool include, bool named, bool project_policy,
                                                                   bool profile_policy, bool temporary)
  _ensures(return.policy == (!include ? 0 : (project_policy ? 2 : (!named && profile_policy ? 1 : 0))))
  _ensures(return.temporary == (include && !named && temporary))
{
  femu_authcfg_seed_options_t selected = {FEMU_AUTHCFG_NO_POLICY, false};
  if (!include) return selected;
  if (project_policy) selected.policy = FEMU_AUTHCFG_PROJECT_POLICY;
  else if (!named && profile_policy) selected.policy = FEMU_AUTHCFG_PROFILE_POLICY;
  selected.temporary = !named && temporary;
  return selected;
}

#endif
