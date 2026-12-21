#ifndef FEMU_AUTH_MFA_REQUESTS_H
#define FEMU_AUTH_MFA_REQUESTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Enrollment needs code then session. Starting a sign-in needs pending credential then enrollment id. */
static inline uint32_t femu_auth_mfa_required_pair(size_t first, size_t second)
  _ensures(return == (first == 0 ? 1 : (second == 0 ? 2 : 0)))
{
  if (first == 0U) return 1U;
  return second == 0U ? 2U : 0U;
}

/* A malformed credential is a successful miss. Only a lookup failure aborts processing. */
static inline bool femu_auth_mfa_loaded(bool parsed, bool loaded, bool account, bool pending, _out bool *found)
  _ensures(return == (!parsed || loaded))
  _ensures(*found == (parsed && loaded && account && pending))
{
  *found = parsed && loaded && account && pending;
  return !parsed || loaded;
}

/* The phone session still names its owner after a lost or mismatched pending credential. */
static inline uint32_t femu_auth_mfa_phone_identity(bool found, bool same, bool loaded, bool exists)
  _ensures(return == (found && same ? 0 : (!loaded ? 1 : (exists ? 2 : 3))))
{
  if (found && same) return 0U;
  if (!loaded) return 1U;
  return exists ? 2U : 3U;
}

/* Check the credential before the route-specific restriction, then require the named factor. */
static inline uint32_t femu_auth_mfa_challenge(bool found, bool blocked, bool factor)
  _ensures(return == (!found ? 1 : (blocked ? 2 : (!factor ? 3 : 0))))
{
  if (!found) return 1U;
  if (blocked) return 2U;
  return factor ? 0U : 3U;
}

/* A replay receives a distinct error only on the emulator. A first successful check runs the hook before revalidation. */
static inline uint32_t femu_auth_mfa_replay(bool accepted, bool replay, bool strict, bool first)
  _ensures(return == (replay ? (strict ? 1 : 2) : (!accepted ? 1 : (first ? 3 : 0))))
{
  if (replay) return strict ? 1U : 2U;
  if (!accepted) return 1U;
  return first ? 3U : 0U;
}

/* Only tenant-scoped production sign-ins with non-null phone information consult the SMS switch here. */
static inline bool femu_auth_mfa_uses_project_sms(bool production, bool provided, size_t tenant)
  _ensures(return == (production && provided && tenant > 0))
{
  return production && provided && tenant > 0U;
}

/* Dispatch start and finalize for both resources, and withdraw only for enrollment. */
static inline uint32_t femu_auth_mfa_route(bool enrollment, bool start, bool finalize, bool withdraw)
  _ensures(return == (start ? (enrollment ? 1 : 2) : (finalize ? (enrollment ? 3 : 4) : (enrollment && withdraw ? 5 : 0))))
{
  if (start) return enrollment ? 1U : 2U;
  if (finalize) return enrollment ? 3U : 4U;
  return enrollment && withdraw ? 5U : 0U;
}

/* Strict v2 rewrites only an answered bad request, preserving its message. */
static inline bool femu_auth_mfa_error(bool answered, bool strict, uint16_t status)
  _ensures(return == (answered && strict && status == 400))
{
  return answered && strict && status == 400U;
}

#endif
