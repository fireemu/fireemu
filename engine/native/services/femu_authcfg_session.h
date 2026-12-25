#ifndef FEMU_AUTHCFG_SESSION_H
#define FEMU_AUTHCFG_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Copy project flags first, then the document. Explicit profile MFA suppresses copying the old MFA entry. */
static inline size_t femu_authcfg_copy_index(size_t step, bool copy_mfa)
  _ensures(return == (step == 0 ? 0 : (step == 1 ? 2 : (step == 2 && copy_mfa ? 1 : 3))))
  _ensures(return <= 3)
{
  if (step == 0U) return 0U;
  if (step == 1U) return 2U;
  if (step == 2U && copy_mfa) return 1U;
  return 3U;
}

/* A stored switch takes precedence over the default project override. The target project can override either. */
static inline bool femu_authcfg_session_privacy(bool current, bool stored, bool has_default, bool fallback, bool project, bool selected)
  _ensures(return == (project ? selected : (!stored && has_default ? fallback : current)))
{
  if (project) return selected;
  if (!stored && has_default) return fallback;
  return current;
}

typedef struct {
  bool scratch;
  bool tenants;
  bool providers;
} femu_authcfg_seed_work_t;

/* A copy that needs only project flags allocates no temporary arena. */
static inline femu_authcfg_seed_work_t femu_authcfg_seed_work(bool stored, bool permissions, bool password, size_t tenants, bool oidc, bool saml)
  _ensures(return.tenants == (tenants > 0))
  _ensures(return.providers == (oidc || saml))
  _ensures(return.scratch == (stored || permissions || password || tenants > 0 || oidc || saml))
{
  femu_authcfg_seed_work_t work;
  work.tenants = tenants != 0U;
  work.providers = oidc || saml;
  work.scratch = work.tenants || work.providers || stored || permissions || password;
  return work;
}

typedef struct {
  bool permissions;
  bool write;
} femu_authcfg_session_t;

/* Propagate changed permissions as a pair. Simulation and project overrides can force a write independently. */
static inline femu_authcfg_session_t femu_authcfg_session_document(bool stored, bool signup, bool deletion, bool default_signup,
                                                                 bool default_deletion, bool simulation, bool permissions, bool password)
  _ensures(return.permissions == (stored && (signup != default_signup || deletion != default_deletion)))
  _ensures(return.write == (return.permissions || simulation || permissions || password))
{
  femu_authcfg_session_t plan;
  plan.permissions = stored && (signup != default_signup || deletion != default_deletion);
  plan.write = plan.permissions || simulation || permissions || password;
  return plan;
}

typedef enum { FEMU_AUTHCFG_SEEDED, FEMU_AUTHCFG_SAVED, FEMU_AUTHCFG_EMPTY_DOCUMENT } femu_authcfg_document_t;

/* Missing and malformed documents have different fallbacks. Never substitute seeds for an invalid saved value. */
static inline femu_authcfg_document_t femu_authcfg_document_source(bool present, bool parsed, uint32_t kind)
  _ensures(return == (!present ? 0 : (parsed && kind == 6 ? 1 : 2)))
{
  if (!present) return FEMU_AUTHCFG_SEEDED;
  if (parsed && kind == 6U) return FEMU_AUTHCFG_SAVED;
  return FEMU_AUTHCFG_EMPTY_DOCUMENT;
}

#endif
