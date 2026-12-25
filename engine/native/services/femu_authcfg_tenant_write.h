#ifndef FEMU_AUTHCFG_TENANT_WRITE_H
#define FEMU_AUTHCFG_TENANT_WRITE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  FEMU_AUTHCFG_TENANT_CREATE,
  FEMU_AUTHCFG_TENANT_MASKED,
  FEMU_AUTHCFG_TENANT_REPLACE,
  FEMU_AUTHCFG_TENANT_MERGE
} femu_authcfg_tenant_mode_t;

/* An unmasked strict PATCH replaces the tenant. A create never reads a mask. */
static inline femu_authcfg_tenant_mode_t femu_authcfg_tenant_mode(bool create, bool strict, bool masked)
  _ensures(return == (create ? 0 : (masked ? 1 : (strict ? 2 : 3))))
{
  if (create) return FEMU_AUTHCFG_TENANT_CREATE;
  if (masked) return FEMU_AUTHCFG_TENANT_MASKED;
  return strict ? FEMU_AUTHCFG_TENANT_REPLACE : FEMU_AUTHCFG_TENANT_MERGE;
}

/* An implicit mask skips read-only fields. Only a replacement writes absent values. */
static inline bool femu_authcfg_implicit_field(femu_authcfg_tenant_mode_t mode, bool read_only, bool present, bool nonempty)
  _ensures(return == (!read_only && (mode == 2 || (mode == 0 && present) || (mode == 3 && nonempty))))
{
  if (read_only) return false;
  if (mode == FEMU_AUTHCFG_TENANT_REPLACE) return true;
  if (mode == FEMU_AUTHCFG_TENANT_CREATE) return present;
  return mode == FEMU_AUTHCFG_TENANT_MERGE && nonempty;
}

typedef struct {
  bool display;
  bool mfa;
  bool policy;
} femu_authcfg_touched_t;

/* Distinct spellings and descendant paths of the same member request the same checks, once. */
static inline femu_authcfg_touched_t femu_authcfg_tenant_touch(femu_authcfg_touched_t previous, bool display, bool mfa, bool policy)
  _ensures(return.display == (previous.display || display))
  _ensures(return.mfa == (previous.mfa || mfa))
  _ensures(return.policy == (previous.policy || policy))
{
  femu_authcfg_touched_t fields = {previous.display || display, previous.mfa || mfa, previous.policy || policy};
  return fields;
}

/* Only a strict write can require a display name. Clearing MFA bypasses the provider parser. */
static inline femu_authcfg_touched_t femu_authcfg_tenant_checks(femu_authcfg_touched_t fields, bool strict, bool create, bool mfa_present)
  _ensures(return.display == (strict && (create || fields.display)))
  _ensures(return.mfa == (fields.mfa && mfa_present))
  _ensures(return.policy == fields.policy)
{
  femu_authcfg_touched_t checks = {strict && (create || fields.display), fields.mfa && mfa_present, fields.policy};
  return checks;
}

typedef enum { FEMU_AUTHCFG_SKIP_EDIT, FEMU_AUTHCFG_WRITE_MEMBER, FEMU_AUTHCFG_WRITE_LEAF } femu_authcfg_tenant_edit_t;

/* Password policies have their own whole-object update after the other masked writes. */
static inline femu_authcfg_tenant_edit_t femu_authcfg_tenant_edit(bool known, bool policy, size_t depth)
  _ensures(return == (!known || policy || depth == 0 ? 0 : (depth == 1 ? 1 : 2)))
{
  if (!known || policy || depth == 0U) return FEMU_AUTHCFG_SKIP_EDIT;
  if (depth == 1U) return FEMU_AUTHCFG_WRITE_MEMBER;
  return FEMU_AUTHCFG_WRITE_LEAF;
}

#endif
