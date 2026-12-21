#ifndef FEMU_AUTHCFG_METADATA_H
#define FEMU_AUTHCFG_METADATA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef struct {
  bool quota;
  bool policy;
  bool versions;
} femu_authcfg_masked_t;

/* A whole password policy write replaces its version metadata. A child can update the policy time alone. */
static inline femu_authcfg_masked_t femu_authcfg_metadata_mask(femu_authcfg_masked_t prior, bool quota, bool signup,
                                                              bool policy, bool under_policy, bool versions)
  _ensures(return.quota == (prior.quota || quota || signup))
  _ensures(return.policy == (prior.policy || under_policy || policy))
  _ensures(return.versions == (prior.versions || policy || versions))
{
  if (quota || signup) prior.quota = true;
  if (under_policy || policy) prior.policy = true;
  if (policy || versions) prior.versions = true;
  return prior;
}

typedef enum { FEMU_AUTHCFG_KEEP_OPTIONS, FEMU_AUTHCFG_REMOVE_OPTIONS, FEMU_AUTHCFG_REPLACE_OPTIONS } femu_authcfg_options_t;

/* A policy clear drops the option list even when the version path is absent. */
static inline femu_authcfg_options_t femu_authcfg_written_options(bool configured, bool versions)
  _ensures(return == (!configured ? 1 : (versions ? 2 : 0)))
{
  if (!configured) return FEMU_AUTHCFG_REMOVE_OPTIONS;
  if (versions) return FEMU_AUTHCFG_REPLACE_OPTIONS;
  return FEMU_AUTHCFG_KEEP_OPTIONS;
}

typedef enum { FEMU_AUTHCFG_REJECT_EMPTY, FEMU_AUTHCFG_QUOTA_ONLY, FEMU_AUTHCFG_PUBLIC_FIELDS } femu_authcfg_restored_t;

/* An artifact containing only the normalized sign-up quota has no public fields left to reparse. */
static inline femu_authcfg_restored_t femu_authcfg_restore_members(size_t public_count, bool signup)
  _ensures(return == (public_count > 0 ? 2 : (signup ? 1 : 0)))
{
  if (public_count > 0U) return FEMU_AUTHCFG_PUBLIC_FIELDS;
  return signup ? FEMU_AUTHCFG_QUOTA_ONLY : FEMU_AUTHCFG_REJECT_EMPTY;
}

#endif
