#ifndef FEMU_SVC_LIMITS_H
#define FEMU_SVC_LIMITS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline uint64_t femu_svc_object_limit(uint64_t configured)
  _ensures(return == (configured != 0 ? configured : 268435456))
{
  return configured != 0U ? configured : 268435456ULL;
}

/* A configured target map always owns the verdict, even for an unknown bucket. */
static inline uint32_t femu_svc_storage_policy(bool targets, bool storage_rules)
  _ensures(return == (targets ? 2 : storage_rules ? 1 : 0))
{
  if (targets) return 2U;
  return storage_rules ? 1U : 0U;
}

/* Whether a Storage refusal is for want of rules: under policy 0 the Firestore rules decide, and they say nothing about
 * Storage unless their file has a firebase.storage service. */
static inline bool femu_svc_storage_unruled(bool allowed, uint32_t policy, bool storage_service)
  _ensures(return == (!allowed && policy == 0 && !storage_service))
{
  return !allowed && policy == 0U && !storage_service;
}

#endif
