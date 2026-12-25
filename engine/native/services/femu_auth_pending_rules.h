#ifndef FEMU_AUTH_PENDING_RULES_H
#define FEMU_AUTH_PENDING_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Scan every pending sign-in. Only a live match replaces the provider returned by an earlier match. */
static inline bool femu_auth_pending_select(bool found, bool key, bool time, bool equal, bool expired, _out bool *replace)
  _ensures(*replace == (key && time && equal && !expired))
  _ensures(return == (found || *replace))
{
  *replace = key && time && equal && !expired;
  return found || *replace;
}

/* Rebuilds drop malformed, expired and explicitly removed entries. An empty removal key removes nothing. */
static inline bool femu_auth_pending_keep(bool key, bool time, bool expired, size_t removal, bool equal)
  _ensures(return == (key && time && !expired && (removal == 0 || !equal)))
{
  return key && time && !expired && (removal == 0U || !equal);
}

/* Optional metadata belongs only to a newly appended sign-in. An empty object can be present, an empty context cannot. */
static inline bool femu_auth_pending_fields(size_t key, bool attributes, size_t context, _out bool *write_attributes, _out bool *write_context)
  _ensures(return == (key > 0))
  _ensures(*write_attributes == (key > 0 && attributes))
  _ensures(*write_context == (key > 0 && context > 0))
{
  *write_attributes = key > 0U && attributes;
  *write_context = key > 0U && context > 0U;
  return key > 0U;
}

/* Count both pending sign-ins and pending enrollments without wrapping a quota check back to zero. */
static inline size_t femu_auth_pending_count(size_t used, bool valid, bool expired, size_t limit)
  _ensures(return >= used)
  _ensures(return == (valid && !expired && used < limit ? used + 1 : used))
{
  if (!valid || expired || used >= limit) return used;
  return used + 1U;
}

/* The removal flag is cumulative when several factors are visited. An absent ID cannot match an empty ID. */
static inline bool femu_auth_factor_remove(bool requested, bool identified, bool equal, bool dropped, _out bool *removed)
  _ensures(return == (requested && identified && equal))
  _ensures(*removed == (dropped || return))
{
  bool match = requested && identified && equal;
  *removed = dropped || match;
  return match;
}

/* Append one phone or TOTP record. Count exhaustion is distinct from an omitted addition. */
static inline uint32_t femu_auth_factor_append(bool add, bool phone, size_t count, size_t limit, _out size_t *next)
  _ensures(return == (!add ? 0 : (count >= limit ? 1 : (phone ? 2 : 3))))
  _ensures(return < 2 ==> *next == count)
  _ensures(return >= 2 ==> (*next == count + 1 && *next > count))
{
  *next = count;
  if (!add) return 0U;
  if (count >= limit) return 1U;
  *next = count + 1U;
  return phone ? 2U : 3U;
}

/* Prefer password, first linked identity, phone and custom provider in that order. Zero means anonymous. */
static inline uint32_t femu_auth_record_source(size_t password, size_t identities, size_t phone, bool custom)
  _ensures(return == (password > 0 ? 1 : (identities > 0 ? 2 : (phone > 0 ? 3 : (custom ? 4 : 0)))))
  _ensures(return == 2 ==> identities > 0)
{
  if (password > 0U) return 1U;
  if (identities > 0U) return 2U;
  if (phone > 0U) return 3U;
  return custom ? 4U : 0U;
}

#endif
