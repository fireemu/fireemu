#ifndef FEMU_SVC_SNAPSHOT_H
#define FEMU_SVC_SNAPSHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Skip vacant entries before looking at their bytes, which may never have been initialized. */
static inline bool femu_svc_name_matches(_array const uint8_t *name, size_t len,
                                         _array const uint8_t *stored, size_t size)
  _requires(len <= name._length && size <= stored._length)
  _ensures(return == (size == len && _forall(size_t j, j < len ==> name[j] == stored[j])))
{
  if (len != size) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && size == len && len <= name._length && size <= stored._length)
    _invariant(_forall(size_t j, j < i ==> name[j] == stored[j]))
    _decreases(len - i)
  {
    if (name[i] != stored[i]) return false;
    i++;
  }
  return true;
}

/* A declared database, including a bare declaration, has precedence over all defaults.
 * 0 denies an unconfigured database, 1 uses the entry, 2 uses the default rules. */
static inline uint32_t femu_svc_rules_policy(bool found, bool declared, bool is_default, bool strict)
  _ensures(return == (found && declared ? 1 : is_default ? 2 : found ? 1 : strict ? 0 : 2))
  _ensures(return == 1 ==> found)
{
  if (found && declared) return 1U;
  if (is_default) return 2U;
  if (found) return 1U;
  return strict ? 0U : 2U;
}

static inline bool femu_svc_named_rules_admit(bool valid_id, bool declare, size_t length)
  _ensures(return == (valid_id && (declare || length > 0)))
{
  return valid_id && (length != 0U || declare);
}

/* A full table can still replace a ruleset in an existing slot. */
static inline uint32_t femu_svc_rules_slot(bool found, size_t count, size_t limit)
  _ensures(return == (found ? 1 : count < limit ? 2 : 0))
{
  if (found) return 1U;
  return count < limit ? 2U : 0U;
}

static inline uint64_t femu_svc_install_rules(uint64_t generation, bool declared, bool declare, _out bool *pinned)
  _ensures(*pinned == (declared || declare))
  _ensures(return == (declare ? generation : generation == 18446744073709551615 ? 0 : generation + 1))
{
  *pinned = declared || declare;
  if (declare) return generation;
  return generation == UINT64_MAX ? 0U : generation + 1U;
}

/* Missing-index suppression records are removed as well but do not count as reports. */
static inline uint32_t femu_svc_clear_report(bool all, bool matches, uint64_t dropped)
  _ensures(return == (!all && !matches ? 0 : dropped == 0 ? 2 : 1))
{
  if (!all && !matches) return 0U;
  return dropped == 0U ? 2U : 1U;
}

/* Reuse an existing snapshot before calling this search. Count is the sentinel for a full table. */
static inline size_t femu_svc_free_slot(_array const bool *occupied, size_t count)
  _requires(count <= occupied._length)
  _ensures(return <= count)
  _ensures(return < count ==> !occupied[return])
  _ensures(_forall(size_t j, j < return ==> occupied[j]))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= occupied._length)
    _invariant(_forall(size_t j, j < i ==> occupied[j]))
    _decreases(count - i)
  {
    if (!occupied[i]) return i;
    i++;
  }
  return count;
}

/* An out-of-band code already issued must not be issued again after restore. */
static inline uint64_t femu_svc_restore_sequence(uint64_t current, uint64_t saved)
  _ensures(return == (current >= saved ? current : saved))
{
  return current < saved ? saved : current;
}

static inline bool femu_svc_seed_after_reset(size_t tenants, bool oidc, bool saml)
  _ensures(return == (tenants != 0 || oidc || saml))
{
  return tenants > 0U || oidc || saml;
}

/* During stable compaction, a match is dropped and a kept item moves only when an earlier item was dropped. */
static inline uint32_t femu_svc_quota_move(bool matches, size_t kept, size_t index)
  _requires(kept <= index)
  _ensures(return == (matches ? 0 : kept == index ? 1 : 2))
  _ensures(return == 2 ==> kept < index)
{
  if (matches) return 0U;
  return kept != index ? 2U : 1U;
}

static inline void femu_svc_replace_generation(uint64_t incarnation, uint64_t sequence,
                                               _out uint64_t *next_incarnation, _out uint64_t *next_sequence)
  _ensures(*next_incarnation == (incarnation == 18446744073709551615 ? 0 : incarnation + 1))
  _ensures(*next_sequence == (sequence == 18446744073709551615 ? 0 : sequence + 1))
{
  *next_incarnation = incarnation == UINT64_MAX ? 0U : incarnation + 1U;
  *next_sequence = sequence == UINT64_MAX ? 0U : sequence + 1U;
}

/* Only a matching explicit project participates in a named operation. Default operations exclude named sessions. */
static inline bool fs_timeline_in_scope(bool targeted, bool matches, bool named)
  _ensures(return == (targeted ? matches : !named))
{
  return targeted ? matches : !named;
}

#endif
