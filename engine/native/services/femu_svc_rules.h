#ifndef FEMU_SVC_RULES_H
#define FEMU_SVC_RULES_H

#include "femu_svc_status.h"

/* Repeated reads are free, including when a previous read used the last slot. Only an append changes the count. */
static inline uint32_t femu_svc_read_step(bool seen, size_t count, _out size_t *next)
  _ensures(return == (seen ? 0 : count >= 20 ? 2 : 1))
  _ensures(*next == (!seen && count < 20 ? count + 1 : count))
  _ensures(return == 1 ==> count < 20 && *next <= 20)
{
  *next = count;
  if (seen) return 0U;
  if (count >= 20U) return 2U;
  *next = count + 1U;
  return 1U;
}

/* getAfter prefers the staged tree. Both kinds of reads fall back to the transaction snapshot and then the live store. */
static inline uint32_t femu_svc_lookup_tree(bool after_write, bool staged, bool snapshot)
  _ensures(return == (after_write && staged ? 2 : snapshot ? 1 : 0))
{
  if (after_write && staged) return 2U;
  return snapshot ? 1U : 0U;
}

/* A request needs space in both the sorted entries array and the underlying value array. An empty order still reserves one slot. */
static inline size_t femu_svc_order_slots(size_t count, size_t entry_slots, size_t value_slots)
  _ensures(return == ((count == 0 ? 1 : count) > entry_slots || (count == 0 ? 1 : count) > value_slots ? 0 : count == 0 ? 1 : count))
  _ensures(return != 0 ==> count <= return && return <= entry_slots && return <= value_slots)
{
  size_t n = count == 0U ? 1U : count;
  if (n > entry_slots || n > value_slots) return 0U;
  return n;
}

/* Advance past lower keys, replace a repeated key in place, or insert before the first greater key. */
static inline uint32_t femu_svc_order_action(size_t position, size_t count, int comparison)
  _requires(position <= count)
  _ensures(return == (position == count || comparison > 0 ? 2 : comparison == 0 ? 1 : 0))
  _ensures(return < 2 ==> position < count)
{
  if (position == count) return 2U;
  if (comparison < 0) return 0U;
  return comparison == 0 ? 1U : 2U;
}

/* The parent reserves databases, the database id and documents before the relative path. The suffix count excludes the first byte. */
static inline size_t femu_svc_parent_slots(size_t suffix_parts, bool first_slash, size_t available)
  _ensures((_specint)return == ((_specint)suffix_parts + (first_slash ? 4 : 3) <= available ?
                                (_specint)suffix_parts + (first_slash ? 4 : 3) : 0))
  _ensures(return != 0 ==> 3 <= return && return <= available)
{
  size_t prefix = first_slash ? 4U : 3U;
  if (prefix > available || suffix_parts > available - prefix) return 0U;
  return prefix + suffix_parts;
}

/* Skip a single separator after the component. The path ends at len even when the last byte is a separator. */
static inline size_t femu_svc_component_next(_array const uint8_t *s, size_t end, size_t len)
  _requires(end <= len && len <= s._length)
  _ensures(return == (end < len && s[end] == 47 ? end + 1 : end))
  _ensures(end <= return && return <= len)
{
  return end < len && s[end] == 47U ? end + 1U : end;
}

/* The three prefix segments count against the same fixed CEL path budget. */
static inline bool femu_svc_path_slot(size_t used, _out size_t *next)
  _ensures(return == (used < 256))
  _ensures(*next == (used < 256 ? used + 1 : used))
  _ensures(return ==> *next <= 256 && *next > used)
{
  if (used >= 256U) {
    *next = used;
    return false;
  }
  *next = used + 1U;
  return true;
}

/* Select which documents must be materialized. A missing request resource is distinct from permission to inspect one. */
static inline uint32_t femu_svc_rules_resources(bool existing, bool include_request, bool requested)
  _ensures(return == (existing ? 1 : 0) + (include_request && requested ? 2 : 0))
  _ensures(return < 4)
{
  uint32_t mask = existing ? 1U : 0U;
  if (include_request && requested) mask += 2U;
  return mask;
}

/* Only a client with a ruleset needs CEL evaluation. Missing rules have a profile-specific verdict. */
static inline uint32_t femu_svc_rules_route(bool bypass, bool loaded, bool refuse_without_rules)
  _ensures(return == (bypass ? 0 : loaded ? 2 : refuse_without_rules ? 1 : 0))
{
  if (bypass) return 0U;
  if (loaded) return 2U;
  return refuse_without_rules ? 1U : 0U;
}

/* Evaluation errors bypass the logger. Replays return the CEL decision alone. Ordinary requests report the first denial in precedence order. */
static inline femu_svc_err_t femu_svc_rules_verdict(bool evaluated, bool replay, bool over_budget, bool fail_absent,
                                                   bool existing, bool used_absent, bool allowed, _out uint32_t *reason)
  _ensures(*reason == (!evaluated || replay ? 0 : over_budget ? 1 : fail_absent && !existing && used_absent ? 2 : !allowed ? 3 : 0))
  _ensures(return == (!evaluated ? FEMU_SVC_ERR_OOM :
                      !allowed || (!replay && (over_budget || (fail_absent && !existing && used_absent))) ?
                      FEMU_SVC_ERR_PERMISSION_DENIED : FEMU_SVC_OK))
  _ensures(*reason > 0 ==> *reason <= 3 && return == FEMU_SVC_ERR_PERMISSION_DENIED)
{
  *reason = 0U;
  if (!evaluated) return FEMU_SVC_ERR_OOM;
  if (replay) return allowed ? FEMU_SVC_OK : FEMU_SVC_ERR_PERMISSION_DENIED;
  if (over_budget) *reason = 1U;
  else if (fail_absent && !existing && used_absent) *reason = 2U;
  else if (!allowed) *reason = 3U;
  else return FEMU_SVC_OK;
  return FEMU_SVC_ERR_PERMISSION_DENIED;
}

#endif
