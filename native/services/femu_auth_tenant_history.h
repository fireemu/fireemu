#ifndef FEMU_AUTH_TENANT_HISTORY_H
#define FEMU_AUTH_TENANT_HISTORY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A missing or malformed creation counter starts at one. A valid stored zero is distinct from absence. */
static inline uint64_t femu_tn_stored_sequence(bool parsed, uint64_t number)
  _ensures(return == (parsed ? number : 1))
{
  return parsed ? number : 1U;
}

/* The stored counters use unsigned 64-bit arithmetic, including wraparound. */
static inline uint64_t femu_tn_successor(uint64_t n)
  _ensures(return == (n == 18446744073709551615 ? 0 : n + 1))
{
  return n == UINT64_MAX ? 0U : n + 1U;
}

/* A fixed ID revives above its tombstone without advancing the creation counter. */
static inline uint64_t femu_tn_seed_incarnation(bool gone, uint64_t last)
  _ensures(return == (!gone || last == 0 ? 1 : (last == 18446744073709551615 ? 0 : last + 1)))
{
  if (!gone || last == 0U) return 1U;
  return femu_tn_successor(last);
}

#define FEMU_TN_SEED_ABORT 0U
#define FEMU_TN_SEED_KEEP 1U
#define FEMU_TN_SEED_WRITE 2U
static inline uint8_t femu_tn_seed_action(bool failed, bool exists)
  _ensures(return == (failed ? 0 : (exists ? 1 : 2)))
{
  if (failed) return FEMU_TN_SEED_ABORT;
  return exists ? FEMU_TN_SEED_KEEP : FEMU_TN_SEED_WRITE;
}

/* A refusal, a missing document and an allocation failure all prevent the staged write. */
static inline bool femu_tn_seed_ready(bool replied, bool document, bool failed)
  _ensures(return == (!replied && document && !failed))
{
  if (replied || failed) return false;
  return document;
}

/* The injected failure is sticky at one. Zero disables it, and all larger counts allow this write. */
static inline bool femu_tn_history_next(size_t remaining, _out size_t *next)
  _ensures(return == (remaining != 1) && *next == (remaining > 1 ? remaining - 1 : remaining))
{
  *next = remaining;
  if (remaining > 1U) *next = remaining - 1U;
  return remaining != 1U;
}

/* Both the old and replacement store may have advanced since the checkpoint. */
static inline uint64_t femu_tn_history_sequence(uint64_t before, uint64_t target)
  _ensures(return == (before > target ? before : target))
  _ensures(return >= before && return >= target)
{
  return before > target ? before : target;
}

#define FEMU_TN_HISTORY_SKIP 0U
#define FEMU_TN_HISTORY_DELETED 1U
#define FEMU_TN_HISTORY_PAST 2U

/* Existing live and deleted rows in the target win. An old deletion survives as a deletion, while a vanished live ID stays reserved. */
static inline uint8_t femu_tn_history_record(bool live, bool deleted, bool was_deleted)
  _ensures(return == (live || deleted ? 0 : (was_deleted ? 1 : 2)))
{
  if (live || deleted) return FEMU_TN_HISTORY_SKIP;
  return was_deleted ? FEMU_TN_HISTORY_DELETED : FEMU_TN_HISTORY_PAST;
}

#define FEMU_TN_REJECT_FORK 0U
#define FEMU_TN_PUBLISH_FORK 1U
#define FEMU_TN_COPY_TENANTS 2U

/* Reset has no tenant scope to copy. A restore requires live provider rows after the project-level copies succeed. */
static inline uint8_t femu_tn_replacement(bool base_ok, bool providers_ok, bool checkpoint)
  _ensures(return == (!base_ok || !providers_ok ? 0 : (checkpoint ? 2 : 1)))
{
  if (!base_ok || !providers_ok) return FEMU_TN_REJECT_FORK;
  return checkpoint ? FEMU_TN_COPY_TENANTS : FEMU_TN_PUBLISH_FORK;
}

#define FEMU_TN_ID_EXHAUSTED 0U
#define FEMU_TN_ID_RETRY 1U
#define FEMU_TN_ID_ACCEPT 2U

/* Never reuse a live, deleted or historically reserved ID. The 1000th candidate can still succeed. */
static inline uint8_t femu_tn_id_action(uint32_t attempt, bool live, bool deleted, bool past)
  _ensures(return == (attempt >= 1000 ? 0 : (!live && !deleted && !past ? 2 : (attempt == 999 ? 0 : 1))))
  _ensures(return == 1 ==> attempt + 1 < 1000)
{
  if (attempt >= 1000U) return FEMU_TN_ID_EXHAUSTED;
  if (!live && !deleted && !past) return FEMU_TN_ID_ACCEPT;
  return attempt == 999U ? FEMU_TN_ID_EXHAUSTED : FEMU_TN_ID_RETRY;
}

/* Query-selected SAML tenants are active but do not insert a tenant path into an answer. */
static inline bool femu_tn_current(bool active, bool query, bool path, uint64_t incarnation, _out uint64_t *visible)
  _ensures(return == (active && !(query && path)))
  _ensures(*visible == (active ? incarnation : 0))
{
  *visible = active ? incarnation : 0U;
  return active && !(query && path);
}

/* Each namespace is removed unconditionally on cleanup and copied only when it also exists in the replacement. */
static inline bool femu_tn_transfer(bool remove, bool registered)
  _ensures(return == (remove || registered))
{
  return remove || registered;
}

#endif
