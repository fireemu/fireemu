#ifndef FEMU_PS_REGISTRY_RULES_H
#define FEMU_PS_REGISTRY_RULES_H
/* The decisions of the Pub/Sub registry, proved with C-with-PAL (scripts/verify-pal.sh): byte order and equality from
 * a memcmp result, configuration and creation checks with the error each one picks, pagination bounds, snapshot expiry
 * and budgets, and the scope restore checks. The registry code in femu_ps_registry.c gathers the inputs (lookups,
 * name parses) and builds the messages; it calls these for every choice. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* --- Byte strings, given memcmp over their common prefix --- */

/* The order of two byte strings whose first min(alen, blen) bytes compare as `c` (memcmp's sign): -1, 0 or 1. */
static inline int32_t femu_ps_order_of(int32_t c, uint64_t alen, uint64_t blen)
  _ensures(return == (c < 0 ? -1 : (c > 0 ? 1 : (alen < blen ? -1 : (alen > blen ? 1 : 0)))))
{
  if (c < 0) return -1;
  if (c > 0) return 1;
  if (alen < blen) return -1;
  return alen > blen ? 1 : 0;
}

/* Two byte strings are equal: same length, and for a nonempty length memcmp over it gave `c == 0`. */
static inline bool femu_ps_same_bytes(uint64_t alen, uint64_t blen, int32_t c)
  _ensures(return == (alen == blen && (alen == 0 || c == 0)))
{
  return alen == blen && (alen == 0U || c == 0);
}

/* `s` starts with `prefix`: it is as long, and for a nonempty prefix memcmp over it gave `c == 0`. */
static inline bool femu_ps_has_prefix(uint64_t slen, uint64_t plen, int32_t c)
  _ensures(return == (slen >= plen && (plen == 0 || c == 0)))
{
  return slen >= plen && (plen == 0U || c == 0);
}

/* A list context `{key}/...` lies under `key`: longer, starting with it, and `/` right after it. */
static inline bool femu_ps_context_under(uint64_t context_len, uint64_t key_len, bool starts, uint8_t after)
  _ensures(return == (context_len > key_len && starts && after == 47))
{
  return context_len > key_len && starts && after == 47U;
}

/* --- Configuration checks: which error comes first (0 is none) --- */

#define FEMU_PS_CONFIG_OK 0U
#define FEMU_PS_CONFIG_ACK_DEADLINE 1U
#define FEMU_PS_CONFIG_RETENTION 2U
#define FEMU_PS_CONFIG_ATTEMPTS_SMALL 3U
#define FEMU_PS_CONFIG_ATTEMPTS_LARGE 4U
#define FEMU_PS_CONFIG_MIN_BACKOFF 5U
#define FEMU_PS_CONFIG_MAX_BACKOFF 6U
#define FEMU_PS_CONFIG_BACKOFF_ORDER 7U

/* `SubscriptionConfig::validate` (subscription.rs:139): the ack deadline is 1..=600; a retention, when set, in bounds;
 * a dead-letter policy's attempts 5..=100; a retry policy's backoffs in bounds and the minimum not above the maximum
 * (`order` is the duration comparison of minimum against maximum). */
static inline uint32_t femu_ps_config_check(uint32_t ack_seconds, bool has_retention, bool retention_ok,
                                            bool has_dead_letter, uint32_t attempts, bool has_retry, bool min_ok,
                                            bool max_ok, int32_t order)
  _ensures(return == ((ack_seconds == 0 || ack_seconds > 600) ? 1 :
                      ((has_retention && !retention_ok) ? 2 :
                       ((has_dead_letter && attempts < 5) ? 3 :
                        ((has_dead_letter && attempts > 100) ? 4 :
                         ((has_retry && !min_ok) ? 5 :
                          ((has_retry && !max_ok) ? 6 : ((has_retry && order > 0) ? 7 : 0))))))))
{
  if (ack_seconds == 0U || ack_seconds > 600U) return FEMU_PS_CONFIG_ACK_DEADLINE;
  if (has_retention && !retention_ok) return FEMU_PS_CONFIG_RETENTION;
  if (has_dead_letter && attempts < 5U) return FEMU_PS_CONFIG_ATTEMPTS_SMALL;
  if (has_dead_letter && attempts > 100U) return FEMU_PS_CONFIG_ATTEMPTS_LARGE;
  if (has_retry && !min_ok) return FEMU_PS_CONFIG_MIN_BACKOFF;
  if (has_retry && !max_ok) return FEMU_PS_CONFIG_MAX_BACKOFF;
  if (has_retry && order > 0) return FEMU_PS_CONFIG_BACKOFF_ORDER;
  return FEMU_PS_CONFIG_OK;
}

/* The production service's ack deadline range, 10..=600 seconds. */
static inline bool femu_ps_ack_deadline_in_range(uint32_t seconds)
  _ensures(return == (seconds >= 10 && seconds <= 600))
{
  return seconds >= 10U && seconds <= 600U;
}

/* Whether an expiration TTL applies: no policy means the default of 31 days; a policy applies its TTL if it has one. */
static inline bool femu_ps_expiration_applies(bool has_policy, bool has_ttl)
  _ensures(return == (!has_policy || has_ttl))
{
  return !has_policy || has_ttl;
}

#define FEMU_PS_TTL_OK 0U
#define FEMU_PS_TTL_TOO_SMALL 1U
#define FEMU_PS_TTL_BELOW_RETENTION 2U

/* The production TTL checks, given the TTL compared with one day (`below_day`) and the retention with the TTL
 * (`retention_order`): none when no TTL applies; under a day first; then a retention longer than the TTL. */
static inline uint32_t femu_ps_ttl_check(bool applies, int32_t below_day, int32_t retention_order)
  _ensures(return == (!applies ? 0 : (below_day < 0 ? 1 : (retention_order > 0 ? 2 : 0))))
{
  if (!applies) return FEMU_PS_TTL_OK;
  if (below_day < 0) return FEMU_PS_TTL_TOO_SMALL;
  return retention_order > 0 ? FEMU_PS_TTL_BELOW_RETENTION : FEMU_PS_TTL_OK;
}

/* Visiting labels in key order without sorting: candidate `i` comes after the previous key (`after_previous`: there is
 * none, or it compares greater) and before the best so far (`before_best`: there is none, or it compares smaller). */
static inline bool femu_ps_label_next(bool has_previous, int32_t against_previous, bool has_best, int32_t against_best)
  _ensures(return == ((!has_previous || against_previous > 0) && (!has_best || against_best < 0)))
{
  return (!has_previous || against_previous > 0) && (!has_best || against_best < 0);
}

/* The parts `human_duration` writes: 1 hours, 2 minutes, 4 seconds with a fraction, 8 whole seconds (when nonzero or
 * when nothing else is written). */
static inline uint32_t femu_ps_duration_layout(uint64_t hours, uint64_t minutes, uint64_t rest, uint32_t fraction)
  _ensures(return == (hours > 0 ? 1 : 0) + (minutes > 0 ? 2 : 0) +
                     (fraction > 0 ? 4 : ((rest > 0 || (hours == 0 && minutes == 0)) ? 8 : 0)))
{
  uint32_t parts = 0U;
  if (hours > 0U) parts += 1U;
  if (minutes > 0U) parts += 2U;
  if (fraction > 0U) {
    parts += 4U;
  } else if (rest > 0U || (hours == 0U && minutes == 0U)) {
    parts += 8U;
  }
  return parts;
}

/* --- Policies --- */

#define FEMU_PS_SET_POLICY_OK 0U
#define FEMU_PS_SET_POLICY_NOT_FOUND 1U
#define FEMU_PS_SET_POLICY_ETAG 2U
#define FEMU_PS_SET_POLICY_VERSION 3U
#define FEMU_PS_SET_POLICY_EXHAUSTED 4U

/* `set_iam_policy` (iam.rs): the resource exists, the etag matches, the version (when given) is 0, 1 or 3, and the
 * next revision (0 when the space is exhausted) is available, in that order. */
static inline uint32_t femu_ps_set_policy_check(bool found, bool etag_same, bool has_version, uint32_t version,
                                                uint64_t next_revision)
  _ensures(return == (!found ? 1 : (!etag_same ? 2 :
                      ((has_version && version != 0 && version != 1 && version != 3) ? 3 : (next_revision == 0 ? 4 : 0)))))
{
  if (!found) return FEMU_PS_SET_POLICY_NOT_FOUND;
  if (!etag_same) return FEMU_PS_SET_POLICY_ETAG;
  if (has_version && version != 0U && version != 1U && version != 3U) return FEMU_PS_SET_POLICY_VERSION;
  return next_revision == 0U ? FEMU_PS_SET_POLICY_EXHAUSTED : FEMU_PS_SET_POLICY_OK;
}

/* --- Creation checks --- */

#define FEMU_PS_CREATE_OK 0U
#define FEMU_PS_CREATE_EXISTS 1U
#define FEMU_PS_CREATE_LIMIT 2U
#define FEMU_PS_CREATE_COUNTER 3U
#define FEMU_PS_CREATE_INCARNATION 4U
#define FEMU_PS_CREATE_NO_TOPIC 5U
#define FEMU_PS_CREATE_NO_DEAD_LETTER 6U

/* `create_topic`: not already there, fewer than 10000 topics, the topic counter not exhausted, a policy incarnation
 * (0 when exhausted) available. */
static inline uint32_t femu_ps_create_topic_check(bool exists, uint64_t count, uint64_t topic_counter,
                                                  uint32_t next_incarnation)
  _ensures(return == (exists ? 1 : (count >= 10000 ? 2 : (topic_counter == 18446744073709551615ULL ? 3 :
                      (next_incarnation == 0 ? 4 : 0)))))
{
  if (exists) return FEMU_PS_CREATE_EXISTS;
  if (count >= 10000U) return FEMU_PS_CREATE_LIMIT;
  if (topic_counter == 18446744073709551615ULL) return FEMU_PS_CREATE_COUNTER;
  return next_incarnation == 0U ? FEMU_PS_CREATE_INCARNATION : FEMU_PS_CREATE_OK;
}

/* `create_subscription`: not already there, its topic present (unless it is the deleted-topic sentinel), the
 * dead-letter topic present when there is a policy, fewer than 10000 subscriptions, a policy incarnation available. */
static inline uint32_t femu_ps_create_subscription_check(bool exists, bool sentinel, bool topic_found,
                                                         bool has_dead_letter, bool dead_letter_found, uint64_t count,
                                                         uint32_t next_incarnation)
  _ensures(return == (exists ? 1 : ((!sentinel && !topic_found) ? 5 : ((has_dead_letter && !dead_letter_found) ? 6 :
                      (count >= 10000 ? 2 : (next_incarnation == 0 ? 4 : 0))))))
{
  if (exists) return FEMU_PS_CREATE_EXISTS;
  if (!sentinel && !topic_found) return FEMU_PS_CREATE_NO_TOPIC;
  if (has_dead_letter && !dead_letter_found) return FEMU_PS_CREATE_NO_DEAD_LETTER;
  if (count >= 10000U) return FEMU_PS_CREATE_LIMIT;
  return next_incarnation == 0U ? FEMU_PS_CREATE_INCARNATION : FEMU_PS_CREATE_OK;
}

/* The expiration flag `update_subscription` stores: a TTL only inside a policy. */
static inline bool femu_ps_expiration_ttl_flag(bool has_policy, bool has_ttl)
  _ensures(return == (has_policy && has_ttl))
{
  return has_policy && has_ttl;
}

/* --- Pagination --- */

#define FEMU_PS_PAGE_NEXT_NONE 0U
#define FEMU_PS_PAGE_NEXT_TOKEN 1U
#define FEMU_PS_PAGE_NEXT_NAME 2U

/* Where a page starts. No token: 0. Strict: after the name whose opaque token matched (`found` at `found_at`), else at
 * the first name past the boundary issued with the token (`boundary_at`), else the token is invalid. Not strict: the
 * first name at or past the token (`loose_at`). */
static inline uint32_t femu_ps_page_start(uint64_t token_len, bool strict, bool found, uint32_t found_at,
                                          bool has_boundary, uint32_t boundary_at, uint32_t loose_at,
                                          _out bool *invalid)
  _requires(found_at < 4294967295U)
  _ensures(*invalid == (token_len != 0 && strict && !found && !has_boundary))
  _ensures(token_len == 0 ==> return == 0)
  _ensures((token_len != 0 && strict && found) ==> return == found_at + 1)
  _ensures((token_len != 0 && strict && !found && has_boundary) ==> return == boundary_at)
  _ensures((token_len != 0 && strict && !found && !has_boundary) ==> return == 0)
  _ensures((token_len != 0 && !strict) ==> return == loose_at)
{
  *invalid = false;
  if (token_len == 0U) return 0U;
  if (!strict) return loose_at;
  if (found) return found_at + 1U;
  if (has_boundary) return boundary_at;
  *invalid = true;
  return 0U;
}

/* What follows a page ending at `end` of `total`: nothing at the end, else an opaque token (strict) or the next name. */
static inline uint32_t femu_ps_page_next(bool strict, uint32_t end, uint32_t total)
  _ensures(return == (end >= total ? 0 : (strict ? 1 : 2)))
{
  if (end >= total) return FEMU_PS_PAGE_NEXT_NONE;
  return strict ? FEMU_PS_PAGE_NEXT_TOKEN : FEMU_PS_PAGE_NEXT_NAME;
}

/* A strict listing that continues records its next token with the page's last name as the boundary. */
static inline bool femu_ps_page_records(bool strict, uint64_t next_token_len)
  _ensures(return == (strict && next_token_len != 0))
{
  return strict && next_token_len != 0U;
}

/* An issued token resumes after a boundary: the token is known and was issued with one. */
static inline bool femu_ps_page_has_boundary(bool known, bool has_boundary)
  _ensures(return == (known && has_boundary))
{
  return known && has_boundary;
}

/* A topic update checks its labels' key order: strict validation and the labels are being set. */
static inline bool femu_ps_update_checks_labels(bool strict, bool set_labels)
  _ensures(return == (strict && set_labels))
{
  return strict && set_labels;
}

/* A list of `count` names can be paged with 32-bit positions. */
static inline bool femu_ps_page_total_fits(uint64_t count)
  _ensures(return == (count <= 4294967295ULL))
{
  return count <= 4294967295ULL;
}

/* A table's next capacity: at least `first`, else twice `cap`; 0 when twice would pass `limit` (the caller fails). */
static inline uint64_t femu_ps_doubled_cap(uint64_t cap, uint64_t first, uint64_t limit)
  _requires(first <= limit)
  _ensures(cap < first ==> return == first)
  _ensures(cap >= first ==> return == (2 * (_specint)cap <= limit ? 2 * (_specint)cap : 0))
{
  if (cap < first) return first;
  if (cap > limit / 2U) return 0U;
  return cap + cap;
}

/* An issued boundary is forgotten when the same token is issued again after a different name. */
static inline bool femu_ps_boundary_forget(bool has_boundary, bool same)
  _ensures(return == (has_boundary && !same))
{
  return has_boundary && !same;
}

/* --- Snapshots --- */

/* The next snapshot number, or 0 when the counter is exhausted. */
static inline uint64_t femu_ps_snapshot_counter_next(uint64_t counter)
  _ensures(counter < 18446744073709551615ULL ==> return == counter + 1)
  _ensures(counter == 18446744073709551615ULL ==> return == 0)
{
  return counter == 18446744073709551615ULL ? 0U : counter + 1U;
}

#define FEMU_PS_SNAPSHOT_OK 0U
#define FEMU_PS_SNAPSHOT_OTHER_PROJECT 1U
#define FEMU_PS_SNAPSHOT_EXISTS 2U
#define FEMU_PS_SNAPSHOT_LIMIT 3U
#define FEMU_PS_SNAPSHOT_SHORT_LIFETIME 4U

/* `create_snapshot` after the name: same project as the subscription, not already there, fewer than 10000 snapshots,
 * a lifetime of at least an hour (nanoseconds). */
static inline uint32_t femu_ps_snapshot_admit(bool same_project, bool exists, uint64_t count, int64_t lifetime)
  _ensures(return == (!same_project ? 1 : (exists ? 2 : (count >= 10000 ? 3 : (lifetime < 3600000000000 ? 4 : 0)))))
{
  if (!same_project) return FEMU_PS_SNAPSHOT_OTHER_PROJECT;
  if (exists) return FEMU_PS_SNAPSHOT_EXISTS;
  if (count >= 10000U) return FEMU_PS_SNAPSHOT_LIMIT;
  return lifetime < 3600000000000LL ? FEMU_PS_SNAPSHOT_SHORT_LIFETIME : FEMU_PS_SNAPSHOT_OK;
}

/* When a snapshot made at `now` lapses: `now + lifetime`, at most the largest instant. */
static inline int64_t femu_ps_snapshot_expire_at(int64_t now, int64_t lifetime)
  _requires(lifetime >= 0)
  _ensures((_specint)return == ((_specint)now + lifetime > 9223372036854775807 ? 9223372036854775807 :
                                (_specint)now + lifetime))
{
  return now > 9223372036854775807LL - lifetime ? 9223372036854775807LL : now + lifetime;
}

/* A sweep of expired snapshots is due: some snapshot lapses at or before `now`. */
static inline bool femu_ps_expiry_due(bool has_next, int64_t next, int64_t now)
  _ensures(return == (has_next && next <= now))
{
  return has_next && next <= now;
}

/* One snapshot in the sweep: dropped when it lapsed at or before `now`; otherwise its expiry joins the earliest kept. */
static inline bool femu_ps_expiry_step(int64_t expire_at, int64_t now, bool has_next, int64_t next,
                                       _out bool *out_has, _out int64_t *out_next)
  _ensures(return == (expire_at <= now))
  _ensures(expire_at <= now ==> (*out_has == has_next && *out_next == next))
  _ensures(expire_at > now ==> (*out_has && *out_next == ((!has_next || expire_at < next) ? expire_at : next)))
{
  *out_has = has_next;
  *out_next = next;
  if (expire_at <= now) return true;
  if (!has_next || expire_at < next) *out_next = expire_at;
  *out_has = true;
  return false;
}

/* The bytes other snapshots keep when one of them, charged `previous`, is recharged: what is left, at least 0. */
static inline uint64_t femu_ps_retained_rest(uint64_t retained, uint64_t previous)
  _ensures(return == (retained > previous ? retained - previous : 0))
{
  return retained > previous ? retained - previous : 0U;
}

/* --- Scope capture and restore --- */

/* A Rust `String` growing to hold `end` bytes from `capacity`: unchanged when it fits, else twice, or `end` when twice
 * is still short. */
static inline uint64_t femu_ps_rust_string_grow(uint64_t capacity, uint64_t end)
  _requires(capacity <= 4611686018427387903ULL)
  _ensures(return == (end <= capacity ? capacity : (end <= 2 * capacity ? 2 * capacity : end)))
{
  if (end <= capacity) return capacity;
  uint64_t doubled = capacity * 2U;
  return end > doubled ? end : doubled;
}

/* The part of a resource name after its fixed parts (`projects//topics/` is 17 bytes), at least 0. */
static inline uint64_t femu_ps_name_parts(uint64_t len, uint64_t fixed)
  _ensures(return == (len > fixed ? len - fixed : 0))
{
  return len > fixed ? len - fixed : 0U;
}

/* `count * unit`, at most 2^64 - 1. */
static inline uint64_t femu_ps_sat_mul(uint64_t count, uint64_t unit)
  _ensures((_specint)count * unit <= 18446744073709551615ULL ==> return == (_specint)count * unit)
  _ensures((_specint)count * unit > 18446744073709551615ULL ==> return == 18446744073709551615ULL)
{
  if (unit != 0U && count > 18446744073709551615ULL / unit) return 18446744073709551615ULL;
  return count * unit;
}

/* The mask of bit `at % 8` in a byte of a bit set. */
static inline uint8_t femu_ps_bit_of(uint64_t at)
  _ensures(return == (at % 8 == 0 ? 1 : (at % 8 == 1 ? 2 : (at % 8 == 2 ? 4 : (at % 8 == 3 ? 8 :
                      (at % 8 == 4 ? 16 : (at % 8 == 5 ? 32 : (at % 8 == 6 ? 64 : 128))))))))
{
  uint64_t r = at % 8U;
  if (r == 0U) return 1U;
  if (r == 1U) return 2U;
  if (r == 2U) return 4U;
  if (r == 3U) return 8U;
  if (r == 4U) return 16U;
  if (r == 5U) return 32U;
  if (r == 6U) return 64U;
  return 128U;
}

/* A captured subscription is attached to a topic outside the scope: one was found that the scope does not own. */
static inline bool femu_ps_scope_external(bool topic_found, bool topic_owned)
  _ensures(return == (topic_found && !topic_owned))
{
  return topic_found && !topic_owned;
}

/* Restored and kept entries fit the table: `kept + restored <= limit`, without wrapping. */
static inline bool femu_ps_merge_fits(uint64_t kept, uint64_t restored, uint64_t limit)
  _ensures(return == ((_specint)kept + restored <= limit))
{
  return restored <= limit && kept <= limit - restored;
}

/* While merging, a restored entry goes first when one is left and its key orders before the live entry's. */
static inline bool femu_ps_merge_restored_first(bool keyed, bool restored_left, int32_t order)
  _ensures(return == (keyed && restored_left && order < 0))
{
  return keyed && restored_left && order < 0;
}

#define FEMU_PS_SCOPE_SKIP 0U
#define FEMU_PS_SCOPE_MATCHES 1U
#define FEMU_PS_SCOPE_BROKEN 2U

/* A subscription outside the scope attached to a topic inside it: it would lose its topic unless the live topic and the
 * captured one are the same incarnation. Skipped when detached, inside the scope, or on a sentinel or foreign topic. */
static inline uint32_t femu_ps_scope_incoming(bool attached, bool sub_in_scope, bool sentinel, bool topic_in_scope,
                                              bool live_found, bool captured_found, uint64_t live_incarnation,
                                              uint64_t captured_incarnation)
  _ensures(return == ((!attached || sub_in_scope || sentinel || !topic_in_scope) ? 0 :
                      ((live_found && captured_found && captured_incarnation == live_incarnation) ? 1 : 2)))
{
  if (!attached || sub_in_scope || sentinel || !topic_in_scope) return FEMU_PS_SCOPE_SKIP;
  return live_found && captured_found && captured_incarnation == live_incarnation ? FEMU_PS_SCOPE_MATCHES
                                                                                  : FEMU_PS_SCOPE_BROKEN;
}

/* A captured subscription inside the scope attached to a topic outside it: the live topic must be the incarnation it
 * was captured with. Skipped when detached, outside the scope, or on a sentinel or a topic internal at both capture and restore. */
static inline uint32_t femu_ps_scope_outgoing(bool attached, bool sub_in_scope, bool sentinel, bool topic_in_scope,
                                              bool live_found, uint64_t live_incarnation,
                                              uint64_t captured_incarnation)
  _ensures(return == ((!attached || !sub_in_scope || sentinel || (topic_in_scope && captured_incarnation == 0)) ? 0 :
                      ((live_found && live_incarnation == captured_incarnation) ? 1 : 2)))
{
  if (!attached || !sub_in_scope || sentinel || (topic_in_scope && captured_incarnation == 0)) return FEMU_PS_SCOPE_SKIP;
  return live_found && live_incarnation == captured_incarnation ? FEMU_PS_SCOPE_MATCHES : FEMU_PS_SCOPE_BROKEN;
}

/* A snapshot belongs to the current incarnation of a topic: same incarnation and the same topic name. */
static inline bool femu_ps_snapshot_of_topic(uint64_t snapshot_incarnation, uint64_t topic_incarnation, bool same_name)
  _ensures(return == (snapshot_incarnation == topic_incarnation && same_name))
{
  return snapshot_incarnation == topic_incarnation && same_name;
}

#endif
