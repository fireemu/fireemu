#ifndef FEMU_FS_STAGING_POLICY_H
#define FEMU_FS_STAGING_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Stored numbers and vector components preserve signed zero but identify all NaNs. */
static inline bool femu_fs_stored_bits(bool left_nan, bool right_nan, uint64_t left, uint64_t right)
  _ensures(return == ((left_nan && right_nan) || left == right))
{
  return left == right || (left_nan && right_nan);
}

/* Unequal, equal missing values, or both present with the same type. */
static inline uint32_t femu_fs_stored_case(bool left, bool right, uint32_t a, uint32_t b)
  _ensures(return == (!left || !right ? (!left && !right ? 1 : 0) : a != b ? 0 : 2))
  _ensures(return == 2 ==> (left && right && a == b))
{
  if (!left) return right ? 0U : 1U;
  if (!right || a != b) return 0U;
  return 2U;
}

static inline uint32_t femu_fs_precondition_text(uint32_t error)
  _ensures(return == (error == 4 ? 1 : error == 3 ? 2 : error == 5 ? 3 : 0))
{
  if (error == 4U) return 1U;
  if (error == 3U) return 2U;
  return error == 5U ? 3U : 0U;
}

/* Continue, compare pinned reads, or refuse a read-only modification with or without termination. */
static inline uint32_t femu_fs_commit_tx_mode(uint32_t state, size_t writes, bool strict, bool pinned)
  _ensures(return == (state == 2 && writes > 0 ? (strict ? 3 : 2) : state == 1 && pinned ? 1 : 0))
{
  if (state == 2U && writes > 0U) return strict ? 3U : 2U;
  return state == 1U && pinned ? 1U : 0U;
}

/* OOM leaves the transaction open. Every other query failure and a changed read abort it. */
static inline uint32_t femu_fs_snapshot_result(uint32_t error, bool pinned, bool live, bool same)
  _ensures(return == (error == 1 ? 1 : error != 0 || pinned != live || (pinned && !same) ? 6 : 0))
{
  if (error == 1U) return 1U;
  if (error != 0U || pinned != live) return 6U;
  return pinned && !same ? 6U : 0U;
}

/* An empty commit after a transactional read returns its pinned instant without advancing the clock. */
static inline bool femu_fs_commit_keeps_clock(bool transaction, size_t writes, bool read)
  _ensures(return == (transaction && writes == 0 && read))
{
  return transaction && writes == 0U && read;
}

/* No rule check, check after preconditions, or check before preconditions. */
static inline uint32_t femu_fs_rules_order(bool bypass, bool judged, bool strict)
  _ensures(return == (bypass || !judged ? 0 : strict ? 2 : 1))
{
  if (bypass || !judged) return 0U;
  return strict ? 2U : 1U;
}

/* Only Commit updates need to search the prefix for a matching delete. */
static inline bool femu_fs_check_deleted(bool commit, uint32_t kind, bool saw_delete)
  _requires(kind >= 1 && kind <= 4)
  _ensures(return == (commit && kind == 1 && saw_delete))
{
  return commit && saw_delete && kind == 1U;
}

static inline bool femu_fs_deleted_target(uint32_t prior, bool same_name)
  _requires(prior >= 1 && prior <= 4)
  _ensures(return == (prior == 2 && same_name))
{
  return prior == 2U && same_name;
}

/* REST defers delete and verify transforms until after checking the precondition. A transform write requires an operand and no mask. */
static inline uint32_t femu_fs_stage_write_kind(bool target, uint32_t kind, bool mask, bool rest, size_t transforms)
  _ensures(return == (!target ? 0 : kind == 1 ? 1 : mask ? 0 :
                      kind == 2 || kind == 4 ? (rest || transforms == 0 ? kind : 0) : kind == 3 && transforms > 0 ? 3 : 0))
  _ensures(return != 0 ==> (target && return == kind && kind >= 1 && kind <= 4))
{
  if (!target) return 0U;
  if (kind == 1U) return 1U;
  if (mask) return 0U;
  if (kind == 2U || kind == 4U) return rest || transforms == 0U ? kind : 0U;
  return kind == 3U && transforms > 0U ? 3U : 0U;
}

/* Proceed, hold the first error, preserve an earlier error, or refuse immediately. */
static inline uint32_t femu_fs_stage_precondition(uint32_t error, bool rules_first, bool held)
  _ensures(return == (error == 0 ? 0 : rules_first && error != 2 ? (held ? 2 : 1) : 3))
{
  if (error == 0U) return 0U;
  if (!rules_first || error == 2U) return 3U;
  return held ? 2U : 1U;
}

/* A deferred precondition suppresses both a transform complaint and the delete charge. */
static inline uint32_t femu_fs_nonupdate_action(uint32_t kind, size_t transforms, uint32_t error, bool exists)
  _ensures(return == (error != 0 ? 0 : transforms > 0 && kind == 2 ? 1 : transforms > 0 && kind == 4 ? 2 :
                      kind == 2 && exists ? 3 : 0))
{
  if (error != 0U) return 0U;
  if (kind == 4U) return transforms > 0U ? 2U : 0U;
  if (kind != 2U) return 0U;
  if (transforms > 0U) return 1U;
  return exists ? 3U : 0U;
}

static inline bool femu_fs_stage_terminates(bool transaction, uint32_t error)
  _ensures(return == (transaction && error != 0 && error != 1))
{
  return transaction && error != 0U && error != 1U;
}

/* A recorded diagnostic takes precedence in the response. Resource release depends on OOM itself. */
static inline uint32_t femu_fs_transform_refusal(bool oom, bool diagnostic, bool transaction, _out bool *release)
  _ensures(return == (oom && !diagnostic ? 1 : 2))
  _ensures(*release == (transaction && !oom))
{
  *release = transaction && !oom;
  return oom && !diagnostic ? 1U : 2U;
}

/* Rules see an update for exists=true, an update timestamp, or an existing document without an explicit exists test. */
static inline bool femu_fs_rule_is_update(bool condition, bool has_exists, bool exists, bool has_time, bool present)
  _ensures(return == ((condition && ((has_exists && exists) || has_time)) || ((!condition || !has_exists) && present)))
{
  if (!condition) return present;
  if (has_time) return true;
  return has_exists ? exists : present;
}

/* Verify checks have no request resource. Deletes provide an absent image, other writes provide fields. */
static inline uint32_t femu_fs_rules_payload(bool verify, bool deleting)
  _ensures(return == (verify ? 0 : deleting ? 1 : 2))
{
  if (verify) return 0U;
  return deleting ? 1U : 2U;
}

/* Report one net change per document. A final verify preserves the prior image. */
static inline uint32_t femu_fs_trigger_image(bool changed, bool existed, bool verify, bool deleting)
  _ensures(return == (!changed || (!existed && (verify || deleting)) ? 0 : verify ? 1 : deleting ? 2 : 3))
{
  if (!changed) return 0U;
  if (verify) return existed ? 1U : 0U;
  if (deleting) return existed ? 2U : 0U;
  return 3U;
}

/* The verified oneof count includes the final removeAllFromArray alternative. */
static inline uint32_t femu_fs_transform_tag(uint32_t count, bool server, bool increment, bool maximum, bool minimum, bool append)
  _ensures(return == (count == 0 ? 0 : count != 1 ? 7 : server ? 1 : increment ? 2 : maximum ? 3 : minimum ? 4 : append ? 5 : 6))
{
  if (count == 0U) return 0U;
  if (count != 1U) return 7U;
  if (server) return 1U;
  if (increment) return 2U;
  if (maximum) return 3U;
  if (minimum) return 4U;
  return append ? 5U : 6U;
}

/* Preserve the distinction between an unknown JSON enum and an invalid wire type. */
static inline uint32_t femu_fs_server_value(uint32_t kind, int64_t number, bool request_time, bool unspecified)
  _ensures(return == ((kind == 4 && request_time) || (kind == 2 && number == 1) ? 1 :
                      (kind == 4 && unspecified) || (kind == 2 && number == 0) ? 0 :
                      kind == 4 || kind == 2 || kind == 3 ? 2 : 3))
{
  if (kind == 4U) {
    if (request_time) return 1U;
    return unspecified ? 0U : 2U;
  }
  if (kind == 2U) {
    if (number == 1LL) return 1U;
    return number == 0LL ? 0U : 2U;
  }
  return kind == 3U ? 2U : 3U;
}

/* A standalone transform validates mask entries but does not store them. */
static inline uint32_t femu_fs_mask_storage(uint32_t kind, bool present, bool array, size_t count, size_t limit)
  _ensures(return == (!present ? 0 : !array ? 1 : kind == 3 || count == 0 ? 0 : count > limit ? 2 : 3))
  _ensures(return == 3 ==> (array && kind != 3 && count > 0 && count <= limit))
{
  if (!present) return 0U;
  if (!array) return 1U;
  if (kind == 3U || count == 0U) return 0U;
  return count > limit ? 2U : 3U;
}

/* The verified oneof count includes verify. A missing operation is rejected after decoding the entire batch. */
static inline uint32_t femu_fs_write_selector(uint32_t count, bool deleting, bool update, bool transform)
  _ensures(return == (count > 1 ? 5 : count == 0 ? 0 : deleting ? 2 : update ? 1 : transform ? 3 : 4))
{
  if (count > 1U) return 5U;
  if (count == 0U) return 0U;
  if (deleting) return 2U;
  if (update) return 1U;
  return transform ? 3U : 4U;
}

/* An empty precondition precedes field path validation. The other failures follow it. */
static inline uint32_t femu_fs_write_shape_issue(bool condition, bool exists, bool time, uint32_t kind, bool empty)
  _ensures(return == (condition && !exists && !time ? 1 : kind == 0 ? 2 : empty ? 3 : 0))
{
  if (condition && !exists && !time) return 1U;
  if (kind == 0U) return 2U;
  return empty ? 3U : 0U;
}

static inline uint32_t femu_fs_mask_action(bool present, uint32_t kind)
  _ensures(return == (!present ? 0 : kind == 1 ? 1 : 2))
{
  if (!present) return 0U;
  return kind == 1U ? 1U : 2U;
}

/* Use the comparison of the common prefix first. A proper prefix sorts before its extension. */
static inline int32_t femu_fs_sort_order(int32_t common, size_t left, size_t right)
  _ensures(return == (common < 0 ? -1 : common > 0 ? 1 : left < right ? -1 : left > right ? 1 : 0))
  _ensures(return >= -1 && return <= 1)
{
  if (common < 0) return -1;
  if (common > 0) return 1;
  if (left < right) return -1;
  return left > right ? 1 : 0;
}

/* Partition the sorted names in place. The destination never overwrites an unconsumed name. */
static inline size_t femu_fs_partition_step(size_t processed, size_t found, size_t count, bool present, _out size_t *next_found)
  _ensures((return < count) == (found <= processed && processed < count))
  _ensures(return <= count)
  _ensures(return == count ==> *next_found == 0)
  _ensures(return < count ==> (return == (present ? found : processed - found) && return <= processed))
  _ensures(return < count ==> *next_found == (present ? found + 1 : found))
  _ensures(*next_found <= (_specint)processed + 1 && *next_found <= count)
{
  if (found > processed || processed >= count) {
    *next_found = 0U;
    return count;
  }
  if (present) {
    *next_found = found + 1U;
    return found;
  }
  *next_found = found;
  return processed - found;
}

/* Empty result, time alone, transforms alone, or both with a comma. */
static inline uint32_t femu_fs_write_result_parts(bool omit_time, size_t transforms)
  _ensures(return == (omit_time ? (transforms == 0 ? 0 : 2) : transforms == 0 ? 1 : 3))
{
  if (transforms == 0U) return omit_time ? 0U : 1U;
  return omit_time ? 2U : 3U;
}

#endif
