#ifndef FEMU_STORAGE_STORE_PLAN_H
#define FEMU_STORAGE_STORE_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A selected generation gets one archive lookup after a miss or a different live generation. */
static inline uint32_t femu_storage_record_step(bool selected, bool archived, bool found, uint64_t actual, uint64_t wanted)
  _ensures(return == (selected && !archived && (!found || actual != wanted) ? 1 : 0))
{
  if (!selected || archived) return 0U;
  return found && actual == wanted ? 0U : 1U;
}

/* Event codes follow se_event_t. An archive alone has a deletion time to parse. */
static inline bool femu_storage_event_metadata(int kind, bool subscribed, size_t deleted, _out bool *stamp)
  _ensures(return == (kind != -1 && subscribed))
  _ensures(*stamp == (subscribed && kind == 3 && deleted > 0))
{
  *stamp = subscribed && kind == 3 && deleted != 0U;
  return kind != -1 && subscribed;
}

/* Rewriting a generation in place neither deletes nor archives it. */
static inline uint32_t femu_storage_replaced_action(uint32_t action, uint64_t before, uint64_t after, _out bool *archive)
  _ensures(return == (before == after ? 0 : action))
  _ensures(*archive == (before != after && action == 3))
{
  *archive = before != after && action == 3U;
  return before == after ? 0U : action;
}

/* A Deleted event precedes Finalized. Archived follows it. An unused slot carries SE_EV_NONE. */
static inline uint32_t femu_storage_event_slots(int kind, uint32_t previous, _out int *first, _out int *second)
  _requires(previous == 0 || previous == 1 || previous == 3)
  _ensures(return == (previous == 0 ? (kind == -1 ? 0 : 1) : (kind == -1 ? 1 : 2)))
  _ensures(*first == (previous == 1 ? 1 : kind == -1 && previous == 3 ? 3 : kind))
  _ensures(*second == (previous == 1 ? kind : previous == 3 && kind != -1 ? 3 : -1))
{
  if (previous == 1U) {
    *first = 1;
    *second = kind;
    return kind == -1 ? 1U : 2U;
  }
  if (kind == -1) {
    *first = previous == 3U ? 3 : -1;
    *second = -1;
    return previous == 3U ? 1U : 0U;
  }
  *first = kind;
  *second = previous == 3U ? 3 : -1;
  return previous == 3U ? 2U : 1U;
}

/* Trigger callbacks are optional. Abort (1) on a failed store mutation and commit (2) on success. */
static inline uint32_t femu_storage_batch_signal(int kind, bool written, bool can_abort, bool can_commit)
  _ensures(return == (kind == -1 ? 0 : written ? (can_commit ? 2 : 0) : (can_abort ? 1 : 0)))
{
  if (kind == -1) return 0U;
  if (written) return can_commit ? 2U : 0U;
  return can_abort ? 1U : 0U;
}

/* A successful finalization consumes the generation. Preserve the unsigned successor at the terminal value. */
static inline uint64_t femu_storage_generation_advance(int kind, bool written, uint64_t current, uint64_t generation)
  _ensures(kind != 0 || !written ==> return == current)
  _ensures(kind == 0 && written && generation < 18446744073709551615ULL ==> (_specint)return == (_specint)generation + 1)
  _ensures(kind == 0 && written && generation == 18446744073709551615ULL ==> return == 0)
{
  if (kind != 0 || !written) return current;
  return generation == 18446744073709551615ULL ? 0ULL : generation + 1ULL;
}

/* Disabled or metadata-only (0), replace live bytes (1), or keep both generations (2). */
static inline uint32_t femu_storage_quota_mode(uint64_t limit, bool archive, bool finalize)
  _ensures(return == (!finalize || limit == 0 ? 0 : archive ? 2 : 1))
{
  if (!finalize || limit == 0ULL) return 0U;
  return archive ? 2U : 1U;
}

/* Permanently remove the selected archive (2), archive the live object (1), or remove the live record (0). */
static inline uint32_t femu_storage_delete_target(bool archived, bool selected, bool supports_versions, bool versioned)
  _ensures(return == (archived ? 2 : !selected && supports_versions && versioned ? 1 : 0))
{
  if (archived) return 2U;
  if (selected || !supports_versions) return 0U;
  return versioned ? 1U : 0U;
}

/* A managed read reports an oversized object as present, without opening its backing file. */
static inline bool femu_storage_managed_read(bool found, uint64_t size, uint64_t limit, _out bool *large)
  _ensures(*large == (found && limit > 0 && size > limit))
  _ensures(return == (found && (limit == 0 || size <= limit)))
{
  bool refuse = found && limit != 0ULL && size > limit;
  *large = refuse;
  return found && !refuse;
}

/* An owned default bucket exists implicitly (1). Other valid buckets require a store operation (2). */
static inline uint32_t femu_storage_managed_scope(bool is_default, bool owned, bool valid, bool existence)
  _ensures(return == (is_default && !owned ? 0 : existence && is_default ? 1 : valid ? 2 : 0))
{
  if (is_default && !owned) return 0U;
  if (existence && is_default) return 1U;
  return valid ? 2U : 0U;
}

/* Reject invalid names and oversized bodies before comparing with the earlier names in the batch (2). */
static inline uint32_t femu_storage_managed_item(bool valid, uint64_t size, uint64_t limit, bool earlier)
  _ensures(return == (!valid || size > limit ? 0 : earlier ? 2 : 1))
{
  if (!valid || size > limit) return 0U;
  return earlier ? 2U : 1U;
}

/* The generation counter and the staged root must resolve together, including a failure on the last object. */
static inline uint64_t femu_storage_batch_finish(size_t written, size_t count, uint64_t saved, uint64_t next, _out bool *adopt)
  _ensures(*adopt == (written == count))
  _ensures(return == (written == count ? next : saved))
{
  *adopt = written == count;
  return written == count ? next : saved;
}

/* Write the live record (1), store an archive (2), or remove the live record (3). The managed batch must retain an old blob before overwriting its key. */
static inline uint32_t femu_storage_write_order(bool archive, bool managed, bool deleting, _out uint32_t *second)
  _ensures(return == (archive && (managed || deleting) ? 2 : 1))
  _ensures(*second == (!archive ? 0 : deleting ? 3 : managed ? 1 : 2))
{
  if (!archive) {
    *second = 0U;
    return 1U;
  }
  if (deleting || managed) {
    *second = deleting ? 3U : 1U;
    return 2U;
  }
  *second = 2U;
  return 1U;
}

/* A missing bucket (0) wins over deletion (1), mutation (2), and a read (3). The creation of one that exists is a
 * conflict (4). */
static inline uint32_t femu_storage_bucket_operation(bool create, bool exists, bool remove, bool patch)
  _ensures(return == (create && exists ? 4 : !create && !exists ? 0 : remove ? 1 : create || patch ? 2 : 3))
{
  if (create && exists) return 4U;
  if (!create && !exists) return 0U;
  if (remove) return 1U;
  return create || patch ? 2U : 3U;
}

/* Dispatch labels (1), uniform access (2), accepted fields that change nothing here (3), versioning (4), a patch that
 * names another bucket (5), or the unsupported-field refusal (0). `same` says that `name` is the bucket's own. The
 * emulator profile sets uniform access only at a creation. */
static inline uint32_t femu_storage_bucket_field(bool strict, bool create, bool labels, bool iam, bool placement,
                                              bool soft_policy, bool name, bool same, bool versioning)
  _ensures(return == (labels ? 1 : (strict || create) && iam ? 2 :
                      (placement || soft_policy || (create && name)) ? 3 :
                      name ? (same ? 3 : 5) : versioning ? 4 : 0))
{
  if (labels) return 1U;
  if ((strict || create) && iam) return 2U;
  if (placement || soft_policy || (create && name)) return 3U;
  if (name) return same ? 3U : 5U;
  return versioning ? 4U : 0U;
}

/* Both fields need a boolean. Versioning also requires enabled to be the only member. */
static inline int femu_storage_bucket_enabled(bool versioning, bool boolean, bool enabled, size_t count)
  _ensures(return == (!boolean || (versioning && count != 1) ? -1 : enabled ? 1 : 0))
{
  if (!boolean || (versioning && count != 1U)) return -1;
  return enabled ? 1 : 0;
}

static inline int64_t femu_storage_ubla_time(bool was_enabled, bool enabled, bool known, int64_t previous, int64_t now,
                                             _out bool *present)
  _ensures(*present == (enabled && (!was_enabled || known)))
  _ensures(return == (!enabled ? 0 : was_enabled ? previous : now))
{
  *present = enabled && (!was_enabled || known);
  if (!enabled) return 0;
  return was_enabled ? previous : now;
}

/* Unspecified settings retain their previous values. Only a strict PATCH advances the metageneration. */
static inline uint64_t femu_storage_bucket_patch(bool strict, bool patch, uint64_t generation, int old_versions, int old_uniform,
                                                int versions, int uniform, _out int *new_versions, _out int *new_uniform)
  _ensures(*new_versions == (versions < 0 ? old_versions : versions))
  _ensures(*new_uniform == (uniform < 0 ? old_uniform : uniform))
  _ensures(!strict || !patch ==> return == generation)
  _ensures(strict && patch && generation < 18446744073709551615ULL ==> (_specint)return == (_specint)generation + 1)
  _ensures(strict && patch && generation == 18446744073709551615ULL ==> return == 0)
{
  *new_versions = versions < 0 ? old_versions : versions;
  *new_uniform = uniform < 0 ? old_uniform : uniform;
  if (!strict || !patch) return generation;
  return generation == 18446744073709551615ULL ? 0ULL : generation + 1ULL;
}

/* The restore cursor includes the separator. Preserve all preceding tokens and the unused suffix. */
static inline void femu_storage_restore_copy(_array uint8_t *dst, size_t at, _array const uint8_t *src, size_t len)
  _requires(at <= dst._length && len <= dst._length - at && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t j, j < len ==> dst[at + j] == src[j]))
  _ensures(_forall(size_t j, (j < at || (at + len <= j && j < dst._length)) ==> dst[j] == _old(dst[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= src._length && dst._length == _old(dst._length))
    _invariant(at <= dst._length && len <= dst._length - at)
    _invariant(_forall(size_t j, j < i ==> dst[at + j] == src[j]))
    _invariant(_forall(size_t j, (j < at || (at + i <= j && j < dst._length)) ==> dst[j] == _old(dst[j])))
    _decreases(len - i)
  {
    dst[at + i] = src[i];
    i++;
  }
}

/* Hold states: absent, explicitly cleared, active. */
static inline uint32_t femu_storage_hold(uint32_t temporary, uint32_t event)
  _requires(temporary <= 2 && event <= 2)
  _ensures(return == (temporary == 2 ? 1 : event == 2 ? 2 : 0))
{
  return temporary == 2U ? 1U : event == 2U ? 2U : 0U;
}

static inline uint32_t femu_storage_patch_hold(uint32_t previous, bool present, bool boolean, bool active)
  _requires(previous <= 2)
  _ensures(return == (!present ? previous : !boolean ? 3 : active ? 2 : 1))
{
  if (!present) return previous;
  if (!boolean) return 3U;
  return active ? 2U : 1U;
}

static inline uint32_t femu_storage_initial_hold(uint32_t supplied, bool enabled)
  _requires(supplied <= 2)
  _ensures(return == (supplied == 0 && enabled ? 2 : supplied))
{
  return supplied == 0U && enabled ? 2U : supplied;
}

static inline bool femu_storage_bucket_class(bool standard, bool nearline, bool coldline, bool archive,
                                              bool multi, bool regional, bool reduced)
  _ensures(return == (standard || nearline || coldline || archive || multi || regional || reduced))
{
  return standard || nearline || coldline || archive || multi || regional || reduced;
}

static inline bool femu_storage_lifecycle_rule(size_t fields, bool array, bool action, bool condition)
  _ensures(return == (fields == 1 && array && action && condition))
{
  return fields == 1U && array && action && condition;
}

#endif
