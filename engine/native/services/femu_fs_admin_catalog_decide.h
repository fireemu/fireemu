#ifndef FEMU_FS_CATALOG_DECIDE_H
#define FEMU_FS_CATALOG_DECIDE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_catalog_ops */

/* Visit live entries first and then the declared list. The caller skips a declared entry when it has a tombstone. */
static inline uint32_t femu_fs_catalog_next(size_t live, size_t declared, size_t *cursor, _out size_t *index)
  _requires(live <= 1024 && declared <= 100)
  _ensures(return == (_old(*cursor) < live ? 1 : _old(*cursor) - live < declared ? 2 : 0))
  _ensures((_specint)*cursor == (_specint)_old(*cursor) + (return == 0 ? 0 : 1))
  _ensures(return == 0 ==> *index == 0)
  _ensures(return == 1 ==> (*index == _old(*cursor) && *index < live))
  _ensures(return == 2 ==> ((_specint)*index + (_specint)live == (_specint)_old(*cursor) && *index < declared))
{
  size_t at = *cursor;
  if (at < live) {
    *index = at;
    *cursor = at + 1U;
    return 1U;
  }
  if (at - live < declared) {
    *index = at - live;
    *cursor = at + 1U;
    return 2U;
  }
  *index = 0U;
  return 0U;
}

/* Distinguish a live record, a declared id needing a record and a missing or deleted id. */
static inline uint32_t femu_fs_catalog_origin(bool live, bool declared, bool tombstone)
  _ensures(return == (live ? 1 : (declared && !tombstone) ? 2 : 0))
{
  if (live) return 1U;
  return declared && !tombstone ? 2U : 0U;
}

/* Remember the first retained operation. Stop at the 128th match because only one eviction can be needed. */
static inline bool femu_fs_catalog_observe_op(size_t index, bool deleted, bool matches, size_t *held, size_t *oldest)
  _requires(*held < 128)
  _ensures((_specint)*held == (_specint)_old(*held) + ((!deleted && matches) ? 1 : 0))
  _ensures(*oldest == ((!deleted && matches && _old(*held) == 0) ? index : _old(*oldest)))
  _ensures(*held <= 128 && return == (*held == 128))
{
  if (deleted || !matches) return false;
  if (*held == 0U) *oldest = index;
  *held = *held + 1U;
  return *held == 128U;
}

/* Entries after an erased slot are moved left. The remaining prefix already occupies the correct positions. */
static inline size_t femu_fs_catalog_tail(size_t count, size_t index)
  _requires(index < count)
  _ensures((_specint)return + (_specint)index + 1 == (_specint)count)
  _ensures(return < count)
{
  return count - index - 1U;
}

/* A deleted operation is hidden by default. A nonempty long deletion alias also identifies the operation. */
static inline bool femu_fs_catalog_match_op(bool deleted, bool include_deleted, bool id_match, bool has_alias, bool alias_match)
  _ensures(return == ((!deleted || include_deleted) && (id_match || (has_alias && alias_match))))
{
  if (deleted && !include_deleted) return false;
  return id_match || (has_alias && alias_match);
}

/* Database deletion is returned under a long alias and subsequently read through its short identifier. */
static inline size_t femu_fs_catalog_op_lengths(uint32_t kind, _out size_t *alias_suffix)
  _ensures(return == (kind == 0 ? 62 : 24))
  _ensures(*alias_suffix == (kind == 2 ? 18 : 0))
  _ensures(return + *alias_suffix < 96)
{
  *alias_suffix = kind == 2U ? 18U : 0U;
  return kind == 0U ? 62U : 24U;
}

/* PAL group: femu_fs_catalog_outputs */

/* An echoed error has its exact prefix, original value, suffix and a terminating byte. Zero reports size overflow. */
static inline size_t femu_fs_catalog_echo_size(size_t before, size_t value, size_t after, size_t most)
  _ensures((_specint)return == (((_specint)before + (_specint)value + (_specint)after < (_specint)most) ?
           (_specint)before + (_specint)value + (_specint)after + 1 : 0))
  _ensures(return <= most)
{
  if (before >= most || value >= most - before) return 0U;
  size_t used = before + value;
  if (after >= most - used) return 0U;
  return used + after + 1U;
}

/* Convert snprintf's signed result into a usable prefix length, excluding negative and truncated results. */
static inline size_t femu_fs_catalog_prefix_size(int32_t written, size_t cap)
  _ensures((_specint)return == ((written > 0 && (_specint)written < (_specint)cap) ? (_specint)written : 0))
  _ensures(return == 0 || return < cap)
{
  if (written <= 0 || (uint64_t)written >= (uint64_t)cap) return 0U;
  return (size_t)written;
}

/* Extend a slash-terminated document prefix to the exclusive upper bound by replacing its final slash with '0'. */
static inline void femu_fs_catalog_upper(_array const uint8_t *lo, _array uint8_t *hi, size_t len)
  _requires(len < lo._length && len < hi._length)
  _ensures(hi._length == _old(hi._length))
  _ensures(_forall(size_t i, i <= len ==> hi[i] == ((len > 0 && i + 1 == len) ? 48 : lo[i])))
{
  size_t i = 0U;
  while (i <= len)
    _invariant(i <= len + 1 && len < lo._length && len < hi._length && hi._length == _old(hi._length))
    _invariant(_forall(size_t j, j < i ==> hi[j] == ((len > 0 && j + 1 == len) ? 48 : lo[j])))
    _decreases(len + 1 - i)
  {
    hi[i] = len > 0U && i + 1U == len ? (uint8_t)'0' : lo[i];
    i++;
  }
}

/* The key retained in an error message includes the slash immediately before the document path. */
static inline bool femu_fs_catalog_relative(size_t prefix, size_t key_len, _out size_t *offset)
  _ensures(return == (prefix > 0 && prefix <= key_len))
  _ensures(return ==> (*offset < key_len && *offset + 1 == prefix))
  _ensures(!return ==> *offset == 0)
{
  if (prefix == 0U || prefix > key_len) {
    *offset = 0U;
    return false;
  }
  *offset = prefix - 1U;
  return true;
}

/* The collection callback stops at its 64th key. An allocation failure never consumes a slot. */
static inline uint32_t femu_fs_catalog_collect(size_t count, bool allocated)
  _ensures(return == ((!allocated || count >= 64) ? 0 : count == 63 ? 2 : 1))
{
  if (!allocated || count >= 64U) return 0U;
  return count == 63U ? 2U : 1U;
}

/* Failure discards the staging tree. A successful empty batch commits without changing the incarnation. */
static inline uint32_t femu_fs_catalog_drop_batch(bool removed, size_t collected)
  _ensures(return == (!removed ? 0 : collected == 0 ? 1 : 2))
{
  if (!removed) return 0U;
  return collected == 0U ? 1U : 2U;
}

/* The descriptor is common to a single-field or composite index, before comparing the paths. */
static inline bool femu_fs_catalog_def_header(bool group_equal, bool scope_a, bool scope_b, size_t a, size_t b)
  _ensures(return == (group_equal && scope_a == scope_b && a == b))
{
  return group_equal && scope_a == scope_b && a == b;
}

/* Dimension and mode distinguish two fields even if they are indexed at the same path. */
static inline bool femu_fs_catalog_field_kind(uint32_t mode_a, uint32_t dim_a, uint32_t mode_b, uint32_t dim_b)
  _ensures(return == (mode_a == mode_b && dim_a == dim_b))
{
  return mode_a == mode_b && dim_a == dim_b;
}

/* PAL group: femu_fs_catalog_db */

/* Native and MongoDB access each have an independent edition default. */
static inline bool femu_fs_catalog_access(bool default_enabled, int32_t requested)
  _ensures(return == (requested < 0 ? default_enabled : requested == 1))
{
  return requested < 0 ? default_enabled : requested == 1;
}

/* A malformed or repeated showDeleted is an error, including duplicate equal booleans. */
static inline uint32_t femu_fs_catalog_show_deleted(uint32_t previous, bool is_true, bool is_false)
  _ensures(return == (previous != 0 ? 3 : is_true ? 2 : is_false ? 1 : 3))
{
  if (previous != 0U) return 3U;
  if (is_true) return 2U;
  return is_false ? 1U : 3U;
}

/* The location must be present before the type is checked, and the type precedes the location allowlist. */
static inline uint32_t femu_fs_catalog_create_fields(bool location, int32_t type, bool known)
  _ensures(return == (!location ? 1 : type < 0 ? 2 : !known ? 3 : 0))
{
  if (!location) return 1U;
  if (type < 0) return 2U;
  return known ? 0U : 3U;
}

/* CMEK quota errors precede tag validation. An empty tag object is ignored. */
static inline uint32_t femu_fs_catalog_create_options(bool cmek, bool tags_object, size_t tags)
  _ensures(return == (cmek ? 1 : (tags_object && tags > 0) ? 2 : 0))
{
  if (cmek) return 1U;
  return tags_object && tags > 0U ? 2U : 0U;
}

/* The default concurrency depends on the edition. An explicit selection takes precedence. */
static inline uint32_t femu_fs_catalog_defaults(int32_t edition, int32_t concurrency, _out uint32_t *selected_edition)
  _ensures(*selected_edition == (edition == 1 ? 1 : 0))
  _ensures((_specint)return == (concurrency >= 0 ? (_specint)concurrency : edition == 1 ? 1 : 0))
{
  *selected_edition = edition == 1 ? 1U : 0U;
  if (concurrency >= 0) return (uint32_t)concurrency;
  return *selected_edition;
}

/* The first unsupported mask path determines the response. */
static inline uint32_t femu_fs_catalog_mask_path(bool protection, bool concurrency, bool type, bool recovery, bool location, bool edition, bool realtime)
  _ensures(return == (protection ? 1 : concurrency ? 2 : type ? 3 : recovery ? 4 : location ? 5 : edition ? 6 : realtime ? 7 : 8))
{
  if (protection) return 1U;
  if (concurrency) return 2U;
  if (type) return 3U;
  if (recovery) return 4U;
  if (location) return 5U;
  if (edition) return 6U;
  return realtime ? 7U : 8U;
}

/* An empty mask means all fields. An unspecified value leaves the previous setting intact. */
static inline int32_t femu_fs_catalog_patch(bool any, bool selected, int32_t candidate, int32_t current)
  _ensures(return == (((!any || selected) && candidate >= 0) ? candidate : current))
{
  return (!any || selected) && candidate >= 0 ? candidate : current;
}

/* The emptiness check applies whenever a type is supplied inside the mask, including the current type. */
static inline bool femu_fs_catalog_probe_documents(bool exists, bool any, bool type, int32_t value)
  _ensures(return == (exists && (!any || type) && value >= 0))
{
  return exists && (!any || type) && value >= 0;
}

/* Invalid etags win over missing databases. A valid etag is stale on an existing record, before protection is tested. */
static inline uint32_t femu_fs_catalog_delete(bool exists, bool has_etag, bool valid_etag, bool protected_db)
  _ensures(return == ((has_etag && !valid_etag) ? 1 : (has_etag && exists) ? 2 : !exists ? 3 : protected_db ? 4 : 0))
{
  if (has_etag && !valid_etag) return 1U;
  if (!exists) return 3U;
  if (has_etag) return 2U;
  return protected_db ? 4U : 0U;
}

static inline bool femu_fs_pitr_unsupported(bool selected, int32_t value)
  _requires(value >= -1 && value <= 1)
  _ensures(return == (selected && value == 1))
{
  return selected && value == 1;
}

#endif
