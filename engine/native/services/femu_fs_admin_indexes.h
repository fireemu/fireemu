#ifndef FEMU_FS_ADMIN_INDEXES_H
#define FEMU_FS_ADMIN_INDEXES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_index_view */

/* Both views reserve one spare element so the empty view also has a nonzero allocation. */
static inline size_t femu_fs_admin_view_capacity(size_t configured, size_t runtime, size_t most)
  _ensures((_specint)return == (((_specint)configured + (_specint)runtime < (_specint)most)
           ? (_specint)configured + (_specint)runtime + 1 : 0))
  _ensures(return <= most)
{
  if (configured >= most || runtime >= most - configured) return 0U;
  return configured + runtime + 1U;
}

/* Keep the relative order of other databases. A retained element may be copied only to a slot at or before it. */
static inline bool femu_fs_admin_compact_index(bool project, bool database, size_t read, size_t total, size_t *kept, _out size_t *target)
  _requires(*kept <= read && read < total)
  _ensures(return == (!project || !database))
  _ensures(*target == _old(*kept) && *target <= read && *target < total)
  _ensures((_specint)*kept == (_specint)_old(*kept) + (return ? 1 : 0) && *kept <= total)
{
  (void)read;
  (void)total;
  *target = *kept;
  if (project && database) return false;
  *kept = *kept + 1U;
  return true;
}

/* A dropped database suppresses every configured index. A withdrawal suppresses just the matching identifier. */
static inline bool femu_fs_admin_withdrawal(bool same_database, bool any_id, bool matches_id)
  _ensures(return == (same_database && (any_id || matches_id)))
{
  return same_database && (any_id || matches_id);
}

/* An index in a different database, a different project or a deleted slot is absent from both views. */
static inline bool femu_fs_admin_runtime_index(bool deleted, bool project, bool database)
  _ensures(return == (!deleted && project && database))
{
  return !deleted && project && database;
}

/* Admin hides a configured index as soon as an equivalent runtime definition exists. The query planner keeps it until it is withdrawn. */
static inline bool femu_fs_admin_configured_index(bool withdrawn, bool planner, bool shadowed)
  _ensures(return == (!withdrawn && (planner || !shadowed)))
{
  if (withdrawn) return false;
  return planner || !shadowed;
}

/* Among matching runtime deletions and configuration withdrawals, retain only a strictly newer deletion. */
static inline bool femu_fs_admin_latest_index(bool deleted, bool project, bool database, uint64_t sequence, uint64_t best)
  _ensures(return == (deleted && project && database && sequence > best))
{
  return deleted && project && database && sequence > best;
}

/* PAL group: femu_fs_admin_index_input */

/* The 101st field is kept so the shape check can distinguish a full index from an oversized one. */
static inline size_t femu_fs_admin_field_slots(size_t current)
  _ensures(return == (current > 100 ? 0 : current + 1))
  _ensures(return <= 101)
{
  if (current > 100U) return 0U;
  return current + 1U;
}

/* A missing scope and an unspecified scope share a message. Invalid input is printed differently for strings and other JSON kinds. */
static inline uint32_t femu_fs_admin_query_scope(bool missing, bool string, bool unspecified, bool collection, bool group)
  _ensures(return == (missing ? 0 : !string ? 1 : unspecified ? 0 : collection ? 2 : group ? 3 : 4))
{
  if (missing) return 0U;
  if (!string) return 1U;
  if (unspecified) return 0U;
  if (collection) return 2U;
  return group ? 3U : 4U;
}

/* The second non-null member in declaration order names the conflicting value_mode. Zero means no conflict. */
static inline size_t femu_fs_admin_mode_conflict(bool order, bool array, bool vector)
  _ensures(return == ((order && array) ? 1 : ((order || array) && vector) ? 2 : 0))
  _ensures(return < 3)
{
  if (order && array) return 1U;
  if ((order || array) && vector) return 2U;
  return 0U;
}

/* Only a vector accepts a non-string value. The returned ordinal is the native index mode, or zero on refusal. */
static inline uint32_t femu_fs_admin_field_mode(bool ascending, bool descending, bool contains, bool vector)
  _ensures(return == (ascending ? 1 : descending ? 2 : contains ? 3 : vector ? 4 : 0))
{
  if (ascending) return 1U;
  if (descending) return 2U;
  if (contains) return 3U;
  return vector ? 4U : 0U;
}

/* The JSON spelling of a vector also needs its dimension. All other modes use a fixed fragment. */
static inline const char *fsa_mode_json(uint32_t mode)
  _ensures((mode == 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (34y :: 111y :: 114y :: 100y :: 101y :: 114y :: 34y :: 58y :: 34y :: 68y :: 69y :: 83y :: 67y :: 69y :: 78y :: 68y :: 73y :: 78y :: 71y :: 34y :: 0y :: []))))
  _ensures((mode == 3) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (34y :: 97y :: 114y :: 114y :: 97y :: 121y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 34y :: 58y :: 34y :: 67y :: 79y :: 78y :: 84y :: 65y :: 73y :: 78y :: 83y :: 34y :: 0y :: []))))
  _ensures((mode == 4) ==> return == NULL)
  _ensures(!((mode == 2) || (mode == 3) || (mode == 4)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (34y :: 111y :: 114y :: 100y :: 101y :: 114y :: 34y :: 58y :: 34y :: 65y :: 83y :: 67y :: 69y :: 78y :: 68y :: 73y :: 78y :: 71y :: 34y :: 0y :: []))))
{
  if (mode == 2) return "\"order\":\"DESCENDING\"";
  if (mode == 3) return "\"arrayConfig\":\"CONTAINS\"";
  if (mode == 4) return NULL;
  return "\"order\":\"ASCENDING\"";
}

/* PAL group: femu_fs_admin_index_routes */

/* Collection requests allow create and list. The one-segment routes allow get and delete. */
static inline uint32_t femu_fs_admin_index_route(size_t rest, bool post, bool get, bool remove)
  _ensures(return == (rest == 0 ? (post ? 1 : get ? 2 : 0) : rest == 1 ? (get ? 3 : remove ? 4 : 0) : 0))
{
  if (rest == 0U) {
    if (post) return 1U;
    return get ? 2U : 0U;
  }
  if (rest != 1U) return 0U;
  if (get) return 3U;
  return remove ? 4U : 0U;
}

/* Duplicate definitions precede the plan limit. Reaching the limit prevents any attempt to allocate a runtime index. */
static inline uint32_t femu_fs_admin_create_index(size_t duplicate, size_t count)
  _requires(duplicate <= count)
  _ensures(return == (duplicate < count ? 1 : count >= 8192 ? 2 : 0))
  _ensures(return == 0 ==> count < 8192)
{
  if (duplicate < count) return 1U;
  return count >= 8192U ? 2U : 0U;
}

/* Ignore other ids. Once the id matches, a mismatched group terminates the lookup, even if there is another match later. */
static inline uint32_t femu_fs_admin_index_lookup(bool same_id, bool any_group, bool same_group)
  _ensures(return == (!same_id ? 0 : (any_group || same_group) ? 1 : 2))
{
  if (!same_id) return 0U;
  return any_group || same_group ? 1U : 2U;
}

#endif
