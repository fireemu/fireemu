#ifndef FEMU_FS_INDEX_RULES_H
#define FEMU_FS_INDEX_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Rules of the index planner over codes and counts (femu_fs_index.c, femu_firestore_admin.c). */

/* What a filter asks of an index: 1 an equality, 2 an array membership, 3 an inequality, 0 nothing of its own.
 * `kind` is FSI_FIELD (0, with `op` an OP_*) or FSI_UNARY (1, with `op` a UOP_*). */
#define FEMU_FS_FILTER_EQUALITY 1U
#define FEMU_FS_FILTER_CONTAINS 2U
#define FEMU_FS_FILTER_INEQUALITY 3U
static inline uint32_t femu_fs_filter_role(uint32_t kind, int op)
  _ensures(return == (kind == 0 ? (op == 0 ? 1 : (op == 6 || op == 8) ? 2 : ((op >= 1 && op <= 5) || op == 9) ? 3 : 0)
                                : kind == 1 ? ((op == 0 || op == 1) ? 1 : (op == 2 || op == 3) ? 3 : 0) : 0))
{
  if (kind == 0U) {
    if (op == 0) return 1U;
    if (op == 6 || op == 8) return 2U;
    return (op >= 1 && op <= 5) || op == 9 ? 3U : 0U;
  }
  if (kind != 1U) return 0U;
  if (op == 0 || op == 1) return 1U;
  return op == 2 || op == 3 ? 3U : 0U;
}

/* The recorded refusal of a single equality on a field (`fsi_eq_refusal_t`): 2 with either name order, 1 only with the
 * descending one, 0 none. */
static inline uint32_t femu_fs_equality_refusal(bool no_aggregations, bool count_only, bool name_only, size_t orders,
                                                bool first_is_field, bool first_descending, bool second_is_name)
  _ensures(return == ((name_only && no_aggregations) ? 2 : (name_only && count_only) ? 1 :
                      (no_aggregations && first_is_field &&
                       ((orders == 1 && first_descending) || (orders == 2 && second_is_name))) ? 1 : 0))
{
  if (name_only && no_aggregations) return 2U;
  if (name_only && count_only) return 1U;
  if (!no_aggregations || !first_is_field) return 0U;
  return (orders == 1U && first_descending) || (orders == 2U && second_is_name) ? 1U : 0U;
}

/* An unfiltered collection query ordered by one field ascending and then by the name descending. */
static inline bool femu_fs_ordered_composite(bool filtered, bool group, bool no_aggregations, size_t orders,
                                             bool first_is_name, bool first_descending, bool second_is_name,
                                             bool second_descending)
  _ensures(return == (!filtered && !group && no_aggregations && orders == 2 && !first_is_name && !first_descending &&
                      second_is_name && second_descending))
{
  if (filtered || group || !no_aggregations || orders != 2U) return false;
  return !first_is_name && !first_descending && second_is_name && second_descending;
}

/* Whether a recorded refusal (`fsi_eq_refusal_t`) covers the name order that the query asks for. */
static inline bool femu_fs_refusal_recorded(bool name_descending, uint32_t refusal)
  _ensures(return == (refusal == 2 || (name_descending && refusal != 0)))
{
  return refusal == 2U || (name_descending && refusal != 0U);
}

/* Where the implied `__name__` of an index that does not name it stands: before its vector field, else last. */
static inline size_t femu_fs_name_at(bool has_vector, size_t vector, size_t count)
  _ensures(return == (has_vector ? vector : count))
{
  return has_vector ? vector : count;
}

/* The implied `__name__` is descending: the index has no vector field and its last field is descending
 * (`FEMU_FS_INDEX_DESCENDING`, 2). */
static inline bool femu_fs_name_descending(bool has_vector, size_t count, uint32_t last_mode)
  _ensures(return == (!has_vector && count > 0 && last_mode == 2))
{
  return !has_vector && count > 0U && last_mode == 2U;
}

/* How many equalities beside an array membership the recorded suggestions have: two for a collection with the name
 * descending (a plain query or a count), one or two for a collection group with the name ascending. */
static inline bool femu_fs_array_equalities_ok(bool group, uint32_t name_mode, bool no_aggregations, bool count_only,
                                               size_t equalities)
  _ensures(return == ((!group && name_mode == 2 && (no_aggregations || count_only) && equalities == 2) ||
                      (group && name_mode == 1 && no_aggregations && (equalities == 1 || equalities == 2))))
{
  if (group) return name_mode == 1U && no_aggregations && (equalities == 1U || equalities == 2U);
  return name_mode == 2U && (no_aggregations || count_only) && equalities == 2U;
}

/* What the data API finds of a database (`femu_fs_admin_db_state_t`): 0 unknown, 1 live, 2 deleted, 3 in Datastore
 * mode, 4 without native access, 5 live with realtime updates disabled. */
static inline uint32_t femu_fs_database_state(bool live, bool datastore, bool native_access, bool deleted, bool disabled)
  _ensures(return == (live ? (datastore ? 3 : !native_access ? 4 : disabled ? 5 : 1) : deleted ? 2 : 0))
{
  if (!live) return deleted ? 2U : 0U;
  if (datastore) return 3U;
  if (!native_access) return 4U;
  return disabled ? 5U : 1U;
}

#define FEMU_FS_BE32(s, i) ((_specint)s[i] * 16777216 + (_specint)s[(i) + 1] * 65536 + (_specint)s[(i) + 2] * 256 + (_specint)s[(i) + 3])

/* The big-endian number of the first eight bytes. */
static inline uint64_t femu_fs_be64_get(_array const uint8_t *s)
  _requires(s._length >= 8)
  _ensures((_specint)return == FEMU_FS_BE32(s, 0) * 4294967296 + FEMU_FS_BE32(s, 4))
{
  uint64_t hi = (uint64_t)s[0] * 16777216U + (uint64_t)s[1] * 65536U + (uint64_t)s[2] * 256U + (uint64_t)s[3];
  uint64_t lo = (uint64_t)s[4] * 16777216U + (uint64_t)s[5] * 65536U + (uint64_t)s[6] * 256U + (uint64_t)s[7];
  return hi * 4294967296ULL + lo;
}

#endif
