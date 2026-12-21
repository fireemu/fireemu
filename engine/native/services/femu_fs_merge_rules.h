#ifndef FEMU_FS_MERGE_RULES_H
#define FEMU_FS_MERGE_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Decisions of the Firestore query planner about recorded merges and automatic indexes (femu_fs_index.c). */

/* The explicit order of a query: 0 none, 1 `__name__` ascending, 2 `__name__` descending, 3 any other. */
static inline uint32_t femu_fs_explicit_name(size_t orders, bool first_is_name, bool first_descending)
  _ensures(return == (orders == 0 ? 0 : (orders == 1 && first_is_name) ? (first_descending ? 2 : 1) : 3))
{
  if (orders == 0U) return 0U;
  if (orders != 1U || !first_is_name) return 3U;
  return first_descending ? 2U : 1U;
}

/* What a filter is to a recorded merge, by its field operator: 1 an equality, 2 `array-contains`, 3 an
 * `array-contains-any` of one ordinary element, 0 a refusal. */
static inline uint32_t femu_fs_atom_role(int op, bool is_name, bool ordinary, bool single)
  _ensures(return == ((is_name || !ordinary) ? 0 : op == 0 ? 1 : op == 6 ? 2 : (op == 8 && single) ? 3 : 0))
{
  if (is_name || !ordinary) return 0U;
  if (op == 0) return 1U;
  if (op == 6) return 2U;
  return op == 8 && single ? 3U : 0U;
}

/* The recorded merge (`fsi_rmerge_t`) of `equalities` distinct equality fields and perhaps an array member.
 * `order` is femu_fs_explicit_name (0 to 2). `shared` says whether an equality is on the member's own path: 0 no, 1 with
 * an array value, 2 with another value. `any` tells `array-contains-any`, `count` a lone COUNT. */
static inline uint32_t femu_fs_merge_shape(uint32_t order, bool group, bool count, bool any, size_t equalities, bool member,
                                           uint32_t shared)
  _requires(order <= 2 && shared <= 2)
  _ensures(!member ==> return == ((!group && !count && equalities == 2 && order == 1) ? 9 : 0))
  _ensures((member && (equalities == 0 || shared == 2)) ==> return == 0)
  _ensures((member && equalities > 0 && shared == 1) ==>
           return == ((group || count || any) ? 0 : (order == 1 && equalities <= 2) ? 6 : (order == 2 && equalities == 2) ? 10 : 0))
  _ensures((member && equalities > 0 && shared == 0 && order == 2 && !count) ==>
           return == ((any && (group || equalities != 1)) ? 0 : any ? 1
                      : group ? (equalities == 1 ? 1 : equalities == 2 ? 3 : 0)
                      : equalities == 1 ? 2 : equalities == 3 ? 4 : 1))
  _ensures((member && equalities > 0 && shared == 0 && (order != 2 || count)) ==>
           return == ((order == 0 && equalities == 2 && !count && !any) ? 8 : group ? 0
                      : (count && any) ? 0 : count ? ((order == 0 && equalities == 2) ? 5 : 0)
                      : any ? ((order == 0 && equalities == 2) ? 7 : 0)
                      : (order == 1 && equalities == 1) ? 9 : 7))
{
  if (!member) return !group && !count && equalities == 2U && order == 1U ? 9U : 0U;
  if (equalities == 0U || shared == 2U) return 0U;
  if (shared == 1U) {
    if (group || count || any) return 0U;
    if (order == 1U && equalities <= 2U) return 6U;
    return order == 2U && equalities == 2U ? 10U : 0U;
  }
  if (order == 2U && !count) {
    if (any) return !group && equalities == 1U ? 1U : 0U;
    if (group) return equalities == 1U ? 1U : equalities == 2U ? 3U : 0U;
    return equalities == 1U ? 2U : equalities == 3U ? 4U : 1U;
  }
  bool pair = order == 0U && equalities == 2U;
  if (pair && !count && !any) return 8U;
  if (group || (count && any)) return 0U;
  if (count) return pair ? 5U : 0U;
  if (any) return pair ? 7U : 0U;
  return order == 1U && equalities == 1U ? 9U : 7U;
}

/* How a recorded merge finds its indexes: 0 it has none, 1 an equality's own index first, 2 a pair of carriers first,
 * 3 the general search only. */
static inline uint32_t femu_fs_merge_stage(uint32_t shape, bool contains, size_t equalities)
  _ensures(return == ((!contains || shape == 3 || shape == 6 || shape == 9 || shape == 10) ? 0 : shape == 2 ? 1
                      : (shape == 5 || shape == 8) ? (equalities == 2 ? 2 : 0) : 3))
{
  if (!contains || shape == 3U || shape == 6U || shape == 9U || shape == 10U) return 0U;
  if (shape == 2U) return 1U;
  if (shape == 5U || shape == 8U) return equalities == 2U ? 2U : 0U;
  return 3U;
}

/* The document-name direction of a composite index serves a query: its own `__name__` field decides, else its last
 * ordered field, else any direction does. */
static inline bool femu_fs_name_direction_ok(bool has_name, uint32_t name_mode, bool has_last, uint32_t last, uint32_t wanted)
  _ensures(return == (has_name ? name_mode == wanted : (!has_last || last == wanted)))
{
  if (has_name) return name_mode == wanted;
  return !has_last || last == wanted;
}

/* The mode (1 ascending, 2 descending, 3 contains) in which a field's automatic index serves a query on that field
 * alone, 0 for none: a membership has no order; an ordered field goes in the direction of `__name__`; an equality takes
 * that direction when it is indexed, else the other one. */
static inline uint32_t femu_fs_automatic_mode(bool contains, bool ordered, bool descending, bool name_descending,
                                              bool has_contains, bool has_ascending, bool has_descending)
  _ensures(contains ==> return == ((!ordered && has_contains) ? 3 : 0))
  _ensures((!contains && ordered) ==> return == ((descending && name_descending && has_descending) ? 2
                                                 : (!descending && !name_descending && has_ascending) ? 1 : 0))
  _ensures((!contains && !ordered && has_ascending && has_descending) ==> return == (name_descending ? 2 : 1))
  _ensures((!contains && !ordered && !(has_ascending && has_descending)) ==>
           return == (has_ascending ? 1 : has_descending ? 2 : 0))
{
  if (contains) return !ordered && has_contains ? 3U : 0U;
  if (ordered && descending != name_descending) return 0U;
  if (name_descending && has_descending) return 2U;
  if (has_ascending && (!ordered || !descending)) return 1U;
  return !ordered && has_descending ? 2U : 0U;
}

/* A missing index of one ascending equality and a descending `__name__`, for a query that orders by that field
 * descending: production suggests the field twice. */
static inline bool femu_fs_descending_pair(bool group, bool no_aggregations, uint32_t equality_mode, uint32_t name_mode,
                                           size_t orders, bool first_descending)
  _ensures(return == (!group && no_aggregations && equality_mode == 1 && name_mode == 2 && orders == 1 && first_descending))
{
  if (group || !no_aggregations || orders != 1U || !first_descending) return false;
  return equality_mode == 1U && name_mode == 2U;
}

/* The order (field 2) or array (field 3) member of an encoded index field: its tag times 256 plus its value, 0 for a
 * vector. */
static inline uint32_t femu_fs_mode_member(uint32_t mode)
  _ensures(return == (mode == 1 ? 16 * 256 + 1 : mode == 2 ? 16 * 256 + 2 : mode == 3 ? 24 * 256 + 1 : 0))
{
  if (mode == 1U) return 4097U;
  if (mode == 2U) return 4098U;
  return mode == 3U ? 6145U : 0U;
}

/* The size of the parent document's name: the document's name without the last collection, its document id and the slash
 * before them (`rest` bytes from the collection on). A document at the root has no parent. */
static inline uint64_t femu_fs_parent_bytes(uint64_t name_bytes, uint64_t rest, bool nested)
  _ensures((_specint)return == ((nested && (_specint)name_bytes > (_specint)rest) ? (_specint)name_bytes - (_specint)rest - 1 : 0))
{
  return nested && name_bytes > rest ? name_bytes - rest - 1U : 0U;
}

/* A value an ordinary equality compares: neither null nor NaN. */
static inline bool femu_fs_ordinary(bool is_null, bool is_double, bool is_nan)
  _ensures(return == (!is_null && !(is_double && is_nan)))
{
  return !is_null && !(is_double && is_nan);
}

#endif
