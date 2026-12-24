#ifndef FEMU_FSI_CATALOG_STEPS_H
#define FEMU_FSI_CATALOG_STEPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Canonical filter order compares field paths, operators, then value keys for binary predicates only. */
static inline int femu_fsi_key_order(bool field, int path, size_t op, size_t other, int value)
  _ensures(return == (path != 0 ? path : op < other ? -1 : op > other ? 1 : field ? value : 0))
{
  if (path != 0) return path;
  if (op < other) return -1;
  if (op > other) return 1;
  return field ? value : 0;
}

/* Empty disjunctions normalize to the empty conjunction. A single surviving child replaces its parent. */
#define FEMU_FSI_ONLY_CHILD 1U
static inline uint32_t femu_fsi_filter_result(bool conjunction, size_t children)
  _ensures(return == (children == 1 ? 1 : children == 0 || conjunction ? 2 : 3))
{
  if (children == 1U) return FEMU_FSI_ONLY_CHILD;
  return children == 0U || conjunction ? 2U : 3U;
}

/* Stable insertion places a new element after every equal element, including in a descending sort. */
static inline size_t femu_fsi_stable_slot(size_t begin, size_t end, int comparison, bool descending, _out size_t *left, _out size_t *right)
  _requires(begin < end)
  _ensures((_specint)*left == ((descending ? comparison >= 0 : comparison <= 0) ? (_specint)begin + ((_specint)end - begin) / 2 + 1 : (_specint)begin))
  _ensures((_specint)*right == ((descending ? comparison >= 0 : comparison <= 0) ? (_specint)end : (_specint)begin + ((_specint)end - begin) / 2))
  _ensures(begin <= *left && *left <= *right && *right <= end && (_specint)*right - *left < (_specint)end - begin)
  _ensures((_specint)return == (_specint)*left + ((_specint)*right - *left) / 2)
  _ensures(*left < *right ==> *left <= return && return < *right)
{
  size_t mid = begin + (end - begin) / 2U;
  bool before = descending ? comparison >= 0 : comparison <= 0;
  size_t lo = before ? mid + 1U : begin;
  size_t hi = before ? end : mid;
  *left = lo;
  *right = hi;
  return lo + (hi - lo) / 2U;
}

#define FEMU_FSI_IGNORE_PATH 0U
#define FEMU_FSI_TOUCH_PATH 1U
#define FEMU_FSI_MULTIPLE_PATHS 2U

/* An automatic index can touch only one distinct field. An order on the document name consumes no field. */
static inline uint32_t femu_fsi_touch(bool name_order, bool touched, bool same)
  _ensures(return == (name_order ? 0 : touched && !same ? 2 : 1))
{
  if (name_order) return FEMU_FSI_IGNORE_PATH;
  return touched && !same ? FEMU_FSI_MULTIPLE_PATHS : FEMU_FSI_TOUCH_PATH;
}

/* One field of an index's prefix, where the equalities and the array field stand in any order: an ordered field must be
 * an equality of the query (either direction serves it), and the array field is taken once. `tail` is the direction of
 * an ordered field that stands after the array field, which the implied document name then follows. */
static inline bool femu_fsi_prefix_field(uint32_t mode, bool equality, bool member, bool seen, _out bool *contains, _out uint32_t *tail)
  _ensures(return == (mode == 3 ? member && !seen : (mode == 1 || mode == 2) && equality))
  _ensures(*contains == (seen || (return && mode == 3)))
  _ensures(*tail == (return && seen && mode != 3 ? mode : 0))
{
  bool array = mode == 3U;
  bool ordered = mode == 1U || mode == 2U;
  bool taken = array ? member && !seen : ordered && equality;
  *contains = seen || (taken && array);
  *tail = taken && seen && !array ? mode : 0U;
  return taken;
}

/* Identity and vector queries require equal scopes. Standard group indexes also serve collection queries. */
static inline bool femu_fsi_answers_scope(bool index_group, bool req_group, bool exact_scope, bool has_vector)
  _ensures(return == ((exact_scope || has_vector) ? (index_group == req_group) : (index_group || !req_group)))
{
  if (exact_scope || has_vector) return index_group == req_group;
  return index_group || !req_group;
}

/* Whether a prefix field of an index stands for a prefix field of a requirement on the same path: the array field for
 * the array field, either direction for a standard equality, and the exact direction when `exact_order` holds (vector
 * indexes refuse DESCENDING equalities in production). */
static inline bool femu_fsi_prefix_covers(uint32_t wanted, uint32_t have, bool same, bool exact_order)
  _ensures(return == (same && (wanted == 3 ? have == 3 : (wanted == 1 || wanted == 2) && (exact_order ? have == wanted : (have == 1 || have == 2)))))
{
  if (!same) return false;
  if (wanted == 3U) return have == 3U;
  if (wanted != 1U && wanted != 2U) return false;
  return exact_order ? have == wanted : (have == 1U || have == 2U);
}

/* A recorded carrier of two fields, an ascending equality then the array field, is the same carrier with the two
 * exchanged: `__name__` ascends after either. A descending equality is not, as `__name__` follows it when it is last. */
static inline bool femu_fsi_carrier_swapped(size_t fields, size_t wanted, uint32_t first, uint32_t second)
  _ensures(return == (fields == 2 && wanted == 2 && first == 1 && second == 3))
{
  return fields == 2U && wanted == 2U && first == 1U && second == 3U;
}

/* Recorded carriers reserve a third slot and end with an array instead of a document-name order. */
static inline uint32_t femu_fsi_single_tail(bool carrier, uint32_t name_mode, _out size_t *slots)
  _ensures(return == (carrier ? 3 : name_mode))
  _ensures(*slots == (carrier ? 3 : 2))
{
  *slots = carrier ? 3U : 2U;
  return carrier ? 3U : name_mode;
}

/* Only collection modes count. Two or more distinguish an ambiguous catalog from one exact mode. */
static inline uint32_t femu_fsi_catalog_mode(bool group, uint32_t count, uint32_t previous, uint32_t mode, _out uint32_t *last)
  _requires(count <= 2)
  _ensures(return == (group ? count : count < 2 ? count + 1 : 2))
  _ensures(return <= 2 && *last == (group ? previous : mode))
{
  *last = group ? previous : mode;
  return !group && count < 2U ? count + 1U : count;
}

#endif
