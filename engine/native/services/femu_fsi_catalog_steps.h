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

/* The membership component, when required, must immediately follow the equality prefix. */
static inline bool femu_fsi_contains_slot(bool required, size_t prefix, size_t fields, bool same, uint32_t mode, _out size_t *order)
  _ensures(return == (prefix <= fields && (!required || (prefix < fields && same && mode == 3))))
  _ensures((_specint)*order == (return ? (_specint)prefix + (required ? 1 : 0) : 0))
  _ensures(*order <= fields)
{
  *order = 0U;
  if (prefix > fields || (required && (prefix == fields || !same || mode != 3U))) return false;
  *order = required ? prefix + 1U : prefix;
  return true;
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
