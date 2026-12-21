#ifndef FEMU_FS_QUERY_SHAPE_H
#define FEMU_FS_QUERY_SHAPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: filter_equality */

/* Only field and unary filters have a single field path and compare as leaves. */
static inline bool femu_fs_query_leaf_kind(uint32_t kind)
  _ensures(return == (kind == 0 || kind == 1))
{
  return kind == 0U || kind == 1U;
}

/* Timestamp identity compares all nanoseconds even where value decoding later applies a microsecond policy. */
static inline bool femu_fs_query_timestamp_equal(int64_t left_seconds, uint32_t left_nanos, int64_t right_seconds, uint32_t right_nanos)
  _ensures(return == (left_seconds == right_seconds && left_nanos == right_nanos))
{
  return left_seconds == right_seconds && left_nanos == right_nanos;
}

/* Filters with different kinds never match. Leaves compare path and operator, composites compare equal-sized child sets. */
static inline uint32_t femu_fs_query_tree_action(uint32_t left, uint32_t right, bool equal_count)
  _ensures(return == (left != right ? 0 : left == 0 || left == 1 ? 1 : equal_count ? 2 : 0))
{
  if (left != right) return 0U;
  if (left == 0U || left == 1U) return 1U;
  return equal_count ? 2U : 0U;
}

/* Array filters have specific diagnostic spellings. Slot zero is the ARRAY_CONTAINS fallback. */
static inline uint32_t femu_fs_query_operator_slot(uint32_t op)
  _ensures(return == (op == 8 ? 1 : op == 10 ? 2 : op == 9 ? 3 : 0))
  _ensures(return < 4)
{
  if (op == 8U) return 1U;
  if (op == 10U) return 2U;
  return op == 9U ? 3U : 0U;
}

/* The overlong key itself is checked before descending through the corresponding value. */
static inline uint32_t femu_fs_query_key_walk(uint32_t kind, size_t key_len)
  _ensures(return == (key_len > 1500 ? 1 : kind == 9 ? 2 : kind == 11 ? 3 : 0))
{
  if (key_len > 1500U) return 1U;
  if (kind == 9U) return 2U;
  return kind == 11U ? 3U : 0U;
}

/* Proof group: filter_operands */

/* Non-array (1) and empty-array (2) errors are distinct. A valid list (3) permits document-key array operands. */
static inline uint32_t femu_fs_query_operand(uint32_t op, bool array, size_t count)
  _ensures(return == (op != 8 && op != 9 && op != 10 ? 0 : !array ? 1 : count == 0 ? 2 : 3))
{
  if (op != 8U && op != 9U && op != 10U) return 0U;
  if (!array) return 1U;
  return count == 0U ? 2U : 3U;
}

/* The negation count includes the two negative unary forms. The remaining flags drive NOT_IN incompatibility checks. */
static inline uint32_t femu_fs_query_census(uint32_t kind, uint32_t op)
  _ensures(return == (kind == 1 ? (op == 4 || op == 5 ? 1 : 0) :
                      op == 6 ? 1 : op == 10 ? 2 : op == 8 || op == 9 ? 3 : 0))
{
  if (kind == 1U) return op == 4U || op == 5U ? 1U : 0U;
  if (op == 6U) return 1U;
  if (op == 10U) return 2U;
  return op == 8U || op == 9U ? 3U : 0U;
}

/* Excess negations take precedence over a forbidden combination involving NOT_IN. */
static inline uint32_t femu_fs_query_conflict(size_t negatives, bool not_in, bool in_or_any, bool disjunction)
  _ensures(return == (negatives > 1 ? 1 : not_in && (in_or_any || disjunction) ? 2 : 0))
{
  if (negatives > 1U) return 1U;
  if (not_in && (in_or_any || disjunction)) return 2U;
  return 0U;
}

/* Count only different alternatives when recording an OR, after duplicate leaves are dropped. */
static inline bool femu_fs_query_disjunction(uint32_t kind, size_t distinct, bool previous)
  _ensures(return == (previous || (kind == 3 && distinct >= 2)))
{
  if (kind != 3U || distinct < 2U) return previous;
  return true;
}

/* Empty OR is a strict-profile error before canonicalization. Empty AND imposes no condition. */
static inline uint32_t femu_fs_query_empty_action(uint32_t kind, size_t children)
  _ensures(return == (kind != 2 && kind != 3 ? 0 : kind == 3 && children == 0 ? 1 : 2))
{
  if (kind != 2U && kind != 3U) return 0U;
  return kind == 3U && children == 0U ? 1U : 2U;
}

/* Proof group: filter_expansion */

/* Matching operators flatten into the parent. Other children consume a single slot. */
static inline size_t femu_fs_query_flat_width(uint32_t parent, uint32_t child, size_t sub_count)
  _ensures(return == (parent == child ? sub_count : 1))
{
  if (child == parent) return sub_count;
  return 1U;
}

/* AND sums its per-child maxima. OR takes the greatest one. Saturate impossible counts at the caller's size limit. */
static inline size_t femu_fs_query_width(bool conjunction, size_t total, size_t child, size_t limit)
  _requires(total <= limit && child <= limit)
  _ensures(!conjunction ==> return == (total > child ? total : child))
  _ensures(conjunction && (_specint)total + (_specint)child <= (_specint)limit ==> (_specint)return == (_specint)total + (_specint)child)
  _ensures(conjunction && (_specint)total + (_specint)child > (_specint)limit ==> return == limit)
  _ensures(return <= limit)
{
  if (!conjunction) return total > child ? total : child;
  if (child > limit - total) return limit;
  return total + child;
}

/* Each IN or ARRAY_CONTAINS_ANY candidate contributes a separate alternative. */
static inline uint64_t femu_fs_query_leaf_rows(bool field, uint32_t op, bool array, uint64_t count)
  _ensures(return == (field && (op == 8 || op == 9) && array ? count : 1))
{
  if (!field || !array) return 1U;
  return op == 8U || op == 9U ? count : 1U;
}

/* In a conjunction, these alternatives contain neither array operator. Do not subtract more than the total. */
static inline uint64_t femu_fs_query_remaining(uint64_t total, uint64_t only_contains, uint64_t only_any, uint64_t both)
  _ensures((_specint)only_contains + (_specint)only_any + (_specint)both > (_specint)total ==> return == 0)
  _ensures((_specint)only_contains + (_specint)only_any + (_specint)both <= (_specint)total ==>
           (_specint)return + (_specint)only_contains + (_specint)only_any + (_specint)both == (_specint)total)
{
  if (only_contains > total) return 0U;
  uint64_t rest = total - only_contains;
  if (only_any > rest) return 0U;
  rest -= only_any;
  return both > rest ? 0U : rest - both;
}

/* Count both array operator forms and the total from one leaf. */
static inline uint64_t femu_fs_query_array_rows(bool field, uint32_t op, bool array, uint64_t count, _out uint64_t *contains, _out uint64_t *any)
  _ensures(return == (field && array && (op == 8 || op == 9) ? count : 1))
  _ensures(*contains == (field && op == 7 ? 1 : 0))
  _ensures(*any == (field && array && op == 9 ? count : 0))
{
  *contains = field && op == 7U ? 1U : 0U;
  *any = field && array && op == 9U ? count : 0U;
  return femu_fs_query_leaf_rows(field, op, array, count);
}

/* Proof group: filter_limits */

/* Equality on the key and IN on the key both require a matching key inequality if another field has an inequality. */
static inline bool femu_fs_query_key_equality(uint32_t kind, uint32_t op)
  _ensures(return == (kind == 0 && (op == 5 || op == 8)))
{
  return kind == 0U && (op == 5U || op == 8U);
}

/* The maximum budget applies before the Enterprise bypass. Defer the Standard refusal until value counts are checked. */
static inline uint32_t femu_fs_query_expansion_limit(uint64_t disjunctions, bool enterprise)
  _ensures(return == (disjunctions > 4096 ? 1 : enterprise ? 2 : disjunctions > 30 ? 3 : 0))
{
  if (disjunctions > 4096U) return 1U;
  if (enterprise) return 2U;
  return disjunctions > 30U ? 3U : 0U;
}

/* Record at most the unoccupied warning slots, preserving earlier warnings. */
static inline uint64_t femu_fs_query_warning_room(uint8_t used, uint64_t count)
  _ensures(used >= 64 ==> return == 0)
  _ensures(used < 64 && (_specint)used + (_specint)count <= 64 ==> return == count)
  _ensures(used < 64 && (_specint)used + (_specint)count > 64 ==> (_specint)return + (_specint)used == 64)
{
  if (used >= 64U) return 0U;
  uint64_t room = 64U - (uint64_t)used;
  return count > room ? room : count;
}

#endif
