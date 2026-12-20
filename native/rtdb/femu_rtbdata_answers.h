#ifndef FEMU_RTBDATA_ANSWERS_H
#define FEMU_RTBDATA_ANSWERS_H

#include "femu_rtdb_node.h"

/* A prioritized leaf keeps its value. Its integer priority is exposed as a double. */
typedef enum {
  RTB_ANSWER_KEEP,
  RTB_ANSWER_WIDEN,
  RTB_ANSWER_RECURSE
} rtbdata_answer_action_t;

static inline rtbdata_answer_action_t rtbdata_answer_member(bool leaf, bool priority, femu_rtdb_json_kind_t kind,
                                                            bool is_double, bool *has_priority)
  _ensures(*has_priority == (_old(*has_priority) || priority))
  _ensures(return == (!priority && !leaf ? RTB_ANSWER_RECURSE :
                      (priority && leaf && kind == FEMU_RTDB_JSON_NUMBER && !is_double ?
                       RTB_ANSWER_WIDEN : RTB_ANSWER_KEEP)))
{
  if (!priority) return leaf ? RTB_ANSWER_KEEP : RTB_ANSWER_RECURSE;
  *has_priority = true;
  if (leaf && kind == FEMU_RTDB_JSON_NUMBER && !is_double) return RTB_ANSWER_WIDEN;
  return RTB_ANSWER_KEEP;
}

/* Children render as arrays only in plain, non-shallow tree reads. */
static inline bool rtbdata_answer_tree(femu_rtdb_format_t format, bool shallow, femu_rtdb_priority_kind_t priority,
                                        _out bool *with_priority)
  _ensures(*with_priority == (format == FEMU_RTDB_FORMAT_EXPORT && !shallow && priority != FEMU_RTDB_PRIORITY_NONE))
  _ensures(return == (format == FEMU_RTDB_FORMAT_PLAIN && !shallow))
  _ensures(!(return && *with_priority))
{
  *with_priority = !shallow && format == FEMU_RTDB_FORMAT_EXPORT && priority != FEMU_RTDB_PRIORITY_NONE;
  return !shallow && format == FEMU_RTDB_FORMAT_PLAIN;
}

/* A bound of zero keeps the object representation. The scanner requires a strict upper bound on each index. */
static inline uint64_t rtbdata_answer_bound(bool arrays, bool leaf, bool prioritized, uint64_t count, uint64_t maximum)
  _ensures((_specint)return == (arrays && !leaf && !prioritized && 2 * (_specint)count <= (_specint)maximum ?
                                2 * (_specint)count : 0))
  _ensures(return <= maximum)
{
  if (!arrays || leaf || prioritized || count > maximum / 2U) return 0U;
  return count * 2U;
}

/* Extend the occupied prefix just far enough to include this index. Gaps will be filled with nulls. */
static inline uint64_t rtbdata_answer_extent(uint64_t length, uint64_t index, uint64_t bound)
  _requires(index < bound && length <= bound)
  _ensures(return == (index < length ? length : (_specint)index + 1))
  _ensures(index < return && length <= return && return <= bound)
{
  (void)bound;
  return index < length ? length : index + 1U;
}

#endif
