#ifndef FEMU_FS_QUERY_INDEX_H
#define FEMU_FS_QUERY_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: index_policy */

/* A supplied ExplainOptions object defaults to a plan unless a true flag enables analysis. */
static inline uint32_t femu_fs_query_explain_mode(bool present, bool flag, bool text)
  _ensures(return == (!present ? 0 : flag || text ? 2 : 1))
{
  if (!present) return 0U;
  return flag || text ? 2U : 1U;
}

/* ListDocuments preserves the single descending name check on both profiles. */
static inline bool femu_fs_list_index_required(bool strict, size_t count, bool descending, bool name)
  _ensures(return == ((strict && count > 1) || (count == 1 && descending && name)))
{
  if (count == 1U) return descending && name;
  return strict && count > 1U;
}

/* The emulator and Enterprise only request the planner for Explain. Strict Standard either rejects or reports missing indexes. */
static inline uint32_t femu_fs_query_index_policy(bool strict, bool enterprise, bool explain, bool refuse)
  _ensures(return == (!strict || enterprise ? (explain ? 2 : 3) : refuse ? 0 : 1))
{
  if (!strict || enterprise) return explain ? 2U : 3U;
  return refuse ? 0U : 1U;
}

/* A missing index in plan-only mode has a fixed message. Executions distinguish building, deleted and unavailable indexes. */
static inline uint32_t femu_fs_query_index_refusal(uint32_t plan, uint32_t mode)
  _ensures(return == (plan != 2 ? 0 : mode == 1 ? 1 : 2))
{
  if (plan != 2U) return 0U;
  return mode == 1U ? 1U : 2U;
}

/* Single-field overrides are collection-group entries, optionally followed by the matching name tiebreaker. */
static inline bool femu_fs_query_single_index(bool group, size_t count, uint32_t mode, bool name, uint32_t last, bool last_name)
  _ensures(return == (group && mode != 4 && !name &&
                      (count == 1 || (count == 2 && last_name && last == (mode == 2 ? 2 : 1)))))
{
  if (!group || mode == 4U || name) return false;
  if (count == 1U) return true;
  if (count != 2U || !last_name) return false;
  return last == (mode == 2U ? 2U : 1U);
}

/* Slot zero holds ascending order, the fallback for unknown modes. Vector indexes need their dimension inserted separately. */
static inline uint32_t femu_fs_query_index_slot(uint32_t mode)
  _ensures(return == (mode == 4 ? 3 : mode == 3 ? 2 : mode == 2 ? 1 : 0))
  _ensures(return < 4)
{
  if (mode == 4U) return 3U;
  if (mode == 3U) return 2U;
  return mode == 2U ? 1U : 0U;
}

/* Proof group: index_reports */

/* Ignore a duplicate (0), record a new fragment (1), or create (2) or increment (3) the project's overflow count. */
static inline uint32_t femu_fs_query_report_action(bool seen, size_t count, bool overflow)
  _ensures(return == (seen ? 0 : count < 1000 ? 1 : overflow ? 3 : 2))
{
  if (seen) return 0U;
  if (count < 1000U) return 1U;
  return overflow ? 3U : 2U;
}

/* How a matching field contributes to a split path. A vector supplies neither the ordered nor the contains member. */
static inline uint32_t femu_fs_query_split_step(uint32_t mode, bool contains, bool ordered)
  _ensures(return == ((contains || mode == 3 ? 1 : 0) + (ordered || mode == 1 || mode == 2 ? 2 : 0)))
  _ensures(return <= 3)
{
  uint32_t state = contains || mode == 3U ? 1U : 0U;
  if (ordered || mode == 1U || mode == 2U) state += 2U;
  return state;
}

/* Field equality and positive unary tests use an ordered member. Array operators use a contains member. */
static inline uint32_t femu_fs_query_member(bool name, uint32_t kind, uint32_t op)
  _ensures(return == (name ? 0 : kind == 0 && (op == 7 || op == 9) ? 2 :
                      (kind == 0 && op == 5) || (kind == 1 && (op == 2 || op == 3)) ? 1 : 0))
{
  if (name) return 0U;
  if (kind == 0U) {
    if (op == 7U || op == 9U) return 2U;
    return op == 5U ? 1U : 0U;
  }
  return kind == 1U && (op == 2U || op == 3U) ? 1U : 0U;
}

/* On a split path only the corresponding index kind can serve the requested atom. */
static inline bool femu_fs_query_served(bool same, bool split, uint32_t mode, bool contains)
  _ensures(return == (same && (!split || (mode == 3) == contains)))
{
  if (!same) return false;
  return !split || (mode == 3U) == contains;
}

#endif
