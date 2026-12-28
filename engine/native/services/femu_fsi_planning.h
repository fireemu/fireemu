#ifndef FEMU_FSI_PLANNING_H
#define FEMU_FSI_PLANNING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FSI_INPUT_OOM 0U
#define FEMU_FSI_INPUT_UNPLANNED 1U
#define FEMU_FSI_INPUT_KINDLESS 2U
#define FEMU_FSI_INPUT_OK 3U

/* The reader runs first. A failed read without exhaustion yields an unplanned query even with no collection. */
static inline uint32_t femu_fsi_plan_input(bool read, bool oom, size_t collection)
  _ensures(return == (oom ? 0 : !read ? 1 : collection == 0 ? 2 : 3))
{
  if (oom) return FEMU_FSI_INPUT_OOM;
  if (!read) return FEMU_FSI_INPUT_UNPLANNED;
  return collection == 0U ? FEMU_FSI_INPUT_KINDLESS : FEMU_FSI_INPUT_OK;
}

#define FEMU_FSI_QUERY_PLAIN 0U
#define FEMU_FSI_QUERY_AGGREGATE 1U
#define FEMU_FSI_QUERY_NEAREST 2U

/* Aggregation still normalizes the query before a nearest-neighbor search takes precedence. */
static inline uint32_t femu_fsi_query_type(bool nearest, bool aggregate)
  _ensures(return == (nearest ? 2 : aggregate ? 1 : 0))
{
  if (nearest) return FEMU_FSI_QUERY_NEAREST;
  return aggregate ? FEMU_FSI_QUERY_AGGREGATE : FEMU_FSI_QUERY_PLAIN;
}

#define FEMU_FSI_SCAN_NONE 0U
#define FEMU_FSI_SCAN_INDEX 1U
#define FEMU_FSI_SCAN_MEMBERS 2U

/* Both assumed and missing indexes enter the missing list. Only an assumed index also emits a scan. */
static inline uint32_t femu_fsi_scan_action(uint32_t decision, _out bool *collect)
  _ensures(*collect == (decision == 2 || decision == 3))
  _ensures(return == (decision == 3 ? 0 : decision == 1 ? 2 : 1))
{
  *collect = decision == 2U || decision == 3U;
  if (decision == 3U) return FEMU_FSI_SCAN_NONE;
  return decision == 1U ? FEMU_FSI_SCAN_MEMBERS : FEMU_FSI_SCAN_INDEX;
}

/* One index or all merge members, plus one spare entry in the arena. */
static inline size_t femu_fsi_scan_length(uint32_t decision, size_t members, size_t limit, _out bool *merge)
  _ensures(*merge == (decision == 1))
  _ensures((_specint)return == (decision == 1 ? (members < limit ? (_specint)members + 1 : 0) : (limit >= 2 ? 2 : 0)))
  _ensures(return <= limit)
{
  *merge = decision == 1U;
  size_t count = decision == 1U ? members : 1U;
  return count < limit ? count + 1U : 0U;
}

/* The first missing requirement overrides every scan. An assumed index outranks any successful merge. */
static inline uint32_t femu_fsi_finish_plan(bool missing, bool assumed, bool merge)
  _ensures(return == (missing ? 2 : assumed ? 3 : merge ? 1 : 0))
{
  if (missing) return 2U;
  if (assumed) return 3U;
  return merge ? 1U : 0U;
}

/* Reserve one possible contains field and, for nearest search, one final vector field. */
static inline size_t femu_fsi_required_slots(size_t equalities, size_t orders, bool vector, size_t limit)
  _ensures((_specint)return == ((_specint)equalities + orders + (vector ? 2 : 1) <= (_specint)limit ?
                                 (_specint)equalities + orders + (vector ? 2 : 1) : 0))
  _ensures(return <= limit)
{
  size_t extra = vector ? 2U : 1U;
  if (limit < extra || equalities > limit - extra || orders > limit - extra - equalities) return 0U;
  return equalities + orders + extra;
}

#endif
