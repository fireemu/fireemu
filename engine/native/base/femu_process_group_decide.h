#ifndef FEMU_PROCESS_GROUP_DECIDE_H
#define FEMU_PROCESS_GROUP_DECIDE_H
/* The decision of femu_process_group_lead after setpgid refused with EPERM and the group was read back, proved with
 * C-with-PAL (scripts/verify-pal.sh). Pure: it sends no signal and calls nothing. */
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* `group` is the process group read back (negative when the query failed), `leader` the process that should lead it,
 * `tries` the waits so far and `limit` the most allowed: 0 the process already leads its group, 1 the query failed,
 * 2 give up (EPERM after `limit` waits), 3 wait and try again. */
static inline uint8_t femu_pg_after_query(int64_t group, int64_t leader, int32_t tries, int32_t limit)
  _ensures(return <= 3)
  _ensures((return == 1) == (group < 0))
  _ensures((return == 0) == (group >= 0 && group == leader))
  _ensures((return == 2) == (group >= 0 && group != leader && tries == limit))
{
  if (group < 0) return 1U;
  if (group == leader) return 0U;
  if (tries == limit) return 2U;
  return 3U;
}

#endif
