#ifndef FEMU_FN_EVENT_DISPATCH_H
#define FEMU_FN_EVENT_DISPATCH_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Reserve a quarter of worker slots (at least one when possible) for interactive work and task queues. */
static inline uint64_t femu_fn_rt_event_cap(uint64_t maximum)
  _ensures(return == (maximum < 2 ? maximum : maximum - (maximum < 4 ? 1 : maximum / 4)))
  _ensures(maximum < 2 || return < maximum)
{
  if (maximum < 2U) return maximum;
  return maximum - (maximum < 4U ? 1U : maximum / 4U);
}

static inline bool femu_fn_rt_event_room(uint32_t live, uint32_t late, uint32_t limit, uint32_t maximum)
  _ensures(return == (live < limit && (_specint)live + (_specint)late < (_specint)maximum))
{
  if (live >= limit || live >= maximum) return false;
  return late < maximum - live;
}

static inline uint32_t femu_fn_rt_live_limit(bool schedule, bool overlap, uint32_t mode, uint32_t configured,
                                            uint32_t maximum)
  _ensures(return == (schedule ? (overlap ? maximum : 1) : (mode == 2 ? 1 :
                      (configured != 0 ? configured : (mode == 1 ? maximum : 1)))))
{
  if (schedule) return overlap ? maximum : 1U;
  if (mode == 2U) return 1U;
  if (configured != 0U) return configured;
  return mode == 1U ? maximum : 1U;
}

static inline bool femu_fn_rt_key_ready(bool keyed, bool oldest, bool running, bool late)
  _ensures(return == (!keyed || (oldest && !running && !late)))
{
  return !keyed || (oldest && !running && !late);
}

static inline bool femu_fn_rt_exclusive_room(bool exclusive, bool held, bool busy, bool behind)
  _ensures(return == (!held && !behind && (!exclusive || !busy)))
{
  return !held && !behind && (!exclusive || !busy);
}

/* Task admission is independent of the event reservation. */
static inline uint32_t femu_fn_rt_dispatch_gate(uint32_t running, uint64_t max_running, bool task, uint32_t late,
                                                uint32_t late_cap, bool parallel_schedule, bool blocked)
  _ensures(return == (running >= max_running ? 0 : (task ? 3 : (late >= late_cap || blocked ? 0 :
                      (parallel_schedule ? 1 : 2)))))
{
  if (running >= max_running) return 0U;
  if (task) return 3U;
  if (late >= late_cap || blocked) return 0U;
  return parallel_schedule ? 1U : 2U;
}

#endif
