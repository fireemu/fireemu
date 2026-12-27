#ifndef FEMU_SPAWN_RULES_H
#define FEMU_SPAWN_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* close_range end is inclusive; cover existing FDs above the current soft limit as well. */
static inline uint32_t femu_spawn_close_last(void)
  _ensures(return == 4294967295U)
{
  return 4294967295U;
}

/* Include high FDs already open while keeping the close() argument within signed int range. */
static inline uint32_t femu_spawn_fd_bound(uint64_t limit, uint32_t highest)
  _requires(highest <= 2147483647U)
  _ensures(return >= 1024U && return <= 2147483647U && return >= highest)
  _ensures(limit > 2147483647ULL ==> return == 2147483647U)
  _ensures(limit <= 2147483647ULL ==> (uint64_t)return >= limit)
  _ensures(return == 1024U || return == highest || (uint64_t)return == limit || limit > 2147483647ULL)
{
  if (limit > 2147483647ULL) return 2147483647U;
  uint32_t bound = (uint32_t)limit;
  if (highest > bound) bound = highest;
  return bound < 1024U ? 1024U : bound;
}

static inline uint32_t femu_spawn_flags(uint32_t group, uint32_t mask, uint32_t defaults, uint32_t cloexec)
  _ensures(return == (group | mask | defaults | cloexec))
{
  return group | mask | defaults | cloexec;
}

/* Source FDs occupying stdio slots can be clobbered by an earlier dup2(). */
static inline bool femu_spawn_move_source(int32_t fd)
  _ensures(return == (fd >= 0 && fd < 3))
{
  return fd >= 0 && fd < 3;
}

static inline bool femu_spawn_reset_signal(int32_t sig, int32_t kill_sig, int32_t stop_sig)
  _ensures(return == (sig != kill_sig && sig != stop_sig))
{
  return sig != kill_sig && sig != stop_sig;
}

#endif
