#ifndef FEMU_THREAD_RULES_H
#define FEMU_THREAD_RULES_H

/* Pure PAL-verified CPU count, cgroup quota, and shard-count calculations (femu_thread.c, femu_shard.c). */

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_SHARDS_AUTO_MAX 32U
#define FEMU_SHARDS_HARD_MAX 256U

/* Validates non-null arguments before thread creation. */
static inline bool femu_thread_args_ok(bool has_out, bool has_fn)
  _ensures(return == (has_out && has_fn))
{
  return has_out && has_fn;
}

/* Clamps host CPU count by an optional positive cgroup quota/period limit, always returning >= 1. */
static inline uint32_t femu_effective_cpus(uint32_t host_cpus, uint64_t quota, uint64_t period)
  _ensures(return >= 1U)
  _ensures(host_cpus == 0U ==> return == 1U)
  _ensures((host_cpus >= 1U && (quota == 0U || period == 0U)) ==> return == host_cpus)
{
  uint32_t base = host_cpus == 0U ? 1U : host_cpus;
  if (quota == 0U || period == 0U) return base;
  uint64_t limit = (quota - 1U) / period + 1U;
  if (limit < 1U) limit = 1U;
  if (limit < (uint64_t)base) return (uint32_t)limit;
  return base;
}

/* Resolves shard count for Test Worlds:
 *   auto_mode == false, configured == 0 -> 0 (inline deterministic mode)
 *   auto_mode == false, configured > 0  -> min(max_worlds, min(configured, FEMU_SHARDS_HARD_MAX))
 *   auto_mode == true                   -> min(max_worlds, clamp(online_cpus - 1, 1, FEMU_SHARDS_AUTO_MAX)) */
static inline uint32_t femu_world_shard_count(bool auto_mode, uint32_t configured, uint32_t online_cpus,
                                              uint32_t max_worlds)
  _requires(max_worlds >= 1U)
  _ensures(return <= max_worlds)
  _ensures(return <= FEMU_SHARDS_HARD_MAX)
  _ensures((!auto_mode && configured == 0U) ==> return == 0U)
  _ensures(auto_mode ==> (return >= 1U && return <= FEMU_SHARDS_AUTO_MAX))
{
  uint32_t want;
  if (auto_mode) {
    want = online_cpus > 1U ? online_cpus - 1U : 1U;
    if (want > FEMU_SHARDS_AUTO_MAX) want = FEMU_SHARDS_AUTO_MAX;
  } else {
    if (configured == 0U) return 0U;
    want = configured > FEMU_SHARDS_HARD_MAX ? FEMU_SHARDS_HARD_MAX : configured;
  }
  return want > max_worlds ? max_worlds : want;
}

#endif
