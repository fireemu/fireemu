#ifndef FEMU_SPSC_RULES_H
#define FEMU_SPSC_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The largest supported world set has 1024 rows. Saturate even for invalid inputs. */
static inline size_t femu_spsc_capacity(size_t max_worlds)
  _ensures(return == 16U || return == 32U || return == 64U || return == 128U || return == 256U ||
           return == 512U || return == 1024U || return == 2048U || return == 4096U || return == 8192U)
  _ensures(max_worlds <= 2730U ==> (_specint)return >= 3 * (_specint)max_worlds)
  _ensures(return > 16U ==> (_specint)return < 6 * (_specint)max_worlds)
{
  if (max_worlds <= 16U / 3U) return 16U;
  if (max_worlds <= 32U / 3U) return 32U;
  if (max_worlds <= 64U / 3U) return 64U;
  if (max_worlds <= 128U / 3U) return 128U;
  if (max_worlds <= 256U / 3U) return 256U;
  if (max_worlds <= 512U / 3U) return 512U;
  if (max_worlds <= 1024U / 3U) return 1024U;
  if (max_worlds <= 2048U / 3U) return 2048U;
  if (max_worlds <= 4096U / 3U) return 4096U;
  return 8192U;
}

static inline size_t femu_spsc_mask(size_t cap)
  _requires(cap > 0U)
  _ensures(return == cap - 1U)
{
  return cap - 1U;
}

static inline size_t femu_spsc_count(size_t head, size_t tail)
  _ensures(return == tail - head)
{
  return tail - head;
}

static inline bool femu_spsc_is_empty(size_t head, size_t tail)
  _ensures(return == (head == tail))
{
  return head == tail;
}

static inline bool femu_spsc_is_full(size_t head, size_t tail, size_t cap)
  _ensures(return == (tail - head >= cap))
{
  return femu_spsc_count(head, tail) >= cap;
}

static inline bool femu_shard_prefer(size_t load, size_t best)
  _ensures(return == (load < best))
{
  return load < best;
}

static inline bool femu_wake_missed(int32_t timeout, int32_t events, bool pending)
  _ensures(return == (timeout > 0 && events == 0 && pending))
{
  return timeout > 0 && events == 0 && pending;
}
#endif
