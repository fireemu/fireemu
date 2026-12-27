#ifndef FEMU_APPCHECK_POOL_RULES_H
#define FEMU_APPCHECK_POOL_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_APPCHECK_POOL_CAP 4U

/* No background refill is needed when only the first consumer is active. */
static inline bool femu_ac_pool_start(bool running, uint64_t users)
  _ensures(return == (!running && users >= 2))
{
  return !running && users >= 2U;
}

static inline bool femu_ac_pool_refill(uint32_t count, bool stopping)
  _ensures(return == (!stopping && count < FEMU_APPCHECK_POOL_CAP))
{
  return !stopping && count < FEMU_APPCHECK_POOL_CAP;
}

/* Return the sentinel instead of an index when the pool is empty. */
static inline uint32_t femu_ac_pool_slot(uint32_t count)
  _ensures(return == ((count == 0 || count > FEMU_APPCHECK_POOL_CAP) ? FEMU_APPCHECK_POOL_CAP : count - 1))
{
  if (count == 0U || count > FEMU_APPCHECK_POOL_CAP) return FEMU_APPCHECK_POOL_CAP;
  return count - 1U;
}

#endif
