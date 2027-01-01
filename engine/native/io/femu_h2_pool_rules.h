#ifndef FEMU_H2_POOL_RULES_H
#define FEMU_H2_POOL_RULES_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

static inline uint32_t h2_pool_next(uint32_t slots, uint32_t limit)
  _requires(slots <= limit && limit <= 4096)
  _ensures(return == (slots == 0 ? (limit < 8 ? limit : 8) : (slots * 2 < limit ? slots * 2 : limit)))
{
  uint32_t next = slots == 0U ? 8U : slots * 2U;
  return next < limit ? next : limit;
}

/* Zero means inline, one heap, two too long including the terminator. */
static inline uint8_t h2_auth_storage(uint64_t len)
  _ensures(return == (len < 128 ? 0 : (len < 8192 ? 1 : 2)))
{
  if (len < 128U) return 0U;
  return len < 8192U ? 1U : 2U;
}

static inline bool h2_credit_due(uint32_t consumed)
  _ensures(return == (consumed >= 16384))
{
  return consumed >= 16384U;
}

static inline uint32_t h2_next_slot(uint32_t index, uint32_t slots)
  _requires(index < slots)
  _ensures(return == (index + 1 == slots ? 0 : index + 1))
{
  return index + 1U == slots ? 0U : index + 1U;
}
#endif
