#ifndef FEMU_STORAGE_COMPOSE_RULES_H
#define FEMU_STORAGE_COMPOSE_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline uint32_t compose_count(size_t n)
  _ensures(return == (n == 0 ? 1 : n > 32 ? 2 : 0))
{
  return n == 0U ? 1U : n > 32U ? 2U : 0U;
}

/* Plain sources contribute one component. GCS saturates the reported total at INT32_MAX. */
static inline uint64_t compose_add(uint64_t total, uint64_t count)
  _requires(total <= 2147483647)
  _ensures(return <= 2147483647)
  _ensures((_specint)return == ((_specint)total + (count == 0 ? 1 : (_specint)count) > 2147483647 ? 2147483647 : (_specint)total + (count == 0 ? 1 : (_specint)count)))
{
  uint64_t step = count == 0U ? 1U : count;
  return step > 2147483647U - total ? 2147483647U : total + step;
}

static inline bool compose_fits(uint64_t used, uint64_t size, uint64_t limit)
  _ensures(return == ((_specint)used + (_specint)size <= (_specint)limit))
{
  return used <= limit && size <= limit - used;
}

static inline bool compose_matches(uint64_t requested, uint64_t actual)
  _ensures(return == (requested == actual))
{
  return requested == actual;
}

/* The clock accepts signed seconds. A longer period exceeds every representable object age. */
static inline bool compose_retained(uint64_t seconds, int32_t now_vs_expiry)
  _ensures(return == (seconds > 0 && (seconds > 9223372036854775807ULL || now_vs_expiry < 0)))
{
  return seconds != 0U && (seconds > 9223372036854775807ULL || now_vs_expiry < 0);
}

static inline bool compose_delete(bool same, bool duplicate)
  _ensures(return == (!same && !duplicate))
{
  return !same && !duplicate;
}
#endif
