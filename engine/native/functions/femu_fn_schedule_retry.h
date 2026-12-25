#ifndef FEMU_FN_SCHEDULE_RETRY_H
#define FEMU_FN_SCHEDULE_RETRY_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

static inline uint64_t femu_fn_schedule_millis(uint64_t seconds)
  _ensures(seconds <= 18446744073709551ULL ==> return == seconds * 1000ULL)
  _ensures(seconds > 18446744073709551ULL ==> return == 18446744073709551615ULL)
{
  return seconds > 18446744073709551ULL ? 18446744073709551615ULL : seconds * 1000ULL;
}

static inline uint32_t femu_fn_schedule_attempts(bool first, uint32_t retries)
  _ensures(first ==> return == 1)
  _ensures(!first && retries == 4294967295U ==> return == retries)
  _ensures(!first && retries < 4294967295U ==> return == retries + 1)
{
  if (first) return 1U;
  return retries == 4294967295U ? retries : retries + 1U;
}

/* Beyond the count limit, grant just one further attempt if it still fits the window. */
static inline bool femu_fn_schedule_extend(uint32_t attempt, uint64_t elapsed, uint64_t delay, uint64_t window)
  _ensures(return == (attempt < 4294967295U && window > 0 && elapsed <= window && delay <= window - elapsed))
{
  return attempt < 4294967295U && window > 0ULL && elapsed <= window && delay <= window - elapsed;
}

#endif
