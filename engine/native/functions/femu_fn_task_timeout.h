#ifndef FEMU_FN_TASK_TIMEOUT_H
#define FEMU_FN_TASK_TIMEOUT_H

#include <stdint.h>
#include "pal.h"

/* Compare before converting large dispatch deadlines to milliseconds to avoid overflow. */
static inline uint32_t femu_fn_task_budget_ms(uint32_t execution, uint64_t seconds)
  _ensures((_specint)seconds * 1000 < execution ==> return == (_specint)seconds * 1000)
  _ensures((_specint)seconds * 1000 >= execution ==> return == execution)
{
  if (seconds > execution / 1000U) return execution;
  return (uint32_t)seconds * 1000U;
}

/* Do not add extra watchdog slack beyond the effective deadline. */
static inline uint64_t femu_fn_task_watchdog_deadline_ms(uint64_t now_ms, uint64_t budget_ms)
  _ensures((_specint)now_ms + budget_ms <= 18446744073709551615ULL ==> return == (_specint)now_ms + budget_ms)
  _ensures((_specint)now_ms + budget_ms > 18446744073709551615ULL ==> return == 18446744073709551615ULL)
{
  if (budget_ms > 18446744073709551615ULL - now_ms) return 18446744073709551615ULL;
  return now_ms + budget_ms;
}

#endif
