#ifndef FEMU_PS_SCHEDULE_ID_H
#define FEMU_PS_SCHEDULE_ID_H
#include <stdint.h>
#include "pal.h"

/* Advance the 16-digit suffix by 6364136223846793003 modulo 10^16. */
static inline uint64_t femu_ps_schedule_next(uint64_t suffix)
  _requires(suffix < 10000000000000000ULL)
  _ensures(return < 10000000000000000ULL)
  _ensures(suffix < 5863776153206997ULL ==> return == suffix + 4136223846793003ULL)
  _ensures(suffix >= 5863776153206997ULL ==> return == suffix - 5863776153206997ULL)
{
  if (suffix >= 5863776153206997ULL) return suffix - 5863776153206997ULL;
  return suffix + 4136223846793003ULL;
}

#endif
