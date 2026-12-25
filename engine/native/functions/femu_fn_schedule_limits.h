#ifndef FEMU_FN_SCHEDULE_LIMITS_H
#define FEMU_FN_SCHEDULE_LIMITS_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The first applicable refusal wins. The emulator profile accepts all three settings. */
static inline uint8_t femu_fn_schedule_refusal(bool strict, uint32_t count, bool fractional, uint64_t minimum, uint64_t maximum)
  _ensures((return == 0) == (!strict || (count <= 5 && !fractional && minimum <= maximum)))
  _ensures((return == 1) == (strict && count > 5))
  _ensures((return == 2) == (strict && count <= 5 && fractional))
  _ensures((return == 3) == (strict && count <= 5 && !fractional && minimum > maximum))
{
  if (!strict) return 0U;
  if (count > 5U) return 1U;
  if (fractional) return 2U;
  if (minimum > maximum) return 3U;
  return 0U;
}
#endif
