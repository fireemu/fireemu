#ifndef FEMU_AUTH_FACTOR_YEAR_H
#define FEMU_AUTH_FACTOR_YEAR_H
#include <stdint.h>
#include "pal.h"

/* A four-digit local year can cross either UTC limit by at most one day. */
static inline uint32_t femu_auth_factor_edge(int64_t seconds)
  _ensures(return <= 2)
  _ensures((return == 1) == (seconds >= -62167305600LL && seconds < -62167219200LL))
  _ensures((return == 2) == (seconds >= 253402300800LL && seconds < 253402387200LL))
{
  if (seconds >= -62167305600LL && seconds < -62167219200LL) return 1U;
  if (seconds >= 253402300800LL && seconds < 253402387200LL) return 2U;
  return 0U;
}
#endif
