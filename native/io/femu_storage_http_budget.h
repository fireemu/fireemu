#ifndef FEMU_STORAGE_HTTP_BUDGET_H
#define FEMU_STORAGE_HTTP_BUDGET_H

#include <stdint.h>

#include "pal.h"

/* The aggregate reservation uses the same one-MiB bands as the reference. */
static inline uint64_t femu_storage_http_budget_target(uint64_t wanted, uint64_t limit)
  _requires(wanted <= limit)
  _ensures(wanted <= return && return <= limit)
  _ensures(wanted == 0ULL ==> return == 0ULL)
  _ensures(return == limit || return % 1048576ULL == 0ULL)
{
  uint64_t remainder = wanted % 1048576ULL;
  if (remainder == 0ULL) return wanted;
  uint64_t padding = 1048576ULL - remainder;
  if (padding > limit - wanted) return limit;
  return wanted + padding;
}

#endif
