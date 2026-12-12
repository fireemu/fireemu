#ifndef FEMU_FN_SUBSCRIPTION_H
#define FEMU_FN_SUBSCRIPTION_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Select the formatter's naming convention only. The emulator shares the first-generation topic name. */
static inline uint8_t femu_fn_subscription_generation(bool strict, uint8_t generation)
  _ensures((return == 2) == (strict && generation == 2))
  _ensures(return == 1 || return == 2)
{
  if (strict && generation == 2U) return 2U;
  return 1U;
}
#endif
