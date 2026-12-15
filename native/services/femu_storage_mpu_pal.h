#ifndef FEMU_STORAGE_MPU_PAL_H
#define FEMU_STORAGE_MPU_PAL_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

static inline bool femu_mpu_number(uint64_t n)
  _ensures(return == (n >= 1 && n <= 10000))
{
  return n >= 1U && n <= 10000U;
}

static inline bool femu_mpu_follows(uint64_t previous, uint64_t next, uint64_t size)
  _ensures(return == (previous < next && (previous == 0 || size >= 5242880)))
{
  return previous < next && (previous == 0U || size >= 5242880U);
}
#endif
