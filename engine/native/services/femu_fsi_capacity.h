#ifndef FEMU_FSI_CAPACITY_H
#define FEMU_FSI_CAPACITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The limit is SIZE_MAX / sizeof(element). Empty arrays reserve one slot. Zero signals an unrepresentable allocation. */
static inline size_t femu_fsi_array_slots(size_t n, size_t extra, size_t limit)
  _ensures((return == 0) == (limit == 0 || (_specint)n + extra > (_specint)limit))
  _ensures(return <= limit)
  _ensures(return > 0 ==> (_specint)return == (n == 0 && extra == 0 ? 1 : (_specint)n + extra))
{
  if (limit == 0U || n > limit || extra > limit - n) return 0U;
  if (n == 0U && extra == 0U) return 1U;
  return n + extra;
}

#define FEMU_FSI_DNF_LIMIT 4096U

/* Stop a disjunction before a machine-word sum could wrap into the accepted range. */
static inline size_t femu_fsi_dnf_union(size_t a, size_t b)
  _ensures(return == ((_specint)a + b > 4096 ? 4097 : (_specint)a + b))
{
  if (a > FEMU_FSI_DNF_LIMIT || b > FEMU_FSI_DNF_LIMIT - a) return FEMU_FSI_DNF_LIMIT + 1U;
  return a + b;
}

/* For a conjunction the empty factor wins even when the other side exceeds the cap. */
static inline size_t femu_fsi_dnf_product(size_t a, size_t b)
  _ensures((_specint)return == ((_specint)a * (_specint)b > 4096 ? 4097 : (_specint)a * (_specint)b))
{
  if (a == 0U || b == 0U) return 0U;
  if (a > FEMU_FSI_DNF_LIMIT || b > FEMU_FSI_DNF_LIMIT) return FEMU_FSI_DNF_LIMIT + 1U;
  uint32_t product = (uint32_t)a * (uint32_t)b;
  if (product > FEMU_FSI_DNF_LIMIT) return FEMU_FSI_DNF_LIMIT + 1U;
  return (size_t)product;
}

#endif
