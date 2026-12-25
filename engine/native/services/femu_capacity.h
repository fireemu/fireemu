#ifndef FEMU_CAPACITY_H
#define FEMU_CAPACITY_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline size_t femu_capacity_next(size_t current, size_t limit)
  _ensures(return == (current >= limit ? current : current == 0 ? (limit < 4 ? limit : 4) :
                      (_specint)current + current > limit ? limit : (_specint)current + current))
  _ensures(current < limit ==> (return > current && return <= limit))
{
  if (current >= limit) return current;
  if (current == 0U) return limit < 4U ? limit : 4U;
  return current > limit - current ? limit : current + current;
}
#endif
