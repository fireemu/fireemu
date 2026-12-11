#ifndef FEMU_PIPELINE_PAL_H
#define FEMU_PIPELINE_PAL_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Start of the final path segment, or zero when there is no slash. */
static inline size_t femu_pipeline_last_segment(_array const uint8_t *path, size_t len)
  _requires(path._length == len)
  _ensures(return <= len)
  _ensures(return > 0U ==> path[return - 1U] == 47U)
{
  size_t pos = 0U;
  size_t last = 0U;
  while (pos < len)
    _invariant(pos <= len && last <= pos)
    _invariant(last > 0U ==> path[last - 1U] == 47U)
  {
    if (path[pos] == 47U) last = pos + 1U;
    pos++;
  }
  return last;
}

#endif
