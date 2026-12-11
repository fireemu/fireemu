#ifndef FEMU_PIPELINE_PAL_H
#define FEMU_PIPELINE_PAL_H

#include <stdbool.h>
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

/* Saturating unsigned addition for batch weights. */
static inline uint64_t femu_pipeline_sat_add(uint64_t a, uint64_t b)
  _ensures((a <= 18446744073709551615ULL - b ==> return == a + b) &&
           (a > 18446744073709551615ULL - b ==> return == 18446744073709551615ULL))
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b; // tmt:ignore[comparison-boundary] Equality produces UINT64_MAX on both branches.
}

/* Whether a nonempty response must close before adding a document. */
static inline bool femu_pipeline_batch_cut(uint64_t bytes, uint64_t weight, bool held)
  _ensures(return == (held && (bytes > 1048560U || weight > 1048560U - bytes)))
{
  return held && (bytes > 1048560U || weight > 1048560U - bytes);
}

#endif
