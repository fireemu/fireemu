#ifndef FEMU_STREAM_INITIAL_H
#define FEMU_STREAM_INITIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* End of the next queued segment of a single initial HTTP body. */
static inline size_t femu_stream_initial_next(size_t offset, size_t len, size_t limit)
  _requires(offset <= len && limit > 0U)
  _ensures(offset <= return && return <= len &&
           return - offset <= limit && (return == len || return - offset == limit))
{
  size_t remaining = len - offset;
  return remaining <= limit ? len : offset + limit;
}

static inline bool femu_stream_initial_trailer(bool chunked, size_t next, size_t len)
  _ensures(return == (chunked && next == len))
{
  return chunked && next == len;
}

static inline bool femu_stream_initial_fits(size_t used, size_t capacity, size_t budget)
  _ensures(return == (used <= budget && capacity <= budget - used))
{
  return used <= budget && capacity <= budget - used;
}

/* A DATA frame needs both peer credits, a nine-byte header, and at least one payload byte. */
static inline bool femu_h2_can_pull(int64_t stream_credit, int64_t connection_credit, size_t queued, size_t high_water)
  _ensures(return == (stream_credit > 0 && connection_credit > 0 && queued < high_water && high_water - queued > 9))
{
  return stream_credit > 0 && connection_credit > 0 && queued < high_water && high_water - queued > 9U;
}

#endif
