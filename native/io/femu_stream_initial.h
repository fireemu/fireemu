#ifndef FEMU_STREAM_INITIAL_H
#define FEMU_STREAM_INITIAL_H

#include <stdbool.h>
#include <stddef.h>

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

#endif
