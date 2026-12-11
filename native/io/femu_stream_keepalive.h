#ifndef FEMU_STREAM_KEEPALIVE_H
#define FEMU_STREAM_KEEPALIVE_H

#include <stdint.h>

#include "pal.h"

/* Count every full period since the last scheduled tick, independent of wakeup jitter. */
static inline uint64_t femu_stream_keepalive_due(uint64_t mark, uint64_t now, uint32_t period)
  _requires(period > 0U)
  _ensures(return == (now >= mark ? (now - mark) / period : 0U))
{
  return now >= mark ? (now - mark) / period : 0U;
}

static inline uint64_t femu_stream_keepalive_mark(uint64_t mark, uint64_t now, uint32_t period)
  _requires(mark <= now && period > 0U)
  _ensures(mark <= return && return <= now && now - return < period)
{
  return now - (now - mark) % period;
}

/* Identical pending events need only a count, independent of socket write buffering. */
static inline uint32_t femu_stream_keepalive_admit(uint32_t pending, uint32_t capacity, uint64_t due)
  _requires(pending <= capacity)
  _ensures(return <= capacity - pending && return <= due &&
           (return == capacity - pending || return == due))
{
  uint32_t room = capacity - pending;
  return due <= room ? (uint32_t)due : room;
}

#endif
