#ifndef FEMU_STREAM_KEEPALIVE_H
#define FEMU_STREAM_KEEPALIVE_H

#include <stdbool.h>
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
  _ensures(return == now - (now - mark) % period)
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

/* Advance only the scheduling fields. A full queue keeps its pending count and becomes exhausted when a tick is lost. */
static inline void femu_stream_keepalive_tick(uint64_t *mark_ms, uint32_t *pending, uint32_t *trailing_ticks,
                                              bool *exhausted, uint64_t now, uint32_t period, uint32_t limit)
  _requires(period > 0 && *pending <= limit)
  _ensures((_old(*exhausted) || now < _old(*mark_ms) || (now - _old(*mark_ms)) / period == 0) ==>
           (*exhausted == _old(*exhausted) && *mark_ms == _old(*mark_ms)
            && *pending == _old(*pending) && *trailing_ticks == _old(*trailing_ticks)))
  _ensures((!_old(*exhausted) && now >= _old(*mark_ms) && (now - _old(*mark_ms)) / period > 0) ==>
           ((_specint)*pending - (_specint)_old(*pending)
              == ((now - _old(*mark_ms)) / period <= limit - _old(*pending)
                  ? (_specint)((now - _old(*mark_ms)) / period) : (_specint)limit - (_specint)_old(*pending))
            && *exhausted == ((now - _old(*mark_ms)) / period > limit - _old(*pending))
            && *mark_ms == now - (now - _old(*mark_ms)) % period
            && _old(*mark_ms) <= *mark_ms && *mark_ms <= now && now - *mark_ms < period
            && (_specint)*trailing_ticks == ((_specint)_old(*trailing_ticks) + (_specint)*pending
                                                   - (_specint)_old(*pending)) % 4294967296))
  _ensures(*pending <= limit)
{
  if (*exhausted) return;
  uint64_t due = femu_stream_keepalive_due(*mark_ms, now, period);
  if (due == 0U) return;
  uint32_t accepted = femu_stream_keepalive_admit(*pending, limit, due);
  *mark_ms = femu_stream_keepalive_mark(*mark_ms, now, period);
  *trailing_ticks = *trailing_ticks + accepted;
  *pending = *pending + accepted;
  *exhausted = due > accepted;
}

#endif
