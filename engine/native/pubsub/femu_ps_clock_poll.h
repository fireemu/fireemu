#ifndef FEMU_PS_CLOCK_POLL_H
#define FEMU_PS_CLOCK_POLL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ps_forward_due(bool busy, uint64_t now, uint64_t next)
  _ensures(return == (!busy && now >= next))
{
  return !busy && now >= next;
}

static inline bool femu_ps_stream_heartbeat(bool opened, size_t len)
  _ensures(return == (opened && len == 0))
{
  return opened && len == 0U;
}

/* Only negotiated streams with an empty output queue need a heartbeat after five monotonic seconds. */
static inline bool femu_ps_keepalive_due(int64_t version, size_t queued, uint64_t now, uint64_t last)
  _ensures(return == (version >= 1 && queued == 0 && now >= last && now - last >= 5000000000))
{
  return version >= 1 && queued == 0U && now >= last && now - last >= 5000000000ULL;
}

/* A shared-clock change wakes delivery even when the next wall-clock poll is still in the future. */
static inline bool femu_ps_clock_poll_due(bool stale, uint64_t now, uint64_t next)
  _ensures(return == (stale || now >= next))
{
  return stale || now >= next;
}

/* How long a change waits after the last run of the waiting Pulls: not at all for a few of them, and up to 25 ms for
 * many, so that a stream of requests does not run them all on every turn. */
static inline uint64_t femu_ps_pull_wake_spacing(size_t waiting)
  _ensures(return == (waiting >= 200 ? 25 : waiting / 8))
{
  return waiting >= 200U ? 25U : (uint64_t)(waiting / 8U);
}

/* The waiting Pulls run again after a change, once a lease or a retry time lapses, and at the safety recheck. */
static inline bool femu_ps_pull_wake_due(bool changed, uint64_t now, uint64_t last, uint64_t spacing, uint64_t lapse,
                                         uint64_t recheck)
  _ensures(return == ((changed && (now < last || now - last >= spacing)) || now >= lapse || now >= recheck))
{
  if (now >= lapse || now >= recheck) return true;
  if (!changed) return false;
  return now < last || now - last >= spacing;
}

/* The tick, in milliseconds, at which an instant of the delivery clock has come: rounded up, so that a Pull woken
 * then finds the message, and the last tick there is when it lies beyond. */
static inline uint64_t femu_ps_pull_wake_ms(uint64_t now_ms, int64_t delivery, int64_t at)
  _ensures(at <= delivery ==> return == now_ms)
  _ensures(at > delivery ==>
           (_specint)return == ((_specint)now_ms + ((_specint)at - (_specint)delivery + 999999) / 1000000 > 18446744073709551615
                                  ? 18446744073709551615
                                  : (_specint)now_ms + ((_specint)at - (_specint)delivery + 999999) / 1000000))
{
  if (at <= delivery) return now_ms;
  uint64_t ahead = (uint64_t)at - (uint64_t)delivery;
  uint64_t whole = ahead / 1000000U;
  uint64_t wait = ahead % 1000000U == 0U ? whole : whole + 1U;
  return now_ms > UINT64_MAX - wait ? UINT64_MAX : now_ms + wait;
}

/* What a tick does with a waiting gRPC Pull: 0 nothing, 1 run it, 2 run it for the last time. */
static inline uint32_t femu_ps_pull_tick(uint64_t now, uint64_t deadline, bool due)
  _ensures(return == (now >= deadline ? 2 : due ? 1 : 0))
{
  if (now >= deadline) return 2U;
  return due ? 1U : 0U;
}

#endif
