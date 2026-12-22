#ifndef FEMU_WC_DISPATCH_H
#define FEMU_WC_DISPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A stale callback has no effect. A live callback either sends another chunk or releases the held connection. */
#define FEMU_WC_SEND_IGNORE 0U
#define FEMU_WC_SEND_PART 1U
#define FEMU_WC_SEND_RELEASE 2U
static inline uint32_t femu_wc_held_action(bool active, bool paused, uint64_t generation, uint64_t expected, bool hold)
  _ensures(return == (!active || !paused || generation != expected ? 0 : hold ? 1 : 2))
{
  if (!active || !paused || generation != expected) return FEMU_WC_SEND_IGNORE;
  return hold ? FEMU_WC_SEND_PART : FEMU_WC_SEND_RELEASE;
}

/* A resume ticket never wraps. A connection that would reuse a serial must close. */
#define FEMU_WC_RESUME_NONE 0U
#define FEMU_WC_RESUME_BOOK 1U
#define FEMU_WC_RESUME_CLOSE 2U
static inline uint32_t femu_wc_resume_booking(bool keep, bool closing, size_t buffered, uint64_t serial, _out uint64_t *ticket)
  _ensures(return == (!keep || closing || buffered == 0 ? 0 : serial == 18446744073709551615 ? 2 : 1))
  _ensures((_specint)*ticket == (_specint)serial + (return == 1 ? 1 : 0))
{
  if (!keep || closing || buffered == 0U) {
    *ticket = serial;
    return FEMU_WC_RESUME_NONE;
  }
  if (serial == UINT64_MAX) {
    *ticket = serial;
    return FEMU_WC_RESUME_CLOSE;
  }
  *ticket = serial + 1U;
  return FEMU_WC_RESUME_BOOK;
}

/* A pending resume must wait until the enclosing dispatch has returned. */
static inline bool femu_wc_can_resume(bool active, bool pending, bool reentrant)
  _ensures(return == (active && pending && !reentrant))
{
  return active && pending && !reentrant;
}

/* A dispatch may recycle a slot or replace its ticket before our snapshot reaches it. */
static inline bool femu_wc_ticket_current(bool ready, uint64_t generation, uint64_t expected, uint64_t serial, uint64_t ticket)
  _ensures(return == (ready && generation == expected && serial == ticket))
{
  return ready && generation == expected && serial == ticket;
}

/* snprintf reports the size it needed. Keep a full buffer as the failure sentinel. */
static inline size_t femu_wc_header_progress(size_t capacity, size_t used, int written)
  _ensures(return <= capacity)
  _ensures((_specint)return == (written < 0 || (_specint)used + written >= (_specint)capacity ? (_specint)capacity : (_specint)used + written))
{
  if (written < 0 || used >= capacity) return capacity;
  if ((uint64_t)written >= (uint64_t)(capacity - used)) return capacity;
  return used + (size_t)written;
}

/* A completed reply is sent immediately. While holding, only a streaming response sends its headers now. */
#define FEMU_WC_REPLY_NOW 0U
#define FEMU_WC_REPLY_WAIT 1U
#define FEMU_WC_REPLY_START 2U
static inline uint32_t femu_wc_dispatch_reply(bool hold, bool streaming)
  _ensures(return == (hold ? (streaming ? 2 : 1) : 0))
{
  if (!hold) return FEMU_WC_REPLY_NOW;
  return streaming ? FEMU_WC_REPLY_START : FEMU_WC_REPLY_WAIT;
}

/* REST discards can finish in two steps. Respond at most once, including after timeout or peer EOF. */
#define FEMU_WC_DISCARD_CHANNEL 0U
#define FEMU_WC_DISCARD_CLOSE 1U
#define FEMU_WC_DISCARD_TIMEOUT 2U
#define FEMU_WC_DISCARD_DRAIN 3U
#define FEMU_WC_DISCARD_REFUSE 4U
static inline uint32_t femu_wc_discard_action(bool rest, bool responded, bool timeout, uint64_t after, bool eof)
  _ensures(return == (!rest ? 0 : responded ? 1 : timeout ? 2 : after > 0 && !eof ? 3 : 4))
{
  if (!rest) return FEMU_WC_DISCARD_CHANNEL;
  if (responded) return FEMU_WC_DISCARD_CLOSE;
  if (timeout) return FEMU_WC_DISCARD_TIMEOUT;
  return after > 0U && !eof ? FEMU_WC_DISCARD_DRAIN : FEMU_WC_DISCARD_REFUSE;
}

static inline bool femu_wc_discard_due(bool active, uint64_t remaining, uint64_t deadline, uint64_t now)
  _ensures(return == (active && remaining > 0 && deadline <= now))
{
  return active && remaining > 0U && deadline <= now;
}

/* The header terminator starts at offset i. */
#define FEMU_WC_END_AT(p, n, i) ((_specint)(i) + 4 <= (_specint)(n) && (p)[i] == 13 && (p)[(i) + 1] == 10 && (p)[(i) + 2] == 13 && (p)[(i) + 3] == 10)

/* The first byte after the HTTP headers, or zero if the delimiter is missing. */
static inline size_t femu_wc_body_start(_array const uint8_t *p, size_t len)
  _requires(len <= p._length)
  _ensures(return == 0 || (4 <= return && return <= len && FEMU_WC_END_AT(p, len, return - 4)))
  _ensures(_forall(size_t j, (return == 0 || (_specint)j + 4 < (_specint)return) ==> !FEMU_WC_END_AT(p, len, j)))
{
  size_t i = 0U;
  while (len - i >= 4U)
    _invariant(i <= len && len <= p._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_WC_END_AT(p, len, j)))
    _decreases(len - i)
  {
    if (p[i] == 13U && p[i + 1U] == 10U && p[i + 2U] == 13U && p[i + 3U] == 10U) return i + 4U;
    i++;
  }
  return 0U;
}

#endif
