#ifndef FEMU_WC_SESSION_STEPS_H
#define FEMU_WC_SESSION_STEPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_WC_STREAM_CLOSED 0U
#define FEMU_WC_STREAM_CLEAR 1U
#define FEMU_WC_STREAM_NOTIFY 2U

/* Mark the stream closed before notifying the owner, including when the callback reenters the hub. */
static inline uint32_t femu_wc_stream_close(bool open, bool owner, bool callback)
  _ensures(return == (!open ? 0 : owner && callback ? 2 : 1))
{
  if (!open) return FEMU_WC_STREAM_CLOSED;
  return owner && callback ? FEMU_WC_STREAM_NOTIFY : FEMU_WC_STREAM_CLEAR;
}

static inline bool femu_wc_visit_live(bool used, bool terminated, bool same_kind)
  _ensures(return == (used && !terminated && same_kind))
{
  return used && !terminated && same_kind;
}

/* Long polls use their negotiated wait. Other held channels use the keep-alive period. */
static inline uint64_t femu_wc_hold_deadline(uint64_t now, bool poll, uint64_t wait, uint64_t period)
  _ensures(poll ==> (_specint)return == (_specint)_inline_pulse(UInt64.v (Pulse.Lib.C.UInt64.add_wrap $(now) $(wait))))
  _ensures(!poll ==> (_specint)return == (_specint)_inline_pulse(UInt64.v (Pulse.Lib.C.UInt64.add_wrap $(now) $(period))))
  _ensures((_specint)now + (poll ? (_specint)wait : (_specint)period) <= 18446744073709551615 ==> (_specint)return == (_specint)now + (poll ? (_specint)wait : (_specint)period))
{
  return now + (poll ? wait : period);
}

/* Acknowledging an array releases its exact byte charge at both the session and process levels. */
static inline size_t femu_wc_release_bytes(size_t used, size_t bytes)
  _ensures((_specint)return == (_specint)_inline_pulse(SizeT.v (Pulse.Lib.C.SizeT.sub_wrap $(used) $(bytes))))
  _ensures(bytes <= used ==> (_specint)return + bytes == (_specint)used)
{
  return used - bytes;
}

#define FEMU_WC_HELD_SKIP 0U
#define FEMU_WC_HELD_COMMIT 1U
#define FEMU_WC_HELD_CALLBACK 2U

/* Commit the reply's hold flag before the send callback. Preserve the original streaming mode. */
static inline uint32_t femu_wc_held_transition(bool held, bool streaming, bool hold, bool sender, _out bool *pending, _out bool *stream)
  _ensures(return == (!held ? 0 : sender ? 2 : 1))
  _ensures(*pending == (held && hold) && *stream == (held && streaming))
{
  *pending = held && hold;
  *stream = held && streaming;
  if (!held) return FEMU_WC_HELD_SKIP;
  return sender ? FEMU_WC_HELD_CALLBACK : FEMU_WC_HELD_COMMIT;
}

#endif
