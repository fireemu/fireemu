#ifndef FEMU_WC_TRANSFER_H
#define FEMU_WC_TRANSFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A formatted payload must fit with its NUL. Some HTTP fields also require a nonempty result. */
static inline bool femu_wc_format_ok(int written, size_t capacity, bool allow_empty)
  _ensures(return == (written >= 0 && (allow_empty || written > 0) && (_specint)written < (_specint)capacity))
{
  if (written < 0 || (!allow_empty && written == 0)) return false;
  return (uint64_t)written < (uint64_t)capacity;
}

/* Convert monotonic time to milliseconds with the same unsigned wrap as the server clock. */
static inline uint64_t femu_wc_time_ms(uint64_t seconds, uint64_t nanos)
  _ensures((_specint)return == (_specint)_inline_pulse(UInt64.v (Pulse.Lib.C.UInt64.add_wrap (Pulse.Lib.C.UInt64.mul_wrap $(seconds) 1000UL) (UInt64.div $(nanos) 1000000UL))))
  _ensures((seconds <= 18446744073709550 && nanos < 1000000000) ==> (_specint)return == (_specint)seconds * 1000 + (_specint)nanos / 1000000)
{
  return seconds * 1000U + nanos / 1000000U;
}

#define FEMU_WC_CREDENTIAL_ACCEPT 0U
#define FEMU_WC_CREDENTIAL_REQUIRED 1U
#define FEMU_WC_CREDENTIAL_INVALID 2U
static inline uint32_t femu_wc_appcheck_result(bool allowed, bool missing)
  _ensures(return == (allowed ? 0 : missing ? 1 : 2))
{
  if (allowed) return FEMU_WC_CREDENTIAL_ACCEPT;
  return missing ? FEMU_WC_CREDENTIAL_REQUIRED : FEMU_WC_CREDENTIAL_INVALID;
}

/* A request already buffered up to the first drain boundary is answered without another read. */
static inline uint64_t femu_wc_drain_remaining(uint64_t first, uint64_t arrived)
  _ensures((_specint)return == (first > arrived ? (_specint)first - arrived : 0))
{
  return arrived >= first ? 0U : first - arrived;
}

/* Release a slot's contribution to the server count exactly once. */
static inline size_t femu_wc_pending_after(size_t count, bool registered)
  _ensures(!registered ==> return == count)
  _ensures(registered ==> (_specint)return == (_specint)_inline_pulse(SizeT.v (Pulse.Lib.C.SizeT.sub_wrap $(count) 1sz)))
  _ensures((registered && count > 0) ==> (_specint)return + 1 == (_specint)count)
{
  return registered ? count - 1U : count;
}

/* Decide whether to scan slots and whether the scan needs a reading of the monotonic clock. */
#define FEMU_WC_POLL_IDLE 0U
#define FEMU_WC_POLL_RESUME 1U
#define FEMU_WC_POLL_TIMED 2U
static inline uint32_t femu_wc_poll_work(int timeout, size_t resumes, size_t discards)
  _ensures(return == (timeout == 0 || (resumes == 0 && discards == 0) ? 0 : discards == 0 ? 1 : 2))
{
  if (timeout == 0 || (resumes == 0U && discards == 0U)) return FEMU_WC_POLL_IDLE;
  return discards == 0U ? FEMU_WC_POLL_RESUME : FEMU_WC_POLL_TIMED;
}

static inline bool femu_wc_headers_fit(size_t origin, size_t authorization)
  _ensures(return == (origin <= 256 && authorization <= 8192))
{
  return origin <= 256U && authorization <= 8192U;
}

/* Strict Listen uses an unpadded base64url SID and protocol version 15. All other sessions use hexadecimal and 12. */
static inline uint32_t femu_wc_handshake_version(bool strict, bool listen, _out bool *base64)
  _ensures(*base64 == (strict && listen))
  _ensures(return == (strict && listen ? 15 : 12))
{
  *base64 = strict && listen;
  return *base64 ? 15U : 12U;
}

#endif
