#ifndef FEMU_PS_NUMBERS_H
#define FEMU_PS_NUMBERS_H

/* Small number decisions shared by the Pub/Sub request readers and error messages, proved with C-with-PAL
 * (scripts/verify-pal.sh). */

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* The magnitude of a signed 64-bit value, as an unsigned one (INT64_MIN included). */
static inline uint64_t femu_ps_i64_magnitude(int64_t v)
  _ensures((_specint)return == (v < 0 ? -(_specint)v : (_specint)v))
{
  if (v < 0) return (uint64_t)(-(v + 1)) + 1U;
  return (uint64_t)v;
}

/* A subscription's ack deadline from the seconds a request gave: refused when negative, the default (`fallback`) for
 * zero, else the seconds kept to 32 bits as the wire reader stores them. */
static inline bool femu_ps_ack_deadline_value(int64_t seconds, uint32_t fallback, _out uint32_t *out)
  _ensures(return == (seconds >= 0))
  _ensures(seconds == 0 ==> *out == fallback)
  _ensures(seconds > 0 ==> (_specint)*out == (_specint)seconds % 4294967296)
{
  *out = fallback;
  if (seconds < 0) return false;
  if (seconds > 0) *out = (uint32_t)seconds;
  return true;
}

/* A new snapshot's lifetime in nanoseconds: seven days, less the age of the oldest unacknowledged message when it
 * was published before now, and 0 once that age reaches seven days. The age is exact even when `now - oldest`
 * leaves the type. */
static inline int64_t femu_ps_snapshot_lifetime(bool has_oldest, int64_t now, int64_t oldest)
  _ensures(!(has_oldest && now > oldest) ==> return == 604800000000000)
  _ensures((has_oldest && now > oldest && (_specint)now - (_specint)oldest >= 604800000000000) ==> return == 0)
  _ensures((has_oldest && now > oldest && (_specint)now - (_specint)oldest < 604800000000000) ==>
           (_specint)return == 604800000000000 - ((_specint)now - (_specint)oldest))
{
  const int64_t maximum = 604800000000000LL;
  if (!has_oldest || now <= oldest) return maximum;
  if (oldest < 0 && now > 9223372036854775807LL + oldest) return 0;
  int64_t age = now - oldest;
  return age >= maximum ? 0 : maximum - age;
}

#endif
