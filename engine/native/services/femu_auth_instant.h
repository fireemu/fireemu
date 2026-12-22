#ifndef FEMU_AUTH_INSTANT_H
#define FEMU_AUTH_INSTANT_H

#include "femu_svc_clock.h"
#include "femu_auth_account_view.h"
#include "femu_auth_shape_scan.h"
#include "femu_auth_factor_rules.h"
#include "femu_auth_time_scan.h"

/* The service timestamp wraps its whole seconds to int64 and preserves a nonnegative subsecond part. */
#define FEMU_AUTH_NANOSECONDS(t) ((_specint)t.hi * 18446744073709551616 + t.lo)
#define FEMU_AUTH_INSTANT(t) ((FEMU_AUTH_NANOSECONDS(t) + 9223372036854775808000000000) % 18446744073709551616000000000 - 9223372036854775808000000000)
#define FEMU_AUTH_MILLISECONDS(t) (FEMU_AUTH_INSTANT(t) / 1000000)
#define FEMU_AUTH_SECONDS(t) (FEMU_AUTH_INSTANT(t) / 1000000000)

/* Round towards negative infinity before saturating the result to the signed millisecond range. */
static inline int64_t auth_instant_millis(femu_i128_t at)
  _ensures((_specint)return == (FEMU_AUTH_MILLISECONDS(at) > 9223372036854775807 ? 9223372036854775807 :
                                (FEMU_AUTH_MILLISECONDS(at) < -9223372036854775808 ? -9223372036854775808 : FEMU_AUTH_MILLISECONDS(at))))
{
  femu_timestamp_t ts = femu_svc_instant_parts(at);
  _assert(FEMU_AUTH_INSTANT(at) == (_specint)ts.seconds * 1000000000 + ts.nanos);
  _assert(FEMU_AUTH_MILLISECONDS(at) == (_specint)ts.seconds * 1000 + (_specint)ts.nanos / 1000000);
  return femu_auth_millis_at(ts.seconds, ts.nanos);
}

/* Production stores microseconds for user enrollments and milliseconds for administrator writes. The emulator preserves the complete input. */
static inline femu_i128_t auth_factor_time(bool production, femu_i128_t now, bool by_admin)
  _ensures(!production ==> (return.hi == now.hi && return.lo == now.lo))
  _ensures(production ==> FEMU_AUTH_NANOSECONDS(return) ==
           (by_admin ? FEMU_AUTH_INSTANT(now) / 1000000 * 1000000 : FEMU_AUTH_INSTANT(now) / 1000 * 1000))
{
  if (!production) return now;
  femu_timestamp_t ts = femu_svc_instant_parts(now);
  _assert(FEMU_AUTH_INSTANT(now) == (_specint)ts.seconds * 1000000000 + ts.nanos);
  uint32_t nanos = femu_auth_factor_precision(ts.nanos, by_admin);
  return femu_i128_from_sec_nanos(ts.seconds, nanos);
}

/* Use the configured period, defaulting to 30 seconds, with a floor at the epoch. */
static inline uint64_t auth_totp_step(uint32_t configured, femu_i128_t now)
  _ensures((_specint)return == (FEMU_AUTH_SECONDS(now) < 0 ? 0 : FEMU_AUTH_SECONDS(now) / (configured == 0 ? 30 : (_specint)configured)))
{
  femu_timestamp_t ts = femu_svc_instant_parts(now);
  _assert(FEMU_AUTH_INSTANT(now) == (_specint)ts.seconds * 1000000000 + ts.nanos);
  _assert(FEMU_AUTH_SECONDS(now) == (_specint)ts.seconds);
  return femu_auth_totp_step(ts.seconds, auth_totp_period_secs(configured));
}

#undef FEMU_AUTH_SECONDS
#undef FEMU_AUTH_MILLISECONDS
#undef FEMU_AUTH_INSTANT
#undef FEMU_AUTH_NANOSECONDS

#endif
