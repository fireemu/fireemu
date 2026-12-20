#ifndef FEMU_AUTH_ACTIVITY_H
#define FEMU_AUTH_ACTIVITY_H

#include "femu_auth_account_fields.h"
#include "femu_auth_scan.h"
#include "femu_auth_shape_scan.h"
#include "femu_order_key.h"

/* Account creation advances the strict high-water mark to at least the creation second. */
static inline void auth_mark_created(_out bool *present, _out int64_t *created, bool *versioned, int64_t *since, int64_t ms)
  _ensures(*present && *created == ms && *versioned)
  _ensures((_specint)*since == (!_old(*versioned) || (_specint)ms / 1000 > _old(*since) ? (_specint)ms / 1000 : _old(*since)))
{
  *present = true;
  *created = ms;
  auth_advance_valid_since(versioned, since, auth_millis_whole_second(ms), false);
}

/* Password changes keep strict validSince monotone, while the emulator always uses the password change second. */
static inline void auth_mark_password_set(_out bool *present, _out int64_t *updated, bool *versioned, int64_t *since,
                                          bool *emulator, int64_t *emulator_since, int64_t ms)
  _ensures(*present && *updated == ms && *versioned && *emulator)
  _ensures((_specint)*since == (!_old(*versioned) || (_specint)ms / 1000 > _old(*since) ? (_specint)ms / 1000 : _old(*since)))
  _ensures((_specint)*emulator_since == (_specint)ms / 1000)
{
  *present = true;
  *updated = ms;
  int64_t second = auth_millis_whole_second(ms);
  auth_advance_valid_since(versioned, since, second, false);
  auth_advance_valid_since(emulator, emulator_since, second, true);
}

#define FEMU_AUTH_ACTIVITY_RAW(t) ((_specint)t.seconds * 1000 + (_specint)t.nanos / 1000000)
#define FEMU_AUTH_ACTIVITY_MS(t) (FEMU_AUTH_ACTIVITY_RAW(t) > 9223372036854775807 ? 9223372036854775807 : \
                                  (FEMU_AUTH_ACTIVITY_RAW(t) < -9223372036854775808 ? -9223372036854775808 : FEMU_AUTH_ACTIVITY_RAW(t)))
#define FEMU_AUTH_ADVANCES(h, m, n, t) (!_old(*h) || FEMU_AUTH_ACTIVITY_MS(t) > _old(*m) || \
                                        (FEMU_AUTH_ACTIVITY_MS(t) == _old(*m) && (_specint)t.nanos % 1000000 > _old(*n)))

/* Compare the full refresh timestamp, including the nanoseconds below a millisecond. */
static inline void auth_mark_token_issued(bool *recorded, int64_t *refresh, uint32_t *sub, femu_timestamp_t ts)
  _requires(ts.nanos < 1000000000)
  _ensures(*recorded)
  _ensures((_specint)*refresh == (FEMU_AUTH_ADVANCES(recorded, refresh, sub, ts) ? FEMU_AUTH_ACTIVITY_MS(ts) : _old(*refresh)))
  _ensures((_specint)*sub == (FEMU_AUTH_ADVANCES(recorded, refresh, sub, ts) ? (_specint)ts.nanos % 1000000 : _old(*sub)))
{
  int64_t ms = femu_auth_millis_at(ts.seconds, ts.nanos);
  femu_auth_record_refresh(recorded, refresh, sub, ms, ts.nanos % 1000000U);
}

/* Legacy sign-ins record the login without opening a session. */
static inline void auth_mark_signed_in(_out bool *present, _out int64_t *login, bool *recorded, int64_t *refresh,
                                       uint32_t *sub, femu_timestamp_t ts, bool legacy)
  _requires(ts.nanos < 1000000000)
  _ensures(*present && (_specint)*login == FEMU_AUTH_ACTIVITY_MS(ts))
  _ensures(*recorded == (!legacy || _old(*recorded)))
  _ensures((_specint)*refresh == (!legacy && FEMU_AUTH_ADVANCES(recorded, refresh, sub, ts) ? FEMU_AUTH_ACTIVITY_MS(ts) : _old(*refresh)))
  _ensures((_specint)*sub == (!legacy && FEMU_AUTH_ADVANCES(recorded, refresh, sub, ts) ? (_specint)ts.nanos % 1000000 : _old(*sub)))
{
  *present = true;
  *login = femu_auth_millis_at(ts.seconds, ts.nanos);
  if (!legacy) auth_mark_token_issued(recorded, refresh, sub, ts);
}

#undef FEMU_AUTH_ADVANCES
#undef FEMU_AUTH_ACTIVITY_MS
#undef FEMU_AUTH_ACTIVITY_RAW

#endif
