#ifndef FEMU_AUTH_TIME_SCAN_H
#define FEMU_AUTH_TIME_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_scan.h"

/* Auth's decisions over times and counters, proved with PAL. */

/* The epoch a user's refresh tokens belong to: the one stored, or the token version of a record written before it. */
static inline uint64_t femu_auth_refresh_epoch(uint64_t stored, uint64_t token_version)
  _ensures(return == (stored != 0 ? stored : token_version))
{
  return stored != 0U ? stored : token_version;
}

/* Whether more than `ttl` seconds have passed since an instant given as milliseconds and the nanoseconds below one
 * (`sub_ns`), counted to the nanosecond. `now_s` and `now_ns` are the present. */
static inline bool femu_auth_expired(int64_t created_ms, uint32_t sub_ns, int64_t ttl, int64_t now_s, uint32_t now_ns)
  _requires(sub_ns < 1000000 && now_ns < 1000000000)
  _requires((_specint)ttl >= 0)
  _ensures(return == (((_specint)now_s * 1000000000 + (_specint)now_ns) -
                          ((_specint)created_ms * 1000000 + (_specint)sub_ns) > (_specint)ttl * 1000000000))
{
  int64_t whole = auth_millis_whole_second(created_ms);
  int64_t rest = created_ms % 1000LL;
  if (rest < 0) rest += 1000LL;
  int64_t created_ns = rest * 1000000LL + (int64_t)sub_ns;
  if (whole > 0 && ttl > INT64_MAX - whole) return false;
  int64_t due = whole + ttl;
  if (now_s != due) return now_s > due;
  return (int64_t)now_ns > created_ns;
}

/* The time claims of a custom token: at most an hour between them, issued no later than now, not expired, both with
 * `leeway`. The sums saturate as the reference's do. */
static inline bool femu_auth_custom_token_times_ok(int64_t iat, int64_t exp, int64_t now, int64_t leeway)
  _requires((_specint)leeway >= 0)
  _ensures(return == ((_specint)exp - (_specint)iat <= 3600 && (_specint)iat <= (_specint)now + (_specint)leeway &&
                      (_specint)now < ((_specint)exp + (_specint)leeway > 9223372036854775807 ? 9223372036854775807 :
                                       (_specint)exp + (_specint)leeway)))
{
  return auth_sat_sub_i64(exp, iat) <= 3600 && iat <= auth_sat_add_i64(now, leeway) && now < auth_sat_add_i64(exp, leeway);
}

/* The page size of a listing: what was asked, held to 1 through `max`, or `fallback` when no number was given. */
static inline uint64_t femu_auth_page_size(bool given, uint64_t asked, uint64_t fallback, uint64_t max)
  _requires(max >= 1)
  _ensures(return == (!given ? fallback : (asked < 1 ? 1 : (asked > max ? max : asked))))
{
  if (!given) return fallback;
  if (asked < 1U) return 1U;
  return asked > max ? max : asked;
}

/* Whether TOTP is on: both the project's state and TOTP's own (0 is disabled), and the provider configured. */
static inline bool femu_auth_totp_enabled(uint8_t state, bool configured, uint8_t totp_state)
  _ensures(return == (state != 0 && configured && totp_state != 0))
{
  return state != 0U && configured && totp_state != 0U;
}

/* The hour an instant falls in, as the second it starts (also before 1970). */
static inline int64_t femu_auth_hour_start(int64_t second)
  _requires((_specint)second >= -9223372036854772208)
  _ensures((_specint)return % 3600 == 0 && (_specint)return <= (_specint)second && (_specint)second < (_specint)return + 3600)
{
  int64_t rest = second % 3600LL;
  if (rest < 0) return second - rest - 3600LL;
  return second - rest;
}

/* The order of two instants given as milliseconds and the nanoseconds below one: -1 before, 0 the same, 1 after. */
static inline int32_t femu_auth_instant_order(int64_t a_ms, int64_t a_sub, int64_t b_ms, int64_t b_sub)
  _ensures((_specint)return == (((_specint)a_ms < (_specint)b_ms || (a_ms == b_ms && (_specint)a_sub < (_specint)b_sub)) ? -1 :
                                ((a_ms == b_ms && a_sub == b_sub) ? 0 : 1)))
{
  if (a_ms < b_ms) return -1;
  if (a_ms > b_ms) return 1;
  if (a_sub < b_sub) return -1;
  if (a_sub > b_sub) return 1;
  return 0;
}

/* The TOTP step an instant falls in: the whole periods since the epoch, 0 before it (and for no period). */
static inline uint64_t femu_auth_totp_step(int64_t second, int64_t period)
  _ensures((_specint)return == ((second < 0 || period <= 0) ? 0 : (_specint)second / (_specint)period))
{
  if (second < 0 || period <= 0) return 0U;
  return (uint64_t)second / (uint64_t)period;
}

/* The bytes a continuation counts for (`PendingIdpCache::bytes`): its token, its request, its authority's name and 256. */
static inline size_t femu_oidc_pending_size(size_t token, size_t request, size_t authority)
  _requires((_specint)token + (_specint)request + (_specint)authority + 256 <= 4294967295)
  _ensures((_specint)return == (_specint)token + (_specint)request + (_specint)authority + 256)
{
  return token + request + authority + 256U;
}

/* SplitMix64 of `seed`: the word a tenant ID is drawn from. */
static inline uint64_t femu_auth_splitmix(uint64_t seed)
  _ensures(return == (uint64_t)_inline_pulse(
    (let z = FStar.UInt64.add_mod $(seed) 0x9E3779B97F4A7C15uL in
     let a = FStar.UInt64.mul_mod (FStar.UInt64.logxor z (FStar.UInt64.shift_right z 30ul)) 0xBF58476D1CE4E5B9uL in
     let b = FStar.UInt64.mul_mod (FStar.UInt64.logxor a (FStar.UInt64.shift_right a 27ul)) 0x94D049BB133111EBuL in
     FStar.UInt64.logxor b (FStar.UInt64.shift_right b 31ul))))
{
  uint64_t z = seed + 0x9E3779B97F4A7C15ULL;
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

#endif
