#ifndef FEMU_AUTH_SIGNUP_QUOTA_H
#define FEMU_AUTH_SIGNUP_QUOTA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Decision codes for fixed-window end-user sign-up quota (`signup_quota.rs:250-328`):
 *   0 = allow (mode == 0 Off, or usage < limit)
 *   1 = observe_over_limit (mode == 1 Observe and usage >= limit)
 *   2 = enforce_exceeded (mode == 2 Enforce and usage >= limit) */
static inline uint8_t femu_auth_quota_decision(uint8_t mode, uint64_t used, uint64_t limit)
  _requires(mode <= 2U)
  _ensures(mode == 0U ==> return == 0U)
  _ensures((mode == 1U && used >= limit) ==> return == 1U)
  _ensures((mode == 2U && used >= limit) ==> return == 2U)
  _ensures(used < limit ==> return == 0U)
{
  if (mode == 0U || used < limit) return 0U;
  return mode == 2U ? 2U : 1U;
}

/* Bucket capacity check before inserting a new `(window_start, project_id, peer_ip)` bucket. */
static inline bool femu_auth_quota_bucket_has_room(size_t count, size_t max_buckets)
  _ensures(return == (count < max_buckets))
{
  return count < max_buckets;
}

/* Peer address bytes must not be ASCII control characters (`signup_quota.rs:256`). */
static inline bool femu_auth_quota_peer_byte_ok(uint8_t b)
  _ensures(return == (b >= 32U && b != 127U))
{
  return b >= 32U && b != 127U;
}

/* Saturating increment for committed/observed counters. */
static inline uint64_t femu_auth_quota_sat_inc(uint64_t v)
  _ensures(v < 18446744073709551615ULL ==> return == v + 1ULL)
  _ensures(v == 18446744073709551615ULL ==> return == 18446744073709551615ULL)
{
  return v == UINT64_MAX ? UINT64_MAX : v + 1ULL;
}

#endif
