#ifndef FEMU_AUTH_QUOTA_H
#define FEMU_AUTH_QUOTA_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* `auth.quotaSimulation.defaultQuotaPerHour` (reference `config.rs` 975): 0..=1000000. */
static inline bool femu_auth_quota_per_hour_ok(uint64_t n)
  _ensures(return == (n <= 1000000))
{
  return n <= 1000000ULL;
}

/* `auth.quotaSimulation.maxTrackedBuckets` (reference `config.rs` 986): 1..=65536. */
static inline bool femu_auth_quota_buckets_ok(uint64_t n)
  _ensures(return == (n >= 1 && n <= 65536))
{
  return n >= 1ULL && n <= 65536ULL;
}

#endif
