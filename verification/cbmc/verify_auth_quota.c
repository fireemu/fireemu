#include <assert.h>
#include "../../native/io/femu_auth_quota.h"

uint64_t nondet_u64(void);

void proof_auth_quota(void) {
  uint64_t per_hour = nondet_u64();
  assert(femu_auth_quota_per_hour_ok(per_hour) == (per_hour <= 1000000ULL));

  uint64_t buckets = nondet_u64();
  assert(femu_auth_quota_buckets_ok(buckets) == (buckets >= 1ULL && buckets <= 65536ULL));
}
