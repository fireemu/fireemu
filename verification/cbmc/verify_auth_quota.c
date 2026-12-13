#include <assert.h>
#include <stdint.h>

#include "femu_auth_quota.h"

uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

void proof_auth_quota(void) {
  uint64_t per_hour = nondet_u64();
  assert(femu_auth_quota_per_hour_ok(per_hour) == (per_hour <= 1000000ULL ? 1U : 0U));

  uint64_t buckets = nondet_u64();
  assert(femu_auth_quota_buckets_ok(buckets) == ((buckets >= 1ULL && buckets <= 65536ULL) ? 1U : 0U));

  uint64_t acc = nondet_u64();
  uint64_t d = nondet_u64();
  __CPROVER_assume(d <= 9ULL);
  uint8_t fits64 = femu_auth_quota_int64_digit_ok(acc, d);
  assert(fits64 == ((acc <= (9223372036854775807ULL - d) / 10ULL) ? 1U : 0U));
  if (fits64 != 0U) {
    assert(acc * 10ULL + d <= 9223372036854775807ULL);
  }

  uint64_t hi = nondet_u64();
  uint64_t lo = nondet_u64();
  uint32_t nanos = nondet_u32();
  __CPROVER_assume(nanos < 1000000000U);
  uint8_t fits128 = femu_auth_quota_duration_fits_i128(hi, lo, nanos);
  assert(fits128 == ((hi < 9223372036ULL ||
                      (hi == 9223372036ULL && lo < 15767830570574293539ULL) ||
                      (hi == 9223372036ULL && lo == 15767830570574293539ULL && nanos <= 884105727U)) ? 1U : 0U));
}
