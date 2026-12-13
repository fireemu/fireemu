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

  /* Independently verify the 128-bit duration bound against exact 128-bit arithmetic. */
  uint64_t hi = nondet_u64();
  uint64_t lo = nondet_u64();
  uint32_t nanos = nondet_u32();
  __CPROVER_assume(nanos < 1000000000U);
  uint8_t fits128 = femu_auth_quota_duration_fits_i128(hi, lo, nanos);
  unsigned __int128 max_i128 = (((unsigned __int128)1U) << 127) - 1U;
  unsigned __int128 secs = (((unsigned __int128)hi) << 64) | (unsigned __int128)lo;
  uint8_t expected = (secs <= (max_i128 - (unsigned __int128)nanos) / 1000000000U) ? 1U : 0U;
  assert(fits128 == expected);
  if (fits128 != 0U) {
    assert(secs * 1000000000U + (unsigned __int128)nanos <= max_i128);
  }
}
