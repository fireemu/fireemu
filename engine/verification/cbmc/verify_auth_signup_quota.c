#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_auth_signup_quota.h"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

void proof_auth_signup_quota(void) {
  uint8_t mode = nondet_u8();
  __CPROVER_assume(mode <= 2U);
  uint64_t used = nondet_u64();
  uint64_t limit = nondet_u64();
  uint8_t dec = femu_auth_quota_decision(mode, used, limit);
  if (mode == 0U || used < limit) {
    assert(dec == 0U);
  } else if (mode == 1U) {
    assert(dec == 1U);
  } else {
    assert(dec == 2U);
  }

  size_t count = nondet_size();
  size_t max_b = nondet_size();
  assert(femu_auth_quota_bucket_has_room(count, max_b) == (count < max_b));

  uint8_t b = nondet_u8();
  assert(femu_auth_quota_peer_byte_ok(b) == (b >= 32U && b != 127U));

  uint64_t inc = femu_auth_quota_sat_inc(used);
  if (used == UINT64_MAX) {
    assert(inc == UINT64_MAX);
  } else {
    assert(inc == used + 1ULL);
  }
}
