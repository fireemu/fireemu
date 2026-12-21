#include <assert.h>
#include <stdint.h>
#include "femu_auth_password_policy.h"

uint32_t nondet_u32(void);

void proof_auth_password_policy(void) {
  uint32_t min_len = nondet_u32();
  bool min_ok = femu_auth_password_min_len_ok(min_len);
  assert(min_ok == (min_len >= 6U && min_len <= 30U));
  if (min_ok) {
    uint32_t max_len = nondet_u32();
    bool max_ok = femu_auth_password_max_len_ok(min_len, max_len);
    assert(max_ok == (max_len >= min_len && max_len <= 4096U));
  }
}
