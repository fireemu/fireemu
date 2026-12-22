#include <assert.h>
#include <stdint.h>
#include "femu_auth_signin_config.h"

uint8_t nondet_u8(void);
size_t nondet_size(void);

void proof_auth_signin_config(void) {
  size_t count = nondet_size();
  assert(femu_auth_test_phone_count_ok(count) == (count <= 10U));

  uint8_t buf[18];
  for (size_t i = 0U; i < sizeof(buf); i++) buf[i] = nondet_u8();
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(buf));
  bool got = femu_auth_e164_valid(buf, len);
  bool want = len >= 3U && len <= 16U && buf[0] == (uint8_t)'+' &&
              buf[1] >= (uint8_t)'1' && buf[1] <= (uint8_t)'9';
  for (size_t i = 2U; i < sizeof(buf); i++) {
    if (i < len && !(buf[i] >= (uint8_t)'0' && buf[i] <= (uint8_t)'9')) want = false;
  }
  assert(got == want);
  assert(femu_auth_e164_runtime_valid(buf, len) == (want && len >= 8U));
}
