#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_auth_tenant_seed.h"

uint8_t nondet_u8(void);
size_t nondet_size(void);
bool nondet_bool(void);

void proof_auth_tenant_seed(void) {
  size_t len = nondet_size();
  assert(femu_auth_tenant_readable_id_len_ok(len) == (len >= 1U && len <= 63U));

  uint8_t b = nondet_u8();
  bool is_alpha = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
  bool is_digit = (b >= '0' && b <= '9');
  assert(femu_auth_tenant_readable_id_first_ok(b) == is_alpha);
  assert(femu_auth_tenant_readable_id_byte_ok(b) == (is_alpha || is_digit || b == '-'));
  assert(femu_auth_tenant_gen_suffix_byte_ok(b) == ((b >= 'a' && b <= 'z') || is_digit));

  uint8_t low = femu_auth_tenant_ascii_lower(b);
  if (b >= 'A' && b <= 'Z') {
    assert(low == (uint8_t)(b + 32U));
  } else {
    assert(low == b);
  }

  bool emu = nondet_bool();
  bool allow = nondet_bool();
  assert(femu_auth_tenants_allow_ok(emu, len, allow) == (emu || len == 0U || allow));
}
