#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "femu_auth_provider_seeds.h"

uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_auth_provider_seeds(void) {
  uint8_t b = nondet_u8();
  assert(femu_auth_provider_name_byte_ok(b) == (b != '/'));

  uint8_t kind = nondet_u8();
  assert(femu_auth_provider_seed_kind_ok(kind) == (kind == 0U || kind == 1U));

  bool o = nondet_bool();
  bool s = nondet_bool();
  assert(femu_auth_provider_seed_present(o, s) == (o || s));
}
