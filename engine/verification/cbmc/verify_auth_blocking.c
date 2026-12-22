#include <assert.h>
#include <stdint.h>

#include "femu_auth_blocking.h"

uint8_t nondet_u8(void);

void proof_auth_blocking(void) {
  uint8_t g = nondet_u8();
  uint8_t id = nondet_u8();
  uint8_t acc = nondet_u8();
  uint8_t ref = nondet_u8();
  uint8_t ok = femu_auth_blocking_forward_ok(g, id, acc, ref);
  assert(ok == ((g != 0U || (id == 0U && acc == 0U && ref == 0U)) ? 1U : 0U));

  uint8_t fn_wants = nondet_u8();
  uint8_t has_r = nondet_u8();
  uint8_t r_allow = nondet_u8();
  uint8_t allow = femu_auth_blocking_token_allowed(g, fn_wants, has_r, r_allow);
  assert(allow == ((g != 0U && fn_wants != 0U && (has_r == 0U || r_allow != 0U)) ? 1U : 0U));
}
