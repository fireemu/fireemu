#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "femu_auth_overrides.h"

uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_auth_overrides(void) {
  uint8_t b = nondet_u8();
  assert(femu_auth_override_id_byte_ok(b) == (b != '/'));

  bool hc = nondet_bool();
  bool hp = nondet_bool();
  assert(femu_auth_override_config_nonempty(hc, hp) == (hc || hp));

  bool def_proj = nondet_bool();
  bool has_tn = nondet_bool();
  bool rc = nondet_bool();
  bool oc = nondet_bool();
  bool rp = nondet_bool();
  bool op = nondet_bool();
  assert(femu_auth_override_duplicates_root(def_proj, has_tn, rc, oc, rp, op) ==
         (def_proj && !has_tn && ((rc && oc) || (rp && op))));

  bool rpw = nondet_bool();
  assert(femu_auth_pw_override_ambiguous(def_proj, has_tn, rpw) == (def_proj && !has_tn && rpw));
}
