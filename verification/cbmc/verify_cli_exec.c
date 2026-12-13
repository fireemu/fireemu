#include <assert.h>
#include "../../tools/femu_cli_exec.h"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);

void proof_cli_exec(void) {
  bool deny = nondet_bool(), started = nondet_bool(), allowed = nondet_bool();
  assert(!femu_exec_refuse(deny, started, allowed) == (!deny || started || allowed));
  uint8_t code = nondet_byte(), sig = nondet_byte();
  assert(femu_exec_status(code, sig) == (sig ? 128U + sig : code));
}
