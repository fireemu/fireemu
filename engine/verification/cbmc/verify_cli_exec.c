#include <assert.h>
#include "../../tools/femu_cli_exec.h"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
uint16_t nondet_port(void);

void proof_cli_exec(void) {
  bool deny = nondet_bool(), started = nondet_bool(), allowed = nondet_bool();
  assert(!femu_exec_refuse(deny, started, allowed) == (!deny || started || allowed));
  assert(femu_exec_group_failed(deny, started) == (deny && !started));
  uint16_t port = nondet_port();
  assert(!femu_inspector_port_valid(port) == (port < 1024));
  uint8_t code = nondet_byte(), sig = nondet_byte();
  assert(!femu_exec_seed_completed(deny, started, code) == (deny || !started || code != 0));
  assert(femu_exec_status(code, sig) == (sig ? 128U + sig : code));
}
