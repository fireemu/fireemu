#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include "../../tools/femu_cli_exec.h"
#include "../../native/os/femu_win32_decide.h"
#include "../../tools/femu_cli_exec_run_rules.h"

uint32_t nondet_code(void);
_Bool nondet_bool(void);
uint8_t nondet_byte(void);
uint16_t nondet_port(void);

void proof_cli_exec(void) {
  bool deny = nondet_bool(), started = nondet_bool(), allowed = nondet_bool();
  assert(!femu_exec_refuse(deny, started, allowed) == (!deny || started || allowed));
  assert(femu_exec_group_failed(deny, started) == (deny && !started));
  uint16_t port = nondet_port();
  assert(!femu_inspector_port_valid(port) == (port < 1024));
  uint32_t code = nondet_code();
  uint8_t sig = nondet_byte();
  uint32_t status = femu_exec_status(femu_win_exit_status(code), 0);
  assert(status == (code > INT32_MAX ? 1U : code));
  assert(femu_exec_seed_completed(false, true, status) == (code == 0));
  assert(femu_exec_dump_action(true, (int32_t)status, true) == (code ? FEMU_EXEC_DUMP : FEMU_EXEC_NO_DUMP));
  assert(!femu_exec_seed_completed(deny, started, code) == (deny || !started || code != 0));
  assert(femu_exec_status(code, sig) == (sig ? 128U + sig : code));
}
