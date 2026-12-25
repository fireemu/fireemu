#include <assert.h>
#include "../../tools/femu_cli_exec_wait.h"

uint8_t nondet_byte(void);

void proof_cliops_wait_status(void) {
  int code = nondet_byte();
  int sig = 1 + nondet_byte() % 31;
  assert(status_code(code << 8) == code);
  assert(status_code(sig) == 128 + sig);
  assert(status_code(sig | 128) == 128 + sig);
}
