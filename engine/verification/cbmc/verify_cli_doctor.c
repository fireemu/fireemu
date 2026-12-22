#include "../../tools/femu_cli_doctor.h"
#include <assert.h>

void proof_cli_doctor(bool runner, bool support, bool node_problem) {
  assert(femu_doctor_ok(runner, support, node_problem) == !(!runner || !support || node_problem));
}
