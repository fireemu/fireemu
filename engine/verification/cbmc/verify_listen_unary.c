#include <assert.h>

#include "../../native/services/femu_listen_filter.h"

bool nondet_bool(void);
uint64_t nondet_uint64(void);

void proof_listen_unary(void) {
  bool operand = nondet_bool(), valid = nondet_bool();
  uint64_t op = nondet_uint64();
  uint32_t result = femu_listen_unary_operator(operand, valid, op);
  bool known = op == 2 || op == 3 || op == 4 || op == 5;
  assert((result == FEMU_FILTER_NO_OPERAND) == !operand);
  assert((result == FEMU_FILTER_NO_PATH) == (operand && !valid));
  assert((result == FEMU_FILTER_BAD_OPERATOR) == (operand && valid && !known));
  assert((result == FEMU_FILTER_READY) == (operand && valid && known));
}
