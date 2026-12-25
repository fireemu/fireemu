#include <assert.h>

#include "../../native/services/femu_listen_filter.h"

bool nondet_bool(void);
uint64_t nondet_uint64(void);

void proof_listen_filter(void) {
  bool path = nondet_bool(), value = nondet_bool();
  uint64_t op = nondet_uint64();
  uint32_t result = femu_listen_filter_operator(path, op, value);
  bool known = op >= 1 && op <= 10;
  assert((result == FEMU_FILTER_NO_PATH) == !path);
  assert((result == FEMU_FILTER_BAD_OPERATOR) == (path && !known));
  assert((result == FEMU_FILTER_NO_VALUE) == (path && known && !value));
  assert((result == FEMU_FILTER_READY) == (path && known && value));
}
