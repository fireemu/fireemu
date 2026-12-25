#include <assert.h>
#include "../../native/services/femu_partition_grpc.h"

size_t nondet_size(void);
bool nondet_bool(void);
int32_t nondet_i32(void);

void proof_grpc_partition(void) {
  size_t selectors = nondet_size();
  bool descendants = nondet_bool();
  uint32_t scope = femu_partition_grpc_scope(selectors, descendants);
  assert((scope == FEMU_PARTITION_MULTIPLE) == (selectors >= 2U));
  assert((scope == FEMU_PARTITION_DIRECT) == (selectors == 1U && !descendants));
  assert((scope == FEMU_PARTITION_DESCENDANTS) == (selectors == 0U || (selectors == 1U && descendants)));

  int32_t direction = nondet_i32();
  bool field = nondet_bool();
  uint32_t order = femu_partition_grpc_order(direction, field);
  bool valid = direction == 0 || direction == 1 || direction == 2;
  assert((order == FEMU_PARTITION_BAD_DIRECTION) == !valid);
  assert((order == FEMU_PARTITION_EMPTY_FIELD) == (valid && !field));
  assert((order == FEMU_PARTITION_ASC) == ((direction == 0 || direction == 1) && field));
  assert((order == FEMU_PARTITION_DESC) == (direction == 2 && field));
  bool unary = nondet_bool(), key = nondet_bool();
  assert(!femu_partition_unary_key(unary, key) == (!unary || !key));
}
