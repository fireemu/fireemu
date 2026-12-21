#include <assert.h>
#include "../../native/services/femu_fs_partition_policy.h"

bool nondet_bool(void);
int64_t nondet_i64(void);

void proof_partition_unary(void) {
  bool ancestor = nondet_bool(), query = nondet_bool();
  int64_t count = nondet_i64(), size = nondet_i64();
  uint32_t result = femu_fs_partition_precheck(ancestor, query, count, size);
  assert((result == FEMU_PARTITION_ANCESTOR) == ancestor);
  assert((result == FEMU_PARTITION_NO_QUERY) == (!ancestor && !query));
  assert((result == FEMU_PARTITION_BAD_COUNT) == (!ancestor && query && count <= 0));
  assert((result == FEMU_PARTITION_BAD_SIZE) == (!ancestor && query && count > 0 && size < 0));
  assert((result == FEMU_PARTITION_READY) == (!ancestor && query && count > 0 && size >= 0));
}
