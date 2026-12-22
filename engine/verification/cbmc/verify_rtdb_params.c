/* The arena needs one slot for each nonempty pair, before merging equal names. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/rtdb/femu_rtdb_request.c"

size_t nondet_size(void);
uint8_t nondet_u8(void);

void proof_rtdb_param_capacity(void) {
  uint8_t bytes[6];
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(bytes));
  for (size_t i = 0U; i < length; i++) bytes[i] = nondet_u8();
  size_t capacity = param_capacity(bytes, length), at = 0U, used = 0U, start, eq, end;
  assert(capacity <= length);
  while (next_pair(bytes, length, &at, &start, &eq, &end)) {
    assert(used < capacity);
    assert(start < end && start <= eq && eq <= end && end <= at && at <= length);
    used++;
  }
  assert(used == capacity);
}
