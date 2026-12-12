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
  femu_slice_t query = femu_slice_from_bytes(bytes, length), name, value;
  size_t capacity = param_capacity(query), at = 0U, used = 0U;
  bool has_value;
  assert(capacity <= length);
  while (next_pair(query, &at, &name, &has_value, &value)) {
    assert(used < capacity);
    used++;
  }
  assert(used == capacity);
}
