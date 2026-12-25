#include <assert.h>

#include "../../native/services/femu_wc_target_order.h"

bool nondet_bool(void);
uint32_t nondet_u32(void);

void proof_wc_target_order(void) {
  enum { capacity = 4 };
  uint32_t source[capacity], ids[capacity] = {0}, slots[capacity] = {0};
  size_t count = 0U;
  for (uint32_t i = 0; i < capacity; i++) {
    source[i] = nondet_u32();
    if (source[i] == 0) continue;
    size_t pos = femu_wc_insert_target(ids, slots, count, source[i], i);
    assert(pos <= count && ids[pos] == source[i] && slots[pos] == i);
    assert(pos == 0U || ids[pos - 1U] < source[i]);
    assert(pos == count || ids[pos + 1U] >= source[i]);
    count++;
  }
  bool visited[capacity] = {false};
  for (size_t i = 0; i < count; i++) {
    assert(slots[i] < capacity);
    assert(!visited[slots[i]]);
    visited[slots[i]] = true;
    assert(ids[i] == source[slots[i]]);
    assert(i == 0U || ids[i - 1U] <= ids[i]);
  }
  for (size_t i = 0; i < capacity; i++) {
    assert(visited[i] == (source[i] != 0U));
  }
  bool emitted = nondet_bool();
  assert(femu_wc_refresh_boundary(true, count != 0U, emitted) == (count != 0U));
  assert(femu_wc_refresh_boundary(false, count != 0U, emitted) == emitted);
}
