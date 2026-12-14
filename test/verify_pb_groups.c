/* Exhaust all single-byte nonzero field numbers for two nested groups.
 * The varint inside the inner group may itself look like an end tag. */
#include <assert.h>
#include "../native/codec/generated/FemuPbWire.c"
#include "../native/codec/femu_pb_groups.h"

#ifdef __CPROVER
extern uint8_t nondet_byte(void);
#endif

static void check_pair(uint8_t tags[4]) {
#ifdef __CPROVER
  for (unsigned i = 0; i < 4; i++) {
    tags[i] = nondet_byte();
    __CPROVER_assume(tags[i] > 0 && tags[i] < 16);
  }
#endif
  uint8_t buf[] = {8 * tags[0] + 3, 8 * tags[1] + 3, 8, 12, 8 * tags[2] + 4, 8 * tags[3] + 4, 16, 1};
  uint32_t field, next;
  uint8_t wire;
  uint8_t status = femu_pb_tag(buf, sizeof buf, 0, sizeof buf, &field, &wire, &next);
  assert((status == 0) == (tags[0] == tags[3] && tags[1] == tags[2]));
  if (!status) {
    assert(field == tags[0] && wire == 3 && next == 6);
    assert(femu_pb_skip(buf, sizeof buf, wire, next, sizeof buf, &next) == 0 && next == 6);
  }
  assert(femu_pb_tag(buf, sizeof buf, 0, 5, &field, &wire, &next) != 0);
}

int main(void) {
  uint8_t tags[] = {1, 2, 2, 1};
  check_pair(tags);
#ifndef __CPROVER
  tags[2] = 1;
  check_pair(tags);
  tags[2] = 2;
  tags[3] = 2;
  check_pair(tags);
  assert(femu_pb_group_field(536870911ULL) == 536870911U);
  assert(femu_pb_group_field(536870912ULL) == 0U);
  uint8_t zero[] = {11, 0, 0, 12};
  uint8_t buf[202];
  for (unsigned i = 0; i < 101; i++) {
    buf[i] = 11;
    buf[201 - i] = 12;
  }
  uint32_t field, next;
  uint8_t wire;
  assert(femu_pb_tag(zero, sizeof zero, 0, sizeof zero, &field, &wire, &next) != 0);
  assert(femu_pb_tag(buf, sizeof buf, 1, 201, &field, &wire, &next) == 0 && next == 201);
  assert(femu_pb_tag(buf, sizeof buf, 0, 202, &field, &wire, &next) != 0);
#endif
  return 0;
}
