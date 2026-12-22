#include <assert.h>
#define FEMU_SCALAR_SCANS 1
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/codec/femu_pb_binary.c"

uint64_t nondet_u64(void);
uint8_t nondet_u8(void);

void proof_pb_binary(void) {
  uint64_t n = nondet_u64();
  uint8_t type = nondet_u8();
  uint64_t normalized = femu_pb_scalar(type, n);
  if (type == 8) assert(normalized == (n != 0));
  else if (type == 5 || type == 14) assert(normalized == (uint64_t)(int64_t)(int32_t)n);
  else if (type == 13 || type == 17) assert(normalized == (uint32_t)n);
  else assert(normalized == n);

  uint8_t data[3] = {nondet_u8(), nondet_u8(), nondet_u8()};
  femu_pb_atom a;
  uint8_t len = nondet_u8();
  __CPROVER_assume(len <= 3);
  if (femu_pb_read_atom(data, len, 0, 255, &a)) {
    assert(a.tag > 0 && a.start <= a.end && a.end > 0 && a.end <= len);
    assert(a.wire == 0 || a.wire == 2 || a.wire == 3);
  }
}

void proof_pb_fixed(void) {
  uint8_t data[8];
  uint8_t len = nondet_u8();
  __CPROVER_assume(len <= 8);
  uint8_t wire = nondet_u8() ? 1 : 5;
  unsigned width = wire == 1 ? 8 : 4;
  femu_pb_atom a;
  int ok = femu_pb_read_atom(data, len, 0, wire, &a);
  assert(ok == (len >= width));
  if (ok) {
    assert(a.end == width);
    for (unsigned i = 0; i < width; ++i) assert((uint8_t)(a.bits >> (8 * i)) == data[i]);
  }
}

void proof_pb_merge(void) {
  static const femu_pb_member schema[] = {
    {.tag = 1, .kind = 8}, {0}
  };
  uint8_t a = nondet_u8(), b = nondet_u8();
  __CPROVER_assume(a < 128 && b < 128);
  uint8_t data[] = {8, a, 8, b};
  uint8_t out[2];
  uint8_t cap = nondet_u8();
  __CPROVER_assume(cap <= sizeof out);
  int result = femu_pb_transcode(schema, 0, data, sizeof data, out, cap);
  if (result != -2) {
    assert(result == (b ? 2 : 0));
    if (b) assert(cap == 2 && out[0] == 8 && out[1] == 1);
  }
  node left = {.field = schema, .bits = a}, right = {.field = schema, .bits = b};
  assert(same_key(&left, &right) == (a == b));
}
