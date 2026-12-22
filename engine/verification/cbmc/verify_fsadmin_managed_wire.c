#include <assert.h>
#include "FemuPbWire.c"
#include "femu_fs_managed_export.c"

extern uint8_t nondet_byte(void);
extern uint64_t nondet_bits(void);

/* Bounded caller storage isolates the protobuf ABI from realloc. The source and destination do not alias. */
void proof_fsadmin_managed_path(void) {
  uint8_t col = nondet_byte(), id = nondet_byte();
  uint8_t bytes[8] = {0};
  me_buf_t out = {bytes, 0U, sizeof(bytes), false};
  me_write_path_elem(&out, femu_slice_from_bytes(&col, 1U), femu_slice_from_bytes(&id, 1U));
  assert(out.len == 8U && !out.oom && out.p == bytes);
  assert(bytes[0] == 11U && bytes[1] == 18U && bytes[2] == 1U && bytes[3] == col);
  assert(bytes[4] == 34U && bytes[5] == 1U && bytes[6] == id && bytes[7] == 12U);
  pb_r_t cursor = {bytes, sizeof(bytes), 1U};
  uint32_t field = 0U, wire = 0U;
  bool bad = false;
  femu_slice_t segment = {0};
  assert(pb_next(&cursor, &field, &wire, &bad) && !bad && field == 2U && wire == 2U);
  assert(pb_delim(&cursor, &segment) && segment.len == 1U && segment.ptr[0] == col && cursor.pos == 4U);
  assert(!me_buf_reserve(&out, SIZE_MAX));
  assert(out.oom && out.len == 8U && out.p == bytes && out.cap == 8U);
  me_put_bytes(&out, &id, 1U);
  assert(out.len == 8U && bytes[3] == col && bytes[6] == id);
}

/* Every byte value exercises either a one-byte or two-byte scalar, followed by an arbitrary double bit pattern. */
void proof_fsadmin_managed_scalar(void) {
  uint8_t value = nondet_byte();
  uint64_t bits = nondet_bits();
  double input, output;
  memcpy(&input, &bits, sizeof(input));
  uint8_t bytes[11] = {0};
  me_buf_t out = {bytes, 0U, sizeof(bytes), false};
  me_put_varint_field(&out, 4U, value);
  me_put_f64_le(&out, input);
  assert(!out.oom && out.p == bytes && out.len == (value < 128U ? 10U : 11U));
  assert(bytes[0] == 32U && bytes[1] == value && (value < 128U || bytes[2] == 1U));
  pb_r_t cursor = {bytes, out.len, 1U};
  uint64_t decoded = 0U;
  assert(pb_varint(&cursor, &decoded) && decoded == value);
  assert(pb_f64(&cursor, &output) && cursor.pos == out.len);
  uint64_t recovered = 0U;
  memcpy(&recovered, &output, sizeof(recovered));
  assert(recovered == bits);
  assert(!pb_f64(&cursor, &output) && cursor.pos == out.len);
}

void proof_fsadmin_managed_group(void) {
  uint8_t value = nondet_byte() & 127U;
  bool mismatch = nondet_byte() != 0U;
  uint8_t group[] = {8U, value, mismatch ? 20U : 12U};
  size_t len = nondet_byte() % 4U;
  pb_r_t cursor = {group, len, 0U};
  bool ok = pb_skip(&cursor, 1U, 3U, 63U);
  assert(ok == (len == 3U && !mismatch) && cursor.pos == len);
  cursor.pos = 0U;
  assert(!pb_skip(&cursor, 1U, 3U, 64U));
  assert(cursor.pos == (len == 0U ? 0U : 1U));
}

void proof_fsadmin_managed_alloc(void) {
  uint8_t byte = nondet_byte();
  me_buf_t out = {0};
  me_put_bytes(&out, &byte, 1U);
  if (out.oom) {
    assert(out.p == NULL && out.len == 0U && out.cap == 0U);
    assert(!me_buf_reserve(&out, 1U));
  } else {
    assert(out.p != NULL && out.len == 1U && out.cap == 256U && out.p[0] == byte);
    me_buf_free(&out);
    assert(out.p == NULL && out.len == 0U && out.cap == 0U);
  }
}
