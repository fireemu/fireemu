#include <assert.h>
#include "FemuPbWire.c"
#include "femu_fs_admin_grpc.c"

extern uint8_t nondet_byte(void);

/* Arbitrary one-byte identifiers survive the outer message envelope. The temporary buffer is consumed exactly once. */
void proof_fsadmin_grpc_message(void) {
  uint8_t storage[5] = {0};
  ga_buf_t parent = {storage, 0U, sizeof(storage), false}, inner = {0};
  uint8_t c = nondet_byte();
  ga_len_field(&inner, 1U, &c, 1U);
  bool failed = inner.oom;
  ga_msg_field(&parent, 2U, &inner);
  assert(inner.p == NULL && inner.len == 0U && inner.cap == 0U && !inner.oom);
  assert(parent.oom == failed && parent.p == storage);
  if (failed) {
    assert(parent.len == 0U);
  } else {
    assert(parent.len == 5U && storage[0] == 18U && storage[1] == 3U);
    assert(storage[2] == 10U && storage[3] == 1U && storage[4] == c);
  }
}

/* A requested varint occurs twice. A partial second occurrence rejects the enclosing message. */
void proof_fsadmin_grpc_cursor(void) {
  uint8_t x = nondet_byte() & 127U, y = nondet_byte() & 127U;
  uint8_t data[] = {8U, x, 8U, y};
  size_t len = nondet_byte() % 5U;
  femu_slice_t pb = femu_slice_from_bytes(data, len);
  ga_wire_t value = {0};
  bool present = false;
  bool ok = ga_last(pb, 1U, &value, &present);
  assert(ok == (len % 2U == 0U) && present == (len >= 2U));
  if (present) {
    assert(value.wt == 0U && value.varint == (len == 4U ? y : x));
  }
  assert(ga_well_formed(pb) == ok);
}

/* A full parent buffer must refuse a request whose length cannot be added, without touching its existing byte. */
void proof_fsadmin_grpc_overflow(void) {
  uint8_t byte = nondet_byte(), before = byte;
  ga_buf_t parent = {&byte, 1U, 1U, false};
  ga_put(&parent, &byte, SIZE_MAX);
  assert(parent.oom && parent.len == 1U && parent.cap == 1U && parent.p == &byte);
  ga_byte(&parent, 0U);
  assert(parent.oom && parent.len == 1U && byte == before);
}
