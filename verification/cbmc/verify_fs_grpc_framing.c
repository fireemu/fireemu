#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"
#include "../../native/wire/femu_wire.c"
#include "../../native/codec/generated/FemuPbWire.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);

/* A unary reply transfers ownership once. The output includes the uncompressed header even for an empty message. */
void proof_fs_grpc_reply(void) {
  uint8_t a = nondet_u8(), b = nondet_u8();
  size_t count = nondet_u8() % 3U;
  svc_buf_t msg;
  sbuf_init(&msg, NULL, 2U);
  bool available = !msg.oom;
  if (available) {
    msg.buf[0] = a;
    msg.buf[1] = b;
    msg.len = count;
  }
  uint32_t status = 0U;
  const char *detail = NULL;
  uint8_t *bytes = NULL;
  size_t len = 0U;
  grpc_reply(&msg, NULL, &status, &detail, &bytes, &len);
  assert(!msg.buf && !msg.len && !msg.cap);
  assert(detail);
  if (status == FEMU_GRPC_OK) {
    assert(available && bytes && len == count + 5U);
    assert(!bytes[0] && !bytes[1] && !bytes[2] && !bytes[3] && bytes[4] == count);
    if (count >= 1U) assert(bytes[5] == a);
    if (count == 2U) assert(bytes[6] == b);
    free(bytes);
  } else {
    assert(status == FEMU_GRPC_INTERNAL && !bytes && !len);
  }
}

void proof_fs_grpc_envelope(void) {
  uint8_t data[2] = {nondet_u8(), nondet_u8()};
  uint32_t field = 1U + nondet_u8() % 15U;
  size_t count = nondet_u8() % 3U;
  svc_buf_t msg = {0}, out;
  msg.buf = data;
  msg.len = count;
  msg.cap = sizeof(data);
  msg.oom = nondet_bool();
  sbuf_init(&out, NULL, 4U);
  bool expected = !msg.oom && !out.oom;
  bool ok = wc_listen_message(&out, field, &msg);
  assert(ok == expected);
  if (ok) {
    assert(out.len == count + 2U && out.buf[0] == 8U * field + 2U && out.buf[1] == count);
    if (count) assert(out.buf[2] == data[0]);
    if (count == 2U) assert(out.buf[3] == data[1]);
  } else {
    assert(!out.len);
  }
  sbuf_free(&out);
}

/* Restrict both arguments to one-byte varints. A zero document count omits the count field. */
void proof_fs_grpc_filter(void) {
  int32_t id = nondet_u8() % 128U;
  size_t count = nondet_u8() % 128U;
  svc_buf_t wire;
  sbuf_init(&wire, NULL, 11U);
  if (encode_listen_existence_filter_frame(&wire, NULL, id, count)) {
    assert(wire.len == (count ? 11U : 9U));
    assert(!wire.buf[0] && !wire.buf[1] && !wire.buf[2] && !wire.buf[3]);
    assert(wire.buf[4] == wire.len - 5U && wire.buf[5] == 42U && wire.buf[6] == wire.len - 7U);
    assert(wire.buf[7] == 8U && wire.buf[8] == id);
    if (count) assert(wire.buf[9] == 16U && wire.buf[10] == count);
  } else {
    assert(!wire.len);
  }
  sbuf_free(&wire);
}

/* One well-formed tag with a one-byte scalar value or an empty length-delimited field. */
void proof_fs_grpc_read_operation(void) {
  uint8_t field = 1U + nondet_u8() % 15U;
  uint8_t wire = nondet_bool() ? 2U : 0U;
  uint8_t input[] = {(uint8_t)(field * 8U + wire), wire ? 0U : nondet_u8() % 128U};
  femu_slice_t msg = femu_slice_from_bytes(input, sizeof(input));
  grpc_pb_field_t out;
  uint32_t pos = 0U;
  assert(grpc_pb_next_field(msg, &pos, &out));
  assert(pos == sizeof(input) && out.number == field && out.wire_type == wire);
  if (wire == 2U) assert(out.bytes.ptr == input + 2U && out.bytes.len == 0U);
  else assert(out.varint == input[1]);
  assert(write_has_no_operation(msg) == (field != 1U && field != 2U && field != 5U && field != 6U));
}

/* An UpdateDocument fragment without a name keeps the previous name. A top-level resource always replaces it. */
void proof_fs_grpc_resources(void) {
  bool update = nondet_bool(), name = nondet_bool();
  uint8_t input[] = {10U, 3U, 10U, 1U, nondet_u8(), 10U, 3U, name ? 10U : 18U, 1U, nondet_u8()};
  femu_slice_t method = femu_slice_from_cstr(update ? "UpdateDocument" : "Commit");
  femu_slice_t resource = grpc_request_resource(method, femu_slice_from_bytes(input, sizeof(input)));
  assert(resource.len == (update ? 1U : 3U));
  assert(resource.ptr == input + (update ? (name ? 9U : 4U) : 7U));
}
