#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

uint8_t nondet_byte(void);

/* A zero-transform result either omits the timestamp or emits both of its nonzero one-byte members. */
void proof_fs_rpc_result(void) {
  fs_staged_write_t write = {0};
  write.omit_update_time = nondet_byte() != 0U;
  write.update_time.seconds = (nondet_byte() & 63U) + 1U;
  write.update_time.nanos = (nondet_byte() & 63U) + 1U;
  uint8_t bytes[8] = {0};
  svc_buf_t result = {.buf = bytes, .cap = sizeof(bytes)};
  bool ok = encode_pb_write_result_msg(&result, 1U, &write);
  if (!ok) {
    assert(!write.omit_update_time && result.len == 0U);
    return;
  }
  assert(result.buf == bytes && result.len == (write.omit_update_time ? 2U : 8U));
  assert(bytes[0] == 10U && bytes[1] == (write.omit_update_time ? 0U : 6U));
  if (!write.omit_update_time) {
    assert(bytes[2] == 10U && bytes[3] == 4U);
    assert(bytes[4] == 8U && bytes[5] == write.update_time.seconds);
    assert(bytes[6] == 16U && bytes[7] == write.update_time.nanos);
  }
}
