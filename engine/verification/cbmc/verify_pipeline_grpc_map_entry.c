#include <assert.h>
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/services/femu_services.c"
size_t nondet_size_t(void);
uint8_t nondet_uint8(void);
void proof_pipeline_grpc_map_entry(void) {
  uint8_t bytes[6];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();
  femu_slice_t key, value;
  bool ok = fs_pg_map_entry(femu_slice_from_bytes(bytes, len), &key, &value);
#ifdef FEMU_CBMC_COVER
  __CPROVER_cover(ok);
  __CPROVER_cover(!ok);
#endif
  if (ok) {
    assert(key.len <= len && value.len <= len);
    assert(value.ptr >= bytes && value.ptr <= bytes + len);
    if (key.len > 0U) assert(key.ptr >= bytes && key.ptr + key.len <= bytes + len);
    assert(value.ptr + value.len <= bytes + len);
  }
}
void proof_pipeline_grpc_map_entry_fixture(void) {
  uint8_t bytes[] = {0x0aU, 0x03U, 'o', 'u', 't', 0x12U, 0x04U, 0x9aU, 0x01U, 0x01U, 'v'};
  femu_slice_t key, value;
  bool ok = fs_pg_map_entry(femu_slice_from_bytes(bytes, sizeof(bytes)), &key, &value);
  assert(ok);
  assert(key.ptr == bytes + 2U && key.len == 3U);
  assert(value.ptr == bytes + 7U && value.len == 4U);
}
void proof_pipeline_grpc_map_entry_repeated(void) {
  uint8_t bytes[] = {0x0aU, 0x01U, 'a', 0x12U, 0x00U, 0x0aU, 0x01U, 'b', 0x12U, 0x01U, 'x'};
  femu_slice_t key, value;
  assert(fs_pg_map_entry(femu_slice_from_bytes(bytes, sizeof(bytes)), &key, &value));
  assert(key.ptr == bytes + 7U && key.len == 1U && key.ptr[0] == 'b');
  assert(value.ptr == bytes + 10U && value.len == 1U && value.ptr[0] == 'x');
  bytes[0] = 0x08U;
  assert(!fs_pg_map_entry(femu_slice_from_bytes(bytes, sizeof(bytes)), &key, &value));
}
void proof_pipeline_grpc_map_entry_empty(void) {
  uint8_t bytes[] = {0x12U, 0x00U};
  femu_slice_t key, value;
  assert(fs_pg_map_entry(femu_slice_from_bytes(bytes, sizeof(bytes)), &key, &value));
  assert(key.len == 0U && value.ptr == bytes + sizeof(bytes) && value.len == 0U);
}
