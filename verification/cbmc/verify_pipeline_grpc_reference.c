#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#include <assert.h>
#undef memcpy
#undef memmove
#undef memset
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_services.c"
void proof_pipeline_grpc_reference(void) {
  const uint8_t bytes[] = {'v'};
  grpc_pb_field_t field = {.number = 19U, .wire_type = 2U, .bytes = femu_slice_from_bytes(bytes, sizeof(bytes))};
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  svc_buf_t out;
  sbuf_init(&out, &arena, 32U);
  bool ok = fs_pg_atom(&out, &field);
#ifdef FEMU_CBMC_COVER
  __CPROVER_cover(ok);
  __CPROVER_cover(!ok && out.oom);
#endif
  if (ok) {
    static const char expected[] = "{\"fieldReferenceValue\":\"v\"}";
    assert(out.len == sizeof(expected) - 1U);
    assert(memcmp(out.buf, expected, sizeof(expected) - 1U) == 0);
  } else assert(out.oom);
  sbuf_free(&out);
  femu_arena_destroy(&arena);
}
void proof_pipeline_grpc_integer(void) {
  const uint8_t bytes[] = {0x10U, 0x01U};
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  svc_buf_t out;
  sbuf_init(&out, &arena, 32U);
  bool ok = fs_pg_value(&out, femu_slice_from_bytes(bytes, sizeof(bytes)), 0U);
  if (ok) {
    static const char expected[] = "{\"integerValue\":\"1\"}";
    assert(out.len == sizeof(expected) - 1U);
    assert(memcmp(out.buf, expected, sizeof(expected) - 1U) == 0);
  } else assert(out.oom);
  sbuf_free(&out); femu_arena_destroy(&arena);
}
void proof_pipeline_grpc_map(void) {
  const uint8_t bytes[] = {0x32U, 0x0dU, 0x0aU, 0x0bU, 0x0aU, 0x03U, 'o', 'u', 't', 0x12U, 0x04U, 0x9aU, 0x01U, 0x01U, 'v'};
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  svc_buf_t out;
  sbuf_init(&out, &arena, 32U);
  bool ok = fs_pg_value(&out, femu_slice_from_bytes(bytes, sizeof(bytes)), 0U);
  if (ok) {
    static const char expected[] = "{\"mapValue\":{\"fields\":{\"out\":{\"fieldReferenceValue\":\"v\"}}}}";
    assert(out.len == sizeof(expected) - 1U);
    assert(memcmp(out.buf, expected, sizeof(expected) - 1U) == 0);
  } else assert(out.oom);
  sbuf_free(&out); femu_arena_destroy(&arena);
}
