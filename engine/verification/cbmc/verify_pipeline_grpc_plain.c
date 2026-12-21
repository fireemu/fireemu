#include <assert.h>
#include "../../native/services/femu_services.c"
size_t nondet_size_t(void);
uint8_t nondet_uint8(void);
void proof_pipeline_grpc_plain(void) {
  uint8_t bytes[4];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();
  svc_buf_t out;
  sbuf_init(&out, NULL, 32U);
  bool ok = fs_pg_plain_field(&out, femu_slice_from_bytes(bytes, len));
  if (ok) {
    static const char prefix[] = "{\"fieldReferenceValue\":\"";
    assert(out.len == sizeof(prefix) - 1U + len + 2U);
    assert(memcmp(out.buf, prefix, sizeof(prefix) - 1U) == 0);
    assert(memcmp(out.buf + sizeof(prefix) - 1U, bytes, len) == 0);
    assert(out.buf[out.len - 2U] == '"' && out.buf[out.len - 1U] == '}');
  } else assert(out.oom);
  sbuf_free(&out);
}
