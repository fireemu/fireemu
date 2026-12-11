#include <assert.h>
#include "../../native/services/femu_services.c"
uint64_t nondet_uint64(void);
void proof_pipeline_grpc_integer_safety(void) {
  grpc_pb_field_t field = {.number = 2U, .wire_type = 0U, .varint = nondet_uint64()};
  svc_buf_t out;
  sbuf_init(&out, NULL, 64U);
  bool ok = fs_pg_atom(&out, &field);
#ifdef FEMU_CBMC_COVER
  __CPROVER_cover(ok && field.varint == 0U);
  __CPROVER_cover(ok && field.varint == UINT64_C(0x8000000000000000));
  __CPROVER_cover(!ok && out.oom);
#endif
  if (ok) assert(!out.oom && out.len <= out.cap);
  sbuf_free(&out);
}
