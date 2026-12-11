#include <assert.h>
#include "../../native/services/femu_services.c"
double nondet_double(void);
_Bool nondet_bool(void);
void proof_pipeline_geopoint(void) {
  double latitude = nondet_double(), longitude = nondet_double();
  _Bool canonical = nondet_bool();
  svc_buf_t b;
  sbuf_init(&b, NULL, 32U);
  bool ok = encode_pb_geopoint_mode(&b, latitude, longitude, canonical);
  if (ok) {
    size_t expected = 2U + ((!canonical || latitude != 0.0) ? 9U : 0U) + ((!canonical || longitude != 0.0) ? 9U : 0U);
    assert(b.len == expected);
    assert(b.buf[0] == 0x42U);
    assert(b.buf[1] == expected - 2U);
  }
  sbuf_free(&b);
}
