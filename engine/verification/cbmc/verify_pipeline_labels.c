#include <assert.h>
#include <string.h>
#include "../../native/services/femu_services.c"

/* All public type names, and exact matching of a stage against up to six arbitrary bytes. */
void proof_pipeline_labels(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e, uint8_t f, uint8_t len) {
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_NULL), "NULL"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_BOOL), "BOOLEAN"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_INT64), "LONG"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_DOUBLE), "DOUBLE"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_TIMESTAMP), "TIMESTAMP"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_STRING), "STRING"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_BYTES), "BYTES"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_REFERENCE), "REFERENCE"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_GEOPOINT), "GEO_POINT"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_ARRAY), "ARRAY"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_VECTOR), "VECTOR"));
  assert(!strcmp(femu_pipeline_kind_name(FEMU_VAL_MAP), "MAP"));
  const uint8_t bytes[] = {a, b, c, d, e, f};
  size_t n = len % 7U;
  femu_slice_t op = femu_slice_from_bytes(bytes, n);
  assert(fs_stage_is(op, "sort") == (n == 4U && a == 's' && b == 'o' && c == 'r' && d == 't'));
}
