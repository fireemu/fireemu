#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdio.h>
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/pubsub/femu_ps_pb_wire.c"

/* Model the snprintf return contract for cursor arithmetic. Text is checked against prost separately. */
int nondet_int(void);
static int print_count(char *dst, size_t cap, const char *fmt, ...) {
  assert(__CPROVER_w_ok(dst, cap));
  (void)fmt;
  return nondet_int();
}
#undef snprintf
#define snprintf print_count
#include "../../native/codec/femu_pb_diag.c"

uint8_t nondet_u8(void);

void proof_pb_diag(void) {
  static const femu_pb_field fields[] = {{0}, {1,0,2,true,false,false,"M.s"}, {2,1,2,false,false,false,"M.m"}, {0}};
  uint8_t input[3] = {nondet_u8(), nondet_u8(), nondet_u8()};
  uint8_t len = nondet_u8();
  __CPROVER_assume(len <= 3);
  femu_pb_diag d;
  femu_pb_cause c = femu_pb_diagnose(fields, 1, input, len, &d);
  assert(d.offset <= len && d.count <= 2 && c != PB_RESOURCE);
  if (c == PB_OK) assert(d.offset == len && d.count == 0);
  if (c == PB_MISMATCH) assert(d.actual <= 5 && d.expected == 2 && d.actual != 2);
  if (len == 3 && input[0] == 10 && input[1] == 1 && input[2] >= 128)
    assert(c == PB_UTF8 && d.count == 1 && d.offset == 2);
  char text[128];
  uint8_t cap = nondet_u8();
  __CPROVER_assume(cap <= sizeof(text));
  if (femu_pb_render(&d, text, cap)) assert(cap > 0);
}
