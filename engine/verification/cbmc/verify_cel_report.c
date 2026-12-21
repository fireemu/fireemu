#define FEMU_SCALAR_SCANS 1
#include "../../native/base/femu_utf8.c"
#include <assert.h>
#include <stdio.h>
#undef snprintf
extern int nondet_int(void);

/* Model all libc status codes. The differential suite checks the bytes. */
static int formatting_status(char *dst, size_t capacity, const char *format, ...) {
  (void)format;
  if (capacity) dst[0] = 0;
  return nondet_int();
}
#define snprintf formatting_status
#include "../../native/cel/femu_cel.c"

extern size_t nondet_size(void);
extern uint8_t nondet_byte(void);

/* Check the public entry point before allocation, including the first invalid
 * source byte. libc formatting is outside the proof of message equivalence. */
void proof_cel_report(void) {
  const uint8_t src[] = {'a', '\n', 0};
  femu_cel_report_t report;
  femu_cel_ruleset_t *rules;
  femu_cel_err_t err = femu_cel_compile_report(femu_slice_from_bytes(src, sizeof src), false, &rules, &report);
  assert(err == FEMU_CEL_ERR_SYNTAX && !rules);
  assert(report.offset == 2 && report.line == 2 && report.column == 1);
  size_t after = nondet_size();
  size_t start = femu_cel_function_start(after);
  assert(start <= after && (after < 8 ? start == 0 : after - start == 8));
}

void proof_cel_render(void) {
  femu_cel_report_t report = {0};
  uint8_t byte = nondet_byte();
  report_text(&report, "%.*s", femu_slice_from_bytes(&byte, 1));
  if (byte < 32 || byte > 126) assert(!report.complete);
  char out[4];
  size_t capacity = nondet_size();
  __CPROVER_assume(capacity <= sizeof out);
  bool ok = femu_cel_render_report(&report, false, out, capacity);
  assert(!ok || (capacity > 0 && report.complete));
}
