#include <assert.h>
#include "femu_wire.h"

/* Explore every byte pattern around a reduced head limit. */
#undef FEMU_HTTP1_MAX_HEADER_BYTES
#define FEMU_HTTP1_MAX_HEADER_BYTES 8U
#include "femu_wire.c"

size_t nondet_size(void);
femu_wire_err_t nondet_error(void);

void proof_http1_errors(void) {
  uint8_t bytes[9];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  femu_wire_err_t error = nondet_error();
  const char *reason = NULL;
  uint16_t status = femu_http1_parse_error_status(error, femu_slice_from_bytes(bytes, len), &reason);
  assert(reason != NULL);
  unsigned spaces = 0;
  bool cr = false;
  for (size_t i = 0; i < FEMU_HTTP1_MAX_HEADER_BYTES; ++i) {
    spaces += bytes[i] == ' ';
    cr |= bytes[i] == '\r';
  }
  bool target = len >= FEMU_HTTP1_MAX_HEADER_BYTES && spaces == 1 && !cr;
  assert(status == (error == FEMU_WIRE_ERR_OOM                ? 500
                    : error == FEMU_WIRE_ERR_UNSUPPORTED_CODING ? 501
                    : error != FEMU_WIRE_ERR_HEADER_TOO_LARGE   ? 400
                    : target                                    ? 414
                                                                : 431));
}

/* Model the standard library function missing from CBMC on macOS. */
void *memchr(const void *bytes, int value, size_t count) {
  const unsigned char *start = bytes;
  for (size_t i = 0U; i < count; i++) {
    if (start[i] == (unsigned char)value) return (void *)(start + i);
  }
  return NULL;
}
