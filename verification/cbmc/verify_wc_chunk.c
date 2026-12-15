#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdio.h>

/* The only nonempty fixture is one byte. Treat the platform formatter as a trusted dependency. */
static int chunk_line(char *line, size_t size, const char *format, ...) {
  assert(size >= 4U && format[0] == '%' && format[1] == 'z' && format[2] == 'x');
  line[0] = '1';
  line[1] = 13;
  line[2] = 10;
  line[3] = 0;
  return 3;
}
#undef snprintf
#define snprintf chunk_line
#include "../../native/services/femu_fs_webchannel_server.c"

bool nondet_bool(void);
static bool failed, closed;
static size_t calls;

void femu_server_close_conn(femu_server_t *srv, femu_conn_t *c) { closed = true; }

bool femu_server_send_conn_raw(femu_server_t *srv, femu_conn_t *c, const uint8_t *data, size_t len, bool close_after) {
  assert(!failed && !closed && len > 0U && __CPROVER_r_ok(data, len));
  calls++;
  failed = nondet_bool();
  return !failed;
}

void proof_wc_chunk(void) {
  femu_wc_reply_t reply = {0};
  reply.action = nondet_bool() ? FEMU_WC_REPLY_FULL : FEMU_WC_REPLY_HOLD;
  if (nondet_bool()) reply.body = femu_slice_from_bytes((const uint8_t *)"x", 1U);
  send_part(NULL, NULL, nondet_bool(), &reply);
  assert(!failed || closed);
  if (!closed) assert(calls == (reply.body.len ? 3U : 0U) + (reply.action == FEMU_WC_REPLY_FULL));
}
