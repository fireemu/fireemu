#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_product_port.h"
#include "femu_stream_queue.h"
#ifndef C2PULSE
#include "femu_hub.h"
#include "femu_rtdb_rest.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* The per-connection state of a product port (`femu_conn_t.product`). */
struct femu_product_conn {
  size_t port_index;
  femu_product_conn_mode_t mode;
  bool in_handler;     /* `on_request` is running for the request at the head of the buffer */
  bool replied;        /* the current request was answered */
  bool keep_alive;     /* the current request's `Connection` */
  bool http10;         /* the current request was HTTP/1.0: a streamed answer is close-delimited */
  bool expect_sent;    /* `100 Continue` was sent for the request being read */
  uint64_t idle_since_ms;     /* HTTP/1: when the connection last had no request in progress */
  uint64_t request_since_ms;  /* HTTP/1: when the request being read began arriving (0 = none) */
  uint64_t hold_generation;
  uint64_t hold_deadline_ms;  /* HELD: when `on_hold_expired` runs */
  uint64_t close_started_ms;
  uint64_t last_rx_ms;        /* WEBSOCKET: the last byte received */
  femu_stream_owned_body_t body;
  femu_stream_queue_t stream;
  femu_ws_assembler_t ws;
  void *user;
};

/* --- Time --- */

static uint64_t (*g_product_clock)(void) = NULL;

uint64_t femu_product_now_ms(void) {
  if (g_product_clock != NULL) return g_product_clock();
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

void femu_product_port_set_clock(uint64_t (*now_ms)(void)) {
  g_product_clock = now_ms;
}

/* --- Limits of a port (the ops' zero values stand for the defaults) --- */

static const femu_product_ops_t *port_ops(const femu_server_t *srv, const femu_conn_t *c) {
  return srv->product_ops[c->product->port_index];
}

static void *port_ctx(const femu_server_t *srv, const femu_conn_t *c) {
  return srv->product_ctx[c->product->port_index];
}

static size_t ops_max_body(const femu_server_t *srv, const femu_product_ops_t *ops) {
  if (srv->services.profile.kind == FEMU_PROFILE_STRICT && ops->strict_max_body_bytes != 0U) {
    return ops->strict_max_body_bytes;
  }
  return ops->max_body_bytes != 0U ? ops->max_body_bytes : FEMU_PRODUCT_DEFAULT_MAX_BODY_BYTES;
}

static size_t ops_ws_max(const femu_product_ops_t *ops) {
  return ops->ws_max_message != 0U ? ops->ws_max_message : FEMU_PRODUCT_DEFAULT_WS_MAX_MESSAGE;
}

static size_t ops_max_pending(const femu_product_ops_t *ops) {
  return ops->max_pending_bytes != 0U ? ops->max_pending_bytes : FEMU_PRODUCT_DEFAULT_MAX_PENDING_BYTES;
}

static uint64_t ops_header_timeout(const femu_product_ops_t *ops) {
  return ops->header_timeout_ms != 0U ? ops->header_timeout_ms : FEMU_PRODUCT_DEFAULT_HEADER_TIMEOUT_MS;
}

static uint64_t ops_ws_idle(const femu_product_ops_t *ops) {
  return ops->ws_idle_ms != 0U ? ops->ws_idle_ms : FEMU_PRODUCT_DEFAULT_WS_IDLE_MS;
}

static uint64_t ops_hold(const femu_product_ops_t *ops) {
  return ops->hold_ms != 0U ? ops->hold_ms : FEMU_PRODUCT_DEFAULT_HOLD_MS;
}

/* --- References --- */

static femu_conn_ref_t ref_of(const femu_server_t *srv, const femu_conn_t *c) {
  femu_conn_ref_t r = {(uint32_t)(c - srv->conns), c->gen};
  return r;
}

static femu_conn_t *conn_of(const femu_server_t *srv, femu_conn_ref_t ref) {
  if (srv == NULL || srv->conns == NULL || ref.index >= srv->max_conns || ref.gen == 0ULL) return NULL;
  femu_conn_t *c = &srv->conns[ref.index];
  if (!c->active || c->gen != ref.gen || c->product_port == 0U || c->product == NULL) return NULL;
  return c;
}

/* --- Output --- */

/* Before each frame, chunk or answer: a client that let more than the port's bound pile up unread is closed as too
 * slow (one message larger than the bound still goes out to a client that reads it). */
size_t femu_product_port_ws_pending_limit(const femu_server_t *srv, const femu_conn_t *c) {
  return c->product->mode == FEMU_PRODUCT_CONN_WEBSOCKET ? ops_max_pending(port_ops(srv, c)) : 0U;
}

static bool product_room(femu_server_t *srv, femu_conn_t *c) {
  if (!c->active) return false;
  if (c->wlen - c->wpos > ops_max_pending(port_ops(srv, c))) {
    femu_server_close_conn(srv, c);
    return false;
  }
  return true;
}

static bool product_write(femu_server_t *srv, femu_conn_t *c, const uint8_t *bytes, size_t len) {
  return c->active && femu_server_queue_conn(srv, c, bytes, len);
}

static bool header_list_valid(const femu_http_header_t *headers, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (headers[i].name.len == 0U || femu_wire_has_strict_ctl(headers[i].name.ptr, headers[i].name.len) ||
        femu_wire_has_header_ctl(headers[i].value.ptr, headers[i].value.len)) {
      return false;
    }
    for (size_t k = 0U; k < headers[i].name.len; k++) {
      if (headers[i].name.ptr[k] == ':' || headers[i].name.ptr[k] == ' ') return false;
    }
  }
  return true;
}

static bool text_safe(const char *s) {
  return s == NULL || !femu_wire_has_strict_ctl((const uint8_t *)s, strlen(s));
}

static void http1_drain(femu_server_t *srv, femu_conn_t *c);
static void ws_drain(femu_server_t *srv, femu_conn_t *c);

/* After an answer ends a hold or a stream: the next pipelined request is read (not from inside `on_request`,
 * whose caller does it). */
static void resume_http1(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  pc->mode = FEMU_PRODUCT_CONN_HTTP1;
  pc->stream = (femu_stream_queue_t){0};
  pc->idle_since_ms = femu_product_now_ms();
  pc->request_since_ms = 0ULL;
  if (!pc->keep_alive) c->close_after_write = true;
  if (!pc->in_handler && c->rlen > 0U && !c->close_after_write) http1_drain(srv, c);
  if (c->active) femu_server_flush_conn(srv, c);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool femu_test_fail_reply_alloc;
#endif

static bool queue_reply(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                        const char *content_type, const femu_http_header_t *headers, size_t header_count,
                        femu_slice_t body, bool keep_alive) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || reason == NULL) return false;
  struct femu_product_conn *pc = c->product;
  bool answering = !pc->replied && ((pc->mode == FEMU_PRODUCT_CONN_HTTP1 && pc->in_handler) ||
                                    pc->mode == FEMU_PRODUCT_CONN_HELD);
  if (!answering || !text_safe(reason) || !text_safe(content_type) || !header_list_valid(headers, header_count)) {
    return false;
  }
  femu_arena_t tmp;
  bool fail_alloc = false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  fail_alloc = femu_test_fail_reply_alloc;
  femu_test_fail_reply_alloc = false;
#endif
  if (fail_alloc || !femu_arena_init(&tmp, 1024U)) {
    femu_server_close_conn(srv, c);
    return false;
  }
  femu_slice_t wire;
  bool ok = femu_http1_format_response_head(&tmp, status, reason, content_type, header_count > 0U ? headers : NULL,
                                       header_count, body.len, keep_alive && pc->keep_alive, &wire);
  if (ok) ok = product_room(srv, c) && femu_server_queue_response(srv, c, wire, body);
  femu_arena_destroy(&tmp);
  if (!ok) {
    if (c->active) femu_server_close_conn(srv, c);
    return false;
  }
  pc->replied = true;
  if (!keep_alive) pc->keep_alive = false;
  return true;
}

bool femu_product_reply(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                        const char *content_type, const femu_http_header_t *headers, size_t header_count,
                        femu_slice_t body, bool keep_alive) {
  if (!queue_reply(srv, conn, status, reason, content_type, headers, header_count, body, keep_alive)) return false;
  resume_http1(srv, conn_of(srv, conn));
  return true;
}

bool femu_product_queue_held(femu_server_t *srv, femu_conn_ref_t conn, const char *type, femu_slice_t body) {
  femu_conn_t *c = conn_of(srv, conn);
  return c && c->product->mode == FEMU_PRODUCT_CONN_HELD &&
         queue_reply(srv, conn, 200, "OK", type, NULL, 0, body, true);
}

void femu_product_resume_held(femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c && c->product->mode == FEMU_PRODUCT_CONN_HELD && c->product->replied) resume_http1(srv, c);
}

bool femu_product_hold(femu_server_t *srv, femu_conn_ref_t conn, uint32_t hold_ms) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL) return false;
  struct femu_product_conn *pc = c->product;
  if (pc->mode != FEMU_PRODUCT_CONN_HTTP1 || !pc->in_handler || pc->replied) return false;
  pc->mode = FEMU_PRODUCT_CONN_HELD;
  pc->hold_generation++;
  pc->hold_deadline_ms = femu_product_now_ms() + (hold_ms != 0U ? hold_ms : ops_hold(port_ops(srv, c)));
  return true;
}

/* The status line and headers of a streamed answer. */
static bool format_stream_head(femu_arena_t *arena, uint16_t status, const char *reason, const char *content_type,
                               const femu_http_header_t *headers, size_t count, bool chunked, bool reply_http10,
                               const char *connection_header, femu_slice_t *out) {
  size_t cap = 128U + strlen(reason) + (content_type != NULL ? strlen(content_type) : 0U);
  for (size_t i = 0U; i < count; i++) cap += headers[i].name.len + headers[i].value.len + 4U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, cap);
  if (dst == NULL) return false;
  int n = snprintf((char *)dst, cap, "HTTP/1.%u %u %s\r\n%s%s", reply_http10 ? 0U : 1U, (unsigned)status, reason,
                   chunked ? "Transfer-Encoding: chunked\r\n" : "", connection_header);
  if (n < 0 || (size_t)n >= cap) return false;
  size_t pos = (size_t)n;
  if (content_type != NULL && content_type[0] != '\0') {
    int m = snprintf((char *)dst + pos, cap - pos, "Content-Type: %s\r\n", content_type);
    if (m < 0 || (size_t)m >= cap - pos) return false;
    pos += (size_t)m;
  }
  for (size_t i = 0U; i < count; i++) {
    memcpy(dst + pos, headers[i].name.ptr, headers[i].name.len);
    pos += headers[i].name.len;
    memcpy(dst + pos, ": ", 2U);
    pos += 2U;
    if (headers[i].value.len > 0U) memcpy(dst + pos, headers[i].value.ptr, headers[i].value.len);
    pos += headers[i].value.len;
    memcpy(dst + pos, "\r\n", 2U);
    pos += 2U;
  }
  memcpy(dst + pos, "\r\n", 2U);
  pos += 2U;
  *out = femu_slice_from_bytes(dst, pos);
  return true;
}

#define FEMU_STREAM_SIZE_LINE_CAP (2U * sizeof(size_t) + 3U)
#define FEMU_STREAM_INITIAL_PIECE (64U * 1024U)

static bool queue_stream_size(femu_server_t *srv, femu_conn_t *c, size_t len, bool uppercase) {
  char size_line[FEMU_STREAM_SIZE_LINE_CAP];
  int n = snprintf(size_line, sizeof(size_line), uppercase ? "%zX\r\n" : "%zx\r\n", len);
  return n > 0 && (size_t)n < sizeof(size_line) && product_write(srv, c, (const uint8_t *)size_line, (size_t)n);
}

static bool queue_stream_chunk(femu_server_t *srv, femu_conn_t *c, bool chunked, femu_slice_t data,
                               bool uppercase) {
  if (data.len == 0U) return true; /* an empty chunk would end the answer */
  if (!chunked) return product_write(srv, c, data.ptr, data.len);
  return queue_stream_size(srv, c, data.len, uppercase) && product_write(srv, c, data.ptr, data.len) &&
         product_write(srv, c, (const uint8_t *)"\r\n", 2U);
}

static void drain_owned_body(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  femu_stream_owned_body_t *body = &pc->body;
  size_t next = femu_stream_initial_next(body->offset, body->len, FEMU_STREAM_INITIAL_PIECE);
  bool trailer = femu_stream_initial_trailer(!pc->http10, next, body->len);
  if (!product_write(srv, c, body->bytes + body->offset, next - body->offset) ||
      (trailer && !product_write(srv, c, (const uint8_t *)"\r\n", 2U))) return;
  body->offset = next;
  if (next == body->len) femu_stream_owned_body_release(body, &srv->product_retained_initial_bytes[pc->port_index]);
}

void femu_product_port_resume_input(femu_server_t *srv, femu_conn_t *c) {
  if (c->product->mode == FEMU_PRODUCT_CONN_HTTP1 && !c->product->in_handler && c->rlen > 0U) http1_drain(srv, c);
}

void femu_product_port_on_output_drained(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  if (pc->mode != FEMU_PRODUCT_CONN_STREAMING) return;
  if (pc->body.bytes != NULL) {
    drain_owned_body(srv, c);
    return;
  }
  femu_stream_queue_t *queue = &pc->stream;
  femu_stream_frame_t *frame = queue->head;
  uint32_t *ticks = frame == NULL ? &queue->trailing_ticks : &frame->ticks_before;
  if (*ticks != 0U) {
    if (queue_stream_chunk(srv, c, !pc->http10, port_ops(srv, c)->stream_keepalive, true)) {
      (*ticks)--;
      queue->pending--;
    }
    return;
  }
  if (frame != NULL) {
    pc->body = femu_stream_queue_pop(queue);
    if (pc->http10 || queue_stream_size(srv, c, pc->body.len, true)) drain_owned_body(srv, c);
  }
}

static femu_product_initial_result_t stream_begin_initial(
    femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason, const char *content_type,
    const femu_http_header_t *headers, size_t header_count, femu_product_stream_connection_t connection,
    femu_slice_t initial, uint8_t **owner, size_t capacity) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || reason == NULL) return FEMU_PRODUCT_INITIAL_FAILED;
  struct femu_product_conn *pc = c->product;
  bool answering = (pc->mode == FEMU_PRODUCT_CONN_HTTP1 && pc->in_handler && !pc->replied) ||
                   pc->mode == FEMU_PRODUCT_CONN_HELD;
  if (!answering || status < 200U || status == 204U || status == 304U || !text_safe(reason) ||
      !text_safe(content_type) || !header_list_valid(headers, header_count)) return FEMU_PRODUCT_INITIAL_FAILED;
  femu_arena_t tmp;
  if (!femu_arena_init(&tmp, 1024U)) {
    femu_server_close_conn(srv, c);
    return FEMU_PRODUCT_INITIAL_FAILED;
  }
  bool chunked = !pc->http10;
  femu_product_stream_connection_t effective = femu_product_stream_policy(pc->http10, pc->keep_alive, connection);
  const char *line = effective == FEMU_PRODUCT_STREAM_CONNECTION_CLOSE ? "Connection: close\r\n" :
                     effective == FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT ? "" : "Connection: keep-alive\r\n";
  femu_slice_t head;
  bool owned = owner != NULL;
  bool reply_http10 = owned && pc->http10;
  bool ok = format_stream_head(&tmp, status, reason, content_type, headers, header_count, chunked, reply_http10,
                               line, &head) &&
            (initial.len == 0U || product_room(srv, c));
  bool retain = false;
  if (ok && owned && initial.len != 0U) {
    size_t queue_limit = femu_server_conn_write_limit(c), queue_room = c->wlen < queue_limit ? queue_limit - c->wlen : 0U;
    size_t overhead = head.len + (chunked ? FEMU_STREAM_SIZE_LINE_CAP + 2U : 0U);
    retain = overhead > queue_room || initial.len > queue_room - overhead;
    if (retain) {
      size_t *retained = &srv->product_retained_initial_bytes[pc->port_index];
      size_t budget = port_ops(srv, c)->max_retained_initial_bytes;
      if (!femu_stream_initial_fits(*retained, capacity, budget)) {
        femu_arena_destroy(&tmp);
        return FEMU_PRODUCT_INITIAL_LIMIT;
      }
      pc->body = (femu_stream_owned_body_t){.bytes = *owner, .len = initial.len, .capacity = capacity};
      *owner = NULL;
      *retained += capacity;
    }
  }
  if (ok) {
    ok = product_write(srv, c, head.ptr, head.len) &&
         (retain ? (!chunked || queue_stream_size(srv, c, initial.len, true))
                 : queue_stream_chunk(srv, c, chunked, initial, owned));
  }
  femu_arena_destroy(&tmp);
  if (!ok) {
    if (c->active) femu_server_close_conn(srv, c);
    return FEMU_PRODUCT_INITIAL_FAILED;
  }
  pc->keep_alive = effective != FEMU_PRODUCT_STREAM_CONNECTION_CLOSE;
  pc->replied = true;
  pc->mode = FEMU_PRODUCT_CONN_STREAMING;
  if (port_ops(srv, c)->stream_keepalive_ms != 0U) pc->stream.mark_ms = femu_product_now_ms();
  femu_server_flush_conn(srv, c);
  return c->active ? FEMU_PRODUCT_INITIAL_STARTED : FEMU_PRODUCT_INITIAL_FAILED;
}

bool femu_product_stream_begin_initial(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                                      const char *content_type, const femu_http_header_t *headers, size_t header_count,
                                      femu_product_stream_connection_t connection, femu_slice_t initial) {
  return stream_begin_initial(srv, conn, status, reason, content_type, headers, header_count, connection,
                              initial, NULL, 0U) == FEMU_PRODUCT_INITIAL_STARTED;
}

femu_product_initial_result_t femu_product_stream_begin_owned_initial(
    femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason, const char *content_type,
    const femu_http_header_t *headers, size_t header_count, femu_product_stream_connection_t connection,
    uint8_t **bytes, size_t len, size_t capacity) {
  if (bytes == NULL || len > capacity || (len != 0U && *bytes == NULL)) return FEMU_PRODUCT_INITIAL_FAILED;
  return stream_begin_initial(srv, conn, status, reason, content_type, headers, header_count, connection,
                              femu_slice_from_bytes(*bytes, len), bytes, capacity);
}

bool femu_product_stream_begin(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                               const char *content_type, const femu_http_header_t *headers, size_t header_count) {
  return femu_product_stream_begin_initial(srv, conn, status, reason, content_type, headers, header_count,
                                          FEMU_PRODUCT_STREAM_CONNECTION_DEFAULT, femu_slice_from_bytes(NULL, 0U));
}

bool femu_product_stream_chunk(femu_server_t *srv, femu_conn_ref_t conn, femu_slice_t data) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_STREAMING || c->product->body.bytes != NULL ||
      c->product->stream.pending != 0U || c->product->stream.exhausted) return false;
  if (data.len == 0U) return true;
  if (!product_room(srv, c) || !queue_stream_chunk(srv, c, !c->product->http10, data, false)) return false;
  femu_server_flush_conn(srv, c);
  return c->active;
}

static void notify_stream_exhausted(femu_server_t *srv, femu_conn_t *c, const femu_product_ops_t *ops) {
  if (ops->on_stream_exhausted == NULL) return;
  void *user = c->product->user;
  c->product->user = NULL;
  ops->on_stream_exhausted(port_ctx(srv, c), user);
}

static void stop_stream(femu_server_t *srv, femu_conn_ref_t conn, bool force_close) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_STREAMING || c->product->stream.exhausted) return;
  c->product->stream.exhausted = true;
  if (force_close) c->product->keep_alive = false;
  notify_stream_exhausted(srv, c, port_ops(srv, c));
  femu_server_flush_conn(srv, c);
}

void femu_product_stream_exhaust(femu_server_t *srv, femu_conn_ref_t conn) {
  stop_stream(srv, conn, true);
}

void femu_product_stream_finish_queued(femu_server_t *srv, femu_conn_ref_t conn) {
  stop_stream(srv, conn, false);
}

bool femu_product_stream_enqueue_owned(femu_server_t *srv, femu_conn_ref_t conn, uint8_t **owner,
                                       size_t len, size_t capacity) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_STREAMING || c->peer_eof) return false;
  struct femu_product_conn *pc = c->product;
  const femu_product_ops_t *ops = port_ops(srv, c);
  if (!femu_stream_queue_push(&pc->stream, ops->stream_keepalive_capacity,
                              &srv->product_retained_initial_bytes[pc->port_index], ops->max_retained_initial_bytes,
                              owner, len, capacity)) return false;
  femu_server_flush_conn(srv, c);
  return true;
}

bool femu_product_sse_event(femu_server_t *srv, femu_conn_ref_t conn, const char *event, femu_slice_t data) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_STREAMING || c->product->body.bytes != NULL ||
      c->product->stream.pending != 0U || c->product->stream.exhausted) return false;
  /* An event name with a line break would start another field (an injected event). */
  if (event != NULL && (strchr(event, '\r') != NULL || strchr(event, '\n') != NULL)) return false;
  size_t elen = event != NULL ? strlen(event) : 0U;
  /* Every line of `data` (CR, LF and CRLF all end a line in the event stream) becomes one `data:` field. */
  size_t lines = 1U;
  for (size_t i = 0U; i < data.len; i++) {
    if (data.ptr[i] == '\n' || (data.ptr[i] == '\r' && (i + 1U >= data.len || data.ptr[i + 1U] != '\n'))) lines++;
  }
  size_t cap = elen + 8U + data.len + lines * 7U + 2U;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (buf == NULL) return false;
  size_t pos = 0U;
  if (elen > 0U) {
    memcpy(buf + pos, "event: ", 7U);
    pos += 7U;
    memcpy(buf + pos, event, elen);
    pos += elen;
    buf[pos++] = '\n';
  }
  size_t start = 0U;
  for (size_t i = 0U; i <= data.len; i++) {
    bool end = i == data.len || data.ptr[i] == '\n' || data.ptr[i] == '\r';
    if (!end) continue;
    memcpy(buf + pos, "data: ", 6U);
    pos += 6U;
    if (i > start) memcpy(buf + pos, data.ptr + start, i - start);
    pos += i - start;
    buf[pos++] = '\n';
    if (i < data.len && data.ptr[i] == '\r' && i + 1U < data.len && data.ptr[i + 1U] == '\n') i++;
    start = i + 1U;
  }
  buf[pos++] = '\n';
  bool ok = femu_product_stream_chunk(srv, conn, femu_slice_from_bytes(buf, pos));
  free(buf);
  return ok;
}

bool femu_product_stream_end(femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_STREAMING || c->product->body.bytes != NULL ||
      c->product->stream.pending != 0U) return false;
  if (c->product->http10) {
    c->close_after_write = true;
  } else if (!product_write(srv, c, (const uint8_t *)"0\r\n\r\n", 5U)) {
    return false;
  }
  resume_http1(srv, c);
  return true;
}

/* --- WebSocket --- */

bool femu_product_is_ws_upgrade(const femu_http1_req_t *req) {
  femu_slice_t up;
  if (req == NULL || !femu_slice_eq(req->method, femu_slice_from_cstr("GET")) ||
      !femu_http1_get_header(req, "upgrade", &up) || up.len != 9U) {
    return false;
  }
  static const char k_ws[] = "websocket";
  for (size_t i = 0U; i < 9U; i++) {
    uint8_t ch = up.ptr[i];
    if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + 32U);
    if (ch != (uint8_t)k_ws[i]) return false;
  }
  return true;
}

bool femu_product_ws_accept(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || req == NULL) return false;
  struct femu_product_conn *pc = c->product;
  if (pc->mode != FEMU_PRODUCT_CONN_HTTP1 || !pc->in_handler || pc->replied) return false;
  femu_slice_t key;
  char accept[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  if (!femu_http1_get_header(req, "sec-websocket-key", &key) || !femu_ws_accept_key(key, accept)) {
    /* Reference `upgrade`: refused before the upgrade. */
    (void)femu_product_reply(srv, conn, 400U, "Bad Request", NULL, NULL, 0U,
                             femu_slice_from_cstr("Missing Sec-WebSocket-Key."), true);
    return false;
  }
  char head[160];
  int n = snprintf(head, sizeof(head),
                   "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Accept: %s\r\n\r\n",
                   accept);
  if (n <= 0 || (size_t)n >= sizeof(head) || !product_write(srv, c, (const uint8_t *)head, (size_t)n)) return false;
  pc->replied = true;
  pc->mode = FEMU_PRODUCT_CONN_WEBSOCKET;
  pc->last_rx_ms = femu_product_now_ms();
  femu_ws_assembler_init(&pc->ws, ops_ws_max(port_ops(srv, c)));
  femu_server_flush_conn(srv, c);
  return c->active;
}

static bool ws_write_frame(femu_server_t *srv, femu_conn_t *c, uint8_t opcode, femu_slice_t payload) {
  if (!product_room(srv, c)) return false;
  uint8_t hdr[FEMU_WS_MAX_SERVER_HEADER];
  size_t hn = femu_ws_encode_header(hdr, sizeof(hdr), opcode, (uint64_t)payload.len);
  return product_write(srv, c, hdr, hn) && (payload.len == 0U || product_write(srv, c, payload.ptr, payload.len));
}

bool femu_product_ws_send(femu_server_t *srv, femu_conn_ref_t conn, uint8_t opcode, femu_slice_t payload) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_WEBSOCKET || c->close_after_write) return false;
  bool control = opcode == FEMU_WS_OP_PING || opcode == FEMU_WS_OP_PONG;
  if (!(opcode == FEMU_WS_OP_TEXT || opcode == FEMU_WS_OP_BINARY || control) || (control && payload.len > 125U)) {
    return false;
  }
  if (opcode == FEMU_WS_OP_TEXT && !femu_utf8_validate(payload.ptr, payload.len)) return false;
  if (!ws_write_frame(srv, c, opcode, payload)) return false;
  femu_server_flush_conn(srv, c);
  return c->active;
}

static void ws_drain_and_end(femu_server_t *srv, femu_conn_t *c) {
  c->product->close_started_ms = femu_product_now_ms();
  c->close_after_write = true;
  femu_server_flush_conn(srv, c);
}

void femu_product_ws_finish(femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c && c->product->mode == FEMU_PRODUCT_CONN_WEBSOCKET && !c->close_after_write) ws_drain_and_end(srv, c);
}

static void ws_send_close_and_end(femu_server_t *srv, femu_conn_t *c, uint16_t code) {
  uint8_t body[2] = {(uint8_t)(code >> 8U), (uint8_t)code};
  (void)ws_write_frame(srv, c, FEMU_WS_OP_CLOSE, femu_slice_from_bytes(body, code != 0U ? 2U : 0U));
  if (c->active) ws_drain_and_end(srv, c);
}

bool femu_product_ws_close(femu_server_t *srv, femu_conn_ref_t conn, uint16_t code) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL || c->product->mode != FEMU_PRODUCT_CONN_WEBSOCKET || c->close_after_write) return false;
  ws_send_close_and_end(srv, c, code);
  return true;
}

/* Decodes, unmasks and reassembles what arrived (reference `server.rs` `run_realtime`): a violation is answered
 * with its close code and ends the connection, a ping gets a pong with its payload, and a close is echoed with its
 * code before the connection ends. */
static void ws_drain(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  const femu_product_ops_t *ops = port_ops(srv, c);
  size_t off = 0U;
  while (c->active && !c->close_after_write && pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET && off < c->rlen) {
    femu_ws_frame_t f;
    femu_ws_status_t st = femu_ws_decode_frame(c->rbuf + off, c->rlen - off, (uint64_t)pc->ws.max_message, &f);
    if (st == FEMU_WS_NEED_MORE) break;
    if (st != FEMU_WS_OK) {
      ws_send_close_and_end(srv, c, femu_ws_close_code_for(st));
      return;
    }
    off += f.consumed;
    femu_ws_message_t m;
    st = femu_ws_assembler_push(&pc->ws, f.fin, f.opcode, f.payload, &m);
    if (st != FEMU_WS_OK) {
      ws_send_close_and_end(srv, c, femu_ws_close_code_for(st));
      return;
    }
    if (m.kind == FEMU_WS_MSG_PING) {
      if (!ws_write_frame(srv, c, FEMU_WS_OP_PONG, m.payload)) return;
    } else if (m.kind == FEMU_WS_MSG_CLOSE) {
      ws_send_close_and_end(srv, c, m.has_close_code ? m.close_code : 0U);
      return;
    } else if (m.kind == FEMU_WS_MSG_TEXT || m.kind == FEMU_WS_MSG_BINARY) {
      if (ops->on_ws_message != NULL) ops->on_ws_message(srv, port_ctx(srv, c), ref_of(srv, c), m.kind, m.payload);
    }
  }
  if (!c->active) return;
  size_t rest = c->rlen - (off < c->rlen ? off : c->rlen);
  if (rest > 0U && off > 0U) memmove(c->rbuf, c->rbuf + off, rest);
  c->rlen = rest;
}

/* --- HTTP/1 requests --- */

static bool origin_forbidden(const femu_http1_req_t *req) {
  size_t count = 0U;
  femu_slice_t origin = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t n = req->headers[i].name;
    if (n.len != 6U) continue;
    bool eq = true;
    for (size_t k = 0U; k < 6U && eq; k++) {
      uint8_t ch = n.ptr[k];
      if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + 32U);
      eq = ch == (uint8_t)"origin"[k];
    }
    if (!eq) continue;
    count++;
    origin = req->headers[i].value;
  }
  return count > 1U || (count == 1U && !femu_origin_is_loopback(origin));
}

/* An answer this layer gives on its own (a refusal); the request is not the product's. */
static void refuse(femu_server_t *srv, femu_conn_t *c, uint16_t status, const char *reason, const char *ct,
                   const char *body, bool keep_alive) {
  femu_arena_t tmp;
  if (!femu_arena_init(&tmp, strlen(body) + 512U)) {
    femu_server_close_conn(srv, c);
    return;
  }
  femu_slice_t wire;
  femu_http_header_t cache = {femu_slice_from_cstr("cache-control"), femu_slice_from_cstr("no-store")};
  bool hub = port_ops(srv, c) == &femu_hub_ops;
  if (femu_http1_format_response(&tmp, status, reason, ct, hub ? &cache : NULL, hub ? 1U : 0U,
                                 femu_slice_from_cstr(body), keep_alive, &wire) &&
      product_write(srv, c, wire.ptr, wire.len)) {
    if (!keep_alive) c->close_after_write = true;
  } else if (c->active) {
    femu_server_close_conn(srv, c);
  }
  femu_arena_destroy(&tmp);
}

static void refuse_large_body(femu_server_t *srv, femu_conn_t *c, const femu_product_ops_t *ops) {
  if (ops != &femu_rtdb_product_ops) {
    refuse(srv, c, 413U, "Payload Too Large", NULL, "payload too large", false);
  } else if (srv->services.profile.kind == FEMU_PROFILE_STRICT) {
    refuse(srv, c, 413U, "Payload Too Large", NULL, "Request body too large.", false);
  } else {
    char text[96];
    snprintf(text, sizeof(text), "Payload exceeded maximum allowed size of %zu bytes.", ops_max_body(srv, ops));
    refuse(srv, c, 403U, "Forbidden", "text/plain; charset=utf-8", text, false);
  }
}

static void http1_drain(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  const femu_product_ops_t *ops = port_ops(srv, c);
  while (c->active && !c->close_after_write && !c->large_output && pc->mode == FEMU_PRODUCT_CONN_HTTP1 && c->rlen > 0U) {
    femu_http1_req_t req;
    bool database = ops == &femu_rtdb_product_ops;
    femu_wire_err_t we = femu_server_parse_http1(srv, c, database ? SIZE_MAX : ops_max_body(srv, ops), true, &req);
    /* Reference `server.rs` `answer`: a page on another site is refused before any route, the WebSocket upgrade and
     * long polling included. */
    bool hub = ops == &femu_hub_ops;
    if ((req.headers_complete || (hub && we == FEMU_WIRE_ERR_HOST_FORBIDDEN)) && origin_forbidden(&req)) {
      bool whole = we == FEMU_WIRE_OK;
      refuse(srv, c, 403U, "Forbidden", hub ? "application/json" : NULL,
             hub ? "{\"error\":\"forbidden origin\"}" : "forbidden origin", whole && req.keep_alive);
      if (!c->active || !whole) return;
      size_t rest = c->rlen - req.consumed_bytes;
      if (rest > 0U) memmove(c->rbuf, c->rbuf + req.consumed_bytes, rest);
      c->rlen = rest;
      pc->request_since_ms = 0ULL;
      pc->expect_sent = false;
      continue;
    }
    /* Let the Hub apply Host, capability and browser checks before rejecting an unread export body. */
    if (hub && req.headers_complete && (we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE || req.body_chunked) &&
        femu_slice_eq(req.method, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(req.path_raw, femu_slice_from_cstr("/_admin/export"))) {
      req.keep_alive = false;
      req.body = femu_slice_from_bytes(NULL, 0);
      req.consumed_bytes = 0;
      req.body_chunked = false;
      we = FEMU_WIRE_OK;
    }
    if (database && req.headers_complete) {
      size_t received = req.body_chunked ? req.chunked_decoded_len : req.body.len;
      if (received > ops_max_body(srv, ops)) {
        refuse_large_body(srv, c, ops);
        return;
      }
      if (we != FEMU_WIRE_OK && (we != FEMU_WIRE_NEED_MORE || c->peer_eof)) {
        refuse(srv, c, 400U, "Bad Request", NULL, "Invalid request body.", false);
        return;
      }
    }
    if (we == FEMU_WIRE_NEED_MORE) {
      if (c->peer_eof && req.headers_complete) {
        refuse(srv, c, 400U, "Bad Request", NULL, "Invalid request body.", false);
        return;
      }
      if (pc->request_since_ms == 0ULL) pc->request_since_ms = femu_product_now_ms();
      if (req.headers_complete && req.http_minor == 1U && req.expects_100_continue && !pc->expect_sent) {
        pc->expect_sent = true;
        static const uint8_t k100[] = "HTTP/1.1 100 Continue\r\n\r\n";
        (void)product_write(srv, c, k100, sizeof(k100) - 1U);
      }
      return;
    }
    if (we == FEMU_WIRE_ERR_HOST_FORBIDDEN) {
      if (hub) {
        refuse(srv, c, 403U, "Forbidden", "application/json",
               "{\"error\":\"the Emulator Hub answers loopback Hosts only\"}", false);
        return;
      }
      size_t hcnt = 0U;
      femu_slice_t hval = femu_slice_from_bytes(NULL, 0U);
      for (size_t i = 0U; i < req.header_count; i++) {
        if (req.headers[i].name.len == 4U && strncasecmp((const char *)req.headers[i].name.ptr, "host", 4U) == 0) {
          hcnt++;
          hval = req.headers[i].value;
        }
      }
      char hbody[768];
      femu_host_format_refusal_json(hval.ptr, hval.len, hcnt, hbody, sizeof(hbody));
      refuse(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", hbody, false);
      return;
    }
    if (we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) {
      refuse_large_body(srv, c, ops);
      return;
    }
    if (we != FEMU_WIRE_OK) {
      const char *reason;
      uint16_t status = femu_http1_parse_error_status(we, femu_slice_from_bytes(c->rbuf, c->rlen), &reason);
      refuse(srv, c, status, reason, NULL, "", false);
      return;
    }
    if (req.body_chunked) {
      uint8_t *body_at = c->rbuf + (size_t)(req.body.ptr - c->rbuf);
      size_t body_len = femu_http1_dechunk(req.body, body_at);
      req.body = femu_slice_from_bytes(body_at, body_len);
      req.body_chunked = false;
    }
    size_t consumed = req.consumed_bytes;
    pc->request_since_ms = 0ULL;
    pc->expect_sent = false;
    pc->replied = false;
    pc->keep_alive = req.keep_alive;
    pc->http10 = req.http_minor == 0U;
    pc->in_handler = true;
    femu_product_verdict_t v = ops->on_request(srv, port_ctx(srv, c), ref_of(srv, c), &req);
    if (!c->active) return;
    pc->in_handler = false;
    bool consistent = (v == FEMU_PRODUCT_REPLIED && pc->replied && pc->mode == FEMU_PRODUCT_CONN_HTTP1) ||
                      (v == FEMU_PRODUCT_HELD && pc->mode == FEMU_PRODUCT_CONN_HELD) ||
                      (v == FEMU_PRODUCT_STREAMING && pc->mode == FEMU_PRODUCT_CONN_STREAMING) ||
                      (v == FEMU_PRODUCT_UPGRADED && pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET) ||
                      (v == FEMU_PRODUCT_DECLINED && !pc->replied);
    if (!consistent) {
      /* A handler that said one thing and did another leaves the connection in no known state. */
      femu_server_close_conn(srv, c);
      return;
    }
    if (v == FEMU_PRODUCT_DECLINED) {
      refuse(srv, c, 404U, "Not Found", NULL, "Not Found", req.keep_alive);
      if (!c->active) return;
    }
    size_t rest = c->rlen - consumed;
    if (rest > 0U) memmove(c->rbuf, c->rbuf + consumed, rest);
    c->rlen = rest;
    if (pc->mode == FEMU_PRODUCT_CONN_HTTP1) {
      pc->idle_since_ms = femu_product_now_ms();
      if (!pc->keep_alive) c->close_after_write = true;
    }
  }
  if (c->active && pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET && c->rlen > 0U) ws_drain(srv, c);
}

/* --- The server's side --- */

bool femu_product_port_on_accept(femu_server_t *srv, femu_conn_t *c, size_t port_index) {
  struct femu_product_conn *pc = (struct femu_product_conn *)calloc(1U, sizeof(*pc));
  if (pc == NULL) return false;
  pc->port_index = port_index;
  pc->mode = FEMU_PRODUCT_CONN_HTTP1;
  pc->keep_alive = true;
  pc->idle_since_ms = femu_product_now_ms();
  c->product = pc;
  (void)srv;
  return true;
}

void femu_product_port_on_conn_close(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  if (pc == NULL) return;
  c->product = NULL; /* every reference to the connection is stale from here on */
  const femu_product_ops_t *ops = srv->product_ops[pc->port_index];
  femu_conn_ref_t ref = {(uint32_t)(c - srv->conns), c->gen};
  size_t *retained = &srv->product_retained_initial_bytes[pc->port_index];
  femu_stream_owned_body_release(&pc->body, retained);
  femu_stream_queue_discard(&pc->stream, retained);
  if (ops != NULL && ops->on_close != NULL) ops->on_close(srv, srv->product_ctx[pc->port_index], ref, pc->user);
  femu_ws_assembler_destroy(&pc->ws);
  free(pc);
}

void femu_product_port_on_readable(femu_server_t *srv, femu_conn_t *c) {
  struct femu_product_conn *pc = c->product;
  const femu_product_ops_t *ops = port_ops(srv, c);
  uint8_t tmp[16384];
  size_t max_buf = (pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET ? ops_ws_max(ops) : ops_max_body(srv, ops)) +
                   FEMU_HTTP1_MAX_HEADER_BYTES + 1024U;
  /* The end of input is not read while requests wait behind a large answer: it would end the connection first. */
  for (size_t chunks = 0U; chunks < 8U && c->active && !c->close_after_write && !c->peer_eof && !(c->large_output && c->rlen > 0U); chunks++) {
    ssize_t r = read(c->fd, tmp, sizeof(tmp));
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      femu_server_close_conn(srv, c);
      return;
    }
    if (r == 0) {
      c->peer_eof = true;
      if (c->proto == FEMU_CONN_PROTO_HTTP1 && pc->mode == FEMU_PRODUCT_CONN_HTTP1) http1_drain(srv, c);
      break;
    }
    if ((size_t)r > max_buf - c->rlen) {
      /* More than a request or a message can be: what is held is not answered out of turn. */
      if (pc->mode == FEMU_PRODUCT_CONN_HTTP1) {
        refuse_large_body(srv, c, ops);
        if (c->active) femu_server_flush_conn(srv, c);
      } else if (pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET) {
        ws_send_close_and_end(srv, c, FEMU_WS_CLOSE_TOO_BIG);
      } else {
        femu_server_close_conn(srv, c);
      }
      return;
    }
    if (c->rlen + (size_t)r > c->rcap) {
      size_t ncap = c->rcap < 16384U ? 16384U : c->rcap;
      while (ncap < c->rlen + (size_t)r) ncap *= 2U;
      if (ncap > max_buf) ncap = max_buf;
      uint8_t *nb = (uint8_t *)realloc(c->rbuf, ncap);
      if (nb == NULL) {
        femu_server_close_conn(srv, c);
        return;
      }
      c->rbuf = nb;
      c->rcap = ncap;
    }
    memcpy(c->rbuf + c->rlen, tmp, (size_t)r);
    c->rlen += (size_t)r;
    pc->last_rx_ms = femu_product_now_ms();
    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) {
      c->proto = femu_wire_sniff_connection_proto(femu_slice_from_bytes(c->rbuf, c->rlen));
      if (c->proto == FEMU_CONN_PROTO_INVALID) {
        femu_server_close_conn(srv, c);
        return;
      }
      if (c->proto == FEMU_CONN_PROTO_H2C) pc->mode = FEMU_PRODUCT_CONN_H2C;
    }
    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) continue;
    if (pc->mode == FEMU_PRODUCT_CONN_H2C) {
      femu_server_process_h2c(srv, c);
    } else if (pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET) {
      ws_drain(srv, c);
    } else if (pc->mode == FEMU_PRODUCT_CONN_HTTP1) {
      http1_drain(srv, c);
    }
    /* HELD and STREAMING: what arrives waits for the answer (the next pipelined request). */
  }
  if (!c->active) return;
  if (c->peer_eof && c->proto == FEMU_CONN_PROTO_NEED_MORE) {
    femu_server_close_conn(srv, c);
    return;
  }
  /* A client that went away ends a hold, a stream and a WebSocket with it (once the queued bytes are out, or now). */
  femu_server_flush_conn(srv, c);
}

static void tick_stream(femu_server_t *srv, femu_conn_t *c, const femu_product_ops_t *ops, uint64_t now) {
  if (c->peer_eof) return;
  struct femu_product_conn *pc = c->product;
  femu_stream_queue_t *queue = &pc->stream;
  if (!queue->exhausted && ops->stream_keepalive_ms != 0U && ops->stream_keepalive.len != 0U) {
    femu_stream_queue_tick(queue, now, ops->stream_keepalive_ms, ops->stream_keepalive_capacity);
    if (queue->exhausted) notify_stream_exhausted(srv, c, ops);
  }
  if (c->wpos != c->wlen) return;
  if (pc->body.bytes != NULL || queue->pending != 0U) {
    femu_server_flush_conn(srv, c);
  } else if (queue->exhausted) {
    /* End from the reactor tick so resuming HTTP/1 can flush or process buffered requests safely. */
    (void)femu_product_stream_end(srv, ref_of(srv, c));
  }
}

void femu_product_port_tick(femu_server_t *srv) {
  uint64_t now = femu_product_now_ms();
  for (size_t i = 0U; i < srv->max_conns && !srv->stop_requested; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (!c->active || c->product == NULL) continue;
    struct femu_product_conn *pc = c->product;
    const femu_product_ops_t *ops = port_ops(srv, c);
    if (c->close_after_write) {
      if (pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET && now >= pc->close_started_ms &&
          now - pc->close_started_ms >= ops_ws_idle(ops)) femu_server_close_conn(srv, c);
      continue;
    }
    if (pc->mode == FEMU_PRODUCT_CONN_HTTP1) {
      /* Slowloris: a request head or body that does not finish, or a connection that sends nothing, in time. */
      uint64_t since = pc->request_since_ms != 0ULL ? pc->request_since_ms : pc->idle_since_ms;
      if (now >= since && now - since >= ops_header_timeout(ops) && c->wpos == c->wlen) femu_server_close_conn(srv, c);
    } else if (pc->mode == FEMU_PRODUCT_CONN_HELD) {
      if (now >= pc->hold_deadline_ms) {
        femu_conn_ref_t expired = ref_of(srv, c);
        uint64_t generation = pc->hold_generation;
        if (ops->on_hold_expired != NULL) ops->on_hold_expired(srv, port_ctx(srv, c), expired);
        if (conn_of(srv, expired) && c->product->mode == FEMU_PRODUCT_CONN_HELD &&
            c->product->hold_generation == generation) femu_server_close_conn(srv, c);
      }
    } else if (pc->mode == FEMU_PRODUCT_CONN_STREAMING) {
      tick_stream(srv, c, ops, now);
    } else if (pc->mode == FEMU_PRODUCT_CONN_WEBSOCKET) {
      /* Reference `run_realtime`: a connection silent past the idle time is closed with 1000. */
      if (now >= pc->last_rx_ms && now - pc->last_rx_ms >= ops_ws_idle(ops)) {
        ws_send_close_and_end(srv, c, FEMU_WS_CLOSE_NORMAL);
      }
    }
  }
  for (size_t p = 0U; p < FEMU_SERVER_MAX_PRODUCT_PORTS && !srv->stop_requested; p++) {
    const femu_product_ops_t *ops = srv->product_ops[p];
    if (ops != NULL && ops->on_tick != NULL) ops->on_tick(srv, srv->product_ctx[p], now);
  }
}

const femu_grpc_stream_route_t *femu_product_port_stream_route(const femu_server_t *srv, const femu_conn_t *c,
                                                               femu_slice_t path) {
  if (c->product_port == 0U) return NULL;
  const femu_product_ops_t *ops = srv->product_ops[c->product_port - 1U];
  for (size_t i = 0U; ops != NULL && i < ops->grpc_stream_count; i++) {
    const femu_grpc_stream_route_t *r = &ops->grpc_streams[i];
    if (r->path != NULL && femu_slice_eq(path, femu_slice_from_cstr(r->path))) return r;
  }
  return NULL;
}

/* --- The connection --- */

bool femu_product_close(femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL) return false;
  femu_server_close_conn(srv, c);
  return true;
}

void **femu_product_conn_user(femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  return c != NULL ? &c->product->user : NULL;
}

bool femu_product_conn_mode(const femu_server_t *srv, femu_conn_ref_t conn, femu_product_conn_mode_t *out) {
  femu_conn_t *c = conn_of(srv, conn);
  if (c == NULL) return false;
  *out = c->product->mode;
  return true;
}

size_t femu_product_conn_pending_bytes(const femu_server_t *srv, femu_conn_ref_t conn) {
  femu_conn_t *c = conn_of(srv, conn);
  return c != NULL ? c->wlen - c->wpos : 0U;
}

size_t femu_product_port_conn_count(const femu_server_t *srv, size_t port_index) {
  size_t n = 0U;
  for (size_t i = 0U; srv->conns != NULL && i < srv->max_conns; i++) {
    if (srv->conns[i].active && srv->conns[i].product_port == port_index + 1U) n++;
  }
  return n;
}

#endif /* !C2PULSE */
