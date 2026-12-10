/* Firestore's WebChannel transport on the data port (`femu_server.h`, `femu_fs_webchannel.h`): the HTTP/1 side of
 * the reference's `serve.rs` `channel_call` and `channel_http_response`. The server routes a channel path here,
 * applies the profile's form bound (reading an over-bound body to the end before refusing it), and holds a back
 * channel's response until the hub completes it. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "femu_fs_webchannel.h"
#include "femu_server.h"

/* A connection whose held response the hub completed while it was handling another request: its pipelined requests
 * are read once the hub is no longer running (`femu_server_resume_conn` re-enters the hub). */
#define WC_MAX_DEFERRED_RESUMES 64U

typedef struct {
  femu_server_t *srv;
  size_t resume_count;
  femu_conn_t *resume[WC_MAX_DEFERRED_RESUMES];
  uint64_t resume_gen[WC_MAX_DEFERRED_RESUMES];
} wc_glue_t;

/* The hub keeps a pointer to the glue as its send context; the glue is allocated with the hub. */
typedef struct {
  femu_wc_hub_t *hub;
  wc_glue_t glue;
} wc_server_state_t;

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static bool hdr_is(femu_slice_t name, const char *lower) {
  size_t n = strlen(lower);
  return name.len == n && strncasecmp((const char *)name.ptr, lower, n) == 0;
}

/* The one `Origin` of a request the gate let through (a loopback origin), or empty. */
static femu_slice_t request_origin(const femu_http1_req_t *req) {
  femu_slice_t origin = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_is(req->headers[i].name, "origin")) origin = req->headers[i].value;
  }
  return origin;
}

static femu_slice_t request_header(const femu_http1_req_t *req, const char *lower) {
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_is(req->headers[i].name, lower)) return req->headers[i].value;
  }
  return femu_slice_from_bytes(NULL, 0U);
}

/* `channel_http_response`: the reply with the data port's `cors_headers` (the loopback origin or `*`, credentials,
 * the methods, `Vary: Origin` with an origin, and the exposed session headers). */
static void send_reply(femu_server_t *srv, femu_conn_t *c, femu_slice_t origin, bool keep_alive,
                       const femu_wc_reply_t *reply) {
  femu_http_header_t h[8];
  size_t n = 0U;
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  h[n++].value = origin.len > 0U ? origin : femu_slice_from_cstr("*");
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Credentials");
  h[n++].value = femu_slice_from_cstr("true");
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Methods");
  h[n++].value = femu_slice_from_cstr("GET, POST, PUT, PATCH, DELETE, OPTIONS");
  if (origin.len > 0U) {
    h[n].name = femu_slice_from_cstr("Vary");
    h[n++].value = femu_slice_from_cstr("Origin");
  }
  h[n].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
  h[n++].value = femu_slice_from_cstr("x-http-session-id, x-http-initial-response, content-type");
  if (reply->session_id.len > 0U) {
    h[n].name = femu_slice_from_cstr("X-HTTP-Session-Id");
    h[n++].value = reply->session_id;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, reply->body.len + 1024U)) {
    femu_server_close_conn(srv, c);
    return;
  }
  femu_slice_t wire;
  if (femu_http1_format_response(&arena, reply->status, reply->reason, reply->content_type, h, n, reply->body,
                                 keep_alive, &wire)) {
    (void)femu_server_send_conn_raw(srv, c, wire.ptr, wire.len, !keep_alive);
  } else {
    femu_server_close_conn(srv, c);
  }
  femu_arena_destroy(&arena);
}

/* The hub completed a held back channel. */
static void on_send(void *ctx, void *conn, uint64_t conn_gen, femu_slice_t origin, bool keep_alive,
                    const femu_wc_reply_t *reply) {
  wc_glue_t *glue = (wc_glue_t *)ctx;
  femu_conn_t *c = (femu_conn_t *)conn;
  if (c == NULL || !c->active || c->gen != conn_gen || !c->paused_webchannel) return;
  c->paused_webchannel = false;
  send_reply(glue->srv, c, origin, keep_alive, reply);
  if (!c->active) return;
  if (glue->resume_count < WC_MAX_DEFERRED_RESUMES) {
    glue->resume[glue->resume_count] = c;
    glue->resume_gen[glue->resume_count] = conn_gen;
    glue->resume_count++;
  }
}

static void run_deferred_resumes(wc_glue_t *glue) {
  while (glue->resume_count > 0U) {
    glue->resume_count--;
    femu_conn_t *c = glue->resume[glue->resume_count];
    if (c->active && c->gen == glue->resume_gen[glue->resume_count]) femu_server_resume_conn(glue->srv, c);
  }
}

static wc_server_state_t *state_of(femu_server_t *srv) {
  return (wc_server_state_t *)srv->webchannel;
}

/* The hub, made on first use for the server's profile (production's shapes when Firestore enforces its limits). */
static femu_wc_hub_t *hub_of(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st != NULL) return st->hub;
  st = (wc_server_state_t *)calloc(1U, sizeof(*st));
  if (st == NULL) return NULL;
  st->glue.srv = srv;
  st->hub = femu_wc_hub_create(srv->services.profile.enforce_limits, on_send, &st->glue, NULL, NULL, NULL);
  if (st->hub == NULL) {
    free(st);
    return NULL;
  }
  srv->webchannel = st;
  return st->hub;
}

bool femu_fs_webchannel_is_head(const uint8_t *buf, size_t len) {
  size_t sp = 0U;
  while (sp < len && sp < 16U && buf[sp] != ' ' && buf[sp] != '\r' && buf[sp] != '\n') sp++;
  if (sp >= len || buf[sp] != ' ') return false;
  size_t start = sp + 1U;
  size_t end = start;
  while (end < len && buf[end] != '?' && buf[end] != ' ' && buf[end] != '\r' && buf[end] != '\n') end++;
  if (end >= len) return false; /* the path is not complete yet */
  bool listen = false;
  return femu_wc_channel_path(femu_slice_from_bytes(buf + start, end - start), &listen);
}

size_t femu_fs_webchannel_max_body(femu_server_t *srv) {
  return srv->services.profile.enforce_limits ? FEMU_WC_MAX_FORM_BYTES_STRICT : FEMU_WC_MAX_FORM_BYTES_EMULATOR;
}

bool femu_fs_webchannel_serve(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool listen = false;
  if (!femu_wc_channel_path(req->path_raw, &listen)) return false;
  femu_wc_hub_t *hub = hub_of(srv);
  femu_slice_t origin = request_origin(req);
  femu_wc_reply_t reply;
  memset(&reply, 0, sizeof(reply));
  if (hub == NULL) {
    reply.status = 500U;
    reply.reason = "Internal Server Error";
    reply.content_type = "text/plain; charset=utf-8";
    reply.body = femu_slice_from_cstr("out of memory");
    send_reply(srv, c, origin, req->keep_alive, &reply);
    return true;
  }
  femu_wc_request_t r;
  r.kind = listen ? FEMU_WC_LISTEN : FEMU_WC_WRITE;
  r.method = req->method;
  r.query = req->query_raw;
  r.body = req->body;
  r.origin = origin;
  r.authorization = request_header(req, "authorization");
  femu_wc_handle(hub, &r, monotonic_ms(), c, c->gen, req->keep_alive, &srv->scratch_arena, &reply);
  if (reply.action == FEMU_WC_REPLY_HOLD) {
    c->paused_webchannel = true;
  } else {
    send_reply(srv, c, origin, req->keep_alive, &reply);
  }
  run_deferred_resumes(&state_of(srv)->glue);
  return true;
}

/* The refusal of an over-bound body, kept on the connection's CORS buffer until the body was read. */
static void answer_oversized(femu_server_t *srv, femu_conn_t *c) {
  femu_wc_hub_t *hub = hub_of(srv);
  femu_wc_reply_t reply;
  memset(&reply, 0, sizeof(reply));
  if (hub == NULL) {
    femu_server_close_conn(srv, c);
    return;
  }
  /* No SID: only the shape of the profile's refusal (the session was ended when the body began). */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 256U)) {
    femu_server_close_conn(srv, c);
    return;
  }
  femu_wc_oversized(hub, FEMU_WC_WRITE, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), &arena,
                    &reply);
  send_reply(srv, c, femu_slice_from_bytes(c->cors_origin, c->cors_origin_len), false, &reply);
  femu_arena_destroy(&arena);
}

void femu_fs_webchannel_oversized(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  femu_wc_hub_t *hub = hub_of(srv);
  bool listen = false;
  if (hub == NULL || !femu_wc_channel_path(req->path_raw, &listen)) {
    femu_server_close_conn(srv, c);
    return;
  }
  femu_slice_t origin = request_origin(req);
  /* Strict ends the named session now; the answer waits for the body. */
  femu_wc_reply_t ignored;
  femu_wc_oversized(hub, listen ? FEMU_WC_LISTEN : FEMU_WC_WRITE, req->query_raw, origin, &srv->scratch_arena,
                    &ignored);
  if (origin.len <= sizeof(c->cors_origin)) {
    if (origin.len > 0U) memcpy(c->cors_origin, origin.ptr, origin.len);
    c->cors_origin_len = origin.len;
  } else {
    c->cors_origin_len = 0U;
  }
  uint64_t declared = 0U;
  femu_slice_t cl = request_header(req, "content-length");
  for (size_t i = 0U; i < cl.len; i++) {
    uint8_t d = cl.ptr[i];
    if (d < (uint8_t)'0' || d > (uint8_t)'9' || declared > (UINT64_MAX - 9U) / 10U) {
      declared = UINT64_MAX;
      break;
    }
    declared = declared * 10U + (uint64_t)(d - (uint8_t)'0');
  }
  size_t head = 0U;
  for (size_t i = 0U; i + 3U < c->rlen; i++) {
    if (memcmp(c->rbuf + i, "\r\n\r\n", 4U) == 0) {
      head = i + 4U;
      break;
    }
  }
  uint64_t arrived = c->rlen > head ? (uint64_t)(c->rlen - head) : 0U;
  c->rlen = 0U;
  if (declared > FEMU_WC_MAX_FORM_DRAIN_BYTES || declared <= arrived) {
    /* Past what is drained (or all in): answered now, and the connection closes. */
    answer_oversized(srv, c);
    return;
  }
  c->wc_discard_remaining = declared - arrived;
  femu_server_sync_conn_events(srv, c);
}

void femu_fs_webchannel_discarded(femu_server_t *srv, femu_conn_t *c) { answer_oversized(srv, c); }

void femu_fs_webchannel_tick(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL) return;
  femu_wc_tick(st->hub, monotonic_ms());
  run_deferred_resumes(&st->glue);
}

void femu_fs_webchannel_conn_closed(femu_server_t *srv, femu_conn_t *c) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL || !c->paused_webchannel) return;
  c->paused_webchannel = false;
  femu_wc_conn_closed(st->hub, c);
}

void femu_fs_webchannel_destroy(femu_server_t *srv) {
  wc_server_state_t *st = state_of(srv);
  if (st == NULL) return;
  femu_wc_hub_destroy(st->hub);
  free(st);
  srv->webchannel = NULL;
}
