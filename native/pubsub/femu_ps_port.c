#include "femu_ps_port.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_product_registry.h"
#include "femu_ps_rest.h"

/* `pull_unary` (lib.rs:1101): the cadence and the bound of a waiting strict unary Pull. */
#define PULL_POLL_MS 25U
#define PULL_WAIT_MS 20000U

/* A held strict unary Pull: a copy of its request, polled until it delivers, fails or times out. */
typedef struct {
  femu_conn_ref_t conn;
  bool keep_alive;
  uint64_t next_poll_ms;
  uint8_t *bytes; /* method, path, query and body, back to back */
  size_t method_len, path_len, query_len, body_len;
  femu_http_header_t headers[8];
  size_t header_count;
  femu_ps_rest_reply_t last; /* the last empty answer, sent at the deadline */
} held_pull_t;

typedef struct {
  femu_ps_service_t svc;
  held_pull_t **held;
  size_t held_count, held_cap;
  uint64_t tick_ms; /* the port layer's clock at the last tick (`on_tick`), which also times the holds */
} ps_port_t;

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  (void)clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int64_t i128_to_i64(femu_i128_t v) {
  if (v.hi > 0 || (v.hi == 0 && v.lo > (uint64_t)INT64_MAX)) return INT64_MAX;
  if (v.hi < -1 || (v.hi == -1 && v.lo < (uint64_t)INT64_MAX + 1U)) return INT64_MIN;
  return (int64_t)v.lo;
}

/* One reading of the server's clocks. */
static femu_ps_reading_t read_clocks(femu_server_t *srv) {
  uint64_t wall = monotonic_ns();
  femu_i128_t source = {0, wall};
  femu_ps_reading_t at;
  at.logical = i128_to_i64(femu_vclock_sample(&srv->clock, source));
  at.wall_nanos = wall;
  at.still = !srv->clock.following;
  return at;
}

static void *ps_create(femu_server_t *srv) {
  ps_port_t *port = (ps_port_t *)calloc(1U, sizeof(ps_port_t));
  if (port == NULL) return NULL;
  femu_ps_settings_t defaults;
  memset(&defaults, 0, sizeof(defaults));
  defaults.strict = srv->services.profile.kind == FEMU_PROFILE_STRICT;
  defaults.dead_letter_grants_required = srv->services.profile.pubsub_dead_letter_iam;
  defaults.seed = FEMU_PS_DEFAULT_SEED;
  const femu_ps_settings_t *settings = (const femu_ps_settings_t *)srv->product_settings[FEMU_PRODUCT_PUBSUB];
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_service_init(&port->svc, settings != NULL ? settings : &defaults, read_clocks(srv), &err)) {
    femu_ps_error_reset(&err);
    free(port);
    return NULL;
  }
  return port;
}

static void held_free(held_pull_t *h) {
  free(h->bytes);
  femu_ps_rest_reply_free(&h->last);
  free(h);
}

static void ps_destroy(void *ctx) {
  ps_port_t *port = (ps_port_t *)ctx;
  for (size_t i = 0U; i < port->held_count; i++) held_free(port->held[i]);
  free(port->held);
  femu_ps_service_destroy(&port->svc);
  free(port);
}

femu_ps_service_t *femu_ps_port_service(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_ps_product_ops && srv->product_ctx[i] != NULL) {
      return &((ps_port_t *)srv->product_ctx[i])->svc;
    }
  }
  return NULL;
}

static const char *reason_of(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 400U: return "Bad Request";
    case 401U: return "Unauthorized";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 405U: return "Method Not Allowed";
    case 409U: return "Conflict";
    case 429U: return "Too Many Requests";
    case 501U: return "Not Implemented";
    default: return "Internal Server Error";
  }
}

static void send_reply(femu_server_t *srv, femu_conn_ref_t conn, const femu_ps_rest_reply_t *reply, bool keep_alive) {
  const char *type = reply->content_type != NULL ? reply->content_type : "application/json; charset=UTF-8";
  femu_slice_t body = femu_slice_from_bytes((const uint8_t *)reply->body.ptr, reply->body.len);
  (void)femu_product_reply(srv, conn, reply->status, reason_of(reply->status), type, NULL, 0U, body, keep_alive);
}

static femu_ps_rest_request_t held_request(const held_pull_t *h) {
  femu_ps_rest_request_t r;
  memset(&r, 0, sizeof(r));
  const uint8_t *p = h->bytes;
  r.method = femu_slice_from_bytes(p, h->method_len);
  p += h->method_len;
  r.path = femu_slice_from_bytes(p, h->path_len);
  p += h->path_len;
  r.query = femu_slice_from_bytes(p, h->query_len);
  p += h->query_len;
  r.body = femu_slice_from_bytes(p, h->body_len);
  r.headers = h->headers;
  r.header_count = h->header_count;
  return r;
}

/* Keeps a copy of the request (only its credentials among the headers: nothing else is read again). */
static held_pull_t *hold_copy(const femu_ps_rest_request_t *r, femu_conn_ref_t conn, bool keep_alive) {
  held_pull_t *h = (held_pull_t *)calloc(1U, sizeof(held_pull_t));
  if (h == NULL) return NULL;
  size_t header_bytes = 0U;
  for (size_t i = 0U; i < r->header_count && h->header_count < 8U; i++) {
    header_bytes += r->headers[i].name.len + r->headers[i].value.len;
  }
  size_t total = r->method.len + r->path.len + r->query.len + r->body.len + header_bytes;
  h->bytes = (uint8_t *)malloc(total == 0U ? 1U : total);
  if (h->bytes == NULL) {
    free(h);
    return NULL;
  }
  uint8_t *p = h->bytes;
#define COPY(slice)                                         \
  do {                                                      \
    if ((slice).len > 0U) memcpy(p, (slice).ptr, (slice).len); \
    p += (slice).len;                                       \
  } while (0)
  COPY(r->method);
  COPY(r->path);
  COPY(r->query);
  COPY(r->body);
  h->method_len = r->method.len;
  h->path_len = r->path.len;
  h->query_len = r->query.len;
  h->body_len = r->body.len;
  /* Authorization values and the API key header decide admission; more than eight can never be admitted. */
  size_t kept = 0U;
  for (size_t i = 0U; i < r->header_count && kept < 8U; i++) {
    uint8_t *name = p;
    COPY(r->headers[i].name);
    uint8_t *value = p;
    COPY(r->headers[i].value);
    h->headers[kept].name = femu_slice_from_bytes(name, r->headers[i].name.len);
    h->headers[kept].value = femu_slice_from_bytes(value, r->headers[i].value.len);
    kept++;
  }
#undef COPY
  h->header_count = kept;
  h->conn = conn;
  h->keep_alive = keep_alive;
  femu_ps_rest_reply_init(&h->last);
  return h;
}

static bool held_add(ps_port_t *port, held_pull_t *h) {
  if (port->held_count == port->held_cap) {
    size_t cap = port->held_cap == 0U ? 8U : port->held_cap * 2U;
    held_pull_t **grown = (held_pull_t **)realloc(port->held, cap * sizeof(held_pull_t *));
    if (grown == NULL) return false;
    port->held = grown;
    port->held_cap = cap;
  }
  port->held[port->held_count++] = h;
  return true;
}

static void held_remove(ps_port_t *port, size_t index) {
  held_free(port->held[index]);
  port->held[index] = port->held[--port->held_count];
}

static bool same_conn(femu_conn_ref_t a, femu_conn_ref_t b) { return a.index == b.index && a.gen == b.gen; }

static femu_product_verdict_t ps_on_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req) {
  ps_port_t *port = (ps_port_t *)ctx;
  femu_ps_rest_request_t request;
  memset(&request, 0, sizeof(request));
  request.method = req->method;
  request.path = req->path_raw;
  request.query = req->query_raw;
  request.headers = req->headers;
  request.header_count = req->header_count;
  request.body = req->body;
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  femu_ps_rest_handle(&port->svc, &request, read_clocks(srv), &reply);
  if (reply.may_wait) {
    held_pull_t *h = hold_copy(&request, conn, req->keep_alive);
    if (h != NULL && held_add(port, h)) {
      h->next_poll_ms = port->tick_ms + PULL_POLL_MS;
      h->last = reply;
      if (femu_product_hold(srv, conn, PULL_WAIT_MS)) return FEMU_PRODUCT_HELD;
      held_remove(port, port->held_count - 1U);
      return FEMU_PRODUCT_REPLIED;
    }
    if (h != NULL) held_free(h);
  }
  send_reply(srv, conn, &reply, req->keep_alive);
  femu_ps_rest_reply_free(&reply);
  return FEMU_PRODUCT_REPLIED;
}

static void ps_on_tick(femu_server_t *srv, void *ctx, uint64_t tick_ms) {
  ps_port_t *port = (ps_port_t *)ctx;
  port->tick_ms = tick_ms;
  uint64_t now = tick_ms;
  for (size_t i = 0U; i < port->held_count;) {
    held_pull_t *h = port->held[i];
    if (now < h->next_poll_ms) {
      i++;
      continue;
    }
    h->next_poll_ms = now + PULL_POLL_MS;
    femu_ps_rest_request_t request = held_request(h);
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
    femu_ps_rest_handle(&port->svc, &request, read_clocks(srv), &reply);
    if (reply.may_wait) {
      femu_ps_rest_reply_free(&h->last);
      h->last = reply;
      i++;
      continue;
    }
    send_reply(srv, h->conn, &reply, h->keep_alive);
    femu_ps_rest_reply_free(&reply);
    held_remove(port, i);
  }
}

/* The 20 s bound: the last empty answer goes out (`pull_unary` returns it at the deadline). */
static void ps_on_hold_expired(femu_server_t *srv, void *ctx, femu_conn_ref_t conn) {
  ps_port_t *port = (ps_port_t *)ctx;
  for (size_t i = 0U; i < port->held_count; i++) {
    if (!same_conn(port->held[i]->conn, conn)) continue;
    send_reply(srv, conn, &port->held[i]->last, port->held[i]->keep_alive);
    held_remove(port, i);
    return;
  }
}

/* A client that goes away stops its Pull from polling, so nothing more is leased for it. */
static void ps_on_close(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, void *conn_user) {
  (void)srv;
  (void)conn_user;
  ps_port_t *port = (ps_port_t *)ctx;
  for (size_t i = 0U; i < port->held_count; i++) {
    if (!same_conn(port->held[i]->conn, conn)) continue;
    held_remove(port, i);
    return;
  }
}

const femu_product_ops_t femu_ps_product_ops = {
    .name = "pubsub",
    /* rest.rs `MAX_JSON_BYTES`: the strict bound is checked in the handler, so the port admits the larger one. */
    .max_body_bytes = FEMU_PS_REST_MAX_JSON_BYTES + 1U,
    .hold_ms = PULL_WAIT_MS,
    .create = ps_create,
    .destroy = ps_destroy,
    .on_request = ps_on_request,
    .on_hold_expired = ps_on_hold_expired,
    .on_close = ps_on_close,
    .on_tick = ps_on_tick,
};
