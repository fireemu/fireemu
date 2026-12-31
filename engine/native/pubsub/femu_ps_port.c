#include "femu_ps_port.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_format.h"
#include "femu_product_registry.h"
#include "femu_ps_clock_poll.h"
#include "femu_ps_grpc.h"
#include "femu_ps_grpc_rules.h"
#include "femu_ps_port_values.h"
#include "femu_ps_rest.h"
#include "femu_ps_pusher.h"
#include "femu_ps_stream.h"
#include "femu_session_scope.h"
#include "femu_wire.h"
#include "femu_world_clone_rules.h"

/* The cadence of the streams and push subscriptions while nothing tells of a change. */
#define DELIVERY_POLL_MS 25U
/* `pull_unary` (lib.rs:1101): a waiting strict unary Pull runs again on a change, and after a second without one. */
#define PULL_RECHECK_MS 1000U
#define PULL_WAIT_MS 20000U

/* A held strict unary Pull: a copy of its request, run again until it delivers, fails or times out. */
typedef struct {
  femu_conn_ref_t conn;
  bool keep_alive;
  uint8_t *bytes; /* method, path, query and body, back to back */
  size_t method_len, path_len, query_len, body_len;
  femu_http_header_t headers[8];
  size_t header_count;
  femu_ps_rest_reply_t last; /* the last empty answer, sent at the deadline */
} held_pull_t;

typedef struct grpc_pull grpc_pull_t;

typedef struct {
  femu_conn_ref_t conn;
  char *key; /* "project\0id" */
  size_t key_len;
  int64_t armed_at_ns;
  bool is_success; /* true = recent GET 200 exemption, false = armed 404 */
} ps_neg_entry_t;

#define PS_NEG_TTL_NS 10350000000LL /* 10,350 ms matching Rust RECORDED_TTL */
#define PS_NEG_MAX_ENTRIES 4096U

typedef struct {
  femu_ps_service_t svc;
  held_pull_t **held;
  size_t held_count, held_cap;
  uint64_t tick_ms; /* the port layer's clock at the last tick (`on_tick`), which also times the holds */
  grpc_pull_t **pulls; /* gRPC Pulls waiting (strict, nothing to deliver yet) */
  size_t pull_count, pull_cap;
  femu_ps_buf_t unary_details;
  char *unary_message; /* the last unary status message, alive until the next call */
  bool delivery_stale; /* a request may have changed what the streams and push subscriptions can deliver */
  uint64_t next_delivery_poll_ms;
  uint64_t next_forward_ms;
  /* When the waiting Pulls run again. The counters tell of a message published or leased without a request. */
  bool pulls_stale;
  uint64_t pulls_run_ms, pulls_lapse_ms;
  uint64_t seen_messages, seen_leases;
  femu_ps_pusher_t *pusher;
  ps_neg_entry_t *neg;
  size_t neg_count, neg_cap;
} ps_port_t;

/* A gRPC Pull, served as a stream so a strict one can wait (`pull_unary`, lib.rs:1101). */
struct grpc_pull {
  ps_port_t *port;
  femu_grpc_stream_ref_t ref;
  uint8_t *authorization; /* a copy, as long as the server's (it keeps at most 8191 bytes) */
  size_t authorization_len;
  uint8_t *request;
  size_t request_len;
  bool has_request;
  bool waiting; /* listed in `port->pulls` */
  uint64_t deadline_ms;
};

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* The runs of waiting Pulls, the first one of a gRPC Pull included. */
#include <stdatomic.h>
static _Atomic size_t s_pull_runs;
size_t femu_ps_port_debug_pull_runs(void) { return atomic_load_explicit(&s_pull_runs, memory_order_relaxed); }
#endif

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  (void)clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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
  defaults.strict = femu_ps_port_strict((uint32_t)srv->services.profile.kind);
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
  port->svc.divergences = &srv->services.strict_divergences;
  port->pusher = femu_ps_pusher_new(&port->svc, &srv->loop);
  if (port->pusher == NULL) {
    femu_ps_service_destroy(&port->svc);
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
  /* Every stream has ended (`on_end`) before the port goes: the server closes its connections first. */
  for (size_t i = 0U; i < port->pull_count; i++) port->pulls[i]->port = NULL;
  free(port->pulls);
  for (size_t i = 0U; i < port->neg_count; i++) free(port->neg[i].key);
  free(port->neg);
  free(port->unary_message);
  femu_ps_buf_free(&port->unary_details);
  femu_ps_pusher_free(port->pusher);
  femu_ps_service_destroy(&port->svc);
  free(port);
}

static ps_port_t *ps_running_port(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_ps_product_ops && srv->product_ctx[i] != NULL) return srv->product_ctx[i];
  }
  return NULL;
}

femu_ps_service_t *femu_ps_port_service(femu_server_t *srv) {
  ps_port_t *port = ps_running_port(srv);
  return port != NULL ? &port->svc : NULL;
}

bool femu_ps_port_clone(femu_server_t *parent, femu_server_t *child) {
  ps_port_t *from = ps_running_port(parent);
  ps_port_t *to = ps_running_port(child);
  uint32_t part = femu_world_part(from != NULL, to != NULL);
  if (part != FEMU_WORLD_PART_SHARED) return part == FEMU_WORLD_PART_NONE;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_registry_t *copy = femu_ps_registry_clone(from->svc.reg, false, &err);
  femu_ps_error_reset(&err);
  if (copy == NULL) return false;
  /* The child's port already made its own table of project numbers from the same settings. */
  femu_ps_broker_t *fresh = femu_ps_registry_broker(to->svc.reg);
  femu_ps_registry_broker(copy)->project_numbers = fresh->project_numbers;
  fresh->project_numbers = NULL;
  femu_ps_registry_free(to->svc.reg);
  to->svc.reg = copy;
  to->svc.delivery = from->svc.delivery;
  to->delivery_stale = true;
  return true;
}

void femu_ps_port_reset_scope(femu_server_t *srv, const femu_slice_t *project) {
  ps_port_t *port = ps_running_port(srv);
  if (port == NULL) return;
  if (project != NULL) {
    femu_ps_registry_clear_project(port->svc.reg, *project);
  } else {
    (void)femu_ps_registry_clear_projects_where(port->svc.reg, femu_session_default_owns, &srv->services);
  }
  port->delivery_stale = true;
}

void femu_ps_port_clock_changed(femu_server_t *srv) {
  ps_port_t *port = ps_running_port(srv);
  if (port == NULL) return;
  /* Pull leases use delivery time. Retention, snapshots and push leases use logical time. */
  femu_ps_times_t times = femu_ps_service_times(&port->svc, read_clocks(srv));
  femu_ps_expire_all(port->svc.reg, times);
  port->delivery_stale = true;
}

void femu_ps_port_invalidate_delivery(femu_server_t *srv) {
  ps_port_t *port = ps_running_port(srv);
  if (port != NULL) port->delivery_stale = true;
}

femu_ps_pusher_t *femu_ps_port_pusher(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_ps_product_ops && srv->product_ctx[i] != NULL) {
      return ((ps_port_t *)srv->product_ctx[i])->pusher;
    }
  }
  return NULL;
}

size_t femu_ps_port_waiting_pulls(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_ps_product_ops && srv->product_ctx[i] != NULL) {
      return ((ps_port_t *)srv->product_ctx[i])->pull_count;
    }
  }
  return 0U;
}

static const char *reason_of(uint16_t status) {
  static const char *const k_reasons[] = {"OK",       "Bad Request",       "Unauthorized",    "Forbidden",
                                          "Not Found", "Method Not Allowed", "Conflict",        "Too Many Requests",
                                          "Not Implemented", "Internal Server Error"};
  return k_reasons[femu_ps_port_reason(status)];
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
  for (size_t i = 0U; femu_ps_hold_keeps_header(i, r->header_count, h->header_count); i++) {
    header_bytes += r->headers[i].name.len + r->headers[i].value.len;
  }
  size_t total = r->method.len + r->path.len + r->query.len + r->body.len + header_bytes;
  h->bytes = (uint8_t *)malloc(femu_ps_copy_size(total));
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
  for (size_t i = 0U; femu_ps_hold_keeps_header(i, r->header_count, kept); i++) {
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
    size_t cap = femu_ps_next_cap(port->held_cap, 8U, SIZE_MAX);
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

/* --- gRPC --- */

#define PULL_PATH "/google.pubsub.v1.Subscriber/Pull"

static ps_port_t *port_of(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_ps_product_ops && srv->product_ctx[i] != NULL) {
      return (ps_port_t *)srv->product_ctx[i];
    }
  }
  return NULL;
}

/* The `grpc-message` the server sends is a C string, so a NUL of the reply's message is made visible. */
static const char *keep_message(ps_port_t *port, const femu_ps_buf_t *message) {
  free(port->unary_message);
  port->unary_message = message->len <= (SIZE_MAX - 1U) / 2U ? (char *)malloc(message->len * 2U + 1U) : NULL;
  if (port->unary_message == NULL) return "out of memory";
  size_t n = femu_visible_copy((uint8_t *)port->unary_message, (const uint8_t *)message->ptr, message->len);
  port->unary_message[n] = '\0';
  return port->unary_message;
}

/* The unary methods (femu_ps_grpc.h). Only the `authorization` header reaches here: an empty, a repeated
 * `authorization` or an `x-goog-api-key` entry is not seen (the server keeps one value). */
static bool ps_grpc_unary(femu_server_t *srv, femu_slice_t path, femu_slice_t auth_hdr, femu_slice_t pb_msg,
                          femu_i128_t now, uint32_t *out_status, const char **out_message, uint8_t **out_framed,
                          size_t *out_framed_len, bool *out_mutated) {
  (void)now;
  ps_port_t *port = port_of(srv);
  if (port == NULL || !femu_ps_grpc_is_service_path(path)) return false;
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  (void)femu_ps_grpc_unary(&port->svc, path, &auth_hdr, auth_hdr.len > 0U ? 1U : 0U, false, pb_msg,
                           read_clocks(srv), &reply);
  port->delivery_stale = true;
  *out_mutated = false;
  *out_framed = NULL;
  *out_framed_len = 0U;
  *out_status = reply.status;
  *out_message = keep_message(port, &reply.message);
  femu_ps_buf_free(&port->unary_details);
  port->unary_details = reply.details;
  femu_ps_buf_init(&reply.details);
  if (!port->unary_details.failed)
    srv->unary_details = femu_slice_from_bytes((uint8_t *)port->unary_details.ptr, port->unary_details.len);
  if (reply.status == FEMU_PS_GRPC_OK) {
    uint8_t *framed = (uint8_t *)malloc(5U + reply.response.len);
    if (framed == NULL) {
      *out_status = FEMU_PS_GRPC_RESOURCE_EXHAUSTED;
      *out_message = "out of memory";
    } else {
      femu_grpc_write_frame_header(framed, 0U, (uint32_t)reply.response.len);
      if (reply.response.len > 0U) memcpy(framed + 5U, reply.response.ptr, reply.response.len);
      *out_framed = framed;
      *out_framed_len = 5U + reply.response.len;
    }
  }
  femu_ps_grpc_reply_free(&reply);
  return true;
}

/* A heap copy of `s` (one byte for an empty one, so the pointer is real); NULL when allocation fails. */
static uint8_t *copy_bytes(femu_slice_t s) {
  uint8_t *copy = (uint8_t *)malloc(femu_ps_copy_size(s.len));
  if (copy != NULL && s.len > 0U) memcpy(copy, s.ptr, s.len);
  return copy;
}

static void grpc_pull_free(grpc_pull_t *pull) {
  free(pull->authorization);
  free(pull->request);
  free(pull);
}

/* authentication.rs, which runs before a stream's first request is read. */
static bool stream_authenticated(ps_port_t *port, femu_slice_t auth_hdr, uint32_t *status, const char **message) {
  uint32_t denied = femu_ps_grpc_auth_status((uint32_t)femu_ps_authenticate(
      &port->svc, &auth_hdr, auth_hdr.len > 0U ? 1U : 0U, false, femu_slice_from_bytes(NULL, 0U)));
  if (denied == FEMU_PS_GRPC_OK) return true;
  *status = denied;
  *message = denied == FEMU_PS_GRPC_PERMISSION_DENIED ? FEMU_PS_MISSING_CREDENTIAL_MESSAGE
                                                      : FEMU_PS_INVALID_CREDENTIAL_MESSAGE;
  return false;
}

static bool grpc_pull_open(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t auth_hdr, void **state,
                           uint32_t *status, const char **message) {
  ps_port_t *port = port_of(srv);
  grpc_pull_t *pull = port != NULL ? (grpc_pull_t *)calloc(1U, sizeof(grpc_pull_t)) : NULL;
  if (pull != NULL) pull->authorization = copy_bytes(auth_hdr);
  if (!femu_ps_pull_open_allocated(pull != NULL, pull != NULL && pull->authorization != NULL)) {
    free(pull);
    *status = FEMU_PS_GRPC_RESOURCE_EXHAUSTED;
    *message = "out of memory";
    return false;
  }
  pull->authorization_len = auth_hdr.len;
  if (!stream_authenticated(port, auth_hdr, status, message)) {
    grpc_pull_free(pull);
    return false;
  }
  pull->port = port;
  pull->ref = ref;
  *state = pull;
  return true;
}

/* A unary call has one request message; a second one is not read. */
static void grpc_pull_message(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state, femu_slice_t pb_msg) {
  (void)srv;
  (void)ref;
  grpc_pull_t *pull = (grpc_pull_t *)state;
  if (pull->has_request) return;
  pull->request = copy_bytes(pb_msg);
  if (pull->request == NULL) return;
  pull->request_len = pb_msg.len;
  pull->has_request = true;
}

static void grpc_pull_unlist(grpc_pull_t *pull) {
  ps_port_t *port = pull->port;
  if (!pull->waiting || port == NULL) return;
  for (size_t i = 0U; i < port->pull_count; i++) {
    if (port->pulls[i] != pull) continue;
    port->pulls[i] = port->pulls[--port->pull_count];
    break;
  }
  pull->waiting = false;
}

/* Runs the Pull. Answers and ends the stream unless a strict Pull found nothing and may still wait (and `final` is
 * false), in which case it stays listed. */
static void grpc_pull_run(femu_server_t *srv, grpc_pull_t *pull, femu_ps_reading_t at, bool final) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  atomic_fetch_add_explicit(&s_pull_runs, 1U, memory_order_relaxed);
#endif
  femu_slice_t auth = femu_slice_from_bytes((const uint8_t *)pull->authorization, pull->authorization_len);
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  (void)femu_ps_grpc_unary(&pull->port->svc, femu_slice_from_cstr(PULL_PATH), &auth, auth.len > 0U ? 1U : 0U, false,
                           femu_slice_from_bytes(pull->request, pull->request_len), at, &reply);
  if (femu_ps_pull_keeps_waiting(reply.may_wait, final)) {
    femu_ps_grpc_reply_free(&reply);
    return;
  }
  grpc_pull_unlist(pull);
  femu_grpc_stream_ref_t ref = pull->ref;
  if (reply.status == FEMU_PS_GRPC_OK) {
    (void)femu_server_grpc_stream_send(srv, ref, femu_slice_from_bytes((const uint8_t *)reply.response.ptr,
                                                                        reply.response.len));
    (void)femu_server_grpc_stream_close(srv, ref, FEMU_PS_GRPC_OK, "");
  } else {
    (void)femu_server_grpc_stream_close(srv, ref, reply.status, keep_message(pull->port, &reply.message));
  }
  femu_ps_grpc_reply_free(&reply);
}

static void grpc_pull_half_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state) {
  grpc_pull_t *pull = (grpc_pull_t *)state;
  if (!pull->has_request) {
    /* tonic's unary server when the client sends no message. */
    (void)femu_server_grpc_stream_close(srv, ref, FEMU_PS_GRPC_INTERNAL, "Missing request message.");
    return;
  }
  ps_port_t *port = pull->port;
  if (port->pull_count == port->pull_cap) {
    size_t cap = femu_ps_next_cap(port->pull_cap, 8U, SIZE_MAX);
    grpc_pull_t **grown = (grpc_pull_t **)realloc(port->pulls, cap * sizeof(grpc_pull_t *));
    if (grown == NULL) {
      (void)femu_server_grpc_stream_close(srv, ref, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
      return;
    }
    port->pulls = grown;
    port->pull_cap = cap;
  }
  port->pulls[port->pull_count++] = pull;
  pull->waiting = true;
  pull->deadline_ms = port->tick_ms + PULL_WAIT_MS;
  /* What it leases, and when that lapses, matters to the others. The next tick runs it again and sets the time. */
  port->delivery_stale = true;
  grpc_pull_run(srv, pull, read_clocks(srv), false);
}

static void grpc_pull_end(femu_server_t *srv, void *state, bool cancelled) {
  (void)srv;
  (void)cancelled;
  grpc_pull_t *pull = (grpc_pull_t *)state;
  grpc_pull_unlist(pull);
  grpc_pull_free(pull);
}

/* Runs the waiting gRPC Pulls when they are due; at 20 s the last (empty) answer goes out. A run may end the stream,
 * which unlists it, so the walk restarts from the list as it is. */
static void grpc_pulls_tick(femu_server_t *srv, ps_port_t *port, uint64_t now, femu_ps_reading_t at, bool due) {
  for (size_t i = 0U; i < port->pull_count;) {
    grpc_pull_t *pull = port->pulls[i];
    uint32_t action = femu_ps_pull_tick(now, pull->deadline_ms, due);
    if (action == 0U) {
      i++;
      continue;
    }
    grpc_pull_run(srv, pull, at, action == 2U);
    if (i < port->pull_count && port->pulls[i] == pull) i++;
  }
}

/* --- StreamingPull (femu_ps_stream.h) --- */

#define STREAMING_PULL_PATH "/google.pubsub.v1.Subscriber/StreamingPull"

/* Ends the stream with the reply's status; the server sends what was queued first. */
static void stream_end(femu_server_t *srv, ps_port_t *port, femu_grpc_stream_ref_t ref,
                       const femu_ps_grpc_reply_t *reply) {
  (void)femu_server_grpc_stream_close(srv, ref, reply->status, keep_message(port, &reply->message));
}

/* Delivers while there is something to deliver and room in the output budget (the reference's loop stays `ready`
 * after each response), or ends the stream on a failure. */
static void stream_deliver(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_ps_stream_t *stream) {
  ps_port_t *port = port_of(srv);
  if (port == NULL) return;
  for (;;) {
    femu_ps_grpc_reply_t reply;
    femu_ps_grpc_reply_init(&reply);
    bool ok = femu_ps_stream_deliver(stream, femu_server_grpc_stream_pending_bytes(srv, ref), read_clocks(srv),
                                     &reply);
    bool sent = femu_ps_stream_sends(ok, reply.response.len) &&
                femu_server_grpc_stream_send(srv, ref, femu_slice_from_bytes((const uint8_t *)reply.response.ptr,
                                                                             reply.response.len));
    if (reply.keepalive) {
      (void)femu_server_grpc_stream_send(srv, ref, femu_slice_from_bytes(NULL, 0U));
    }
    if (!ok) stream_end(srv, port, ref, &reply);
    femu_ps_grpc_reply_free(&reply);
    if (!sent) return;
  }
}

static bool stream_open(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t auth_hdr, void **state,
                        uint32_t *status, const char **message) {
  (void)ref;
  ps_port_t *port = port_of(srv);
  femu_ps_stream_t *stream = port != NULL ? femu_ps_stream_new(&port->svc) : NULL;
  if (stream == NULL) {
    *status = FEMU_PS_GRPC_RESOURCE_EXHAUSTED;
    *message = "out of memory";
    return false;
  }
  if (!stream_authenticated(port, auth_hdr, status, message)) {
    femu_ps_stream_free(stream);
    return false;
  }
  *state = stream;
  return true;
}

static void stream_message(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state, femu_slice_t pb_msg) {
  femu_ps_stream_t *stream = (femu_ps_stream_t *)state;
  ps_port_t *port = port_of(srv);
  if (port == NULL) return;
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  bool ok = femu_ps_stream_receive(stream, pb_msg, read_clocks(srv), &reply);
  if (!ok) stream_end(srv, port, ref, &reply);
  femu_ps_grpc_reply_free(&reply);
  if (!ok) return;
  if (femu_ps_stream_heartbeat(femu_ps_stream_opened(stream), pb_msg.len)) return;
  /* An ack or a deadline change can make room on other streams too. */
  port->delivery_stale = true;
  stream_deliver(srv, ref, stream);
}

static void stream_half_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state) {
  ps_port_t *port = port_of(srv);
  if (port == NULL) return;
  femu_ps_grpc_reply_t reply;
  femu_ps_grpc_reply_init(&reply);
  if (!femu_ps_stream_half_close((femu_ps_stream_t *)state, &reply)) stream_end(srv, port, ref, &reply);
  femu_ps_grpc_reply_free(&reply);
}

static void stream_notify(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state) {
  stream_deliver(srv, ref, (femu_ps_stream_t *)state);
}

static void stream_end_state(femu_server_t *srv, void *state, bool cancelled) {
  (void)srv;
  (void)cancelled;
  femu_ps_stream_free((femu_ps_stream_t *)state);
}

static bool ps_neg_parse_sub_path(femu_slice_t path, femu_slice_t query, femu_slice_t *out_proj, femu_slice_t *out_id) {
  size_t sl = femu_ps_neg_sub_path(path.ptr, path.len, query.len);
  if (sl == 0U) return false;
  *out_proj = femu_slice_from_bytes(path.ptr + 13U, sl - 13U);
  *out_id = femu_slice_from_bytes(path.ptr + sl + 15U, path.len - sl - 15U);
  return true;
}

static void ps_neg_prune(ps_port_t *port, int64_t now_ns) {
  size_t wi = 0U;
  for (size_t i = 0U; i < port->neg_count; i++) {
    if (ps_neg_alive(port->neg[i].armed_at_ns, now_ns)) {
      port->neg[wi++] = port->neg[i];
    } else {
      free(port->neg[i].key);
    }
  }
  port->neg_count = wi;
}

static ps_neg_entry_t *ps_neg_find(ps_port_t *port, femu_conn_ref_t conn, const char *key, size_t klen,
                                   bool is_success, int64_t now_ns) {
  for (size_t i = 0U; i < port->neg_count; i++) {
    ps_neg_entry_t *e = &port->neg[i];
    if (e->is_success == is_success && same_conn(e->conn, conn) &&
        femu_ps_bytes_equal((const uint8_t *)e->key, e->key_len, (const uint8_t *)key, klen)) {
      if (ps_neg_alive(e->armed_at_ns, now_ns)) return e;
    }
  }
  return NULL;
}

static void ps_neg_put(ps_port_t *port, femu_conn_ref_t conn, const char *key, size_t klen,
                       bool is_success, int64_t now_ns) {
  ps_neg_prune(port, now_ns);
  for (size_t i = 0U; i < port->neg_count; i++) {
    ps_neg_entry_t *e = &port->neg[i];
    if (e->is_success == is_success && same_conn(e->conn, conn) &&
        femu_ps_bytes_equal((const uint8_t *)e->key, e->key_len, (const uint8_t *)key, klen)) {
      e->armed_at_ns = now_ns;
      return;
    }
  }
  if (femu_ps_neg_evicts(port->neg_count)) {
    free(port->neg[0].key);
    memmove(&port->neg[0], &port->neg[1], (port->neg_count - 1U) * sizeof(*port->neg));
    port->neg_count--;
  }
  if (port->neg_count == port->neg_cap) {
    size_t ncap = femu_ps_next_cap(port->neg_cap, 16U, PS_NEG_MAX_ENTRIES);
    ps_neg_entry_t *nb = realloc(port->neg, ncap * sizeof(*nb));
    if (!nb) return;
    port->neg = nb;
    port->neg_cap = ncap;
  }
  char *kcopy = malloc(klen);
  if (!kcopy) return;
  memcpy(kcopy, key, klen);
  port->neg[port->neg_count++] = (ps_neg_entry_t){conn, kcopy, klen, now_ns, is_success};
}

static femu_product_verdict_t ps_on_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req) {
  ps_port_t *port = (ps_port_t *)ctx;
  femu_ps_reading_t started = read_clocks(srv);
  bool neg_enabled = srv->services.profile.kind == FEMU_PROFILE_STRICT &&
                     srv->services.profile.pubsub_rest_negative_cache;
  femu_slice_t neg_proj = {0}, neg_id = {0};
  bool neg_path = neg_enabled && ps_neg_parse_sub_path(req->path_raw, req->query_raw, &neg_proj, &neg_id);
  char neg_key_buf[512];
  size_t neg_key_len = 0U;
  if (neg_path && femu_ps_neg_key_fits(neg_proj.len, neg_id.len)) {
    memcpy(neg_key_buf, neg_proj.ptr, neg_proj.len);
    neg_key_buf[neg_proj.len] = '\0';
    memcpy(neg_key_buf + neg_proj.len + 1U, neg_id.ptr, neg_id.len);
    neg_key_len = neg_proj.len + 1U + neg_id.len;
  } else {
    neg_path = false;
  }
  uint32_t method = femu_ps_neg_method(req->method.ptr, req->method.len);
  bool neg_hit = femu_ps_neg_looks_up(neg_path, method) &&
                 ps_neg_find(port, conn, neg_key_buf, neg_key_len, false, started.logical) != NULL;

  femu_ps_rest_request_t request;
  memset(&request, 0, sizeof(request));
  request.method = req->method;
  request.path = req->path_raw;
  request.query = req->query_raw;
  request.headers = req->headers;
  request.header_count = req->header_count;
  request.body = req->body;
  request.neg_cached_404 = neg_hit;
  request.neg_resource_id = neg_id;
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  femu_ps_rest_handle(&port->svc, &request, started, &reply);
  bool armable = neg_path && !neg_hit && (method == 1U || method == 2U) && reply.status == 404U;
  bool exempt = armable && ps_neg_find(port, conn, neg_key_buf, neg_key_len, true, started.logical) != NULL;
  uint32_t record = femu_ps_neg_record(neg_path, neg_hit, method, reply.status, exempt);
  if (record == 1U) {
    ps_neg_put(port, conn, neg_key_buf, neg_key_len, true, started.logical);
  } else if (record == 2U) {
    ps_neg_put(port, conn, neg_key_buf, neg_key_len, false, started.logical);
  }
  port->delivery_stale = true;
  if (reply.may_wait) {
    held_pull_t *h = hold_copy(&request, conn, req->keep_alive);
    if (h != NULL && held_add(port, h)) {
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

static void streams_poll(femu_server_t *srv);

/* Runs the waiting REST Pulls. */
static void held_pulls_run(femu_server_t *srv, ps_port_t *port, femu_ps_reading_t at) {
  for (size_t i = 0U; i < port->held_count;) {
    held_pull_t *h = port->held[i];
    femu_ps_rest_request_t request = held_request(h);
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
#ifdef FEMU_TEST_ALLOC_COUNTERS
    atomic_fetch_add_explicit(&s_pull_runs, 1U, memory_order_relaxed);
#endif
    femu_ps_rest_handle(&port->svc, &request, at, &reply);
    if (reply.may_wait) {
      femu_ps_rest_reply_free(&h->last);
      h->last = reply;
      i++;
      continue;
    }
    port->held[i] = port->held[--port->held_count];
    send_reply(srv, h->conn, &reply, h->keep_alive);
    femu_ps_rest_reply_free(&reply);
    held_free(h);
  }
}

/* Runs the waiting Pulls when something may have come for them: a request, a message published or leased by any other
 * path, a lease or a retry time that lapses, or the recheck. The runs and the next lapse share one reading of the
 * clocks, so that a lease which lapses in between is seen by the one or the other. */
static void pulls_tick(femu_server_t *srv, ps_port_t *port, uint64_t now) {
  if (port->held_count == 0U && port->pull_count == 0U) return;
  const femu_ps_broker_t *broker = femu_ps_registry_broker(port->svc.reg);
  if (port->delivery_stale || broker->message_counter != port->seen_messages || broker->ack_rng != port->seen_leases) {
    port->pulls_stale = true;
  }
  bool due = femu_ps_pull_wake_due(port->pulls_stale, now, port->pulls_run_ms,
                                   femu_ps_pull_wake_spacing(port->held_count + port->pull_count),
                                   port->pulls_lapse_ms, port->pulls_run_ms + PULL_RECHECK_MS);
  femu_ps_reading_t at = read_clocks(srv);
  if (due) {
    /* A run may publish to a dead letter topic: the count before the runs makes the next tick look again. */
    port->seen_messages = broker->message_counter;
    port->pulls_stale = false;
    port->pulls_run_ms = now;
    held_pulls_run(srv, port, at);
  }
  grpc_pulls_tick(srv, port, now, at, due);
  if (due) {
    femu_ps_times_t times = femu_ps_service_times(&port->svc, at);
    int64_t lapse;
    port->pulls_lapse_ms = femu_ps_next_deadline(port->svc.reg, times, &lapse)
                               ? femu_ps_pull_wake_ms(now, times.delivery, lapse) : UINT64_MAX;
    port->seen_leases = broker->ack_rng;
  }
}

static void ps_on_tick(femu_server_t *srv, void *ctx, uint64_t tick_ms) {
  ps_port_t *port = (ps_port_t *)ctx;
  port->tick_ms = tick_ms;
  uint64_t now = tick_ms;
  if (femu_ps_forward_due(port->svc.forwarding, now, port->next_forward_ms)) {
    port->next_forward_ms = now + 100U;
    port->svc.forward_tick = true;
    femu_ps_service_retry_dead_letters(&port->svc, read_clocks(srv));
    port->svc.forward_tick = false;
  }
  pulls_tick(srv, port, now);
  bool due = femu_ps_clock_poll_due(port->delivery_stale, now, port->next_delivery_poll_ms);
  if (due) {
    port->delivery_stale = false;
    port->next_delivery_poll_ms = now + DELIVERY_POLL_MS;
    streams_poll(srv);
  }
  bool rescan = femu_ps_pusher_take_rescan(port->pusher);
  femu_ps_pusher_tick(port->pusher, read_clocks(srv), now, due || rescan);
}

/* The 20 s bound: the last empty answer goes out (`pull_unary` returns it at the deadline). */
static void ps_on_hold_expired(femu_server_t *srv, void *ctx, femu_conn_ref_t conn) {
  ps_port_t *port = (ps_port_t *)ctx;
  for (size_t i = 0U; i < port->held_count; i++) {
    if (!same_conn(port->held[i]->conn, conn)) continue;
    held_pull_t *h = port->held[i];
    port->held[i] = port->held[--port->held_count];
    send_reply(srv, conn, &h->last, h->keep_alive);
    held_free(h);
    return;
  }
}

/* A client that goes away stops its Pull from polling, so nothing more is leased for it. */
static void ps_on_close(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, void *conn_user) {
  (void)srv;
  (void)conn_user;
  ps_port_t *port = (ps_port_t *)ctx;
  size_t wi = 0U;
  for (size_t i = 0U; i < port->neg_count; i++) {
    if (femu_ps_same_conn(port->neg[i].conn.index, port->neg[i].conn.gen, conn.index, conn.gen)) {
      free(port->neg[i].key);
    } else {
      port->neg[wi++] = port->neg[i];
    }
  }
  port->neg_count = wi;
  for (size_t i = 0U; i < port->held_count; i++) {
    if (!femu_ps_same_conn(port->held[i]->conn.index, port->held[i]->conn.gen, conn.index, conn.gen)) continue;
    held_remove(port, i);
    return;
  }
}

static const femu_grpc_stream_route_t k_grpc_routes[] = {
    {PULL_PATH, grpc_pull_open, grpc_pull_message, grpc_pull_half_close, NULL, grpc_pull_end},
    {STREAMING_PULL_PATH, stream_open, stream_message, stream_half_close, stream_notify, stream_end_state},
};

/* The reference wakes a stream on a publication, a budget change or the next lease deadline (with a 1 s safety
 * recheck), and a push subscription on a publication or when its deferral is due. Here every stream and every push
 * subscription is looked at right after a request that may have changed something, and every 25 ms otherwise, which
 * covers lapsed leases, retry and push backoffs, and written-out budgets. */
static void streams_poll(femu_server_t *srv) { femu_server_grpc_stream_notify(srv, &k_grpc_routes[1]); }

const femu_product_ops_t femu_ps_product_ops = {
    .name = "pubsub",
    .grpc_streams = k_grpc_routes,
    .grpc_stream_count = sizeof(k_grpc_routes) / sizeof(k_grpc_routes[0]),
    .grpc_unary = ps_grpc_unary,
    /* rest.rs `MAX_JSON_BYTES`: the strict bound is checked in the handler, so the port admits the larger one. */
    .max_body_bytes = FEMU_PS_REST_MAX_JSON_BYTES + 1U,
    .google_api = true,
    /* The handler's own answer to a body over the strict bound (`femu_ps_rest_handle`), for one the port does not admit. */
    .strict_large_body = "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Request payload size exceeds the limit: 10485760 "
                         "bytes.\",\n    \"status\": \"INVALID_ARGUMENT\"\n  }\n}\n",
    .hold_ms = PULL_WAIT_MS,
    .create = ps_create,
    .destroy = ps_destroy,
    .on_request = ps_on_request,
    .on_hold_expired = ps_on_hold_expired,
    .on_close = ps_on_close,
    .on_tick = ps_on_tick,
};
