#ifndef FEMU_PRODUCT_PORT_H
#define FEMU_PRODUCT_PORT_H

#include "femu_conn_ref.h"
#include "femu_product_stream_policy.h"

/* Product ports: the plumbing a product with its own port (Realtime Database on 9000, Pub/Sub on 8085) needs and the
 * shared ports do not have. A product describes itself with `femu_product_ops_t` and is listed in
 * `femu_server_config_t.product_ports`; the server then accepts its connections into their own quota of the pool and
 * hands them here. What this layer adds:
 *
 * - HTTP/1 requests after the server's guards (Host against DNS rebinding, a foreign `Origin` refused 403 `forbidden
 *   origin`, as the reference's `server.rs` `answer` does before WebSocket upgrades and long polling).
 * - Answers that outlive the request handler: a held request answered later (long polling), and a streamed answer
 *   whose head goes out first and whose chunks follow (server-sent events, chunked transfer).
 * - WebSocket (RFC 6455) after an upgrade the product accepts: frames are decoded, unmasked and reassembled here
 *   (`femu_ws.h`), pings are answered, a close is echoed, and a violation closes the connection with its code.
 * - HTTP/2 (`h2c`) on the same port, with the product's gRPC routes (`femu_server.h`).
 * - Deadlines: an unfinished request head or body older than `header_timeout_ms` closes the connection (slowloris), a
 *   silent WebSocket closes after `ws_idle_ms` (reference `realtime_idle`), and a held request reaches
 *   `on_hold_expired` at its deadline.
 *
 * Connections are named by `femu_conn_ref_t`, which stays valid until the connection closes; every function below
 * refuses a stale reference (false) instead of touching a reused slot. Callbacks run on the reactor thread. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_server.h"
#include "femu_ws.h"

/* Defaults the ops' zero values stand for (reference `fireemu-adapter-database/src/server.rs` `ServerConfig`). The
 * connection quota is the CLI's own default for the shared ports (FEMU_CLI_MAX_CONNS), so parallel test suites that keep
 * one WebSocket per client reach neither first. */
#define FEMU_PRODUCT_DEFAULT_MAX_CONNS 1024U
#define FEMU_PRODUCT_DEFAULT_MAX_BODY_BYTES (16U * 1024U * 1024U)
#define FEMU_PRODUCT_DEFAULT_WS_MAX_MESSAGE (16U * 1024U * 1024U)
#define FEMU_PRODUCT_DEFAULT_HEADER_TIMEOUT_MS 30000U
#define FEMU_PRODUCT_DEFAULT_WS_IDLE_MS 120000U
#define FEMU_PRODUCT_DEFAULT_HOLD_MS 90000U
/* What a connection may queue for its client before it is closed as too slow. */
#define FEMU_PRODUCT_DEFAULT_MAX_PENDING_BYTES (64U * 1024U * 1024U)

typedef enum {
  FEMU_PRODUCT_REPLIED = 0, /* a whole answer was sent (`femu_product_reply`); the next request is read */
  FEMU_PRODUCT_HELD,        /* no answer yet: the request is held until `femu_product_reply` or its deadline */
  FEMU_PRODUCT_STREAMING,   /* `femu_product_stream_begin` sent the head; chunks follow until `femu_product_stream_end` */
  FEMU_PRODUCT_UPGRADED,    /* `femu_product_ws_accept` switched the connection to WebSocket */
  FEMU_PRODUCT_DECLINED     /* not served: the port answers 404 */
} femu_product_verdict_t;

typedef enum {
  FEMU_PRODUCT_CONN_HTTP1 = 0, /* reading requests */
  FEMU_PRODUCT_CONN_HELD,
  FEMU_PRODUCT_CONN_STREAMING,
  FEMU_PRODUCT_CONN_WEBSOCKET,
  FEMU_PRODUCT_CONN_H2C
} femu_product_conn_mode_t;

typedef struct femu_product_ops {
  const char *name;
  size_t max_conns;           /* this port's connection quota (0 = the server's configured `max_conns`, else
                               * FEMU_PRODUCT_DEFAULT_MAX_CONNS) */
  size_t max_body_bytes;      /* HTTP/1 request body limit (0 = FEMU_PRODUCT_DEFAULT_MAX_BODY_BYTES) */
  size_t strict_max_body_bytes; /* Strict override when nonzero */
  bool google_api;            /* production serves this port behind the Google front end, whose target limit strict applies */
  const char *strict_large_body; /* strict: the JSON of the 400 for a body over the limit (NULL = the 413 every profile gives) */
  size_t ws_max_message;      /* WebSocket frame and message limit (0 = FEMU_PRODUCT_DEFAULT_WS_MAX_MESSAGE) */
  size_t max_pending_bytes;   /* queued output per connection (0 = FEMU_PRODUCT_DEFAULT_MAX_PENDING_BYTES) */
  size_t max_retained_initial_bytes; /* capacity of owned stream bodies across this port (0 disables retention) */
  femu_slice_t stream_keepalive;      /* static frame data for timed HTTP streams */
  uint32_t stream_keepalive_ms;       /* interval on the product clock (0 disables periodic output) */
  uint32_t stream_keepalive_capacity; /* waiting owned chunks and keepalives before the stream ends */
  uint32_t header_timeout_ms; /* 0 = FEMU_PRODUCT_DEFAULT_HEADER_TIMEOUT_MS */
  uint32_t ws_idle_ms;        /* 0 = FEMU_PRODUCT_DEFAULT_WS_IDLE_MS */
  uint32_t hold_ms;           /* 0 = FEMU_PRODUCT_DEFAULT_HOLD_MS */
  uint32_t h2_max_streams;    /* concurrent HTTP/2 streams per connection (0 = the server's) */

  /* The product's context, made at server start and freed at its end (both optional). */
  void *(*create)(femu_server_t *srv);
  void (*destroy)(void *ctx);
  /* A complete HTTP/1 request that passed the guards. The handler answers with one of the functions below and says
   * which it did; answering nothing with FEMU_PRODUCT_REPLIED closes the connection. */
  femu_product_verdict_t (*on_request)(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, const femu_http1_req_t *req);
  /* A complete text or binary WebSocket message (pings, pongs and closes are handled here). */
  void (*on_ws_message)(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, femu_ws_msg_kind_t kind,
                        femu_slice_t payload);
  /* A held request reached its deadline; answer it now (`femu_product_reply`) or the connection is closed. */
  void (*on_hold_expired)(femu_server_t *srv, void *ctx, femu_conn_ref_t conn);
  /* A stream stopped accepting frames. If set, the callback takes the connection's user state while frames drain. */
  void (*on_stream_exhausted)(void *ctx, void *conn_user);
  /* The connection closed, for any reason (once per connection of the port). The reference is already stale. */
  void (*on_close)(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, void *conn_user);
  /* Once per reactor turn, with the monotonic time in milliseconds. */
  void (*on_tick)(femu_server_t *srv, void *ctx, uint64_t now_ms);
  /* gRPC on the same port (`h2c`): stream routes, and one unary entry (NULL = every unary method UNIMPLEMENTED). */
  const femu_grpc_stream_route_t *grpc_streams;
  size_t grpc_stream_count;
  femu_server_grpc_unary_route_fn_t grpc_unary;
} femu_product_ops_t;

/* --- Answers --- */

/* A whole answer (`Content-Length` framing). Ends a hold, after which the next pipelined request is read. */
bool femu_product_reply(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                        const char *content_type, const femu_http_header_t *headers, size_t header_count,
                        femu_slice_t body, bool keep_alive);

/* Queue a held answer during dispatch, then resume pipelined input once the caller has committed its state. */
bool femu_product_queue_held(femu_server_t *srv, femu_conn_ref_t conn, const char *type, femu_slice_t body);
void femu_product_resume_held(femu_server_t *srv, femu_conn_ref_t conn);
uint64_t femu_product_now_ms(void);

/* Holds the current request (call from `on_request`, then return FEMU_PRODUCT_HELD); `hold_ms` 0 = the port's. */
bool femu_product_hold(femu_server_t *srv, femu_conn_ref_t conn, uint32_t hold_ms);

/* A streamed answer: the head with `Transfer-Encoding: chunked`, then chunks, then the last chunk. */
bool femu_product_stream_begin(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                               const char *content_type, const femu_http_header_t *headers, size_t header_count);
/* Queues the complete initial chunk with the head before flushing. The close policy advertises and closes only
 * when the entity ends; implicit persistence omits the keep-alive header. */
bool femu_product_stream_begin_initial(femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason,
                                      const char *content_type, const femu_http_header_t *headers, size_t header_count,
                                      femu_product_stream_connection_t connection, femu_slice_t initial);
typedef enum {
  FEMU_PRODUCT_INITIAL_STARTED,
  FEMU_PRODUCT_INITIAL_FAILED,
  FEMU_PRODUCT_INITIAL_LIMIT
} femu_product_initial_result_t;

/* Uses the request's HTTP minor version and the reference's uppercase initial chunk size. When the initial body
 * cannot be queued whole, takes its malloc-compatible allocation and clears *bytes. LIMIT leaves the request
 * unanswered and ownership with the caller. Chunks and end refuse until the retained frame is fully queued. */
femu_product_initial_result_t femu_product_stream_begin_owned_initial(
    femu_server_t *srv, femu_conn_ref_t conn, uint16_t status, const char *reason, const char *content_type,
    const femu_http_header_t *headers, size_t header_count, femu_product_stream_connection_t connection,
    uint8_t **bytes, size_t len, size_t capacity);
/* Enqueue one complete owned chunk in FIFO order with timed frames. Success clears *owner. Failure leaves
 * ownership with the caller, who ends a stream that can no longer deliver its updates. */
bool femu_product_stream_enqueue_owned(femu_server_t *srv, femu_conn_ref_t conn, uint8_t **owner,
                                       size_t len, size_t capacity);
/* Stop accepting new frames, drain those already accepted, then send the final chunk and close. */
void femu_product_stream_exhaust(femu_server_t *srv, femu_conn_ref_t conn);
/* Stop accepting frames and end after the accepted queue drains, preserving the admitted connection policy. */
void femu_product_stream_finish_queued(femu_server_t *srv, femu_conn_ref_t conn);
bool femu_product_stream_chunk(femu_server_t *srv, femu_conn_ref_t conn, femu_slice_t data);
/* One server-sent event (`event:` line when `event` is not empty, one `data:` line per line of `data`). */
bool femu_product_sse_event(femu_server_t *srv, femu_conn_ref_t conn, const char *event, femu_slice_t data);
bool femu_product_stream_end(femu_server_t *srv, femu_conn_ref_t conn);

/* Check browser metadata before routing requests on shared and dedicated ports. */
bool femu_product_origin_forbidden(const femu_http1_req_t *req, bool document_route, bool object_route);

/* --- WebSocket --- */

/* `GET` with `Upgrade: websocket` (reference `is_websocket_upgrade`, less the path, which is the product's). */
bool femu_product_is_ws_upgrade(const femu_http1_req_t *req);
/* Answers the upgrade: 101 with `Sec-WebSocket-Accept`, or, without a `Sec-WebSocket-Key`, 400
 * `Missing Sec-WebSocket-Key.` (then false, and the handler returns FEMU_PRODUCT_REPLIED). */
bool femu_product_ws_accept(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req);
bool femu_product_ws_send(femu_server_t *srv, femu_conn_ref_t conn, uint8_t opcode, femu_slice_t payload);
/* Sends a close frame with `code` (0 = none) and closes once it is written. */
bool femu_product_ws_close(femu_server_t *srv, femu_conn_ref_t conn, uint16_t code);
/* Drain queued application frames without appending a Close frame. */
void femu_product_ws_finish(femu_server_t *srv, femu_conn_ref_t conn);

/* --- The connection --- */

bool femu_product_close(femu_server_t *srv, femu_conn_ref_t conn);
/* The product's own per-connection pointer (NULL for a stale reference). */
void **femu_product_conn_user(femu_server_t *srv, femu_conn_ref_t conn);
bool femu_product_conn_mode(const femu_server_t *srv, femu_conn_ref_t conn, femu_product_conn_mode_t *out);
size_t femu_product_conn_pending_bytes(const femu_server_t *srv, femu_conn_ref_t conn);
/* The connections of product port `port_index` now open. */
size_t femu_product_port_conn_count(const femu_server_t *srv, size_t port_index);

/* --- The server's side (called from `femu_server.c` only) --- */

bool femu_product_port_on_accept(femu_server_t *srv, femu_conn_t *c, size_t port_index);
void femu_product_port_on_readable(femu_server_t *srv, femu_conn_t *c);
void femu_product_port_on_conn_close(femu_server_t *srv, femu_conn_t *c);
void femu_product_port_on_output_drained(femu_server_t *srv, femu_conn_t *c);
/* The output a WebSocket connection may have pending before its next frame; 0 for any other connection. */
size_t femu_product_port_ws_pending_limit(const femu_server_t *srv, const femu_conn_t *c);
/* A response over the queue limit is out: read the requests that waited behind it. */
void femu_product_port_resume_input(femu_server_t *srv, femu_conn_t *c);
void femu_product_port_tick(femu_server_t *srv);
/* Replaces the monotonic millisecond clock the deadlines read (NULL restores it), so tests step time exactly. */
void femu_product_port_set_clock(uint64_t (*now_ms)(void));
const femu_grpc_stream_route_t *femu_product_port_stream_route(const femu_server_t *srv, const femu_conn_t *c,
                                                               femu_slice_t path);

#endif
