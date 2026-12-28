#ifndef FEMU_FS_WEBCHANNEL_H
#define FEMU_FS_WEBCHANNEL_H

/* The `WebChannel` transport of Firestore's `Listen` and `Write` streams, as the Firebase web SDK uses it in browsers
 * (`/google.firestore.v1.Firestore/{Listen,Write}/channel`). Reference: `crates/fireemu-adapter-grpc/src/webchannel.rs`
 * (the `Hub`) and `serve.rs` `channel_call` (the body bound).
 *
 * - handshake: `POST ...?database=...&VER=8&RID=<n>` (no `SID`) with the form `count=1&ofs=0&req0___data__=<json>`;
 *   the answer carries `X-HTTP-Session-Id` and the chunk `[[0,["c","<sid>","",8,12,30000]]]`;
 * - forward channel: `POST ...?SID=<sid>&RID=<n>&AID=<acked>` with more `reqN___data__` maps, delivered in map-id
 *   order (retries and reordering tolerated); the answer is `[<back channel attached>,<last array id>,0]`;
 * - back channel: `GET ...?SID=<sid>&RID=rpc&AID=<acked>` answers the arrays after `AID`, `<len>\n[[<id>,<payload>],...]`,
 *   or waits for one (`TO` milliseconds with `CI=1`, else the keep-alive) and answers `[[<id>,["noop"]]]`;
 * - `TYPE=terminate` ends the session.
 *
 * Chunk lengths count UTF-16 code units. Sessions are bound to the stream kind and `Origin` they were opened with,
 * named by 128 random bits from the operating system, capped in number, size and idle time.
 *
 * This file keeps the hub; `femu_server.c` routes the channel paths here, applies the body bound, and holds a back
 * channel's HTTP/1 response until the hub completes it (through the send callback). Everything runs on the reactor
 * thread. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "femu_wire.h"

/* The largest form body a profile accepts (reference `max_form_bytes`): production accepted 12,582,912 bytes on a
 * valid session and refused 16,777,216, so strict accepts everything below the refusal; the official emulator
 * accepts 16 MiB and refuses one more byte. */
#define FEMU_WC_MAX_FORM_BYTES_STRICT 16777215U
#define FEMU_WC_MAX_FORM_BYTES_EMULATOR 16777216U
/* How much of an over-bound body is read and discarded before answering (`MAX_FORM_DRAIN_BYTES`). */
#define FEMU_WC_MAX_FORM_DRAIN_BYTES (64U * 1024U * 1024U)
#define FEMU_WC_MAX_SESSIONS 256U
#define FEMU_WC_LISTEN_MAX_BYTES (32U * 1024U * 1024U)
#define FEMU_WC_LISTEN_MAX_ARRAYS 32768U
#define FEMU_WC_MAX_QUEUED_ARRAYS 4096U
#define FEMU_WC_MAX_OUTBOUND_ARRAY_BYTES (2U * 1024U * 1024U)
#define FEMU_WC_MAX_UNACKNOWLEDGED_BYTES (16U * 1024U * 1024U)
#define FEMU_WC_MAX_BACKCHANNEL_BATCH_BYTES (4U * 1024U * 1024U)
#define FEMU_WC_MAX_PROCESS_UNACKNOWLEDGED_BYTES (64U * 1024U * 1024U)
#define FEMU_WC_MAX_MAPS_PER_REQUEST 1000U
#define FEMU_WC_MAX_BUFFERED_MAP_BYTES (128U * 1024U * 1024U)
#define FEMU_WC_SESSION_IDLE_TTL_MS 120000U
#define FEMU_WC_TERMINAL_DELIVERY_TTL_MS 120000U
#define FEMU_WC_LONG_POLL_WAIT_MS 30000U
#define FEMU_WC_LONG_POLL_MIN_MS 1000U
#define FEMU_WC_LONG_POLL_MAX_MS 60000U
#define FEMU_WC_KEEPALIVE_MS 30000U
/* An `Origin` or `Authorization` a session keeps (longer ones are refused at the handshake). */
#define FEMU_WC_MAX_ORIGIN_BYTES 256U
#define FEMU_WC_MAX_AUTHORIZATION_BYTES 8192U

/* Production's answer to a request for a session it does not have: HTTP 400 with the first 400 characters of
 * Google's HTML error page (reference `STRICT_UNKNOWN_SESSION_BODY`), and the official emulator's text. */
extern const char femu_wc_strict_unknown_session_body[];
extern const char femu_wc_emulator_unknown_session_body[];

/* --- The codec (pure) --- */

/* Count all instances, including repeated WebChannel fields, before authorizing the request. */
uint32_t femu_fs_assertion_request(const femu_http_header_t *headers, size_t count, const femu_http1_req_t *channel,
                                    femu_arena_t *arena, const char token[65], bool port, bool worker, bool exact);

/* Match the exact Listen and Write channel paths. */
bool femu_wc_channel_path(femu_slice_t path, bool *is_listen);

/* UTF-16 code units of well-formed UTF-8 (a four-byte scalar is two units, every other scalar one). */
uint64_t femu_wc_utf16_units(const uint8_t *text, size_t len);

/* Decimal digits of `value` (1 for 0). */
size_t femu_wc_decimal_digits(uint64_t value);

/* Rust's `u64::from_str`: an optional `+`, then one or more ASCII digits, no overflow. */
bool femu_wc_parse_u64(femu_slice_t text, uint64_t *out);

/* `<utf16 units of text>\n<text>` in `arena`. */
bool femu_wc_frame(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out);

/* The decoded value of `key` in the `k=v&k=v` text `form` (`webchannel.rs` `parse_form`: empty pairs skipped, a pair
 * without `=` has the empty value, the last duplicate wins, keys and values percent-decoded with `+` as a space and
 * malformed escapes kept). `false` when absent or memory ran out. */
bool femu_wc_form_get(femu_slice_t form, const char *key, femu_arena_t *arena, femu_slice_t *out);
/* Distinguishes a missing field from allocation failure. */
bool femu_wc_form_get_checked(femu_slice_t form, const char *key, femu_arena_t *arena, bool *present, femu_slice_t *out);

/* --- The hub --- */

typedef enum { FEMU_WC_LISTEN = 0, FEMU_WC_WRITE = 1 } femu_wc_kind_t;

typedef struct {
  femu_wc_kind_t kind;
  femu_slice_t method;        /* `GET`, `POST`, ... */
  femu_slice_t query;         /* the raw query, without `?` */
  femu_slice_t body;          /* the form body */
  femu_slice_t origin;        /* the one loopback `Origin`, or empty */
  femu_slice_t authorization; /* the `Authorization` header, or empty */
  const femu_http1_req_t *http; /* Original headers, borrowed during dispatch. */
  bool worker_firestore;
  bool assertion_session;
} femu_wc_request_t;

typedef enum {
  FEMU_WC_REPLY_FULL = 0, /* answer now with the reply */
  FEMU_WC_REPLY_HOLD = 1  /* a back channel: the hub keeps the connection and completes it through the send callback */
} femu_wc_action_t;

typedef struct {
  femu_wc_action_t action;
  bool streaming;
  uint16_t status;
  const char *reason;
  const char *content_type; /* NULL: no `Content-Type` */
  femu_slice_t session_id;  /* `X-HTTP-Session-Id` when not empty */
  femu_slice_t body;
} femu_wc_reply_t;

typedef struct femu_wc_hub femu_wc_hub_t;

/* Sends a batch (HOLD) or completes a held back channel (FULL): `conn` and `conn_gen` are what `femu_wc_handle` was given, `origin` is the one its
 * request carried. The callback answers the connection (or ignores it when it is gone). */
typedef void (*femu_wc_send_fn)(void *ctx, void *conn, uint64_t conn_gen, femu_slice_t origin, bool keep_alive,
                                const femu_wc_reply_t *reply);

/* Draws `len` random bytes; `false` when the source failed (the session is then refused, never weakened). */
typedef bool (*femu_wc_random_fn)(void *ctx, uint8_t *out, size_t len);

typedef struct femu_wc_session femu_wc_session_t;

typedef bool (*femu_wc_access_fn)(void *ctx, femu_wc_session_t *s, const femu_wc_request_t *req,
                                   bool opening, femu_arena_t *arena, uint32_t *code, const char **message);
void femu_wc_set_access_hook(femu_wc_hub_t *hub, femu_wc_access_fn hook, void *ctx);

typedef void (*femu_wc_visit_fn)(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s);
void femu_wc_visit_sessions(femu_wc_hub_t *hub, femu_wc_kind_t kind, femu_wc_visit_fn visit, void *ctx);

/* The stream a session carries. `deliver` gets each forward-channel map in map-id order, parsed as JSON (its text);
 * it answers through `femu_wc_session_push`, and `false` with `*code` and `*message` ends the stream with that error
 * (delivered as the last array). `closed` runs once when the session ends, to free what the stream kept. */
typedef struct {
  bool (*deliver)(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t json, uint64_t now_ms,
                  uint32_t *code, const char **message);
  void (*closed)(void *ctx, femu_wc_session_t *s);
  void *ctx;
} femu_wc_stream_ops_t;

/* A hub for the profile (`strict`: production's refusals and wire shapes). `random` NULL uses the operating
 * system's CSPRNG. `streams` NULL ends each stream at its first map with UNIMPLEMENTED. NULL when memory ran out. */
femu_wc_hub_t *femu_wc_hub_create(bool strict, femu_wc_send_fn send, void *send_ctx, femu_wc_random_fn random,
                                  void *random_ctx, const femu_wc_stream_ops_t *streams);

/* Lowers the bound on out-of-order map bytes a session retains (`MAX_BUFFERED_MAP_BYTES`), for tests. */
void femu_wc_hub_set_map_byte_limit(femu_wc_hub_t *hub, size_t limit);
/* Ends every session; held back channels are not answered (their connections are closing too). */
void femu_wc_hub_destroy(femu_wc_hub_t *hub);

/* The body bound of the profile (`max_form_bytes`). */
size_t femu_wc_max_form_bytes(const femu_wc_hub_t *hub);

/* Handles one request. `conn`/`conn_gen` name the connection a held back channel is answered on (`keep_alive`: its
 * request's). The reply's slices live in `arena`. */
void femu_wc_handle(femu_wc_hub_t *hub, const femu_wc_request_t *req, uint64_t now_ms, void *conn, uint64_t conn_gen,
                    bool keep_alive, femu_arena_t *arena, femu_wc_reply_t *reply);

/* The answer to a body over the bound (`Hub::oversized_form`): strict ends the Write session named by the query's `SID`
 * (of the same kind and origin) and answers the unknown-session page. Listen forms with unread headers cannot identify
 * the assertion mode and leave sessions intact. The emulator profile keeps all sessions and answers an empty 413. */
void femu_wc_oversized(femu_wc_hub_t *hub, femu_wc_kind_t kind, femu_slice_t query, femu_slice_t origin,
                       femu_arena_t *arena, femu_wc_reply_t *reply);

/* Answers the held back channels that are due at `now_ms` (a keep-alive or a long poll's end) and closes the
 * sessions that are idle or whose terminal delivery expired. */
void femu_wc_tick(femu_wc_hub_t *hub, uint64_t now_ms);

/* `conn` closed: a back channel held on it is released without an answer. */
void femu_wc_conn_closed(femu_wc_hub_t *hub, const void *conn, uint64_t now_ms);

/* Observation for tests and diagnostics. */
size_t femu_wc_session_count(const femu_wc_hub_t *hub);

/* --- The stream side (what the session's `Listen` or `Write` stream produced) --- */

femu_wc_kind_t femu_wc_session_kind(const femu_wc_session_t *s);
/* The project the opening request's `database` named, and the `Authorization` it presented (init headers first). */
femu_slice_t femu_wc_session_project(const femu_wc_session_t *s);
femu_slice_t femu_wc_session_authorization(const femu_wc_session_t *s);
/* What the stream keeps (freed by its `closed`). */
void *femu_wc_session_stream_state(const femu_wc_session_t *s);
void femu_wc_session_set_stream_state(femu_wc_session_t *s, void *state);

/* Appends one numbered array `[<aid>,<payload>]` (`Session::push`); `false` when the session cannot take it (ended,
 * terminated, or over a bound), which ends the stream. */
bool femu_wc_session_push(femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t payload, uint64_t now_ms);

/* Ends the stream with the Google error envelope of `grpc_code` and `message` as its last array (the stream task's
 * error, `spawn_stream`'s pump). */
void femu_wc_session_fail(femu_wc_hub_t *hub, femu_wc_session_t *s, uint32_t grpc_code, const char *message,
                          uint64_t now_ms);
/* Discards queued arrays before emitting a terminal error. */
void femu_wc_session_refuse(femu_wc_hub_t *hub, femu_wc_session_t *s, uint32_t code, const char *message,
                            uint64_t now_ms);

#endif
