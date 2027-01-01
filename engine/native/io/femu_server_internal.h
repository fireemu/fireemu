#ifndef FEMU_SERVER_INTERNAL_H
#define FEMU_SERVER_INTERNAL_H
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_http_drain_policy.h"
#include "femu_control_diagnostics.h"
#include "femu_serde_json.h"
#include "femu_server.h"
#include "femu_grpc_diag.h"
#include "femu_ui.h"
#include "femu_hosting.h"
#include "femu_remote_config.h"
#include "femu_rc_route.h"
#include "femu_logging_emulator.h"
#include "femu_restore_reply.h"
#include "femu_auth_artifact_import.h"
#include "femu_config_port_source.h"
#include "femu_listener_policy.h"
#include "femu_product_registry.h"
#include "femu_listen_backlog.h"
#include "femu_grpc_appcheck_context.h"
#include "femu_storage_http_budget.h"
#include "femu_storage_requests.h"
#include "femu_gfe_page.h"

static inline size_t request_method_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] == 32 || s[return] == 13 || s[return] == 10))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] != 32 && s[j] != 13 && s[j] != 10)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] != 32 && s[j] != 13 && s[j] != 10)))
    _decreases(n - i)
  {
    if (s[i] == 32 || s[i] == 13 || s[i] == 10) return i;
    i++;
  }
  return i;
}

/* A project ID byte: a lowercase letter, a digit or '-'. */
#define FEMU_PROJECT_ID_BYTE(c) (((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 45)

/* Whether `s[0..len)` is a project ID: 1 to 63 bytes of lowercase letters, digits and '-', not starting or ending
 * with '-'. */
static inline bool server_project_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 63 && s[0] != 45 && s[len - 1] != 45 &&
                      !_exists(size_t j, j < len && !FEMU_PROJECT_ID_BYTE(s[j]))))
{
  if (len == 0U || len > 63U || s[0] == 45U || s[len - 1U] == 45U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(!_exists(size_t j, j < i && !FEMU_PROJECT_ID_BYTE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_PROJECT_ID_BYTE(s[i])) return false;
    i++;
  }
  return true;
}

/* The capacity a growing buffer takes to hold `need` bytes: the current one when it already does; otherwise the
 * current one (4096 when empty) doubled until it holds `need`, or `max_cap` as soon as doubling would pass it. */
static inline size_t buf_projected_cap(size_t cur_cap, size_t need, size_t max_cap)
  _ensures(need <= cur_cap ==> return == cur_cap)
  _ensures(need > cur_cap ==> (return >= need || return == max_cap))
  _ensures(need > cur_cap ==> (return <= max_cap || (cur_cap == 0 && return == 4096)))
  _ensures(need > cur_cap && return != max_cap ==> (return < 2 * need || (cur_cap == 0 && return == 4096) || return == cur_cap))
{
  if (need <= cur_cap) return cur_cap;
  size_t ncap = cur_cap == 0U ? 4096U : cur_cap;
  while (ncap < need)
    _invariant(ncap >= 1 && need > cur_cap)
    _invariant(ncap == (cur_cap == 0 ? 4096 : cur_cap) || (ncap <= max_cap && ncap < 2 * need))
    _decreases(need > ncap ? need - ncap : 0)
  {
    if (ncap > max_cap / 2U) return max_cap;
    ncap = ncap * 2U;
  }
  return ncap;
}

/* The stream a PRIORITY block depends on: the first four bytes, big-endian, without the exclusive bit. */
static inline uint32_t h2_priority_stream(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3)
  _ensures(return == (b0 % 128) * 16777216 + b1 * 65536 + b2 * 256 + b3)
  _ensures(return <= 2147483647)
{
  return (uint32_t)(b0 % 128U) * 16777216U + (uint32_t)b1 * 65536U + (uint32_t)b2 * 256U + (uint32_t)b3;
}

/* The first stream ID a client may open after `last_sid` (0 when it has opened none): client streams are odd. */
static inline uint32_t h2_gap_low(uint32_t last_sid)
  _requires(last_sid <= 2147483647)
  _ensures(return == (last_sid == 0 ? 1 : last_sid + 2))
{
  return last_sid == 0U ? 1U : last_sid + 2U;
}

/* The ring slot after `slot` among `FEMU_H2_CLIENT_SID_GAPS` (8) gap records. */
static inline uint8_t h2_gap_next(uint8_t slot)
  _requires(slot < 8)
  _ensures(return < 8 && return == (slot == 7 ? 0 : slot + 1))
{
  return slot == 7U ? 0U : (uint8_t)(slot + 1U);
}

/* Whether `sid` is in the skipped range [lo, hi]. */
static inline bool h2_sid_in_gap(uint32_t sid, uint32_t lo, uint32_t hi)
  _ensures(return == (sid >= lo && sid <= hi))
{
  return sid >= lo && sid <= hi;
}

/* After the 16 bytes "application/grpc" of a `len`-byte content type, whose byte 16 is `at16` when there is one:
 * the type is gRPC when it ends there or goes on with '+' or ';'. */
static inline bool grpc_content_type_rest_ok(size_t len, uint8_t at16)
  _requires(len >= 16)
  _ensures(return == (len == 16 || at16 == 43 || at16 == 59))
{
  return len == 16U || at16 == 43U || at16 == 59U;
}

/* The bytes a connection may queue: 64 MiB for a function's answer, else the larger of the Storage object limit
 * and 16 MiB, each with 256 KiB for the head (FEMU_FN_MAX_RESPONSE_BYTES and FEMU_STORAGE_SHARED_BODY_BYTES,
 * checked below). */
static inline uint64_t server_write_limit(bool functions_port, uint64_t storage_cap)
  _requires(storage_cap <= 18446744073709289471ULL)
  _ensures(functions_port ==> return == 67371008)
  _ensures(!functions_port ==> return == (storage_cap > 16777216 ? storage_cap : 16777216) + 262144)
{
  if (functions_port) return 67371008U;
  return (storage_cap > 16777216U ? storage_cap : 16777216U) + 262144U;
}

/* What happens to the read buffer of a connection after a request leaves `rest` bytes in it: 0 keeps it, 1 frees
 * it, 2 shrinks it to `retained`. Only Storage connections give a large buffer back, and only when what is left
 * fits the smaller one. */
static inline uint32_t server_rbuf_after(bool storage, size_t rcap, size_t rest, size_t retained)
  _ensures(return <= 2)
  _ensures(return == 0 == (!storage || rcap <= retained || rest > retained))
  _ensures(return == 1 == (storage && rcap > retained && rest == 0))
{
  if (!storage || rcap <= retained || rest > retained) return 0U;
  return rest == 0U ? 1U : 2U;
}

/* Decide how a read buffer with `roff` consumed bytes and `rlen` unread bytes takes `add` more bytes within
 * `max_buf`: 0 refuses (limit), 1 appends at `roff + rlen` as is, 2 compacts to 0 first so `rcap` suffices,
 * 3 compacts to 0 and grows `rcap` (or allocates when `rcap == 0`). */
static inline uint32_t server_rbuf_append_action(size_t roff, size_t rlen, size_t rcap, size_t max_buf, size_t add)
  _requires(roff <= rcap)
  _requires(rlen <= rcap - roff)
  _ensures(return <= 3)
  _ensures((return == 0) == (rlen > max_buf || add > max_buf - rlen))
  _ensures((return == 1) == (rlen <= max_buf && add <= max_buf - rlen && add <= rcap - roff - rlen))
  _ensures((return == 2) == (rlen <= max_buf && add <= max_buf - rlen && add > rcap - roff - rlen && add <= rcap - rlen))
  _ensures((return == 3) == (rlen <= max_buf && add <= max_buf - rlen && add > rcap - rlen))
{
  if (rlen > max_buf || add > max_buf - rlen) return 0U;
  size_t tail = rcap - roff - rlen;
  if (add <= tail) return 1U;
  size_t free_all = rcap - rlen;
  if (add <= free_all) return 2U;
  return 3U;
}

#ifndef C2PULSE
#include "femu_diagnostic.h"
#include "femu_server_scan.h"

#ifndef _WIN32
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#ifndef _WIN32
#include <netinet/in.h>
#endif
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/uio.h>
#endif
#include <time.h>
#include <unistd.h>

#include "FemuPbWire.h"
#include "femu_appcheck.h"
#include "femu_bearer.h"
#include "femu_auth_keys.h"
#include "femu_crypto.h"
#include "femu_functions_runtime.h"
#include "femu_firebase_json.h"
#include "femu_fn_await.h"
#include "femu_json.h"
#include "femu_control_sessions.h"
#include "femu_diag_bundle.h"
#include "femu_world_clone.h"
#include "femu_shard.h"
#include "femu_ref.h"
#include "femu_event_hub.h"
#include "femu_fault_plan.h"
#include "femu_firestore_admin.h"
#include "femu_tail_paths_ttl.h"
#include "femu_product_port.h"
#include "femu_product_port_decide.h"
#include "femu_hub.h"
#include "femu_storage_config.h"
#include "femu_ps_port.h"
#include "femu_stream_initial.h"
#include "femu_stream_flow.h"
#include "femu_h2_rest.h"
#include "femu_server_decide.h"
#include "femu_h2_pool_rules.h"
#include "femu_pool_asset_rules.h"
#include "femu_fs_assertion_gate.h"
#include "femu_pb_groups.h"
#include "femu_fs_webchannel.h"
#include "femu_referer.h"
#include "femu_diagnostic_policy.h"

#define TAG_LISTEN_CONTROL   ((void *)(uintptr_t)1U)
#define TAG_LISTEN_FIRESTORE ((void *)(uintptr_t)2U)
#define TAG_OWNER_STDIN      ((void *)(uintptr_t)3U)
#define TAG_LISTEN_FUNCTIONS ((void *)(uintptr_t)4U)
#define TAG_WORKER_FIRESTORE ((void *)(uintptr_t)6U)
#define TAG_LISTEN_STORAGE   ((void *)(uintptr_t)5U)
#define TAG_ASSERT_FIRESTORE ((void *)(uintptr_t)8U)
/* 7 is FEMU_WORLD_LOOP_TAG: a test world's own event loop, watched by the root's (femu_world_clone.h). */
/* Product port `i` listens under tag `TAG_LISTEN_PRODUCT_BASE + i`. */
#define TAG_LISTEN_PRODUCT_BASE 16U
#define TAG_IS_LISTEN_PRODUCT(ud) \
  ((uintptr_t)(ud) >= TAG_LISTEN_PRODUCT_BASE && (uintptr_t)(ud) < TAG_LISTEN_PRODUCT_BASE + FEMU_SERVER_MAX_PRODUCT_PORTS)

/* An IPv6 companion listens under its listener's tag plus this: the upper half of the address space, where no user-space
 * pointer lies on the 64-bit targets. */
#define TAG_COMPANION_BASE ((uint64_t)(UINTPTR_MAX / 2U) + 1U)
_Static_assert(FEMU_SERVER_LISTEN_TAGS == TAG_LISTEN_PRODUCT_BASE + FEMU_SERVER_MAX_PRODUCT_PORTS, "listener tags");
_Static_assert(FEMU_HOSTING_TAG + 65536U <= FEMU_COMPANION_TAGS, "a Hosting site's tag has a companion tag");

#define H2_AUTH_SLICE(st) femu_slice_from_bytes((const uint8_t *)((st)->auth_hdr_heap ? (st)->auth_hdr_heap : (st)->auth_hdr_inline), (st)->auth_hdr_len)
#define H2_RECV_WINDOW 1048576U
#define H2_DEFAULT_WINDOW_SIZE 65535LL
#define H2_MAX_WINDOW_SIZE     2147483647LL

typedef enum {
  APPEND_OK = 0,
  APPEND_LIMIT,
  APPEND_OOM
} append_res_t;

typedef struct {
  uint64_t owner;
  bool contended, retry;
} tx_wait_saved_t;
typedef enum {
  ADMIT_OK = 0,
  ADMIT_UNAUTHORIZED_401,
  ADMIT_FORBIDDEN_ORIGIN_403,
  ADMIT_BROWSER_TOKEN_REQUIRED_403
} route_admission_t;
#define FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES 1048576ULL
#define FEMU_CORS_MAX_HEADERS 4U

#if defined(__GNUC__)
#pragma GCC visibility push(hidden)
#endif

/* femu_server.c */
femu_i128_t os_monotonic_ns(void);
femu_i128_t os_realtime_ns(void);
bool fill_random_token_hex(char out_hex[65]);
void on_timer_fired(const femu_timer_entry_t *entry, void *user_ctx);
void warn_listener_rewind(femu_server_t *srv, femu_i128_t before, femu_i128_t after);
femu_clock_err_t publish_clock_transition(femu_server_t *srv, femu_vclock_t *trial, femu_i128_t reading,
                                                 char rfc[FEMU_RFC3339_MAX_BYTES], uint32_t *fired, bool *settled);

/* femu_server_conn.c */
append_res_t buf_append_ex(uint8_t **buf,
                                  size_t *len,
                                  size_t *cap,
                                  size_t max_cap,
                                  const uint8_t *src,
                                  size_t slen);
tx_wait_saved_t tx_wait_prepare(femu_server_t *srv, uint64_t *owner, uint64_t *deadline_ms,
                                       femu_i128_t *virtual_start);
bool tx_wait_settle(femu_server_t *srv, tx_wait_saved_t saved, uint64_t *owner, uint64_t *deadline_ms,
                           femu_i128_t virtual_start);
void h2_stream_release_request_data(femu_server_t *srv, femu_h2_stream_t *st);
void h2_stream_free(femu_server_t *srv, femu_h2_stream_t *st);
femu_h2_stream_t *h2_alloc_stream(femu_conn_t *c, uint32_t sid);
void conn_close(femu_server_t *srv, femu_conn_t *c);
void conn_flush_writes(femu_server_t *srv, femu_conn_t *c);
void on_conn_readable(femu_server_t *srv, femu_conn_t *c);

/* femu_server_routes.c */
void clear_fault_snapshots(femu_server_t *srv);
size_t with_cors_headers(femu_http_header_t out[FEMU_CORS_MAX_HEADERS], femu_slice_t origin);
void send_http1_slice(femu_server_t *srv,
                             femu_conn_t *c,
                             uint16_t status,
                             const char *reason,
                             const char *content_type,
                             const femu_http_header_t *extra_headers,
                             size_t extra_count,
                             femu_slice_t body,
                             bool keep_alive);
void send_http1_json(femu_server_t *srv,
                            femu_conn_t *c,
                            uint16_t status,
                            const char *reason,
                            const char *json_cstr,
                            bool keep_alive);
bool request_token_matches(const femu_server_t *srv, const femu_http1_req_t *req);
bool auth_service_at(const uint8_t *buf, size_t len, size_t at);
const char *server_bucket_project(const void *ctx, femu_slice_t bucket);
bool init_appcheck(femu_server_t *srv, const femu_server_config_t *cfg);
bool serve_appcheck_route(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req);
void handle_control_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req);
bool origin_forbidden(const femu_http1_req_t *req, femu_slice_t *origin, bool product, bool storage_port);
void send_cors_preflight(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool data_port);
bool prepare_data_request(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                                 bool privileged, femu_http1_req_t *scratch, const femu_http1_req_t **out);
femu_i128_t server_auth_now(void *ctx);
void handle_firestore_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool assertion);
void handle_storage_port_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req);

/* femu_server_h2.c */
void flush_all_waiting_h2_streams(femu_server_t *srv, femu_conn_t *c);
void close_bidi_stream_with_status(femu_server_t *srv,
                                          femu_conn_t *c,
                                          femu_h2_stream_t *st,
                                          uint32_t grpc_status,
                                          const char *msg);
void abort_active_h2_bidi_streams(femu_server_t *srv, const femu_conn_t *exclude_flush,
                                         const femu_slice_t *project, const femu_slice_t *database,
                                         bool assertion_only);
bool settle_listen_refresh(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st);
size_t expire_h2_listen_streams(femu_server_t *srv, bool force_all, femu_i128_t now,
                                       const femu_conn_t *exclude_flush);
void notify_active_h2_listen_streams(femu_server_t *srv, const femu_conn_t *exclude_flush);
void process_bidi_stream_data(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, bool buffered_input);
void queue_h2_rest_response(femu_server_t *srv,
                                   femu_conn_t *c,
                                   femu_h2_stream_t *st,
                                   uint16_t status,
                                   const char *content_type,
                                   const femu_http_header_t *extra_headers,
                                   size_t extra_count,
                                   femu_slice_t body);
void dispatch_h2_rest(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st);
void dispatch_grpc_unary(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st);
void replenish_h2_recv_windows(femu_server_t *srv, femu_conn_t *c, bool resume);
extern const char kDataPortExposedHeaders[];
extern const char k_browser_token_error[];

#if defined(__GNUC__)
#pragma GCC visibility pop
#endif

static inline bool hdr_name_ieq(femu_slice_t name, const char *lower) {
  size_t n = strlen(lower);
  if (name.len != n) return false;
  return hdr_name_prefix(name.ptr, (const uint8_t *)lower, n) == n;
}

static inline bool public_auth_route(femu_slice_t path) {
  return auth_service_at(path.ptr, path.len, 0U) || femu_bearer_is_jwks_path(path) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/action")) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/handler")) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/iframe"));
}

/* Management paths also include Firestore operations. Keep them on the outer event loop. */
static inline bool project_management_route(femu_slice_t path) {
  static const char management[] = "/emulator/v1/projects/";
  return path.len >= sizeof(management) - 1U &&
         memcmp(path.ptr, management, sizeof(management) - 1U) == 0;
}

static inline bool rest_has_prefix(femu_slice_t value, const char *prefix) {
  size_t len = strlen(prefix);
  return value.len >= len && memcmp(value.ptr, prefix, len) == 0;
}

/* The one loopback `Origin` of a request that passed the gate, or empty when it has none. */
static inline femu_slice_t request_origin(const femu_http1_req_t *req) {
  femu_slice_t origin;
  (void)origin_forbidden(req, &origin, false, false);
  return origin;
}

static inline bool is_shared_gcs_route(const femu_http1_req_t *req) {
  return (req->path_raw.len >= 3U && memcmp(req->path_raw.ptr, "/b/", 3U) == 0) ||
      (req->path_raw.len == 13U && memcmp(req->path_raw.ptr, "/storage/v1/b", 13U) == 0) ||
      (req->path_raw.len >= 14U && memcmp(req->path_raw.ptr, "/storage/v1/b/", 14U) == 0) ||
      (req->path_raw.len > 21U && memcmp(req->path_raw.ptr, "/upload/storage/v1/b/", 21U) == 0) ||
      (req->path_raw.len > 23U && memcmp(req->path_raw.ptr, "/download/storage/v1/b/", 23U) == 0);
}

/* A held request goes away without an answer (its connection or stream closed). */
static inline void tx_wait_abandon(femu_server_t *srv, bool *paused, uint64_t *owner, uint64_t *deadline_ms) {
  if (srv != NULL && *owner != 0ULL) femu_services_tx_wait_cancel(&srv->services, *owner);
  *paused = false;
  *owner = 0ULL;
  *deadline_ms = 0ULL;
}

static inline femu_h2_stream_t *h2_find_stream(femu_conn_t *c, uint32_t sid) {
  for (size_t i = 0U; i < c->h2_stream_slots; i++) {
    if (c->h2_streams[i].active && c->h2_streams[i].sid == sid) {
      return &c->h2_streams[i];
    }
  }
  return NULL;
}

static inline bool close_dropped_request(femu_server_t *srv, femu_conn_t *c) {
  if (!srv_drop_request(srv->services.fault_drop, c->close_deferred, c->paused_reentrant)) return c->close_deferred;
  srv->services.fault_drop = false;
  conn_close(srv, c);
  return true;
}

static inline bool webchannel_input_paused(const femu_conn_t *c) {
  return c->paused_webchannel || c->wc_resume_pending || c->rc_stream_active;
}

static inline bool conn_queue_write(femu_server_t *srv, femu_conn_t *c, const uint8_t *data, size_t len) {
  return femu_server_queue_response(srv, c, femu_slice_from_bytes(data, len), (femu_slice_t){0});
}

static inline uint64_t tx_wait_now_ms(void) {
  femu_i128_t ns = os_monotonic_ns();
  return ns.hi < 0LL ? 0ULL : ns.lo / 1000000ULL;
}

/* Validate Fireemu `ProjectId` syntax (`ids.rs`: `1..=63` `[a-z0-9-]`, no leading/trailing `'-'`) */
static inline bool is_valid_project_id(const char *s, size_t len) {
  return s != NULL && server_project_id_ok((const uint8_t *)s, len);
}

static inline void h2_stream_release_resp_wire(femu_server_t *srv, femu_h2_stream_t *st) {
  if (srv != NULL && st->accounted_resp_bytes > 0U) {
    srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->accounted_resp_bytes);
  }
  st->accounted_resp_bytes = 0U;
  free(st->resp_wire);
  st->resp_wire = NULL;
  st->resp_wire_len = 0U;
  st->resp_wire_cap = 0U;
  st->resp_wire_pos = 0U;
  st->resp_frame_rem = 0U;
}

#endif /* !C2PULSE */
#endif
