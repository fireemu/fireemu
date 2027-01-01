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
static size_t buf_projected_cap(size_t cur_cap, size_t need, size_t max_cap)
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
#include "femu_calendar_duration.h"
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

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal stop must be lock-free");
static _Atomic int g_femu_sig_stop = 0;

static bool femu_mt_shared_active(void) {
  return atomic_load_explicit(&g_femu_mt_shared, memory_order_relaxed);
}

static void femu_on_term_signal(int sig) {
  atomic_store_explicit(&g_femu_sig_stop, sig, memory_order_relaxed);
}

static femu_i128_t os_monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

static femu_i128_t os_realtime_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

femu_i128_t femu_server_config_clock_start(const femu_server_config_t *cfg) {
  if (cfg->has_clock_start || cfg->pinned_clock || !femu_i128_eq(cfg->clock_start, femu_i128_zero())) {
    return cfg->clock_start;
  }
  return os_realtime_ns();
}

/* Validate Fireemu `ProjectId` syntax (`ids.rs`: `1..=63` `[a-z0-9-]`, no leading/trailing `'-'`) */
static bool is_valid_project_id(const char *s, size_t len) {
  return s != NULL && server_project_id_ok((const uint8_t *)s, len);
}

static bool is_rfc3339_representable(femu_i128_t inst) {
  char tmp[FEMU_RFC3339_MAX_BYTES];
  return femu_format_rfc3339(inst, false, tmp, NULL) == FEMU_CLOCK_OK;
}

static bool fill_random_token_hex(char out_hex[65]) {
  uint8_t raw[32];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out_hex[2U * i] = kHex[(raw[i] >> 4U) & 0xFU];
    out_hex[2U * i + 1U] = kHex[raw[i] & 0xFU];
  }
  out_hex[64] = '\0';
  return true;
}

static void on_timer_fired(const femu_timer_entry_t *entry, void *user_ctx) {
  (void)entry;
  femu_server_t *srv = (femu_server_t *)user_ctx;
  srv->fired_timers_total += 1ULL;
}

static size_t expire_h2_listen_streams(femu_server_t *srv, bool force_all, femu_i128_t now,
                                       const femu_conn_t *exclude_flush);

/* Count streams before restore aborts them. A WebChannel session may be between polls. */
static void warn_listener_rewind(femu_server_t *srv, femu_i128_t before, femu_i128_t after) {
  if (femu_i128_cmp(after, before) >= 0) return;
  before = femu_fs_micros_instant(before);
  after = femu_fs_micros_instant(after);
  size_t count = femu_fs_webchannel_listeners(srv->webchannel);
  for (size_t i = 0U; i < srv->conn_high_water; ++i) {
    const femu_conn_t *conn = &srv->conns[i];
    if (!srv_firestore_h2(conn->active, conn->proto == FEMU_CONN_PROTO_H2C, conn->product_port != 0U)) continue;
    for (size_t j = 0U; j < conn->h2_stream_slots; ++j) {
      const femu_h2_stream_t *stream = &conn->h2_streams[j];
      count += srv_listen_expirable(stream->active, stream->is_bidi, stream->bidi_is_listen,
                                    stream->bidi_close_after_data, stream->listen_state != NULL);
    }
  }
  if (femu_warn_rewind(before.hi, before.lo, after.hi, after.lo, count))
    femu_diagnostic_line("warning: readTime moved backwards with %zu active Firestore listener%s. "
                         "Reload the browser or reconnect SDK listeners and clear IndexedDB persistence if enabled.",
                         count, count == 1U ? "" : "s");
}

/* Publish only representable clock moves and settle the daemon's existing shared timers. */
static femu_clock_err_t publish_clock_transition(femu_server_t *srv, femu_vclock_t *trial, femu_i128_t reading,
                                                 char rfc[FEMU_RFC3339_MAX_BYTES], uint32_t *fired, bool *settled) {
  femu_i128_t trial_now = femu_vclock_sample(trial, reading);
  if (femu_format_control_instant(trial_now, rfc) != FEMU_CLOCK_OK) return FEMU_CLOCK_ERR_FORMAT_RANGE;

  femu_i128_t prev_now = femu_vclock_sample(&srv->clock, reading);
  warn_listener_rewind(srv, prev_now, trial_now);
  srv->clock = *trial;
  if (femu_i128_cmp(trial_now, prev_now) < 0) femu_fs_timeline_rewind(&srv->services, trial_now);
  femu_ps_port_clock_changed(srv);
  bool synced = femu_fn_runtime_on_clock_changed(srv->fn_rt, femu_i128_cmp(trial_now, prev_now) > 0);
  if (settled) *settled = synced;
  *fired = femu_timer_queue_run_due(&srv->timers, trial_now, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  (void)expire_h2_listen_streams(srv, false, trial_now, NULL);
  return FEMU_CLOCK_OK;
}

/* Dispatch can hold an outbox record or stream slot. Notify observers only after dispatch returns. */
bool femu_server_fault_delay(femu_server_t *srv, int64_t seconds, femu_i128_t *before, femu_i128_t *after) {
  femu_i128_t reading = os_monotonic_ns();
  femu_vclock_t trial = srv->clock;
  char rfc[FEMU_RFC3339_MAX_BYTES];
  *before = *after = femu_vclock_sample(&trial, reading);
  if (seconds > 0 && femu_vclock_advance(&trial, femu_i128_from_sec_nanos(seconds, 0), reading) == FEMU_CLOCK_OK &&
      femu_format_control_instant(femu_vclock_sample(&trial, reading), rfc) == FEMU_CLOCK_OK) {
    srv->clock = trial;
    srv->fault_clock_changed = true;
    *after = femu_vclock_sample(&trial, reading);
    return true;
  }
  return false;
}

femu_clock_err_t femu_server_advance_clock(femu_server_t *srv, femu_i128_t delta, char rfc[FEMU_RFC3339_MAX_BYTES]) {
  femu_i128_t reading = os_monotonic_ns();
  femu_vclock_t trial = srv->clock;
  femu_clock_err_t result = femu_vclock_advance(&trial, delta, reading);
  if (result != FEMU_CLOCK_OK) return result;
  uint32_t fired;
  return publish_clock_transition(srv, &trial, reading, rfc, &fired, NULL);
}

/* --- Connection & Stream Lifecycle --- */

typedef enum {
  APPEND_OK = 0,
  APPEND_LIMIT,
  APPEND_OOM
} append_res_t;


static append_res_t buf_reserve_extra(uint8_t **buf,
                                  size_t *len,
                                  size_t *cap,
                                  size_t max_cap,
                                  size_t slen) {
  uint8_t room = flow_room(*len, *cap, slen, max_cap);
  if (room == FLOW_ROOM_LIMIT) return APPEND_LIMIT;
  if (room == FLOW_ROOM_FITS) return APPEND_OK;
  /* At least what is needed, which is at most `max_cap` (buf_projected_cap). */
  size_t ncap = buf_projected_cap(*cap, *len + slen, max_cap);
  uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
  if (nb == NULL) return APPEND_OOM;
  *buf = nb;
  *cap = ncap;
  return APPEND_OK;
}

static append_res_t buf_append_ex(uint8_t **buf,
                                  size_t *len,
                                  size_t *cap,
                                  size_t max_cap,
                                  const uint8_t *src,
                                  size_t slen) {
  append_res_t result = buf_reserve_extra(buf, len, cap, max_cap, slen);
  if (result != APPEND_OK || slen == 0U) return result;
  memcpy(*buf + *len, src, slen);
  *len += slen;
  return APPEND_OK;
}

static void h2_stream_release_resp_wire(femu_server_t *srv, femu_h2_stream_t *st) {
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

/* --- Requests held by another transaction's locks (`verification/tla/FirestoreTxLocks.tla`) ---
 *
 * A write that touches a document an active read-write transaction holds a lock on is not refused at
 * once: the request is held, without blocking the reactor, and dispatched again after every reactor
 * turn (a release, or the poll interval), until it goes through or its wall-clock wait passes, when
 * the refusal (ABORTED) is sent. A held request whose client goes away drops its wait record. */

static uint64_t tx_wait_now_ms(void) {
  femu_i128_t ns = os_monotonic_ns();
  return ns.hi < 0LL ? 0ULL : ns.lo / 1000000ULL;
}

typedef struct {
  uint64_t owner;
  bool contended, retry;
} tx_wait_saved_t;

/* Starts or continues the wait episode of one request before its dispatch. The services' fields are
 * saved so that a dispatch nested in this one (a re-entrant reactor turn) leaves them as they were. */
static tx_wait_saved_t tx_wait_prepare(femu_server_t *srv, uint64_t *owner, uint64_t *deadline_ms,
                                       femu_i128_t *virtual_start) {
  tx_wait_saved_t saved = {srv->services.tx_wait_owner, srv->services.tx_wait_contended, srv->services.fault_retry};
  srv->services.fault_retry = *owner != 0;
  if (*owner == 0ULL) {
    srv->next_tx_wait_owner++;
    if (srv->next_tx_wait_owner == 0ULL) srv->next_tx_wait_owner = 1ULL;
    *owner = srv->next_tx_wait_owner;
    *deadline_ms = tx_wait_now_ms() + (uint64_t)srv->tx_contention_wait_ms;
    *virtual_start = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  }
  srv->services.tx_wait_owner = *owner;
  srv->services.tx_wait_contended = false;
  return saved;
}

/* After the dispatch: `true` when the request is to be held and dispatched again; otherwise its
 * episode ends and its wait record, if any, is dropped. */
/* Whether the virtual clock has run a strict wait that started at `virtual_start` (reference `local.rs`: under the
 * strict profile the wait is over when either clock has run it; the emulator profile counts wall time only). */
static bool tx_wait_virtual_over(femu_server_t *srv, femu_i128_t virtual_start) {
  if (srv->services.profile.kind != FEMU_PROFILE_STRICT) return false;
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  femu_i128_t wait = femu_i128_from_sec_nanos((int64_t)(srv->tx_contention_wait_ms / 1000U),
                                              (uint32_t)(srv->tx_contention_wait_ms % 1000U) * 1000000U);
  femu_i128_t deadline;
  /* An end past the clock's range is never reached. */
  if (!femu_i128_checked_add(virtual_start, wait, &deadline)) return false;
  return femu_i128_cmp(now, deadline) >= 0;
}

static bool tx_wait_settle(femu_server_t *srv, tx_wait_saved_t saved, uint64_t *owner, uint64_t *deadline_ms,
                           femu_i128_t virtual_start) {
  bool contended = srv->services.tx_wait_contended;
  srv->services.fault_retry = saved.retry;
  srv->services.tx_wait_owner = saved.owner;
  srv->services.tx_wait_contended = saved.contended;
  if (contended && tx_wait_now_ms() < *deadline_ms && !tx_wait_virtual_over(srv, virtual_start)) {
    /* Share the reactor wakeup with Write tokens so even an unbounded poll retries on time. */
    srv->next_write_token_deadline_ms = flow_earlier_deadline(srv->next_write_token_deadline_ms, *deadline_ms);
    return true;
  }
  femu_services_tx_wait_cancel(&srv->services, *owner);
  *owner = 0ULL;
  *deadline_ms = 0ULL;
  return false;
}

/* A held request goes away without an answer (its connection or stream closed). */
static void tx_wait_abandon(femu_server_t *srv, bool *paused, uint64_t *owner, uint64_t *deadline_ms) {
  if (srv != NULL && *owner != 0ULL) femu_services_tx_wait_cancel(&srv->services, *owner);
  *paused = false;
  *owner = 0ULL;
  *deadline_ms = 0ULL;
}

static void h2_stream_release_request_data(femu_server_t *srv, femu_h2_stream_t *st) {
  if (srv != NULL && st->accounted_data_bytes > 0U) {
    srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->accounted_data_bytes);
  }
  st->accounted_data_bytes = 0U;
  free(st->data_buf);
  st->data_buf = NULL;
  st->data_len = 0U;
  st->data_cap = 0U;
}

/* End a stream's product route. Detached first, so the product's `on_end` cannot reach this stream through a reference
 * any more. */
static void h2_stream_end_route(femu_server_t *srv, femu_h2_stream_t *st) {
  const femu_grpc_stream_route_t *route = st->route;
  if (route == NULL) return;
  void *state = st->route_state;
  bool cancelled = !st->bidi_close_after_data;
  st->route = NULL;
  st->route_state = NULL;
  if (route->on_end != NULL) route->on_end(srv, state, cancelled);
}

static void h2_stream_free(femu_server_t *srv, femu_h2_stream_t *st) {
  if (st->pending_rest_tx) femu_services_cancel_rest_tx(&srv->services, st->pending_rest_tx);
  h2_stream_end_route(srv, st);
  tx_wait_abandon(srv, &st->paused_tx_lock, &st->tx_wait_owner, &st->tx_wait_deadline_ms);
  h2_stream_release_request_data(srv, st);
  h2_stream_release_resp_wire(srv, st);
  femu_listen_backlog_drop(&st->listen_backlog, srv ? &srv->listen_backlog_bytes : NULL);
  femu_grpc_producer_free(st->response_producer);
  free(st->appcheck.value);
  free(st->auth_hdr_heap);
  free(st->bidi_close_msg);
  if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
  femu_services_listen_stream_destroy(st->listen_state);
  femu_services_write_stream_destroy(st->write_state);
  free(st->hdr_buf);
  free(st->rest_hdr_blob);
  free(st->rest_req);
  free(st->rest_resp_hdr);
  memset(st, 0, sizeof(*st));
}

static femu_h2_stream_t *h2_find_stream(femu_conn_t *c, uint32_t sid) {
  for (size_t i = 0U; i < c->h2_stream_slots; i++) {
    if (c->h2_streams[i].active && c->h2_streams[i].sid == sid) {
      return &c->h2_streams[i];
    }
  }
  return NULL;
}

/* The stream slots are allocated at the connection's first stream: an HTTP/1 connection holds none. False when they
 * cannot be (the stream is refused like one past the limit). */
static bool h2_stream_slots_ready(femu_conn_t *c) {
  uint32_t slots = h2_pool_next((uint32_t)c->h2_stream_slots, c->h2_stream_cap);
  if (slots == c->h2_stream_slots) return false;
  femu_h2_stream_t *pool = realloc(c->h2_streams, slots * sizeof(*pool));
  if (!pool) return false;
  /* Listen and Write retain the address of their embedded App Check context. */
  for (size_t i = 0; i < c->h2_stream_slots; ++i) {
    femu_services_grpc_stream_bind_appcheck(pool[i].listen_state, pool[i].write_state, &pool[i].appcheck);
  }
  memset(pool + c->h2_stream_slots, 0, (slots - c->h2_stream_slots) * sizeof(*pool));
  c->h2_streams = pool;
  c->h2_stream_slots = slots;
  return true;
}

static femu_h2_stream_t *h2_alloc_stream(femu_conn_t *c, uint32_t sid) {
  size_t i = 0U;
  while (i < c->h2_stream_slots && c->h2_streams[i].active) ++i;
  if (i == c->h2_stream_slots && !h2_stream_slots_ready(c)) return NULL;
  femu_h2_stream_t *st = &c->h2_streams[i];
  st->active = true;
  st->sid = sid;
  st->peer_window = c->h2_peer_init_stream_window;
  st->local_window = H2_RECV_WINDOW;
  return st;
}

static void storage_body_release(femu_server_t *srv, femu_conn_t *c) {
  srv->storage_buffered_body_bytes -= c->storage_body_reservation;
  c->storage_body_reservation = 0U;
}

/* Tell the services, the Functions runtime and the hosted file that the connection is going. */
static void conn_detach_work(femu_server_t *srv, femu_conn_t *c) {
  if (c->pending_world) (void)femu_worlds_delete(srv, (femu_world_ref_t){c->pending_world});
  if (c->pending_rest_tx) {
    femu_services_cancel_rest_tx(&srv->services, c->pending_rest_tx);
    c->pending_rest_tx = 0U;
  }
  femu_fn_runtime_on_client_conn_closed(srv->fn_rt, c);
  if (c->hosting_remaining) {
    femu_fd_close_safe(&c->hosting_fd);
    c->hosting_remaining = 0U;
  }
}

/* Leave the product port and the event loop, and close the socket. */
static void conn_release_socket(femu_server_t *srv, femu_conn_t *c) {
  if (c->product_port != 0U) femu_product_port_on_conn_close(srv, c);
  femu_fs_webchannel_conn_closed(srv, c);
  if (c->fd < 0) return;
  if (c->in_event_loop) femu_event_loop_del(&srv->loop, c->fd);
  c->in_event_loop = false;
  c->registered_ev_mask = 0U;
  femu_fd_close_safe(&c->fd);
}

static void conn_close(femu_server_t *srv, femu_conn_t *c) {
  uint8_t action = srv_close_action(c->active, c->paused_reentrant);
  if (!action) return;
  if (action == 1U) {
    c->close_deferred = true;
    return;
  }
  conn_detach_work(srv, c);
  conn_release_socket(srv, c);
  tx_wait_abandon(srv, &c->paused_tx_lock, &c->tx_wait_owner, &c->tx_wait_deadline_ms);
  for (size_t i = 0U; i < c->h2_stream_slots; i++) {
    h2_stream_free(srv, &c->h2_streams[i]);
  }
  free(c->await_idle_projects);
  free(c->h2_streams);
  free(c->h2_discard_hdr_buf);
  free(c->h2_hpack);
  free(c->rbuf);
  free(c->http1_origin.bytes);
  storage_body_release(srv, c);
  free(c->wbuf);
  memset(c, 0, sizeof(*c));
  c->fd = -1;
  while (srv->conn_high_water > 0U && !srv->conns[srv->conn_high_water - 1U].active) {
    srv->conn_high_water--;
  }
}

static bool close_dropped_request(femu_server_t *srv, femu_conn_t *c) {
  if (!srv_drop_request(srv->services.fault_drop, c->close_deferred, c->paused_reentrant)) return c->close_deferred;
  srv->services.fault_drop = false;
  conn_close(srv, c);
  return true;
}

static bool webchannel_input_paused(const femu_conn_t *c) {
  return c->paused_webchannel || c->wc_resume_pending || c->rc_stream_active;
}

/* Finish a file, a large response or a world creation reply before taking another request on the connection. */
static bool output_holds_input(const femu_conn_t *c) {
  return c->hosting_remaining || c->large_output || c->pending_world;
}

void femu_server_sync_conn_events(femu_server_t *srv, femu_conn_t *c) {
  if (!srv || !c || !c->active || c->fd < 0) return;
  if (c->close_draining) {
    if (c->in_event_loop && c->registered_ev_mask == FEMU_EV_READ) return;
    uint8_t action = srv_poll_action(FEMU_EV_READ, c->in_event_loop);
    if (action == 2U) {
      if (femu_event_loop_mod(&srv->loop, c->fd, FEMU_EV_READ, c)) c->registered_ev_mask = FEMU_EV_READ;
    } else if (action == 3U && femu_event_loop_add(&srv->loop, c->fd, FEMU_EV_READ, c)) {
      c->in_event_loop = true;
      c->registered_ev_mask = FEMU_EV_READ;
    }
    return;
  }
  bool paused = (output_holds_input(c) || c->deferred_control || c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c));
  uint32_t mask = srv_conn_mask(c->peer_eof, c->close_after_write, paused, c->rlen > 0U, c->wpos < c->wlen);
  if (c->in_event_loop && mask != 0U && mask == c->registered_ev_mask) return;
  uint8_t action = srv_poll_action(mask, c->in_event_loop);
  if (action == 1U) {
    femu_event_loop_del(&srv->loop, c->fd);
    c->in_event_loop = false;
    c->registered_ev_mask = 0U;
  } else if (action == 2U) {
    if (femu_event_loop_mod(&srv->loop, c->fd, mask, c)) c->registered_ev_mask = mask;
  } else if (action == 3U && femu_event_loop_add(&srv->loop, c->fd, mask, c)) {
    c->in_event_loop = true;
    c->registered_ev_mask = mask;
  }
}

#define FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES 1048576ULL
#define FEMU_HTTP_CLOSE_DRAIN_MS 500ULL

static void conn_drain_close_step(femu_server_t *srv, femu_conn_t *c) {
  uint8_t scratch[16384];
  uint64_t now_ms = tx_wait_now_ms();
  for (size_t chunks = 0U; chunks < 8U; chunks++) {
    if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                        now_ms, c->close_drain_deadline_ms, false)) {
      conn_close(srv, c);
      return;
    }
    size_t want = (size_t)femu_http_close_drain_want(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                                     sizeof(scratch));
#ifdef MSG_DONTWAIT
    ssize_t r = recv(c->fd, scratch, want, MSG_DONTWAIT);
#else
    ssize_t r = read(c->fd, scratch, want);
#endif
    if (r == 0) {
      c->peer_eof = true;
      conn_close(srv, c);
      return;
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      conn_close(srv, c);
      return;
    }
    c->close_drain_bytes += (uint64_t)r;
  }
  if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                      tx_wait_now_ms(), c->close_drain_deadline_ms, false)) {
    conn_close(srv, c);
  }
}

static void conn_begin_close_drain(femu_server_t *srv, femu_conn_t *c) {
  conn_detach_work(srv, c);
  if (c->product != NULL) {
    femu_product_port_on_conn_close(srv, c);
    c->product = NULL;
  }
  femu_fs_webchannel_conn_closed(srv, c);
  tx_wait_abandon(srv, &c->paused_tx_lock, &c->tx_wait_owner, &c->tx_wait_deadline_ms);
  (void)shutdown(c->fd, SHUT_WR);
  c->close_draining = true;
  c->close_drain_bytes = 0U;
  c->close_drain_deadline_ms = tx_wait_now_ms() + FEMU_HTTP_CLOSE_DRAIN_MS;
  femu_server_sync_conn_events(srv, c);
  if (!c->in_event_loop) {
    conn_close(srv, c);
    return;
  }
  conn_drain_close_step(srv, c);
}

_Static_assert(sizeof(size_t) == sizeof(uint64_t), "the output limit kernels compute in 64 bits");
_Static_assert(FEMU_FN_MAX_RESPONSE_BYTES == 67108864U && FEMU_STORAGE_SHARED_BODY_BYTES == 16777216U,
               "server_write_limit spells these limits out");
size_t femu_server_conn_write_limit(const femu_conn_t *c) {
  return (size_t)server_write_limit(c->is_functions_port, (uint64_t)c->storage_response_cap);
}

static void flush_pending_output(femu_server_t *srv, femu_conn_t *c, bool resume_pipeline, bool bytes_only);

bool femu_server_queue_response(femu_server_t *srv, femu_conn_t *c, femu_slice_t head, femu_slice_t body) {
  if (srv_size_add_overflows(head.len, body.len)) {
    conn_close(srv, c);
    return false;
  }
  size_t len = head.len + body.len;
  if (!c->active || c->close_draining) return false;
  if (len == 0U) return true;
  if (c->wpos == c->wlen) {
    c->wpos = 0U;
    c->wlen = 0U;
#ifndef _WIN32
    /* Direct zero-copy writev fast path: when no output is queued and the response fits within the
     * regular socket buffer budget (not a large_output backpressure transfer), send head+body
     * directly to avoid wbuf copies and EVFILT_WRITE kevent registration/removal on loopback. */
    if (c->proto == FEMU_CONN_PROTO_HTTP1 && head.len > 0U && body.len > 0U && !c->hosting_remaining && !c->large_output && c->fd >= 0 && len <= 65536U) {
      struct iovec iov[2];
      int iovcnt = 0;
      if (head.len > 0U) {
        iov[iovcnt].iov_base = (void *)(uintptr_t)head.ptr;
        iov[iovcnt].iov_len = head.len;
        iovcnt++;
      }
      if (body.len > 0U) {
        iov[iovcnt].iov_base = (void *)(uintptr_t)body.ptr;
        iov[iovcnt].iov_len = body.len;
        iovcnt++;
      }
#ifdef MSG_NOSIGNAL
      struct msghdr msg;
      memset(&msg, 0, sizeof(msg));
      msg.msg_iov = iov;
      msg.msg_iovlen = (size_t)iovcnt;
      ssize_t w = sendmsg(c->fd, &msg, MSG_NOSIGNAL);
#else
      ssize_t w = writev(c->fd, iov, iovcnt);
#endif
      if (w == (ssize_t)len) {
        c->pending_world = 0U;
        c->pending_rest_tx = 0U;
        return true;
      }
      if (w > 0) {
        size_t sent = (size_t)w;
        if (sent >= head.len) {
          size_t bsent = sent - head.len;
          head = femu_slice_from_bytes(NULL, 0U);
          body = femu_slice_from_bytes(body.ptr + bsent, body.len - bsent);
        } else {
          head = femu_slice_from_bytes(head.ptr + sent, head.len - sent);
        }
        len -= sent;
      } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        conn_close(srv, c);
        return false;
      }
    }
#endif
  }
  size_t limit = femu_server_conn_write_limit(c);
  size_t rem = c->wlen - c->wpos;
  /* One answer over a WebSocket is many frames, and its port has bounded what is pending before each of them. */
  size_t frames_limit = femu_product_port_ws_pending_limit(srv, c);
  limit = (size_t)srv_frames_limit(limit, frames_limit, len);
  /* The limit bounds what a client that does not read can pile up, not the size of one answer, which is already in
   * memory. HTTP/2 output is cut into frames before it comes here. */
  bool large = false;
  limit = (size_t)srv_http1_limit(c->proto == FEMU_CONN_PROTO_HTTP1, rem, limit, len, c->storage_response_cap != 0U, c->wcap, &large);
  if (large) c->large_output = true;
  if (srv_queue_compacts(c->wpos, c->wlen, rem, len, limit, c->wcap)) {
    memmove(c->wbuf, c->wbuf + c->wpos, rem);
    c->wlen = rem;
    c->wpos = 0U;
  }
  if (buf_reserve_extra(&c->wbuf, &c->wlen, &c->wcap, limit, len) != APPEND_OK) {
    conn_close(srv, c);
    return false;
  }
  if (head.len) memcpy(c->wbuf + c->wlen, head.ptr, head.len);
  if (body.len) memcpy(c->wbuf + c->wlen + head.len, body.ptr, body.len);
  c->wlen += len;
  /* The input batch drains before returning to the reactor. Only EAGAIN needs write interest. */
  if (c->h2_batching) return true;
  if (c->proto == FEMU_CONN_PROTO_H2C && !rem) {
    /* Notifications outside the input batch cannot reenter the stream producer from this stack. */
    flush_pending_output(srv, c, false, true);
    return c->active && !c->close_deferred;
  }
  femu_server_sync_conn_events(srv, c);
  return true;
}

static bool conn_queue_write(femu_server_t *srv, femu_conn_t *c, const uint8_t *data, size_t len) {
  return femu_server_queue_response(srv, c, femu_slice_from_bytes(data, len), (femu_slice_t){0});
}

static ssize_t socket_send_nosigpipe(int fd, const uint8_t *buf, size_t len) {
#ifdef MSG_NOSIGNAL
  return send(fd, buf, len, MSG_NOSIGNAL);
#else
  return write(fd, buf, len);
#endif
}

static void flush_all_waiting_h2_streams(femu_server_t *srv, femu_conn_t *c);

static void flush_pending_output(femu_server_t *srv, femu_conn_t *c, bool resume_pipeline, bool bytes_only) {
  if (!c->active || c->close_draining) return;
  for (;;) {
    while (c->wpos < c->wlen) {
      ssize_t w = socket_send_nosigpipe(c->fd, c->wbuf + c->wpos, c->wlen - c->wpos);
      uint8_t sent = srv_send_outcome(w < 0, w < 0 && errno == EINTR, w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (sent == 1U) continue;
      if (sent == 2U) {
        femu_server_sync_conn_events(srv, c);
        if (!c->in_event_loop || !(c->registered_ev_mask & FEMU_EV_WRITE)) conn_close(srv, c);
        return;
      }
      if (sent == 3U) {
        conn_close(srv, c);
        return;
      }
      c->last_activity_ms = tx_wait_now_ms();
      c->wpos += (size_t)w;
    }
    c->pending_world = 0U;
    c->pending_rest_tx = 0U;
    c->wpos = 0U;
    c->wlen = 0U;
    if (bytes_only) return;
    if (c->hosting_remaining) {
      size_t chunk = srv_hosting_chunk((uint64_t)c->hosting_remaining, c->wcap);
      ssize_t n = pread(c->hosting_fd, c->wbuf, chunk, (off_t)c->hosting_offset);
      uint8_t got = srv_read_outcome((int64_t)n, n < 0 && errno == EINTR);
      if (got == 1U) continue;
      if (got == 2U) {
        conn_close(srv, c);
        return;
      }
      c->wlen = (size_t)n;
      c->hosting_offset += c->wlen;
      c->hosting_remaining -= c->wlen;
      if (!c->hosting_remaining) femu_fd_close_safe(&c->hosting_fd);
      continue;
    }
    bool large = srv_output_large(c->large_output, c->wcap, femu_server_conn_write_limit(c));
    c->large_output = false;
    if (large) {
      free(c->wbuf);
      c->wbuf = NULL;
      c->wcap = 0U;
    }
    /* A zero-length END_STREAM or trailers need no window credit; flush before peer_eof closes the socket. */
    if (c->proto == FEMU_CONN_PROTO_H2C) {
      bool batching = c->h2_batching;
      c->h2_batching = true;
      flush_all_waiting_h2_streams(srv, c);
      if (!c->active) return;
      c->h2_batching = batching;
      if (c->wpos < c->wlen) continue;
    }
    if (srv_drained_closes(c->close_after_write, c->peer_eof, resume_pipeline, c->deferred_control, c->paused_fn_proxy,
                           c->paused_await_idle)) {
      bool is_http1 = (c->proto == FEMU_CONN_PROTO_HTTP1 || c->is_control || c->is_functions_port) && !c->is_websocket;
      if (femu_http_should_close_drain(c->close_after_write, c->peer_eof, is_http1, c->close_draining, c->fd >= 0)) {
        conn_begin_close_drain(srv, c);
        return;
      }
      conn_close(srv, c);
      return;
    }
    if (c->product != NULL) {
      femu_product_port_on_output_drained(srv, c);
      if (!c->active || c->product == NULL) return;
      if (large) {
        uint64_t generation = c->gen;
        femu_product_port_resume_input(srv, c);
        if (!c->active || c->gen != generation || c->close_draining) return;
        continue;
      }
    }
    break;
  }
  femu_server_sync_conn_events(srv, c);
}

static void drain_http1_buffer(femu_server_t *srv, femu_conn_t *c);

static void conn_flush_writes(femu_server_t *srv, femu_conn_t *c) {
  /* EOF ends input, but a file or transaction response can still block dispatch of buffered requests.
   * After each barrier, drain once before honoring EOF. An incomplete tail cannot create a new barrier. */
  for (;;) {
    /* A product port reads its own requests once its output is out. */
    bool resume = !c->product && (output_holds_input(c) || c->pending_rest_tx) && c->rlen && !c->paused_reentrant;
    flush_pending_output(srv, c, resume, false);
    if (!resume || !c->active || output_holds_input(c) || c->pending_rest_tx || c->close_after_write) return;
    uint64_t generation = c->gen;
    drain_http1_buffer(srv, c);
    if (!c->active || c->gen != generation) return;
  }
}

bool femu_server_queue_conn(femu_server_t *srv, femu_conn_t *c, const uint8_t *bytes, size_t len) {
  return conn_queue_write(srv, c, bytes, len);
}

void femu_server_flush_conn(femu_server_t *srv, femu_conn_t *c) {
  if (c->active) conn_flush_writes(srv, c);
}

void femu_server_close_conn(femu_server_t *srv, femu_conn_t *c) {
  conn_close(srv, c);
}

/* --- Snapshot Clock Side-Table Helpers --- */

static int find_snap_clock_slot(const femu_server_t *srv, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (srv->snap_clock_valid[i] &&
        srv_bytes_eq((const uint8_t *)srv->snap_clock_name[i], srv->snap_clock_name_len[i], name.ptr, name.len)) {
      return (int)i;
    }
  }
  return -1;
}

static int find_store_snap_slot(const femu_cow_btree_t *tree, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (tree->snapshots[i].valid && tree->snapshots[i].name_len == name.len &&
        memcmp(tree->snapshots[i].name, name.ptr, name.len) == 0) {
      return (int)i;
    }
  }
  return -1;
}

void *femu_server_rtdb_ctx(const femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_rtdb_product_ops && srv->product_ctx[i] != NULL) return srv->product_ctx[i];
  }
  return NULL;
}

static void clear_fault_snapshots(femu_server_t *srv) {
  for (size_t i = 0; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    femu_fault_destroy(srv->fault_snapshots[i]);
    srv->fault_snapshots[i] = NULL;
    femu_ps_scope_snapshot_free(srv->ps_snapshots[i]);
    srv->ps_snapshots[i] = NULL;
    femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[i]);
    srv->rtdb_snapshots[i] = NULL;
  }
}

static void save_snap_clock(femu_server_t *srv, femu_fault_plan_t *faults, femu_rc_store_t *saved[2], femu_slice_t name, femu_vclock_checkpoint_t cp,
                            femu_ps_scope_snapshot_t *ps, femu_rtdb_snapshot_t *database) {
  int idx = find_snap_clock_slot(srv, name);
  if (idx < 0) {
    size_t free_slot = srv_first_free(srv->snap_clock_valid, FEMU_BTREE_MAX_SNAPSHOTS);
    if (free_slot < FEMU_BTREE_MAX_SNAPSHOTS) idx = (int)free_slot;
  }
  if (idx >= 0) {
    femu_fault_destroy(srv->fault_snapshots[idx]);
    srv->fault_snapshots[idx] = faults;
    femu_rc_clear(srv->rc_snapshots[idx]);
    memcpy(srv->rc_snapshots[idx], saved, sizeof(srv->rc_snapshots[idx]));
    femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[idx]);
    srv->rtdb_snapshots[idx] = database;
    femu_ps_scope_snapshot_free(srv->ps_snapshots[idx]);
    srv->ps_snapshots[idx] = ps;
    srv->snap_clock_valid[idx] = true;
    srv->snap_clock_name_len[idx] = (uint8_t)name.len;
    memcpy(srv->snap_clock_name[idx], name.ptr, name.len);
    srv->snap_clocks[idx] = cp;
  }
}

/* --- HTTP/1.1 Response Helpers --- */

#define FEMU_CORS_MAX_HEADERS 4U

/* The reference's `with_cors` (control port) and the first part of `cors_headers` (data port): the loopback origin
 * the gate let through, or `*` when the request has none, credentials allowed, the method list, and `Vary: Origin`
 * when there is an origin. A page on another site never gets here: the gate refused it before any route. */
static size_t with_cors_headers(femu_http_header_t out[FEMU_CORS_MAX_HEADERS], femu_slice_t origin) {
  size_t n = 0U;
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  out[n++].value = origin.len > 0U ? origin : femu_slice_from_cstr("*");
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Credentials");
  out[n++].value = femu_slice_from_cstr("true");
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Methods");
  out[n++].value = femu_slice_from_cstr("GET, POST, PUT, PATCH, DELETE, OPTIONS");
  if (origin.len > 0U) {
    out[n].name = femu_slice_from_cstr("Vary");
    out[n++].value = femu_slice_from_cstr("Origin");
  }
  return n;
}

/* The `with_cors` headers a reply on `c` carries, when the connection is answering a control-port route. */
static size_t conn_cors_headers(const femu_conn_t *c, femu_http_header_t out[FEMU_CORS_MAX_HEADERS]) {
  if (!c->cors_reply) return 0U;
  return with_cors_headers(out, femu_slice_from_bytes(c->cors_origin, c->cors_origin_len));
}

static void queue_h2_rest_response(femu_server_t *srv,
                                   femu_conn_t *c,
                                   femu_h2_stream_t *st,
                                   uint16_t status,
                                   const char *content_type,
                                   const femu_http_header_t *extra_headers,
                                   size_t extra_count,
                                   femu_slice_t body);

static void send_http1_slice(femu_server_t *srv,
                             femu_conn_t *c,
                             uint16_t status,
                             const char *reason,
                             const char *content_type,
                             const femu_http_header_t *extra_headers,
                             size_t extra_count,
                             femu_slice_t body,
                             bool keep_alive) {
  if (srv_error_charset(c->is_control, c->cors_reply, status,
                        content_type != NULL && strcmp(content_type, "application/json") == 0))
    content_type = "application/json; charset=utf-8";
  if (c->h2_active_rest_stream != NULL) {
    queue_h2_rest_response(srv, c, c->h2_active_rest_stream, status, content_type,
                           extra_headers, extra_count, body);
    return;
  }
  femu_http_header_t merged[32];
  femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
  size_t cors_count = conn_cors_headers(c, cors);
  if (srv_headers_merge(extra_count, cors_count, sizeof(merged) / sizeof(merged[0]))) {
    for (size_t i = 0U; i < extra_count; i++) merged[i] = extra_headers[i];
    for (size_t i = 0U; i < cors_count; i++) merged[extra_count + i] = cors[i];
    extra_headers = merged;
    extra_count += cors_count;
  }
  femu_slice_t wire;
  if (femu_http1_format_response_head(&srv->scratch_arena,
                                 status,
                                 reason,
                                 content_type,
                                 extra_count > 0U ? extra_headers : NULL,
                                 extra_count,
                                 body.len,
                                 keep_alive,
                                 &wire)) {
    if (!keep_alive) c->close_after_write = true;
    femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U) : body;
    (void)femu_server_queue_response(srv, c, wire, wire_body);
  } else {
    conn_close(srv, c);
  }
}

static void send_http1_json(femu_server_t *srv,
                            femu_conn_t *c,
                            uint16_t status,
                            const char *reason,
                            const char *json_cstr,
                            bool keep_alive) {
  send_http1_slice(
      srv, c, status, reason, "application/json", NULL, 0U, femu_slice_from_cstr(json_cstr), keep_alive);
}

bool femu_server_send_conn_raw(femu_server_t *srv,
                               femu_conn_t *c,
                               const uint8_t *raw_bytes,
                               size_t len,
                               bool close_after) {
  if (srv == NULL || c == NULL || !c->active) return false;
  if (close_after) c->close_after_write = true;
  bool ok = conn_queue_write(srv, c, raw_bytes, len);
  if (ok && c->active) {
    conn_flush_writes(srv, c);
  }
  return ok;
}

static const femu_http_header_t k_no_store[1] = {
      {{(const uint8_t *)"Cache-Control", 13U}, {(const uint8_t *)"no-store", 8U}}};

static void send_conn_json_with_policy(femu_server_t *srv,
                                     femu_conn_t *c,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t origin_opt,
                                     const char *json_cstr,
                                     bool keep_alive, bool no_store) {
  if (srv == NULL || c == NULL || !c->active) return;
  bool valid_origin = srv_echo_origin_ok(origin_opt.ptr, origin_opt.len);
  femu_http_header_t cors_hdrs[FEMU_CORS_MAX_HEADERS + 1U];
  size_t cors_cnt = conn_cors_headers(c, cors_hdrs);
  if (cors_cnt == 0U && valid_origin) {
    cors_hdrs[0].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
    cors_hdrs[0].value = origin_opt;
    cors_hdrs[1].name = femu_slice_from_cstr("Vary");
    cors_hdrs[1].value = femu_slice_from_cstr("Origin");
    cors_cnt = 2U;
  }
  if (no_store) cors_hdrs[cors_cnt++] = k_no_store[0];
  femu_arena_t tmp;
  if (!femu_arena_init(&tmp, strlen(json_cstr) + origin_opt.len + sizeof(c->cors_origin) + 512U)) {
    conn_close(srv, c);
    return;
  }
  femu_slice_t wire;
  femu_slice_t body_slice = femu_slice_from_cstr(json_cstr);
  if (femu_http1_format_response_head(&tmp,
                                      status,
                                      reason,
                                      "application/json",
                                      cors_cnt > 0U ? cors_hdrs : NULL,
                                      cors_cnt,
                                      body_slice.len,
                                      keep_alive,
                                      &wire)) {
    if (!keep_alive) c->close_after_write = true;
    femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U) : body_slice;
    (void)femu_server_queue_response(srv, c, wire, wire_body);
    if (c->active) conn_flush_writes(srv, c);
  } else {
    conn_close(srv, c);
  }
  femu_arena_destroy(&tmp);
}

void femu_server_send_conn_json_cors(femu_server_t *srv,
                                     femu_conn_t *c,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t origin_opt,
                                     const char *json_cstr,
                                     bool keep_alive) {
  send_conn_json_with_policy(srv, c, status, reason, origin_opt, json_cstr, keep_alive, false);
}

void femu_server_send_conn_diagnostic_json(femu_server_t *srv,
                                           femu_conn_t *c,
                                           uint16_t status,
                                           const char *reason,
                                           const char *json_cstr,
                                           bool keep_alive) {
  send_conn_json_with_policy(srv, c, status, reason, femu_slice_from_bytes(NULL, 0U), json_cstr, keep_alive, true);
}

void femu_server_send_conn_json(femu_server_t *srv,
                                femu_conn_t *c,
                                uint16_t status,
                                const char *reason,
                                const char *json_cstr,
                                bool keep_alive) {
  femu_server_send_conn_json_cors(
      srv, c, status, reason, femu_slice_from_bytes(NULL, 0U), json_cstr, keep_alive);
}

static bool hdr_name_ieq(femu_slice_t name, const char *lower) {
  size_t n = strlen(lower);
  if (name.len != n) return false;
  return hdr_name_prefix(name.ptr, (const uint8_t *)lower, n) == n;
}

static bool request_token_matches(const femu_server_t *srv, const femu_http1_req_t *req) {
  femu_slice_t auth;
  if (!femu_http1_get_header(req, "authorization", &auth)) {
    return false;
  }
  if (auth.len != 7U + 64U || memcmp(auth.ptr, "Bearer ", 7U) != 0) {
    return false;
  }
  return femu_ct_slice_eq(femu_slice_from_bytes(auth.ptr + 7U, 64U),
                          femu_slice_from_bytes((const uint8_t *)srv->control_token, 64U));
}

typedef enum {
  ADMIT_OK = 0,
  ADMIT_UNAUTHORIZED_401,
  ADMIT_FORBIDDEN_ORIGIN_403,
  ADMIT_BROWSER_TOKEN_REQUIRED_403
} route_admission_t;

static const char k_browser_token_error[] =
    "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"CONTROL_TOKEN_REQUIRED : "
    "browser requests need Authorization: Bearer <control token>\"}}";
static const char k_minimal_browser_token_error[] =
    "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : "
    "browser requests need Authorization: Bearer <control token>\"}}";

/* Reference `fireemu` browser & token admission (`loopback.rs:110-160`, `control.rs:3604-3654`):
 * `BROWSER_METADATA_HEADERS` (`origin`, `sec-fetch-site`, `sec-fetch-dest`, `referer`, `cookie`;
 * deliberately excluding `sec-fetch-mode` for Node `undici` compatibility) classify web-page
 * callers, enforce loopback `Origin`, and require `Authorization: Bearer <controlToken>` on
 * privileged mutations even when `require_control_auth == false`. */
static route_admission_t check_route_admission(femu_server_t *srv,
                                               const femu_http1_req_t *req,
                                               bool require_token_for_process,
                                               bool is_privileged) {
  femu_slice_t browser_header = femu_slice_from_bytes(NULL, 0U);
  bool from_browser = false;
  size_t origin_count = 0U;
  femu_slice_t single_origin = femu_slice_from_bytes(NULL, 0U);

  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t hn = req->headers[i].name;
    femu_slice_t hv = req->headers[i].value;
    if (hv.len == 0U) continue;
    if (hdr_name_ieq(hn, "origin")) {
      from_browser = true;
      origin_count += 1U;
      single_origin = hv;
    } else if (hdr_name_ieq(hn, "sec-fetch-site") || hdr_name_ieq(hn, "sec-fetch-dest") ||
               hdr_name_ieq(hn, "referer") || hdr_name_ieq(hn, "cookie")) {
      from_browser = true;
      browser_header = hn;
    }
  }

  bool loopback = origin_count == 1U && femu_origin_is_loopback(single_origin);
  bool token_ok = request_token_matches(srv, req);
  static const route_admission_t answers[] = {ADMIT_OK, ADMIT_UNAUTHORIZED_401, ADMIT_FORBIDDEN_ORIGIN_403,
                                              ADMIT_BROWSER_TOKEN_REQUIRED_403};
  route_admission_t result = answers[srv_admission(origin_count, loopback, require_token_for_process, token_ok,
                                                    from_browser, is_privileged)];
  if (result == ADMIT_BROWSER_TOKEN_REQUIRED_403 && !srv->browser_token_warned) {
    srv->browser_token_warned = true;
    femu_slice_t source = origin_count ? single_origin : browser_header;
    femu_diagnostic_line("CONTROL_TOKEN_REQUIRED route=%.*s %s=%.*s. Set FIREEMU_CONTROL_TOKEN and send it as "
                         "Authorization: Bearer <token> from a loopback origin.",
                         (int)(req->path_raw.len > 256U ? 256U : req->path_raw.len), (const char *)req->path_raw.ptr,
                         origin_count ? "origin" : "browser-header",
                         (int)(source.len > 128U ? 128U : source.len), (const char *)source.ptr);
  }
  return result;
}

static bool enforce_admission_with_headers(femu_server_t *srv,
                                           femu_conn_t *c,
                                           const femu_http1_req_t *req,
                                           bool require_token_for_process,
                                           bool is_privileged,
                                           const char *browser_token_error,
                                           const femu_http_header_t *headers,
                                           size_t header_count) {
  route_admission_t adm = check_route_admission(srv, req, require_token_for_process, is_privileged);
  if (adm == ADMIT_OK) return true;
  uint16_t status;
  const char *reason;
  const char *body;
  if (adm == ADMIT_FORBIDDEN_ORIGIN_403) {
    status = 403U;
    reason = "Forbidden";
    body = "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"FORBIDDEN_ORIGIN\"}}";
  } else if (adm == ADMIT_BROWSER_TOKEN_REQUIRED_403) {
    status = 403U;
    reason = "Forbidden";
    body = browser_token_error;
  } else {
    status = 401U;
    reason = "Unauthorized";
    body = "{\"error\":{\"code\":401,\"message\":\"UNAUTHENTICATED\",\"status\":\"UNAUTHENTICATED\"}}";
  }
  send_http1_slice(srv, c, status, reason, "application/json", headers, header_count,
                   femu_slice_from_cstr(body), req->keep_alive);
  return false;
}

static bool enforce_admission_or_reply(femu_server_t *srv,
                                       femu_conn_t *c,
                                       const femu_http1_req_t *req,
                                       bool require_token_for_process,
                                       bool is_privileged) {
  return enforce_admission_with_headers(srv, c, req, require_token_for_process, is_privileged, k_browser_token_error,
                                        NULL, 0U);
}

static void abort_active_h2_bidi_streams(femu_server_t *srv, const femu_conn_t *exclude_flush,
                                         const femu_slice_t *project, const femu_slice_t *database,
                                         bool assertion_only);
static void notify_active_h2_listen_streams(femu_server_t *srv, const femu_conn_t *exclude_flush);

/* The reference serves Identity Toolkit, Secure Token and the Auth emulator routes on the same socket as
 * the control plane (`--http-port`), which is where `FIREBASE_AUTH_EMULATOR_HOST` clients of its
 * conformance suite connect. The data port keeps serving them too. */
static bool auth_service_at(const uint8_t *buf, size_t len, size_t at) {
  static const char *const kPrefixes[] = {
      "/identitytoolkit.googleapis.com/", "/securetoken.googleapis.com/",
      "/www.googleapis.com/identitytoolkit/v3/relyingparty/", "/v2/projects/", "/admin/v2/projects/",
  };
  for (size_t i = 0U; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); i++) {
    if (srv_prefix_at(buf, len, at, (const uint8_t *)kPrefixes[i], strlen(kPrefixes[i]))) return true;
  }
  return false;
}

static bool public_auth_route(femu_slice_t path) {
  return auth_service_at(path.ptr, path.len, 0U) || femu_bearer_is_jwks_path(path) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/action")) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/handler")) ||
         femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/iframe"));
}

static void rc_stream_emit_chunk(femu_server_t *srv, femu_conn_t *c, uint64_t ver) {
  char frame[96];
  int fn = snprintf(frame, sizeof(frame), "%s{\n  \"latestTemplateVersionNumber\": \"%" PRIu64 "\"\n}\n",
                    c->rc_stream_first ? "[" : ",\r\n", ver);
  if (!srv_formatted_fits((int32_t)fn, sizeof(frame))) return;
  char chunk[128];
  int cn = snprintf(chunk, sizeof(chunk), "%x\r\n%.*s\r\n", (unsigned)fn, fn, frame);
  if (!srv_formatted_fits((int32_t)cn, sizeof(chunk))) return;
  if (femu_server_queue_response(srv, c, femu_slice_from_bytes((const uint8_t *)chunk, (size_t)cn),
                                 femu_slice_from_bytes(NULL, 0U))) {
    c->rc_stream_first = false;
    c->rc_stream_sent = ver;
  } else {
    conn_close(srv, c);
  }
}

static void rc_stream_end(femu_server_t *srv, femu_conn_t *c) {
  if (!c->active || !c->rc_stream_active) return;
  const char *tail = c->rc_stream_first ? "0\r\n\r\n" : "1\r\n]\r\n0\r\n\r\n";
  c->rc_stream_active = false;
  c->close_after_write = true;
  if (!femu_server_queue_response(srv, c, femu_slice_from_cstr(tail), femu_slice_from_bytes(NULL, 0U))) {
    conn_close(srv, c);
  }
}

static void rc_stream_abort_all(femu_server_t *srv) {
  if (srv == NULL || srv->conns == NULL) return;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *sc = &srv->conns[i];
    if (sc->active && sc->rc_stream_active) rc_stream_end(srv, sc);
  }
}

void femu_server_notify_rc_streams(femu_server_t *srv) {
  if (srv == NULL || srv->conns == NULL) return;
  femu_rc_store_t *st = femu_rc_get_store(srv, false);
  if (st == NULL) return;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *sc = &srv->conns[i];
    if (!sc->active || !sc->rc_stream_active) continue;
    if (srv_rc_stream_stale(sc->rc_stream_gen, srv->remote_generation, st->head, sc->rc_stream_sent)) {
      rc_stream_end(srv, sc);
      continue;
    }
    while (sc->active && sc->rc_stream_active && sc->rc_stream_sent < st->head) {
      rc_stream_emit_chunk(srv, sc, sc->rc_stream_sent + 1U);
    }
  }
}

/* Management paths also include Firestore operations. Keep them on the outer event loop. */
static bool project_management_route(femu_slice_t path) {
  static const char management[] = "/emulator/v1/projects/";
  return path.len >= sizeof(management) - 1U &&
         memcmp(path.ptr, management, sizeof(management) - 1U) == 0;
}

/* Draws the per-run Storage capability and installs it in App Check (reference `daemon.rs` 2832 `random_secret`,
 * `entropy.rs` `hex_128`: 16 bytes of the operating system's CSPRNG as 32 lower-case hex digits). It comes from
 * nowhere else: no configuration key and no flag names one. `false` when no entropy could be read or the value could
 * not be installed; the server then does not start. */
static bool draw_storage_capability(femu_server_t *srv) {
  static const char kHex[] = "0123456789abcdef";
  uint8_t raw[16];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  for (size_t i = 0U; i < sizeof(raw); i++) {
    srv->storage_capability[2U * i] = kHex[raw[i] >> 4U];
    srv->storage_capability[2U * i + 1U] = kHex[raw[i] & 0x0FU];
  }
  srv->storage_capability[2U * sizeof(raw)] = '\0';
  wipe_bytes(raw, sizeof(raw));
  return femu_appcheck_set_storage_capability(srv->services.appcheck,
                                              femu_slice_from_bytes((const uint8_t *)srv->storage_capability, 32U));
}

/* Whether the configuration sets `appCheck.storageServerRequests` to `capability`. `config_json` is the `appCheck`
 * section or a document carrying it (as `femu_appcheck_configure` takes it), already validated. `false` on a
 * document that says anything else, or that cannot be read here. */
static bool config_asks_for_storage_capability(const char *config_json) {
  femu_arena_t arena;
  size_t len = strlen(config_json);
  if (!femu_arena_init(&arena, len * 16U + 65536U)) return false;
  bool asked = false;
  femu_json_val_t root;
  uint8_t *copy = (uint8_t *)femu_arena_alloc(&arena, len + 1U);
  if (copy != NULL) {
    memcpy(copy, config_json, len);
    if (femu_json_parse(femu_slice_from_bytes(copy, len), &arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *section = femu_json_object_get(&root, femu_slice_from_cstr("appCheck"));
      if (section == NULL || section->kind != FEMU_JSON_OBJECT) section = &root;
      const femu_json_val_t *mode = femu_json_object_get(section, femu_slice_from_cstr("storageServerRequests"));
      static const char k_capability[] = "capability";
      asked = mode != NULL && mode->kind == FEMU_JSON_STRING &&
              srv_bytes_eq(mode->u.str_val.ptr, mode->u.str_val.len, (const uint8_t *)k_capability, sizeof(k_capability) - 1U);
    }
  }
  femu_arena_destroy(&arena);
  return asked;
}

/* `femu_services_t.storage_bucket_project`: the session registry's owner of a bucket (NULL until a session exists:
 * every bucket is then the server's project). */
static const char *server_bucket_project(const void *ctx, femu_slice_t bucket) {
  const femu_server_t *srv = (const femu_server_t *)ctx;
  return srv->sessions != NULL ? femu_sessions_project_of_bucket(srv->sessions, bucket) : NULL;
}

static bool init_appcheck(femu_server_t *srv, const femu_server_config_t *cfg) {
  srv->services.appcheck = femu_appcheck_create();
  if (srv->services.appcheck == NULL) return false;
  if (!draw_storage_capability(srv)) {
    fprintf(stderr, "femu_server_init: cannot draw the Storage capability\n");
    return false;
  }
  const char *config_json = cfg->appcheck_config_json;
  char err[256] = {0};
  if (config_json != NULL &&
      !femu_appcheck_configure(srv->services.appcheck, femu_slice_from_cstr(config_json), err, sizeof(err))) {
    femu_diagnostic_line("femu_server_init: invalid appCheck configuration: %s", err);
    return false;
  }
  if (cfg->appcheck_targets != NULL) {
    const femu_profile_t *profile = &srv->services.profile;
    bool development = srv_appcheck_development(profile->kind == FEMU_PROFILE_STRICT, profile->production_exact);
    femu_appcheck_select(srv->services.appcheck, *cfg->appcheck_targets, development);
  }
  /* The reference prepares the key before publishing a daemon with explicitly enabled App Check. */
  /* femu_appcheck_key_id prepares the key, so it runs only for explicitly served App Check, as before. */
  bool served = femu_appcheck_is_served(srv->services.appcheck);
  bool implicit = femu_appcheck_is_implicit(srv->services.appcheck);
  bool has_key = !served || implicit || femu_appcheck_key_id(srv->services.appcheck) != NULL;
  if (srv_appcheck_key_missing(served, implicit, has_key)) {
    fprintf(stderr, "femu_server_init: cannot prepare the App Check signing key\n");
    return false;
  }
  /* Reference `main.rs` `child_environment` 3360-3371: the endpoint carries the capability only while Storage App
   * Check is `enforced` and server-side requests are admitted by capability. */
  bool enforced = config_json != NULL &&
                  femu_appcheck_service_mode(srv->services.appcheck, FEMU_APPCHECK_SVC_STORAGE) == FEMU_APPCHECK_MODE_ENFORCED;
  srv->storage_capability_published =
      srv_capability_published(config_json != NULL, enforced, enforced && config_asks_for_storage_capability(config_json));
  return true;
}

/* The App Check routes of the control port (reference `app_check.rs`): the exchange and the JWKS are public, the
 * debug-token management routes check the control token themselves on every method. `false` leaves the request to
 * the ordinary routing (not an App Check route, or App Check is not enabled). */
static bool serve_appcheck_route(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  /* Match literal @ and %40 aliases on the raw path, as on the Auth listener. */
  bool cert = femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw));
  bool shared = femu_bearer_session_signs(&srv->services) && femu_slice_eq(req->path_raw, femu_slice_from_cstr("/v1/jwks"));
  bool appcheck = femu_appcheck_is_served(srv->services.appcheck) && femu_appcheck_is_route(req->path_raw);
  if (!cert && !shared && !appcheck) return false;
  uint16_t status = 500U;
  const char *reason = "Internal Server Error";
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  if (cert || shared) {
    const char *type = "application/json";
    if (!femu_bearer_serve_jwks(&srv->services, req, &srv->scratch_arena, &status, &reason, &type, &body)) return false;
    /* The Auth and App Check listeners share a port. Preserve both kids on the common alias. */
    if (shared && appcheck && status == 200U) {
      femu_slice_t other = {0};
      if (!femu_appcheck_handle_http1(srv->services.appcheck, req, false, femu_slice_from_cstr(srv->project_id),
                                      now, &srv->scratch_arena, &status, &reason, &other)) return false;
      if (status != 200U) body = other;
      else if (other.len > sizeof("{\"keys\":[]}") - 1U) {
        size_t prefix = sizeof("{\"keys\":[") - 1U;
        size_t len = body.len - 1U + other.len - prefix;
        uint8_t *both = femu_arena_alloc(&srv->scratch_arena, len);
        if (!both) {
          send_http1_json(srv, c, 500U, "Internal Server Error", "{}", req->keep_alive);
          return true;
        }
        memcpy(both, body.ptr, body.len - 2U);
        both[body.len - 2U] = ',';
        memcpy(both + body.len - 1U, other.ptr + prefix, other.len - prefix);
        body = femu_slice_from_bytes(both, len);
      }
    }
    femu_http_header_t cache = {femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("public, max-age=3600")};
    send_http1_slice(srv, c, status, reason, type, cert && status == 200U ? &cache : k_no_store, 1U, body, req->keep_alive);
    return true;
  }
  if (!femu_appcheck_handle_http1(srv->services.appcheck, req, request_token_matches(srv, req),
                                  femu_slice_from_cstr(srv->project_id), now, &srv->scratch_arena, &status, &reason,
                                  &body)) {
    return false;
  }
  send_http1_slice(srv, c, status, reason, "application/json; charset=utf-8", k_no_store, 1U, body, req->keep_alive);
  return true;
}

/* `GET /v1/sessions/{session}/appCheck/observations` (reference `control.rs` `app_check_observations`): the body
 * carries the stable failure reasons public responses collapse, so every method needs the control token.
 * `false` when the path is not this route. */
static bool serve_appcheck_observations(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  static const char k_prefix[] = "/v1/sessions/";
  static const char k_suffix[] = "/appCheck/observations";
  femu_slice_t p = req->path_raw;
  size_t pn = sizeof(k_prefix) - 1U, sn = sizeof(k_suffix) - 1U;
  if (!srv_affixed(p.ptr, p.len, (const uint8_t *)k_prefix, pn, (const uint8_t *)k_suffix, sn)) return false;
  uint16_t status;
  const char *reason;
  femu_slice_t body;
  bool token_ok = request_token_matches(srv, req);
  femu_slice_t session = femu_slice_from_bytes(p.ptr + pn, p.len - pn - sn);
  const char *project = token_ok && srv->sessions != NULL ? femu_sessions_project(srv->sessions, session) : NULL;
  uint8_t refusal = srv_observations_refusal(token_ok, project != NULL, srv_method_code(req->method.ptr, req->method.len),
                                             femu_appcheck_is_served(srv->services.appcheck));
  if (refusal == 1U) {
    status = 403U;
    reason = "Forbidden";
    body = femu_slice_from_cstr(
        "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : App "
        "Check observations carry privileged failure reasons and need Authorization: Bearer <control token> on every method\"}}");
  } else {
    if (refusal == 2U) {
      femu_server_route_reply_t reply = {0};
      (void)femu_control_session_not_found(srv, &reply, session);
      status = reply.status;
      reason = reply.reason;
      body = reply.body;
    } else if (refusal == 3U) {
      status = 405U;
      reason = "Method Not Allowed";
      body = femu_slice_from_cstr(
          "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED : this route is read-only\"}}");
    } else if (refusal == 4U) {
      status = 404U;
      reason = "Not Found";
      body = femu_slice_from_cstr(
          "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : App Check is not enabled in this runtime (appCheck.enabled)\"}}");
    } else if (!femu_appcheck_observations_json(srv->services.appcheck, session, femu_slice_from_cstr(project),
                                                &srv->scratch_arena, &body)) {
      femu_arena_reset_state(&srv->scratch_arena);
      status = 500U;
      reason = "Internal Server Error";
      body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    } else {
      status = 200U;
      reason = "OK";
    }
  }
  send_http1_slice(srv, c, status, reason, "application/json", k_no_store, 1U, body, req->keep_alive);
  return true;
}

/* --- Extra Routes (`femu_server.h`) ---
 * One line per file; keep each file's line apart from the others. A table ends at its `NULL`. */

static const femu_server_http1_route_fn_t k_control_http1_routes[] = {
    femu_rules_report_control_route, /* femu_rules_report.c */

    femu_control_sessions_route, /* femu_control_sessions.c */

    femu_worlds_control_route, /* femu_world_clone.c */

    femu_diag_bundle_route, /* femu_diag_bundle.c */

    NULL,
};

/* The session's JWKS, on the port Auth answers on (reference `identity_toolkit.rs` `JWKS_PATHS`): public-key
 * discovery, served to anyone, before App Check and without reading a credential (`RouteClass::Jwks`). */
static bool jwks_data_route(femu_server_t *srv,
                            const femu_http1_req_t *req,
                            bool control_token_ok,
                            femu_i128_t now,
                            femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  (void)now;
  if (!femu_bearer_serve_jwks(&srv->services, req, &srv->scratch_arena, &reply->status, &reply->reason,
                              &reply->content_type, &reply->body)) return false;
  if (reply->status == 200U && femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw))) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("public, max-age=3600")};
    reply->header_count = 1U;
  }
  return true;
}

static const femu_server_http1_route_fn_t k_data_http1_routes[] = {
    femu_rules_report_data_route, /* femu_rules_report.c */
    femu_fs_admin_data_route,     /* femu_firestore_admin.c */
    jwks_data_route,              /* femu_bearer.c */

    NULL,
};

static const femu_server_grpc_unary_route_fn_t k_grpc_unary_routes[] = {
    femu_fs_admin_grpc_route, /* femu_fs_admin_grpc.c */
    NULL,
};

static const femu_server_http1_route_fn_t *http1_route_table(femu_server_table_t table) {
  static const femu_server_http1_route_fn_t *const tables[] = {k_control_http1_routes, k_data_http1_routes, NULL};
  return tables[srv_route_table_slot(table == FEMU_SERVER_TABLE_CONTROL_HTTP1, table == FEMU_SERVER_TABLE_DATA_HTTP1)];
}

size_t femu_server_http1_route_count(femu_server_table_t table) {
  const femu_server_http1_route_fn_t *routes = http1_route_table(table);
  size_t n = 0U;
  while (routes != NULL && routes[n] != NULL) n++;
  return n;
}

femu_server_http1_route_fn_t femu_server_http1_route_at(femu_server_table_t table, size_t index) {
  return index < femu_server_http1_route_count(table) ? http1_route_table(table)[index] : NULL;
}

size_t femu_server_grpc_unary_route_count(void) {
  size_t n = 0U;
  while (k_grpc_unary_routes[n] != NULL) n++;
  return n;
}

femu_server_grpc_unary_route_fn_t femu_server_grpc_unary_route_at(size_t index) {
  return index < femu_server_grpc_unary_route_count() ? k_grpc_unary_routes[index] : NULL;
}

/* Offers `req` to each entry of `table`; `true` with `reply` filled when one served it. */
static bool run_http1_routes(femu_server_t *srv, femu_conn_t *client,
                             femu_server_table_t table,
                             const femu_http1_req_t *req,
                             bool control_token_ok,
                             femu_server_route_reply_t *reply) {
  size_t count = femu_server_http1_route_count(table);
  if (count == 0U) return false;
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  for (size_t i = 0U; i < count; i++) {
    memset(reply, 0, sizeof(*reply));
    reply->client = client;
    reply->status = 500U;
    reply->reason = "Internal Server Error";
    reply->content_type = "application/json";
    if (http1_route_table(table)[i](srv, req, control_token_ok, now, reply)) {
      reply->header_count = srv_clamp(reply->header_count, FEMU_SERVER_ROUTE_MAX_HEADERS);
      return true;
    }
  }
  return false;
}

/* --- Control Plane HTTP/1.1 Dispatcher (`TestWorld` parity) --- */

typedef enum {
  CONTROL_POST_ERROR_DEFAULT,
  CONTROL_POST_ERROR_OBSERVATIONS,
  CONTROL_POST_ERROR_SNAPSHOTS,
} control_post_error_t;

/* Select the browser refusal format from the same raw path spelling the control routes receive. */
static control_post_error_t control_post_error(femu_slice_t method, femu_slice_t path) {
  static const control_post_error_t errors[] = {CONTROL_POST_ERROR_DEFAULT, CONTROL_POST_ERROR_OBSERVATIONS,
                                                CONTROL_POST_ERROR_SNAPSHOTS};
  return errors[srv_control_post_error(srv_method_code(method.ptr, method.len) == SRV_POST, path.ptr, path.len)];
}

static void clock_response(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status,
                           const char *reason, const char *json) {
  size_t n = strlen(json);
  char *dst = n <= sizeof(reply->clock_body) ? reply->clock_body : femu_arena_alloc(&srv->scratch_arena, n);
  reply->content_type = "application/json";
  if (dst == NULL) {
    reply->status = 500U;
    reply->reason = "Internal Server Error";
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return;
  }
  memcpy(dst, json, n);
  reply->body = femu_slice_from_bytes((const uint8_t *)dst, n);
  reply->status = status;
  reply->reason = reason;
}

void femu_server_clock_command(femu_server_t *srv, const femu_http1_req_t *req, femu_slice_t op,
                               femu_server_route_reply_t *reply) {
  femu_i128_t reading = os_monotonic_ns();
  /* Control requests decode JSON before method dispatch. Field lookups on a scalar or array find no keys. */
  femu_json_val_t jbody = {.kind = FEMU_JSON_OBJECT};
  bool json_bad = req->body.len != 0U && femu_json_parse(req->body, &srv->scratch_arena, &jbody) != FEMU_JSON_OK;
  const uint8_t kind = srv_clock_op(op.ptr, op.len);
  uint8_t refusal = srv_clock_refusal(json_bad, srv_method_code(req->method.ptr, req->method.len),
                                      jbody.kind == FEMU_JSON_OBJECT, kind);
  if (refusal == 1U) {
    clock_response(srv, reply, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}");
    return;
  }
  if (refusal == 2U && kind != 0U) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr("POST")};
    reply->header_count = 1U;
    clock_response(srv, reply, 405U, "Method Not Allowed", "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}");
    return;
  }
  if (refusal == 2U) {
    clock_response(srv, reply, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
    return;
  }
  if (refusal == 3U) {
    clock_response(srv, reply, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : the body must be a JSON object\"}}");
    return;
  }
  if (refusal == 4U) {
    clock_response(srv, reply, 400U, "Bad Request",
                   "{\"error\":{\"code\":400,\"message\":\"virtual application timers are unavailable: start Node.js Functions with functions.clock.date and functions.clock.timers set to virtual\"}}");
    return;
  }
  if (jbody.kind != FEMU_JSON_OBJECT) jbody = (femu_json_val_t){.kind = FEMU_JSON_OBJECT};
  femu_vclock_t trial = srv->clock;
  femu_clock_err_t ce = FEMU_CLOCK_ERR_INVALID_INPUT;
  const bool preview = kind == 4U;
  if (kind <= 4U) {
    char detail[768];
    const char *error = femu_clock_plan(op, &jbody, preview, srv->scheduler.default_time_zone, &trial, reading, detail);
    if (error) {
      char message[832], response[2048];
      snprintf(message, sizeof(message), "INVALID_ARGUMENT : %s", error);
      femu_json_val_t value = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(message)};
      femu_slice_t quoted;
      if (femu_json_write(&value, &srv->scratch_arena, &quoted) != FEMU_JSON_OK) {
        clock_response(srv, reply, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
        return;
      }
      snprintf(response, sizeof(response), "{\"error\":{\"code\":400,\"message\":%.*s}}", (int)quoted.len, (const char *)quoted.ptr);
      clock_response(srv, reply, 400U, "Bad Request", response);
      return;
    }
    ce = FEMU_CLOCK_OK;
  } else if (kind == 5U) {
    ce = femu_vclock_freeze(&trial, reading);
  } else {
    const femu_json_val_t *jsync =
        femu_json_object_get(&jbody, femu_slice_from_cstr("syncToRealTime"));
    const femu_json_val_t *jab =
        femu_json_object_get(&jbody, femu_slice_from_cstr("allowBackwards"));
    uint8_t bad_arg = srv_clock_resume_refusal(jsync != NULL, jsync != NULL && jsync->kind == FEMU_JSON_BOOL,
                                               jab != NULL, jab != NULL && jab->kind == FEMU_JSON_BOOL);
    if (bad_arg != 0U) {
      clock_response(srv, reply, 400U, "Bad Request",
                      bad_arg == 1U
                          ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : syncToRealTime must be a boolean\"}}"
                          : "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : allowBackwards must be a boolean\"}}");
      return;
    }
    bool sync_wall = (jsync != NULL && jsync->u.bool_val);
    bool allow_bwd = (jab != NULL && jab->u.bool_val);
    femu_i128_t wall = os_realtime_ns();
    ce = femu_vclock_resume_ex(&trial, sync_wall, allow_bwd, wall, reading);
    if (ce == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS) {
      char previous[FEMU_RFC3339_MAX_BYTES], next[FEMU_RFC3339_MAX_BYTES], response[256];
      if (femu_format_control_instant(femu_vclock_sample(&trial, reading), previous) == FEMU_CLOCK_OK &&
          femu_format_control_instant(wall, next) == FEMU_CLOCK_OK) {
        snprintf(response, sizeof(response),
                 "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : clock would move backwards from %s to %s\"}}",
                 previous, next);
        clock_response(srv, reply, 400U, "Bad Request", response);
        return;
      }
    }
  }

  if (ce == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS) {
    clock_response(srv, reply, 409U, "Conflict",
                    "{\"error\":{\"code\":409,\"status\":\"FAILED_PRECONDITION\",\"message\":\"clock would move backwards\"}}");
    return;
  }
  if (ce != FEMU_CLOCK_OK) {
    clock_response(srv, reply, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}");
    return;
  }
  char rfc[FEMU_RFC3339_MAX_BYTES];
  uint32_t fired;
  const unsigned backwards = trial.backwards_sets;
  const bool running = trial.following;
  if (preview) {
    char proposed[256];
    if (femu_format_control_instant(femu_vclock_sample(&trial, reading), rfc) != FEMU_CLOCK_OK) {
      clock_response(srv, reply, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : clock instant is outside the configured runtime range\"}}");
      return;
    }
    snprintf(proposed, sizeof(proposed), "{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s}",
             srv->clock.backwards_sets, rfc, srv->clock.following ? "true" : "false");
    clock_response(srv, reply, 200U, "OK", proposed);
    return;
  }
  bool settled;
  if (publish_clock_transition(srv, &trial, reading, rfc, &fired, &settled) != FEMU_CLOCK_OK) {
    clock_response(srv, reply, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"OUT_OF_RANGE\",\"message\":\"clock instant outside RFC 3339 years 0000-9999\"}}");
    return;
  }
  if (!settled) {
    clock_response(srv, reply, 503U, "Service Unavailable",
                   "{\"error\":{\"code\":503,\"message\":\"CLOCK_NOT_SETTLED : Python clock synchronization failed\"}}");
    return;
  }
  char body[256];
  snprintf(body, sizeof(body), "{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s}",
           backwards, rfc, running ? "true" : "false");
  if (srv_clock_note_due(srv->functions_clock_note_pending, kind, srv->fn_rt != NULL, srv->functions_date_virtual)) {
    srv->functions_clock_note_pending = false;
    fputs(FEMU_FUNCTIONS_CLOCK_NOTE "\n", stderr);
    fflush(stderr);
  }
  clock_response(srv, reply, 200U, "OK", body);
  return;
}

static bool rest_has_prefix(femu_slice_t value, const char *prefix) {
  size_t len = strlen(prefix);
  return value.len >= len && memcmp(value.ptr, prefix, len) == 0;
}

/* The shared HTTP adapter parses a nonempty body before dispatch. Form submissions are Auth-only. */
static bool reject_rest_json(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool control) {
  femu_slice_t type = {0};
  (void)femu_http1_get_header(req, "content-type", &type);
  if (!srv_rest_json_checked(req->body.len, control, rest_has_prefix(type, "application/x-www-form-urlencoded"))) {
    return false;
  }
  femu_serde_diag_t diagnostic;
  if (femu_serde_json_validate(req->body, &diagnostic)) return false;
  bool v2 = rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/v2/") ||
            rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/admin/v2/") ||
            rest_has_prefix(req->path_raw, "/v2/projects/") ||
            rest_has_prefix(req->path_raw, "/admin/v2/projects/");
  const char *body = v2 ? "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received.\",\"status\":\"INVALID_ARGUMENT\"}}"
                        : "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}";
  send_http1_slice(srv, c, 400U, "Bad Request", "application/json; charset=utf-8", NULL, 0U,
                   femu_slice_from_cstr(body), req->keep_alive);
  return true;
}

static void handle_control_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool ka = req->keep_alive;
  femu_slice_t m = req->method;
  femu_slice_t p = req->path_raw;
  bool is_health = (p.len >= 8U && memcmp(p.ptr, "/health/", 8U) == 0);
  bool is_root_get = (femu_slice_eq(m, femu_slice_from_cstr("GET")) && p.len == 1U && p.ptr[0] == (uint8_t)'/');
  if (c->remote_peer && !is_root_get) {
    static const char k_remote_refusal[] =
        "{\"error\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, "
        "not the control API, rule loading, data clearing or App Check debug-token management\"}";
    c->cors_reply = true;
    c->cors_origin_len = 0U;
    send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                     femu_slice_from_cstr(k_remote_refusal), ka);
    return;
  }
  static const char k_session_prefix[] = "/v1/sessions/";
  static const char k_resources_suffix[] = "/resources";
  const size_t prefix_len = sizeof(k_session_prefix) - 1U;
  const size_t suffix_len = sizeof(k_resources_suffix) - 1U;
  bool is_resources = (p.len >= prefix_len + suffix_len && memcmp(p.ptr, k_session_prefix, prefix_len) == 0 &&
                       memcmp(p.ptr + p.len - suffix_len, k_resources_suffix, suffix_len) == 0);
  static const char assertion[] = "/resources:assertQuiescent";
  static const char missing[] = "/firestore/missingIndexes";
  bool session_path = p.len >= prefix_len && memcmp(p.ptr, k_session_prefix, prefix_len) == 0;
  bool diagnostic = (session_path &&
                     (femu_control_diagnostic_ends_with(p, "/rules/diagnostics", sizeof("/rules/diagnostics") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/diagnostics:clear", sizeof("/rules/diagnostics:clear") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/requests", sizeof("/rules/requests") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/replay", sizeof("/rules/replay") - 1U))) ||
                    femu_control_function_diagnostic(p) || femu_slice_eq(p, femu_slice_from_cstr("/v1/firestore/missingIndexes")) ||
                    (session_path && (femu_control_diagnostic_ends_with(p, assertion, sizeof(assertion) - 1U) ||
                                      femu_control_diagnostic_ends_with(p, missing, sizeof(missing) - 1U)));
  static const femu_http_header_t k_no_store[] = {
      {{(const uint8_t *)"Cache-Control", 13U}, {(const uint8_t *)"no-store", 8U}}};
  if (srv->non_loopback_control_auth && !is_health && !is_root_get && !request_token_matches(srv, req)) {
    static const char k_nl_token_err[] =
        "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : network.allowNonLoopbackHosts is on, so "
        "every control request needs Authorization: Bearer <control token> (FIREEMU_CONTROL_TOKEN in a fireemu exec "
        "command)\"}}";
    send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8",
                     is_resources || diagnostic ? k_no_store : NULL, is_resources || diagnostic ? 1U : 0U,
                     femu_slice_from_cstr(k_nl_token_err), ka);
    return;
  }
  bool is_privileged = (!femu_slice_eq(m, femu_slice_from_cstr("GET")) && !is_health);

  static const char remote_publish[] = "/functions/remoteConfig:publish";
  bool remote = p.len >= sizeof(k_session_prefix) - 1U &&
                memcmp(p.ptr, k_session_prefix, sizeof(k_session_prefix) - 1U) == 0 &&
                femu_control_diagnostic_ends_with(p, remote_publish, sizeof(remote_publish) - 1U);
  if (is_resources) {
    if (!enforce_admission_with_headers(srv, c, req, srv->require_control_auth, true, k_minimal_browser_token_error,
                                        k_no_store, 1U)) return;

    /* Session names are matched as written, as on the other session control routes. */
    const uint8_t *rest = p.ptr + prefix_len;
    const uint8_t *slash = memchr(rest, '/', p.len - prefix_len);
    femu_slice_t session = femu_slice_from_bytes(rest, (size_t)(slash - rest));
    bool get_report = slash == p.ptr + p.len - suffix_len && femu_slice_eq(m, femu_slice_from_cstr("GET"));
    femu_server_route_reply_t report = {0};
    femu_control_resources(srv, &report, session, get_report);
    send_http1_slice(srv, c, report.status, report.reason, report.content_type, k_no_store, 1U, report.body, ka);
    return;
  }

  if (diagnostic) is_privileged = true;
  if (!is_privileged && !is_health) {
    /* Functions history and logs require a control token for browser callers. */
    femu_rest_path_t adm_rp;
    memset(&adm_rp, 0, sizeof(adm_rp));
    if (femu_rest_split_and_decode_path(p, &srv->scratch_arena, &adm_rp) == FEMU_WIRE_OK &&
        adm_rp.segment_count == 5U &&
        femu_slice_eq(adm_rp.segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(adm_rp.segments[1], femu_slice_from_cstr("sessions")) &&
        femu_slice_eq(adm_rp.segments[2], femu_slice_from_cstr("default"))) {
      is_privileged = femu_slice_eq(adm_rp.segments[3], femu_slice_from_cstr("functions")) &&
                      (femu_slice_eq(adm_rp.segments[4], femu_slice_from_cstr("history")) ||
                       femu_slice_eq(adm_rp.segments[4], femu_slice_from_cstr("logs")));
    }
  }

  const control_post_error_t post_error = control_post_error(m, p);
  const char *browser_error = post_error == CONTROL_POST_ERROR_DEFAULT && !diagnostic
                                  ? k_browser_token_error : k_minimal_browser_token_error;
  const bool no_store = diagnostic || post_error == CONTROL_POST_ERROR_OBSERVATIONS;
  if (!enforce_admission_with_headers(srv, c, req, !is_health && !remote && srv->require_control_auth, is_privileged,
                                      browser_error, no_store ? k_no_store : NULL, (size_t)no_store)) {
    return;
  }

  if (remote && !request_token_matches(srv, req)) {
    send_http1_json(srv, c, 403U, "Forbidden",
                    "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : Remote Config injection requires the control capability\"}}", ka);
    return;
  }
  if (!femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      (femu_slice_eq(p, femu_slice_from_cstr("/health/live")) || femu_slice_eq(p, femu_slice_from_cstr("/health/ready")))) {
    femu_http_header_t allow = {femu_slice_from_cstr("Allow"), femu_slice_from_cstr("GET")};
    send_http1_slice(srv, c, 405U, "Method Not Allowed", "application/json", &allow, 1U,
                     femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"), ka);
    return;
  }
  femu_slice_t request_type = {0};
  bool json_rules = !femu_slice_eq(p, femu_slice_from_cstr("/v1/rules")) ||
                    (femu_http1_get_header(req, "content-type", &request_type) && rest_has_prefix(request_type, "application/json"));
  if (json_rules && (femu_slice_eq(m, femu_slice_from_cstr("POST")) || femu_slice_eq(m, femu_slice_from_cstr("PUT")) ||
       femu_slice_eq(m, femu_slice_from_cstr("PATCH"))) && reject_rest_json(srv, c, req, true)) return;
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/health/live"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"status\":\"ok\"}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/health/ready"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"status\":\"ready\"}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"emulator\":\"fireemu-fstar\",\"schemaVersion\":1}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/capabilities"))) {
    /* This build's feature flags with the reference's profile report (`control.rs`, `capabilities`). */
    femu_slice_t manifest;
    if (!femu_profile_capabilities_json(&srv->services.profile, srv->assert_bound_firestore_port, &srv->scratch_arena, &manifest)) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    send_http1_slice(srv, c, 200U, "OK", "application/json", NULL, 0U, manifest, ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) && femu_slice_eq(p, femu_slice_from_cstr("/v1/limits"))) {
    static const char limits[] =
#include "femu_control_limits.inc"
    ;
    send_http1_json(srv, c, 200U, "OK", limits, ka);
    return;
  }

  /* The asynchronous verb binds the complete raw name before ordinary session dispatch. */
  static const char await_suffix[] = ":awaitIdle";
  const size_t await_len = sizeof(await_suffix) - 1U;
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && p.len >= prefix_len + await_len &&
      memcmp(p.ptr, k_session_prefix, prefix_len) == 0 && femu_control_diagnostic_ends_with(p, await_suffix, await_len)) {
    femu_fn_await_idle(srv, c, req, femu_slice_from_bytes(p.ptr + prefix_len, p.len - prefix_len - await_len));
    return;
  }

  {
    femu_server_route_reply_t reply;
    if (run_http1_routes(srv, c, FEMU_SERVER_TABLE_CONTROL_HTTP1, req, request_token_matches(srv, req), &reply)) {
      if (diagnostic && reply.header_count < FEMU_SERVER_ROUTE_MAX_HEADERS)
        reply.headers[reply.header_count++] = k_no_store[0];
      send_http1_slice(srv, c, reply.status, reply.reason, reply.content_type,
                       reply.headers, reply.header_count, reply.body, ka);
      if (reply.notify_listeners) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  if (serve_appcheck_observations(srv, c, req)) return;

  femu_i128_t reading = os_monotonic_ns();
  /* `GET /v1/sessions/default` is answered by `femu_control_sessions_route` above. */

  /* `POST /v1/sessions/default/reset` (or `/reset`): wipes store AND named snapshots, leaves `VirtualClock` untouched */
  const bool session_reset = femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/reset"));
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      (session_reset || femu_slice_eq(p, femu_slice_from_cstr("/reset")))) {
    bool wait_for_fn = true;
    if (req->body.len > 0U) {
      femu_json_val_t jres;
      if (femu_json_parse(req->body, &srv->scratch_arena, &jres) == FEMU_JSON_OK &&
          jres.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jw =
            femu_json_object_get(&jres, femu_slice_from_cstr("waitForFunctions"));
        if (jw && jw->kind == FEMU_JSON_BOOL) wait_for_fn = jw->u.bool_val;
      }
    }
    /* Prepare fallible store replacements and App Check epochs before resetting any live state. The server
     * publishes its drafted Firestore tree only after the services commit their prepared state. */
    /* The named sessions keep their documents (`Scope::AllExcept`): staged before anything changes. */
    femu_cow_btree_t fs_next;
    femu_btree_init(&fs_next);
    femu_rc_store_t *initial[2] = {0};
    if (!femu_rc_copy(initial, srv->remote_initial) ||
        !femu_session_scope_carry_named(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_next) ||
        !femu_services_reset_all(&srv->services)) {
      femu_rc_clear(initial);
      femu_btree_destroy(&fs_next);
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    femu_sessions_clear_plan(srv->sessions, femu_slice_from_cstr("default"));
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (srv->store.snapshots[i].valid) {
        femu_slice_t sname = femu_slice_from_bytes(
            (const uint8_t *)srv->store.snapshots[i].name, srv->store.snapshots[i].name_len);
        (void)femu_btree_delete_checkpoint(&srv->store, sname);
      }
      srv->snap_clock_valid[i] = false;
    }
    (void)femu_btree_reset_state(&srv->store);
    femu_btree_adopt_fork(&srv->store, &fs_next);
    clear_fault_snapshots(srv);
    femu_rc_destroy(srv);
    memcpy(srv->remote_config, initial, sizeof initial);
    srv->remote_generation++;
    rc_stream_abort_all(srv);
    femu_ps_port_reset_scope(srv, NULL);
    for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
      if (srv->product_ops[i] == &femu_rtdb_product_ops)
        femu_rtdb_server_reset_scope(srv->product_ctx[i], femu_slice_from_bytes(NULL, 0U), false);
    }
    abort_active_h2_bidi_streams(srv, c, NULL, NULL, false);
    femu_timer_queue_init(&srv->timers);
    if (srv->fn_rt != NULL &&
        !femu_fn_runtime_reset_epoch_and_respawn(srv->fn_rt, true, wait_for_fn)) {
      send_http1_json(
          srv,
          c,
          503U,
          "Service Unavailable",
          "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions worker failed to restart\"}}",
          ka);
      return;
    }
    if (session_reset) {
      /* The reference daemon installs two hooks, for Pub/Sub with Functions and for Remote Config.
       * Server initialization restricts the project ID to lowercase letters, digits and hyphens. */
      char response[128U + sizeof(srv->project_id)];
      snprintf(response, sizeof(response), "{\"hooks\":2,\"project\":\"%s\",\"reset\":true,\"scope\":\"default\",\"session\":\"default\"}",
               srv->project_id);
      send_http1_json(srv, c, 200U, "OK", response, ka);
      return;
    }
    femu_i128_t now = femu_vclock_sample(&srv->clock, reading);
    char rfc[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(now, false, rfc, NULL) != FEMU_CLOCK_OK) {
      strcpy(rfc, "out-of-range");
    }
    char body[192];
    snprintf(body, sizeof(body), "{\"reset\":true,\"clock\":\"%s\",\"epoch\":%" PRIu64 "}",
             rfc, srv->store.epoch);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `GET /v1/sessions/default/snapshots` */
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/snapshots"))) {
    size_t retained = 0U;
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (srv->store.snapshots[i].valid) retained++;
    }
    char body[256U + FEMU_BTREE_MAX_SNAPSHOTS * (FEMU_BTREE_MAX_SNAP_NAME_LEN + FEMU_RFC3339_MAX_BYTES + 32U)];
    size_t used = (size_t)snprintf(body, sizeof(body),
        "{\"session\":\"default\",\"retained\":%zu,\"limit\":%u,\"remaining\":%zu,\"snapshots\":[",
        retained, (unsigned)FEMU_BTREE_MAX_SNAPSHOTS, (size_t)FEMU_BTREE_MAX_SNAPSHOTS - retained);
    const char *sep = "";
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      const femu_btree_snapshot_t *snap = &srv->store.snapshots[i];
      if (!snap->valid) continue;
      /* Checkpoint names are bounded JSON-safe ASCII and may fill the entire slot. */
      int slot = find_snap_clock_slot(srv, femu_slice_from_bytes((const uint8_t *)snap->name, snap->name_len));
      char rfc[FEMU_RFC3339_MAX_BYTES];
      if (slot < 0 || femu_format_rfc3339(srv->snap_clocks[slot].instant, false, rfc, NULL) != FEMU_CLOCK_OK)
        rfc[0] = 0;
      used += (size_t)snprintf(body + used, sizeof(body) - used, "%s{\"name\":\"%.*s\",\"clock\":\"%s\"}",
                               sep, (int)snap->name_len, snap->name, rfc);
      sep = ",";
    }
    memcpy(body + used, "]}", 3U);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `POST /v1/sessions/default/snapshots` (`{"name":"..."}`) */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/snapshots"))) {
    femu_json_val_t jroot;
    if (femu_json_parse(req->body, &srv->scratch_arena, &jroot) != FEMU_JSON_OK ||
        jroot.kind != FEMU_JSON_OBJECT) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required\"}}", ka);
      return;
    }
    const femu_json_val_t *jname = femu_json_object_get(&jroot, femu_slice_from_cstr("name"));
    if (jname == NULL || jname->kind != FEMU_JSON_STRING) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required\"}}", ka);
      return;
    }
    const femu_json_val_t *jallow_nq =
        femu_json_object_get(&jroot, femu_slice_from_cstr("allowNonQuiescent"));
    bool allow_nq = (jallow_nq != NULL && jallow_nq->kind == FEMU_JSON_BOOL && jallow_nq->u.bool_val);
    if (srv->fn_rt != NULL && !allow_nq && !femu_fn_runtime_is_quiescent(srv->fn_rt, true)) {
      send_http1_json(
          srv,
          c,
          409U,
          "Conflict",
          "{\"error\":{\"code\":409,\"status\":\"FAILED_PRECONDITION\","
          "\"message\":\"Cannot create snapshot while Functions runtime is non-quiescent (awaitIdle first or pass allowNonQuiescent:true)\"}}",
          ka);
      return;
    }
    femu_vclock_checkpoint_t cp = femu_vclock_capture(&srv->clock, reading);
    char rfc[FEMU_RFC3339_MAX_BYTES];
    /* The snapshot label is empty outside RFC 3339. Preserve the full instant in the checkpoint. */
    if (femu_format_rfc3339(cp.instant, false, rfc, NULL) != FEMU_CLOCK_OK) rfc[0] = 0;
    femu_store_err_t se = femu_btree_check_checkpoint(&srv->store, jname->u.str_val);
    if (se == FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"snapshot name must be 1-64 characters from [A-Za-z0-9._-]\"}}", ka);
      return;
    }
    if (se == FEMU_STORE_ERR_SNAPSHOT_LIMIT) {
      send_http1_json(srv, c, 429U, "Too Many Requests",
                      "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"snapshot limit reached for this session. Please delete an existing snapshot first.\"}}", ka);
      return;
    }
    if (se != FEMU_STORE_OK) {
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    femu_rc_store_t *saved[2] = {0};
    femu_fault_plan_t *faults = NULL;
    femu_ps_service_t *pub = femu_ps_port_service(srv);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    femu_ps_scope_snapshot_t *ps = pub ? femu_ps_registry_capture_scope(pub->reg, femu_session_default_owns, &srv->services, &err) : NULL;
    femu_ps_error_reset(&err);
    void *db = femu_server_rtdb_ctx(srv);
    femu_rtdb_snapshot_t *database = db ? femu_rtdb_server_snapshot_capture(db, NULL) : NULL;
    femu_cow_btree_t fs_view;
    bool staged = femu_session_scope_stage_default(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_view);
    if (!staged || (pub && !ps) || (db && !database) ||
        !femu_fault_clone(femu_fault_lookup(srv->sessions, femu_slice_from_cstr(srv->project_id)), &faults) ||
        !femu_rc_save(saved, srv) ||
        femu_services_checkpoint(&srv->services, jname->u.str_val) != FEMU_STORE_OK) {
      femu_btree_destroy(&fs_view);
      femu_fault_destroy(faults);
      femu_ps_scope_snapshot_free(ps);
      femu_rtdb_snapshot_destroy(database);
      femu_rc_clear(saved);
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    (void)femu_btree_checkpoint_view(&srv->store, jname->u.str_val, &fs_view);
    femu_btree_destroy(&fs_view);
    save_snap_clock(srv, faults, saved, jname->u.str_val, cp, ps, database);
    char body[256];
    snprintf(body, sizeof(body), "{\"name\":\"%.*s\",\"clock\":\"%s\"}",
             (int)jname->u.str_val.len, (const char *)jname->u.str_val.ptr, rfc);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `POST /v1/sessions/default/snapshots/{name}:restore` or `DELETE .../snapshots/{name}` */
  static const char kSnapPrefix[] = "/v1/sessions/default/snapshots/";
  size_t sp_len = sizeof(kSnapPrefix) - 1U;
  if (p.len > sp_len && memcmp(p.ptr, kSnapPrefix, sp_len) == 0) {
    femu_rest_path_t rpath;
    if (femu_rest_split_and_decode_path(p, &srv->scratch_arena, &rpath) != FEMU_WIRE_OK ||
        rpath.segment_count != 5U) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
      return;
    }
    femu_slice_t sname = rpath.segments[4];
    if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rpath.custom_method, femu_slice_from_cstr("restore"))) {
      if (!femu_btree_is_valid_snap_name(sname.ptr, sname.len)) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return;
      }
      /* Validate BOTH store slot and clock slot + clock dry-run BEFORE mutating `store` */
      int sidx = find_store_snap_slot(&srv->store, sname);
      int cidx = find_snap_clock_slot(srv, sname);
      if (sidx < 0 || cidx < 0) {
        char message[160];
        /* The validated snapshot alphabet contains no JSON metacharacters. */
        (void)snprintf(message, sizeof(message), "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no snapshot \\\"%.*s\\\"\"}}",
                       (int)sname.len, (const char *)sname.ptr);
        send_http1_json(srv, c, 404U, "Not Found", message, ka);
        return;
      }
      femu_vclock_t next_clock = srv->clock;
      if (femu_vclock_restore_session_time(&next_clock, srv->snap_clocks[cidx], reading) !=
          FEMU_CLOCK_OK) {
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      femu_restore_clock_t restore_clock = {femu_vclock_sample(&srv->clock, reading), srv->snap_clocks[cidx].instant, NULL};
      bool wait_for_fn = true;
      uint32_t restart_assertion = 0U;
      femu_json_val_t jrb;
      if (req->body.len && femu_json_parse(req->body, &srv->scratch_arena, &jrb) == FEMU_JSON_OK &&
          jrb.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jw = femu_json_object_get(&jrb, femu_slice_from_cstr("waitForFunctions"));
        wait_for_fn = !jw || jw->kind != FEMU_JSON_BOOL || jw->u.bool_val;
        const femu_json_val_t *rotate = femu_json_object_get(&jrb, femu_slice_from_cstr("rotateAssertionToken"));
        restart_assertion = femu_fs_assertion_restart(rotate && rotate->kind == FEMU_JSON_BOOL && rotate->u.bool_val,
                                                      srv->world_parent != NULL, srv->bound_firestore_port != 0U,
                                                      srv->services.profile.production_exact, request_token_matches(srv, req),
                                                      srv->assert_bound_firestore_port != 0U);
      }
      bool rotate_assertion = restart_assertion == 2U;
      char next_token[65];
      if (rotate_assertion && !fill_random_token_hex(next_token)) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      /* The services go first: their restore can fail (their checkpoint is missing, or memory runs out while Auth
       * stages the store that replaces the project's) and then has changed nothing. The server's own store is
       * restored only after it, from a checkpoint and a name already found valid above, which cannot fail; so a
       * restore is whole or did not happen. */
      /* The named sessions keep their documents as they are now (`Scope::AllExcept`), staged first. */
      femu_cow_btree_t fs_next;
      restore_clock.staged = &fs_next;
      bool fs_staged = femu_session_scope_stage_tree(&srv->store, &sname, &fs_next);
      if (fs_staged && !femu_session_scope_carry_named(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_next)) {
        femu_btree_destroy(&fs_next);
        fs_staged = false;
      }
      femu_rc_store_t *rc_next[2] = {0};
      femu_fault_plan_t *faults = NULL;
      femu_ps_service_t *pub = femu_ps_port_service(srv);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      femu_ps_scope_restore_t *ps = pub && srv->ps_snapshots[cidx] ?
          femu_ps_registry_prepare_scope_restore(pub->reg, srv->ps_snapshots[cidx], femu_session_default_owns, &srv->services, &err) : NULL;
      femu_ps_error_reset(&err);
      /* The Realtime Database allocates here, so its commit below cannot fail after the other products changed. */
      void *database = femu_server_rtdb_ctx(srv);
      bool rtdb_ready = femu_rtdb_server_snapshot_reserve(database, srv->rtdb_snapshots[cidx], NULL);
      if ((srv->ps_snapshots[cidx] && !ps) || !rtdb_ready || !fs_staged || !femu_fault_clone(srv->fault_snapshots[cidx], &faults) || !femu_rc_copy(rc_next, srv->rc_snapshots[cidx]) ||
          femu_services_restore(&srv->services, sname, &restore_clock) != FEMU_STORE_OK) {
        femu_fault_destroy(faults);
        femu_ps_scope_restore_free(ps);
        femu_rc_clear(rc_next);
        if (fs_staged) femu_btree_destroy(&fs_next);
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      /* Cannot fail: `sidx` found this checkpoint under a valid name, and a restore only swaps the root. */
      if (ps) femu_ps_scope_restore_commit(ps);
      femu_rc_clear(srv->remote_config);
      femu_fault_replace(srv->sessions, femu_slice_from_cstr("default"), faults);
      memcpy(srv->remote_config, rc_next, sizeof(rc_next));
      srv->remote_generation++;
      rc_stream_abort_all(srv);
      (void)femu_btree_restore(&srv->store, sname);
      femu_btree_adopt_fork(&srv->store, &fs_next);
      bool rtdb_restored = srv->rtdb_snapshots[cidx] == NULL ||
                           femu_rtdb_server_snapshot_restore(database, srv->rtdb_snapshots[cidx], NULL);
      /* Flushing a Listen stream can rewind the request arena. Keep the validated name in this frame. */
      femu_restore_name_t restored_name = femu_restore_save_name(sname);
      warn_listener_rewind(srv, restore_clock.current, restore_clock.restored);
      abort_active_h2_bidi_streams(srv, c, NULL, NULL, false);
      srv->clock = next_clock;
      femu_ps_port_clock_changed(srv);
      femu_i128_t now = femu_vclock_sample(&srv->clock, reading);
      (void)femu_timer_queue_run_due(&srv->timers, now, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
      if (!rtdb_restored) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Realtime Database restore failed\"}}", ka);
        return;
      }
      if (srv->fn_rt != NULL &&
          !femu_fn_runtime_reset_epoch_and_respawn(srv->fn_rt, false, femu_fs_assertion_wait(wait_for_fn, restart_assertion != 0U))) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(
            srv,
            c,
            503U,
            "Service Unavailable",
            "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions worker failed to restart\"}}",
            ka);
        return;
      }
      char credential[96] = "";
      if (restart_assertion != 0U) {
        /* The worker hello can pump the data port. Expire only stale assertion reads/sessions after restart. */
        ++srv->assertion_generation;
        abort_active_h2_bidi_streams(srv, c, NULL, NULL, true);
      }
      if (rotate_assertion) {
        memcpy(srv->assertion_token, next_token, sizeof(next_token));
        snprintf(credential, sizeof(credential), ",\"assertionToken\":\"%s\"", srv->assertion_token);
      }
      wipe_bytes(next_token, sizeof(next_token));
      char rfc[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(now, false, rfc, NULL);
      char body[384];
      snprintf(body, sizeof(body), "{\"clock\":\"%s\",\"name\":\"%.*s\",\"restored\":true,\"session\":\"default\"%s}",
               rfc, restored_name.length, restored_name.bytes, credential);
      wipe_bytes(credential, sizeof(credential));
      send_http1_slice(srv, c, 200U, "OK", "application/json", k_no_store, (size_t)rotate_assertion,
                       femu_slice_from_cstr(body), ka);
      wipe_bytes(body, sizeof(body));
      return;
    }
    if (femu_slice_eq(m, femu_slice_from_cstr("DELETE")) && rpath.custom_method.len == 0U) {
      int cidx = find_snap_clock_slot(srv, sname);
      femu_store_err_t se = femu_btree_delete_checkpoint(&srv->store, sname);
      if (se == FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND) {
        send_http1_json(srv, c, 404U, "Not Found",
                        "{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\"}}", ka);
        return;
      }
      if (se != FEMU_STORE_OK) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return;
      }
      if (cidx >= 0) {
        femu_fault_destroy(srv->fault_snapshots[cidx]);
        srv->fault_snapshots[cidx] = NULL;
        femu_rc_clear(srv->rc_snapshots[cidx]);
        femu_ps_scope_snapshot_free(srv->ps_snapshots[cidx]);
        srv->ps_snapshots[cidx] = NULL;
        femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[cidx]);
        srv->rtdb_snapshots[cidx] = NULL;
        srv->snap_clock_valid[cidx] = false;
      }
      (void)femu_services_delete_checkpoint(&srv->services, sname);
      send_http1_json(srv, c, 200U, "OK", "{\"deleted\":true}", ka);
      return;
    }
  }


  /* The project spelling and the default session spelling feed the same Functions publisher. */
  static const char project_prefix[] = "/v1/projects/";
  static const char topic_suffix[] = ":publish";
  static const char topic_path[] = "/topics/";
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && p.len >= sizeof(project_prefix) - 1U + sizeof(topic_suffix) - 1U &&
      memcmp(p.ptr, project_prefix, sizeof(project_prefix) - 1U) == 0 &&
      femu_control_diagnostic_ends_with(p, topic_suffix, sizeof(topic_suffix) - 1U)) {
    const uint8_t *project = p.ptr + sizeof(project_prefix) - 1U;
    const uint8_t *end = p.ptr + p.len - (sizeof(topic_suffix) - 1U);
    const uint8_t *slash = memchr(project, '/', (size_t)(end - project));
    if (slash == NULL || (size_t)(end - slash) <= sizeof(topic_path) - 1U ||
        memcmp(slash, topic_path, sizeof(topic_path) - 1U) != 0 ||
        memchr(slash + sizeof(topic_path) - 1U, '/', (size_t)(end - slash) - (sizeof(topic_path) - 1U)) != NULL) {
      send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
      return;
    }
    if (srv->fn_rt == NULL) {
      send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no functions runtime is configured\"}}", ka);
      return;
    }
    if (!femu_slice_eq(femu_slice_from_bytes(project, (size_t)(slash - project)), femu_slice_from_cstr(srv->project_id))) {
      char message[256];
      snprintf(message, sizeof(message), "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : this runtime serves project %s\"}}", srv->project_id);
      send_http1_json(srv, c, 404U, "Not Found", message, ka);
      return;
    }
    static const char prefix[] = "/v1/sessions/default/pubsub";
    size_t tail = (size_t)(p.ptr + p.len - slash);
    uint8_t *path = femu_arena_alloc(&srv->scratch_arena, sizeof(prefix) - 1U + tail);
    if (path == NULL) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}", ka);
      return;
    }
    memcpy(path, prefix, sizeof(prefix) - 1U);
    memcpy(path + sizeof(prefix) - 1U, slash, tail);
    femu_http1_req_t alias = *req;
    alias.path_raw = femu_slice_from_bytes(path, sizeof(prefix) - 1U + tail);
    if (femu_fn_runtime_handle_control_http1(srv->fn_rt, c, &alias)) return;
  }

  if (femu_fn_runtime_handle_control_http1(srv->fn_rt, c, req)) {
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/firestore/listen:expire"))) {
    if (req->body.len > 0U) {
      femu_json_val_t parsed;
      if (femu_json_parse(req->body, &srv->scratch_arena, &parsed) != FEMU_JSON_OK) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
        return;
      }
    }
    if (srv->firestore_listen_fd < 0 || srv->services.rules_disabled) {
      send_http1_json(
          srv, c, 409U, "Conflict",
          "{\"error\":{\"code\":409,\"message\":\"FAILED_PRECONDITION : no Firestore Security Rules enforcer runs (rules.executionMode is disabled or Firestore is not selected), so no end-user Listen stream is held\"}}",
          ka);
      return;
    }
    size_t expired =
        expire_h2_listen_streams(srv, true, femu_vclock_sample(&srv->clock, os_monotonic_ns()), c);
    char body[64];
    snprintf(body, sizeof(body), "{\"expired\":%zu}", expired);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/clock:runDue"))) {
    send_http1_json(srv, c, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"message\":\"virtual application timers are unavailable: start Node.js Functions with functions.clock.date and functions.clock.timers set to virtual\"}}", ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("PUT")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/rules"))) {
    femu_json_val_t object;
    const femu_json_val_t *source = femu_json_parse(req->body, &srv->scratch_arena, &object) == FEMU_JSON_OK
        ? femu_json_object_get(&object, femu_slice_from_cstr("source")) : NULL;
    if (json_rules && (source == NULL || source->kind != FEMU_JSON_STRING)) {
      send_http1_json(srv, c, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}", ka);
      return;
    }
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_services_handle_put_rules(
        &srv->services, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    /* Reference `control.rs` 1125: a loaded ruleset answers `{"loaded":true}`. */
    if (st_code == 200U) rbody = femu_slice_from_cstr("{\"loaded\":true}");
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    if (st_code == 200U) {
      notify_active_h2_listen_streams(srv, c);
    }
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) && femu_slice_eq(p, femu_slice_from_cstr("/v1/rules"))) {
    /* Reference `control.rs` 1110: `{"loaded": r.is_loaded(), "source": r.source}`, the source null while none is
     * loaded. */
    const femu_services_t *svc = &srv->services;
    bool loaded = svc->active_rules != NULL && svc->active_rules_source != NULL;
    femu_slice_t source = femu_slice_from_cstr("null");
    femu_json_val_t text;
    memset(&text, 0, sizeof(text));
    text.kind = FEMU_JSON_STRING;
    if (loaded) {
      text.u.str_val = femu_slice_from_bytes((const uint8_t *)svc->active_rules_source, svc->active_rules_source_len);
    }
    size_t cap = 0U;
    uint8_t *out = NULL;
    if (!loaded || femu_json_write(&text, &srv->scratch_arena, &source) == FEMU_JSON_OK) {
      cap = source.len + 48U;
      out = (uint8_t *)femu_arena_alloc(&srv->scratch_arena, cap);
    }
    if (out == NULL) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    static const char k_head_loaded[] = "{\"loaded\":true,\"source\":";
    static const char k_head_none[] = "{\"loaded\":false,\"source\":";
    const char *head = loaded ? k_head_loaded : k_head_none;
    size_t head_len = strlen(head);
    memcpy(out, head, head_len);
    memcpy(out + head_len, source.ptr, source.len);
    out[head_len + source.len] = (uint8_t)'}';
    send_http1_slice(srv, c, 200U, "OK", "application/json", NULL, 0U,
                     femu_slice_from_bytes(out, head_len + source.len + 1U), ka);
    return;
  }

  if (femu_slice_eq(p, femu_slice_from_cstr("/v1/storage/rules")) &&
      (femu_slice_eq(m, femu_slice_from_cstr("GET")) || femu_slice_eq(m, femu_slice_from_cstr("PUT")) ||
       femu_slice_eq(m, femu_slice_from_cstr("DELETE")))) {
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_storage_handle_rules_route(
        &srv->services, m, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    return;
  }

  send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
}

/* --- Firestore Port HTTP/1.1 REST Dispatcher --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t keys[64];
  size_t count;
  bool oom;
} clear_batch_ctx_t;

static bool collect_clear_keys_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  (void)val;
  clear_batch_ctx_t *ctx = (clear_batch_ctx_t *)user_ctx;
  if (srv_clear_batch_full(ctx->count)) return false;
  uint8_t *kcopy = (uint8_t *)femu_arena_alloc(ctx->arena, key.len > 0U ? key.len : 1U);
  if (kcopy == NULL) {
    ctx->oom = true;
    return false;
  }
  if (key.len > 0U) memcpy(kcopy, key.ptr, key.len);
  ctx->keys[ctx->count++] = femu_slice_from_bytes(kcopy, key.len);
  return !srv_clear_batch_full(ctx->count);
}

static bool clear_scoped_documents(femu_server_t *srv, femu_conn_t *c, femu_slice_t proj, femu_slice_t db) {
  char pfx[256];
  char pfx_end[256];
  int n = snprintf(pfx, sizeof(pfx), "projects/%.*s/databases/%.*s/documents/",
                   (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
  if (!srv_formatted_fits((int32_t)n, sizeof(pfx))) return false;
  memcpy(pfx_end, pfx, (size_t)n + 1U);
  pfx_end[n - 1] = '0'; /* `'/' + 1 == '0'` (`0x2F -> 0x30`) */

  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, (size_t)n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_end, (size_t)n)};

  /* The parsed identifiers use the scratch arena. Keep views into the stack prefix across the resets. */
  const uint8_t *project_start = lo.key.ptr + sizeof("projects/") - 1U;
  const uint8_t *database_start = project_start + proj.len + sizeof("/databases/") - 1U;
  femu_slice_t project = femu_slice_from_bytes(project_start, proj.len);
  femu_slice_t database = femu_slice_from_bytes(database_start, db.len);

  /* Stage all deletions on an isolated CoW fork so partial OOM leaves live store untouched! */
  femu_cow_btree_t wiped;
  femu_btree_fork_view(&srv->store, &wiped);
  for (;;) {
    femu_arena_reset_state(&srv->scratch_arena);
    clear_batch_ctx_t batch;
    memset(&batch, 0, sizeof(batch));
    batch.arena = &srv->scratch_arena;
    (void)femu_btree_range_scan(&wiped, lo, hi, false, 0U, 64U, collect_clear_keys_cb, &batch);
    if (batch.oom) {
      femu_btree_destroy(&wiped);
      return false;
    }
    if (batch.count == 0U) break;
    for (size_t i = 0U; i < batch.count; i++) {
      if (femu_btree_remove(&wiped, batch.keys[i], NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&wiped);
        return false;
      }
    }
  }
  femu_btree_adopt_fork(&srv->store, &wiped);
  femu_fs_timeline_reset_database(&srv->services, project, database, true);
  abort_active_h2_bidi_streams(srv, c, &project, &database, false);
  return true;
}

static bool is_shared_gcs_route(const femu_http1_req_t *req) {
  return (req->path_raw.len >= 3U && memcmp(req->path_raw.ptr, "/b/", 3U) == 0) ||
      (req->path_raw.len == 13U && memcmp(req->path_raw.ptr, "/storage/v1/b", 13U) == 0) ||
      (req->path_raw.len >= 14U && memcmp(req->path_raw.ptr, "/storage/v1/b/", 14U) == 0) ||
      (req->path_raw.len > 21U && memcmp(req->path_raw.ptr, "/upload/storage/v1/b/", 21U) == 0) ||
      (req->path_raw.len > 23U && memcmp(req->path_raw.ptr, "/download/storage/v1/b/", 23U) == 0);
}

static bool refuse_remote_firestore_change(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  if (!c->remote_peer) return false;
  send_http1_json(srv, c, 403U, "Forbidden",
                  "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not rule loading or data clearing\"}}",
                  req->keep_alive);
  return true;
}

static bool is_privileged_data_route(const femu_http1_req_t *req,
                                     femu_wire_err_t pe,
                                     const femu_rest_path_t *rp) {
  static const char k_rules[] = "securityRules", k_emulator[] = "emulator";
  bool shared = is_shared_gcs_route(req);
  bool parsed = !shared && pe == FEMU_WIRE_OK;
  /* Match ALL `/emulator/...` routes on decoded `rp->segments` (identical to `femu_auth_dispatch_http1`
   * and `clear_scoped_documents`), preventing percent-encoded bypasses such as `/%65mulator/v1/projects/...`! */
  return srv_privileged_route(
      shared, parsed,
      parsed && srv_bytes_eq(rp->custom_method.ptr, rp->custom_method.len, (const uint8_t *)k_rules, sizeof(k_rules) - 1U),
      parsed && rp->segment_count >= 1U &&
          srv_bytes_eq(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)k_emulator, sizeof(k_emulator) - 1U),
      /* Every Admin route of Identity Toolkit (`femu_auth_is_admin_route`): the owner credential's. */
      parsed && femu_auth_is_admin_route(rp));
}

/* The request's `Origin` as the reference classifies it (`loopback.rs`, `parse_origin_headers`): forbidden when there is
 * more than one, or one that is not a loopback origin (`null` and an empty value included). Otherwise `*origin` is the
 * one loopback origin, or empty when there is none. */
static bool origin_forbidden(const femu_http1_req_t *req, femu_slice_t *origin, bool product, bool storage_port) {
  size_t count = 0U;
  *origin = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!hdr_name_ieq(req->headers[i].name, "origin")) continue;
    count += 1U;
    *origin = req->headers[i].value;
  }
  if (count == 0U && product) {
    femu_slice_t path = req->path_raw;
    bool document = femu_slice_eq(path, femu_slice_from_cstr("/emulator/action")) ||
                    femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/handler"));
    bool object = false;
    static const char *const prefixes[] = {"/v0/b/", "/b/", "/storage/v1/b/", "/download/storage/v1/b/"};
    size_t prefix = 0U;
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
      if (rest_has_prefix(path, prefixes[i])) {
        prefix = strlen(prefixes[i]);
        break;
      }
    }
    if (prefix) {
      size_t end;
      object = femu_storage_bucket_path(path.ptr, prefix, path.len, &end) == 2U && path.len - end > 3U;
    } else if (storage_port && path.len > 1U && path.ptr[0] == '/') {
      size_t end = femu_svc_find(path.ptr, 1U, path.len, '/');
      object = end > 1U && path.len - end > 1U;
    }
    return femu_product_origin_forbidden(req, document, object);
  }
  return femu_pp_origin_refused(count, count == 1U && femu_origin_is_loopback(*origin));
}

/* The Referer fallback applies only to local emulator wipes, never to control endpoints. */
static bool local_wipe_source(const femu_http1_req_t *req, femu_slice_t *out_origin) {
  femu_slice_t origin, ref = {0};
  if (out_origin) *out_origin = femu_slice_from_bytes(NULL, 0U);
  if (origin_forbidden(req, &origin, false, false)) return false;
  if (origin.len) {
    if (out_origin) *out_origin = origin;
    return true;
  }
  size_t refs = 0;
  bool site = false;
  for (size_t i = 0; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "sec-fetch-site")) {
      site = true;
    }
    if (hdr_name_ieq(req->headers[i].name, "referer")) {
      ref = req->headers[i].value;
      refs++;
    }
  }
  if (site || refs != 1U || !ref.len) return false;
  ref.len = srv_referer_end(ref.ptr, ref.len);
  return femu_origin_is_loopback(ref) && srv_referer_host(ref.ptr, ref.len);
}

/* The one loopback `Origin` of a request that passed the gate, or empty when it has none. */
static femu_slice_t request_origin(const femu_http1_req_t *req) {
  femu_slice_t origin;
  (void)origin_forbidden(req, &origin, false, false);
  return origin;
}

/* What the data port exposes to a page (reference `cors_headers`: the WebChannel session headers and `content-type`),
 * with the headers the Storage SDKs read from the `/v0` routes this port also serves. */
static const char kDataPortExposedHeaders[] =
    "x-http-session-id, x-http-initial-response, content-type, Location, Range, X-Goog-Upload-URL, "
    "X-Goog-Upload-Status, X-Goog-Upload-Chunk-Granularity, X-Goog-Upload-Size-Received, X-Goog-Upload-Control-URL";

/* A browser preflight, answered before the route (reference `server.rs` OPTIONS and `serve.rs` `preflight`): 204 with
 * the CORS headers, the requested headers echoed as sent (or the three the SDKs send), cached for an hour. The data
 * port's `cors_headers` also names the exposed headers. */
static void send_cors_preflight(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool data_port) {
  femu_http_header_t h[FEMU_CORS_MAX_HEADERS + 3U];
  size_t n = with_cors_headers(h, request_origin(req));
  c->cors_reply = false; /* This preflight already supplies the complete CORS header set. */
  if (data_port) {
    h[n].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    h[n++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
  }
  femu_slice_t requested = femu_slice_from_cstr("authorization, content-type, x-firebase-appcheck");
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "access-control-request-headers")) {
      requested = req->headers[i].value;
      break;
    }
  }
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Headers");
  h[n++].value = requested;
  h[n].name = femu_slice_from_cstr("Access-Control-Max-Age");
  h[n++].value = femu_slice_from_cstr("3600");
  send_http1_slice(srv, c, 204U, "No Content", NULL, h, n, femu_slice_from_bytes(NULL, 0U), req->keep_alive);
}

/* All shared data requests have the same admission policy regardless of the storage backend. */
static bool prepare_data_request(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                                 bool privileged, femu_http1_req_t *scratch, const femu_http1_req_t **out) {
  bool admitted = privileged && enforce_admission_or_reply(srv, c, req, false, true);
  uint8_t step = srv_data_request(privileged, admitted, admitted && request_token_matches(srv, req));
  if (step == 1U) return false;
  if (step == 2U) {
    *scratch = *req;
    for (size_t hi = 0U; hi < scratch->header_count; hi++) {
      if (hdr_name_ieq(scratch->headers[hi].name, "authorization")) {
        scratch->headers[hi].value = femu_slice_from_cstr("Bearer owner");
      }
    }
    *out = scratch;
    return true;
  }
  *out = req;
  return true;
}

femu_i128_t femu_rc_now(femu_server_t *srv) {
  return femu_vclock_sample(&srv->clock, os_monotonic_ns());
}

static femu_i128_t server_auth_now(void *ctx) {
  femu_server_t *srv = (femu_server_t *)ctx;
  return femu_vclock_sample(&srv->clock, os_monotonic_ns());
}

static void handle_firestore_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool assertion) {
  bool ka = req->keep_alive;
  bool listen = false;
  bool channel = c->h2_active_rest_stream == NULL && femu_wc_channel_path(req->path_raw, &listen);
  if (!assertion && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(req->target, femu_slice_from_cstr("/"))) {
    femu_http_header_t rh[FEMU_CORS_MAX_HEADERS + 2U];
    size_t rhn = with_cors_headers(rh, request_origin(req));
    rh[rhn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    rh[rhn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    rh[rhn].name = femu_slice_from_cstr("Cache-Control");
    rh[rhn++].value = femu_slice_from_cstr("no-store");
    send_http1_slice(srv, c, 200U, "OK", "application/json; charset=utf-8", rh, rhn,
                     femu_slice_from_cstr("{\"emulator\":\"firestore\"}"), ka);
    return;
  }

  /* Legacy Identity Toolkit v3 methods share the v1 account handlers. */
  femu_http1_req_t legacy;
  if (rest_has_prefix(req->path_raw, "/www.googleapis.com/identitytoolkit/v3/relyingparty/") &&
      !femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw))) {
    static const struct { const char *path; const char *target; } aliases[] = {
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/signupNewUser", "/identitytoolkit.googleapis.com/v1/accounts:signUp"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/getAccountInfo", "/identitytoolkit.googleapis.com/v1/accounts:lookup"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyCustomToken", "/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/resetPassword", "/identitytoolkit.googleapis.com/v1/accounts:resetPassword"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/emailLinkSignin", "/identitytoolkit.googleapis.com/v1/accounts:signInWithEmailLink"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/getOobConfirmationCode", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/setAccountInfo", "/identitytoolkit.googleapis.com/v1/accounts:update"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/deleteAccount", "/identitytoolkit.googleapis.com/v1/accounts:delete"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/createAuthUri", "/identitytoolkit.googleapis.com/v1/accounts:createAuthUri"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyAssertion", "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/sendVerificationCode", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPhoneNumber", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPhoneNumber"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/downloadAccount", "/identitytoolkit.googleapis.com/v1/accounts:batchGet"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/uploadAccount", "/identitytoolkit.googleapis.com/v1/accounts:batchCreate"},
    };
    bool matched = false;
    for (size_t i = 0U; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
      if (femu_slice_eq(req->path_raw, femu_slice_from_cstr(aliases[i].path))) {
        legacy = *req;
        legacy.path_raw = femu_slice_from_cstr(aliases[i].target);
        req = &legacy;
        matched = true;
        break;
      }
    }
    if (!matched) {
      send_http1_json(srv, c, 501U, "Not Implemented",
                      "{\"error\":{\"code\":501,\"message\":\"Unsupported legacy identitytoolkit v3 relyingparty route\",\"status\":\"UNIMPLEMENTED\"}}",
                      ka);
      return;
    }
  }
  femu_rest_path_t rp;
  femu_wire_err_t pe = femu_rest_split_and_decode_path(req->path_raw, &srv->scratch_arena, &rp);
  if (pe == FEMU_WIRE_ERR_OOM) {
    send_http1_json(srv, c, 500U, "Internal Server Error",
                    "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
    return;
  }
  bool options = FEMU_FS_ASSERTION_MATCH(req->method, "OPTIONS");
  femu_slice_t requested = {0};
  bool supplied = options && femu_http1_get_header(req, "access-control-request-method", &requested);
  bool get = femu_fs_assertion_method(options, supplied, FEMU_FS_ASSERTION_MATCH(requested, "GET"),
                                      FEMU_FS_ASSERTION_MATCH(req->method, "GET"));
  bool post = femu_fs_assertion_method(options, supplied, FEMU_FS_ASSERTION_MATCH(requested, "POST"),
                                       FEMU_FS_ASSERTION_MATCH(req->method, "POST"));
  bool read = pe == FEMU_WIRE_OK && FEMU_FS_ASSERTION_REST_METHODS(rp, get, post);
  if (!femu_fs_assertion_route(assertion, read, channel && (listen || req->query_raw.len > 0U) && (get || post))) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(req));
    send_http1_slice(srv, c, 400U, "Bad Request", "application/json", cors, count,
                     femu_slice_from_cstr("{\"error\":{\"code\":400,\"status\":\"FAILED_PRECONDITION\",\"message\":\"" FEMU_FS_ASSERTION_ERROR "\"}}"), ka);
    return;
  }
  bool is_priv_route = is_privileged_data_route(req, pe, &rp);

  /* Match canonical wipe paths only, excluding rules and verification code management. */
  bool wipe = pe == FEMU_WIRE_OK && project_management_route(req->path_raw) && rp.custom_method.len == 0U &&
              (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) ||
               femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"))) &&
              ((rp.segment_count == 5U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("accounts"))) ||
               (rp.segment_count == 7U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
                femu_slice_eq(rp.segments[6], femu_slice_from_cstr("documents"))));
  const char *host = c->is_control ? srv->bind_hosts.auth : srv->bind_hosts.firestore;
  bool local_bind = !*host || strcmp(host, "127.0.0.1") == 0 || strcmp(host, "::1") == 0;
  femu_slice_t origin = femu_slice_from_bytes(NULL, 0U);
  bool local_wipe = srv_local_wipe(wipe, local_bind, c->remote_peer, wipe && local_wipe_source(req, &origin));
  bool auth_path = pe == FEMU_WIRE_OK && project_management_route(req->path_raw) && rp.custom_method.len == 0U &&
                   (rp.segment_count == 5U || (rp.segment_count == 7U &&
                    femu_slice_eq(rp.segments[4], femu_slice_from_cstr("tenants"))));
  bool local_auth = auth_path && c->is_control && !srv->auth_disabled && !c->remote_peer &&
                    !origin_forbidden(req, &origin, false, false) && origin.len != 0U;
  bool auth_read = local_auth &&
      (femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("oobCodes")) ||
       femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("verificationCodes")) ||
       (rp.segment_count == 5U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("config"))));
  bool auth_preflight = femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS")) &&
      ((local_wipe && rp.segment_count == 5U) || auth_read ||
       (local_auth && femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("accounts"))));
  bool action = !srv->auth_disabled && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
                femu_slice_eq(req->path_raw, femu_slice_from_cstr("/emulator/action"));
  if (!action && c->is_control && srv->require_control_auth && rest_has_prefix(req->path_raw, "/emulator/") &&
      !auth_preflight && !enforce_admission_or_reply(srv, c, req, true, true)) return;
  is_priv_route = is_priv_route && !local_wipe && !action && !auth_preflight;

  if (femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"))) {
    if (is_priv_route) {
      if (!enforce_admission_or_reply(srv, c, req, false, true)) {
        return;
      }
      send_http1_slice(srv, c, 204U, "No Content", NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), ka);
      return;
    }
    send_cors_preflight(srv, c, req, true);
    return;
  }

  if (channel) {
    uint64_t before = srv->services.mutation_seq;
    if (femu_fs_webchannel_serve(srv, c, req, assertion)) {
      if (before != srv->services.mutation_seq) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  /* Scoped `DELETE /emulator/v1/projects/{project}/databases/{database}/documents` */
  if (pe == FEMU_WIRE_OK && femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) &&
      rp.custom_method.len == 0U && rp.segment_count == 7U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
      is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len) &&
      femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
      rp.segments[5].len > 0U && rp.segments[5].len <= 63U &&
      !femu_wire_has_strict_ctl(rp.segments[5].ptr, rp.segments[5].len) &&
      femu_slice_eq(rp.segments[6], femu_slice_from_cstr("documents"))) {
    if (refuse_remote_firestore_change(srv, c, req)) return;
    if (!local_wipe && !enforce_admission_or_reply(srv, c, req, false, true)) {
      return;
    }
    if (!clear_scoped_documents(srv, c, rp.segments[3], rp.segments[5])) {
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    if (!c->active) return; /* Ending a sibling stream closed the connection and freed the request, `origin` included. */
    femu_http_header_t headers[FEMU_CORS_MAX_HEADERS];
    size_t count = local_wipe ? with_cors_headers(headers, origin) : 0U;
    send_http1_slice(srv, c, 200U, "OK", "application/json", headers, count, femu_slice_from_cstr("{}"), ka);
    return;
  }

  /* Privileged `/emulator/v1/projects/{project}[/databases/{db}]:securityRules` route:
   * intercept ALL `:securityRules` requests regardless of segment length so none can ever
   * fall through, enforcing browser privileged-route + control-token admission first! */
  if (pe == FEMU_WIRE_OK && femu_slice_eq(rp.custom_method, femu_slice_from_cstr("securityRules"))) {
    if (refuse_remote_firestore_change(srv, c, req)) return;
    if (!enforce_admission_or_reply(srv, c, req, srv->require_control_auth, true)) {
      return;
    }
    bool valid_sr_path =
        ((rp.segment_count == 4U &&
          femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
          femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
          femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
          is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len)) ||
         (rp.segment_count == 6U &&
          femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
          femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
          femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
          is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len) &&
          femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
          rp.segments[5].len > 0U && rp.segments[5].len <= 63U &&
          !femu_wire_has_strict_ctl(rp.segments[5].ptr, rp.segments[5].len)));
    if (!valid_sr_path || !femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"Invalid securityRules route or method\"}}",
                      ka);
      return;
    }
    /* `{project}` loads the `(default)` database's rules; `{project}/databases/{database}` loads that database's own
     * (reference `rest/mod.rs` 1025-1041), for an id production could create. */
    femu_slice_t sr_database = rp.segment_count == 6U ? rp.segments[5] : femu_slice_from_cstr("(default)");
    if (!femu_fs_database_id_creatable(sr_database)) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"the project of a securityRules "
                      "load must be named, and a database as projects/{project}/databases/{database}\"}}",
                      ka);
      return;
    }
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_services_handle_put_database_rules(
        &srv->services, rp.segments[3], sr_database, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    if (st_code == 200U) {
      /* The emulator route answers an empty object on success (reference `rest/mod.rs`). */
      rbody = femu_slice_from_cstr("{}");
    }
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    if (st_code == 200U) {
      notify_active_h2_listen_streams(srv, c);
    }
    return;
  }

  if (c->remote_peer && (femu_control_diagnostic_ends_with(req->path_raw, ":ruleCoverage", sizeof(":ruleCoverage") - 1U) ||
                         femu_control_diagnostic_ends_with(req->path_raw, ":ruleCoverage.html", sizeof(":ruleCoverage.html") - 1U)) &&
      refuse_remote_firestore_change(srv, c, req)) return;
  femu_http1_req_t dispatched_buf;
  const femu_http1_req_t *dispatched_req = NULL;
  /* Translate a verified control token to the Auth owner for local wipes too. */
  bool translate_token = local_wipe && request_token_matches(srv, req);
  if (!prepare_data_request(srv, c, req, is_priv_route || translate_token, &dispatched_buf, &dispatched_req)) return;
  bool auth_json = rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/") ||
                   rest_has_prefix(req->path_raw, "/securetoken.googleapis.com/") ||
                   rest_has_prefix(req->path_raw, "/www.googleapis.com/identitytoolkit/") ||
                   rest_has_prefix(req->path_raw, "/emulator/v1/projects/");
  if (auth_json && !srv->auth_disabled && reject_rest_json(srv, c, req, false)) return;


  {
    femu_server_route_reply_t reply;
    if (!assertion && run_http1_routes(srv, c, FEMU_SERVER_TABLE_DATA_HTTP1, dispatched_req, request_token_matches(srv, req), &reply)) {
      /* Reference `cors_headers` on an answered request, as for the services' routes below. */
      if (!is_priv_route && reply.header_count + FEMU_CORS_MAX_HEADERS + 1U <= FEMU_SERVER_ROUTE_MAX_HEADERS) {
        reply.header_count += with_cors_headers(reply.headers + reply.header_count, request_origin(req));
        reply.headers[reply.header_count].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
        reply.headers[reply.header_count].value = femu_slice_from_cstr(kDataPortExposedHeaders);
        reply.header_count++;
      }
      send_http1_slice(srv, c, reply.status, reply.reason, reply.content_type, reply.headers, reply.header_count,
                       reply.body, ka);
      if (reply.notify_listeners) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  /* Dispatch Firestore v1 REST (incl. legacy `PUT`), Auth, & Storage (`%2F`) routes */
  {
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_http_header_t extra[16];
    size_t extra_cnt = 0U;
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
    uint64_t prev_mut = srv->services.mutation_seq;
    bool prev_paused = c->paused_reentrant;
    c->paused_reentrant = true;
    femu_h2_stream_t *h2_st = c->h2_active_rest_stream;
    uint64_t *tw_owner = h2_st != NULL ? &h2_st->tx_wait_owner : &c->tx_wait_owner;
    uint64_t *tw_deadline = h2_st != NULL ? &h2_st->tx_wait_deadline_ms : &c->tx_wait_deadline_ms;
    femu_i128_t *tw_vstart = h2_st != NULL ? &h2_st->tx_wait_virtual_start : &c->tx_wait_virtual_start;
    bool *tw_paused = h2_st != NULL ? &h2_st->paused_tx_lock : &c->paused_tx_lock;
    tx_wait_saved_t tx_saved = tx_wait_prepare(srv, tw_owner, tw_deadline, tw_vstart);
    srv->services.auth_clock_frozen = !srv->clock.following;
    srv->services.auth_clock_realtime = srv->clock.following && !srv->clock_start_pinned && srv->clock.revision == 0U;
    srv->services.auth_now_fn = server_auth_now;
    srv->services.auth_now_ctx = srv;
    char saved_peer_ip[sizeof(srv->services.auth_peer_ip)];
    memcpy(saved_peer_ip, srv->services.auth_peer_ip, sizeof(saved_peer_ip));
    if (!c->peer_ip_cached) {
      struct sockaddr_storage ss;
      socklen_t sslen = sizeof(ss);
      const char *peer_str = "127.0.0.1";
      char ipbuf[INET6_ADDRSTRLEN];
      if (c->fd >= 0 && getpeername(c->fd, (struct sockaddr *)&ss, &sslen) == 0) {
        if (ss.ss_family == AF_INET) {
          if (inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) peer_str = ipbuf;
        } else if (ss.ss_family == AF_INET6) {
          if (inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&ss)->sin6_addr, ipbuf, sizeof(ipbuf)) != NULL) peer_str = ipbuf;
        }
      }
      (void)snprintf(c->peer_ip_text, sizeof(c->peer_ip_text), "%.*s", (int)(sizeof(c->peer_ip_text) - 1U), peer_str);
      c->peer_ip_cached = true;
    }
    memcpy(srv->services.auth_peer_ip, c->peer_ip_text, sizeof(srv->services.auth_peer_ip));
    bool saved_remote_peer = srv->services.current_remote_peer;
    srv->services.current_remote_peer = c->remote_peer;
    uint64_t minted = 0U;
    uint64_t *previous_handoff = srv->services.rest_handoff;
    const femu_rest_path_t *prev_rp = srv->services.pre_parsed_rp;
    femu_wire_err_t prev_rp_err = srv->services.pre_parsed_rp_err;
    femu_slice_t prev_rp_raw = srv->services.pre_parsed_rp_raw;
    srv->services.rest_handoff = &minted;
    srv->services.pre_parsed_rp = &rp;
    srv->services.pre_parsed_rp_err = pe;
    srv->services.pre_parsed_rp_raw = req->path_raw;
    bool previous_worker = srv->services.worker_firestore;
    bool previous_assertion = srv->services.assertion_firestore;
    srv->services.worker_firestore = c->worker_firestore;
    srv->services.assertion_firestore = assertion;
    bool handled_http1 = femu_services_dispatch_http1(&srv->services,
                                                      dispatched_req,
                                                      femu_slice_from_cstr(srv->project_id),
                                                      now,
                                                      &srv->scratch_arena,
                                                      &st_code,
                                                      &st_reason,
                                                      &st_ct,
                                                      extra,
                                                      &extra_cnt,
                                                      &rbody);
    srv->services.worker_firestore = previous_worker;
    srv->services.assertion_firestore = previous_assertion;
    srv->services.pre_parsed_rp = prev_rp;
    srv->services.pre_parsed_rp_err = prev_rp_err;
    srv->services.pre_parsed_rp_raw = prev_rp_raw;
    srv->services.rest_handoff = previous_handoff;
    srv->services.current_remote_peer = saved_remote_peer;
    memcpy(srv->services.auth_peer_ip, saved_peer_ip, sizeof(saved_peer_ip));
    c->paused_reentrant = prev_paused;
    if (close_dropped_request(srv, c)) {
      srv->services.fault_retry = tx_saved.retry;
      srv->services.tx_wait_owner = tx_saved.owner;
      srv->services.tx_wait_contended = tx_saved.contended;
      femu_services_cancel_rest_tx(&srv->services, minted);
      return;
    }
    if (tx_wait_settle(srv, tx_saved, tw_owner, tw_deadline, *tw_vstart)) {
      /* Held: the request stays unconsumed in `rbuf` (or `st`) and is dispatched again (`resume_deferred_requests`). */
      femu_services_cancel_rest_tx(&srv->services, minted);
      *tw_paused = true;
      return;
    }
    if (minted) {
      if (!handled_http1 || st_code != 200U) femu_services_cancel_rest_tx(&srv->services, minted);
      else if (h2_st) h2_st->pending_rest_tx = minted;
      else c->pending_rest_tx = minted;
    }
    if (handled_http1) {
      /* Reference `cors_headers` on an answered request. */
      if ((!is_priv_route || (auth_read && femu_slice_eq(req->method, femu_slice_from_cstr("GET")))) &&
          extra_cnt + FEMU_CORS_MAX_HEADERS + 1U <= sizeof(extra) / sizeof(extra[0])) {
        extra_cnt += with_cors_headers(extra + extra_cnt, request_origin(req));
        extra[extra_cnt].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
        extra[extra_cnt].value = femu_slice_from_cstr(kDataPortExposedHeaders);
        extra_cnt++;
      }
      if (auth_json && st_code >= 400U && st_ct != NULL && strcmp(st_ct, "application/json") == 0) {
        /* The HTTP adapter serializes errors as Value maps in lexicographic key order. */
        st_ct = "application/json; charset=utf-8";
        femu_json_val_t error;
        femu_slice_t sorted;
        if (femu_json_parse(rbody, &srv->scratch_arena, &error) == FEMU_JSON_OK &&
            femu_json_write(&error, &srv->scratch_arena, &sorted) == FEMU_JSON_OK) rbody = sorted;
      }
      send_http1_slice(srv, c, st_code, st_reason, st_ct, extra, extra_cnt, rbody, ka);
      if (srv->services.mutation_seq != prev_mut) {
        notify_active_h2_listen_streams(srv, c);
      }
      return;
    }
  }

  if (pe != FEMU_WIRE_OK) {
    send_http1_json(srv, c, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"Invalid document path\"}}",
                    ka);
    return;
  }

  /* An `/emulator/...` path no service claimed is not a route (reference `rest/mod.rs` `emulator_route`). */
  if (rp.segment_count >= 1U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator"))) {
    send_http1_slice(srv, c, 404U, "Not Found", "text/plain; charset=utf-8", NULL, 0U,
                     femu_slice_from_cstr("Not Found\n"), ka);
    return;
  }

  send_http1_json(srv, c, 400U, "Bad Request",
                  "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
}

/* --- Dedicated Cloud Storage Port (`--storage-port`) --- */

static void handle_storage_port_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool ka = req->keep_alive;
  static const char k_set_rules[] = "/internal/setRules";
  uint8_t gate = srv_set_rules_gate(
      srv_bytes_eq(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)k_set_rules, sizeof(k_set_rules) - 1U),
      srv_method_code(req->method.ptr, req->method.len), c->remote_peer);
  if (gate != 0U) {
    if (gate == 1U) {
      send_http1_json(srv, c, 403U, "Forbidden",
                      "{\"message\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not rule loading\"}", ka);
      return;
    }
    /* Replacing the ruleset is a privileged route: a browser caller must present the control token. */
    route_admission_t adm = check_route_admission(srv, req, srv->require_control_auth, true);
    if (adm != ADMIT_OK) {
      const char *msg = adm == ADMIT_FORBIDDEN_ORIGIN_403
                            ? "{\"message\":\"FORBIDDEN_ORIGIN\"}"
                            : "{\"message\":\"CONTROL_TOKEN_REQUIRED : browser requests need Authorization: Bearer "
                              "<control token>\"}";
      send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                       femu_slice_from_cstr(msg), ka);
      return;
    }
  }
  uint16_t st_code = 500U;
  const char *st_reason = "Internal Server Error";
  const char *st_ct = "application/json";
  const femu_http_header_t *extra = NULL; /* In the scratch arena, as many as the answer has */
  size_t extra_cnt = 0U;
  femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  bool prev_paused = c->paused_reentrant;
  bool saved_remote_peer = srv->services.current_remote_peer;
  c->paused_reentrant = true;
  srv->services.current_remote_peer = c->remote_peer;
  /* Log only the path, never the query (which can contain a download token). */
  const char *trace = getenv("FIREEMU_TRACE_STORAGE");
  if (trace != NULL && trace[0] != '\0' && strcmp(trace, "0") != 0) {
    femu_slice_t path = req->path_raw;
    size_t skip = femu_storage_log_offset(path.ptr, path.len);
    femu_diagnostic_line("[storage] %.*s %.*s", (int)req->method.len, (const char *)req->method.ptr,
                         (int)(path.len - skip), (const char *)path.ptr + skip);
  }
  (void)femu_storage_serve_http1(&srv->services, req, femu_slice_from_cstr(srv->project_id), now, &srv->scratch_arena,
                                 &st_code, &st_reason, &st_ct, &extra, &extra_cnt, &rbody, c->is_storage_port);
  srv->services.current_remote_peer = saved_remote_peer;
  c->paused_reentrant = prev_paused;
  if (close_dropped_request(srv, c)) return;
  if (!c->is_storage_port) c->storage_response_cap = (size_t)femu_storage_object_limit(&srv->services.profile);
  send_http1_slice(srv, c, st_code, st_reason, st_ct, extra, extra_cnt, rbody, ka);
  if (!c->is_storage_port) c->storage_response_cap = 0U;
}

/* --- Multiplexed `h2c` (Prior-Knowledge HTTP/2 + Multi-Stream HPACK + gRPC Unary) --- */

static void send_h2_window_update(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t inc);

static void send_h2_settings(femu_server_t *srv, femu_conn_t *c, bool ack) {
  if (ack) {
    uint8_t frame[9];
    femu_h2_write_frame_header(frame, 0U, FEMU_H2_FRAME_SETTINGS, FEMU_H2_FLAG_ACK, 0U);
    (void)conn_queue_write(srv, c, frame, sizeof(frame));
    return;
  }
  /* Advertise `SETTINGS_MAX_CONCURRENT_STREAMS (0x03)`: the connection's limit (FEMU_H2_MAX_CONCURRENT_STREAMS
   * unless configured) */
  uint8_t frame[21];
  femu_h2_write_frame_header(frame, 12U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  frame[9] = 0x00U;
  frame[10] = 0x03U;
  uint32_t mcs = c->h2_stream_cap;
  frame[11] = (uint8_t)((mcs >> 24U) & 0xFFU);
  frame[12] = (uint8_t)((mcs >> 16U) & 0xFFU);
  frame[13] = (uint8_t)((mcs >> 8U) & 0xFFU);
  frame[14] = (uint8_t)(mcs & 0xFFU);
  frame[15] = 0U;
  frame[16] = 4U; /* SETTINGS_INITIAL_WINDOW_SIZE */
  for (unsigned i = 0; i < 4; ++i) frame[17 + i] = (uint8_t)(H2_RECV_WINDOW >> (24 - 8 * i));
  if (conn_queue_write(srv, c, frame, sizeof(frame))) {
    send_h2_window_update(srv, c, 0U, H2_RECV_WINDOW - H2_DEFAULT_WINDOW_SIZE);
  }
}

static void send_h2_ping_ack(femu_server_t *srv, femu_conn_t *c, const uint8_t opaque[8]) {
  uint8_t frame[17];
  femu_h2_write_frame_header(frame, 8U, FEMU_H2_FRAME_PING, FEMU_H2_FLAG_ACK, 0U);
  memcpy(frame + 9U, opaque, 8U);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_window_update(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t inc) {
  if (inc == 0U || inc > 2147483647U) return;
  uint8_t frame[13];
  femu_h2_write_frame_header(frame, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, sid);
  frame[9] = (uint8_t)((inc >> 24U) & 0x7FU);
  frame[10] = (uint8_t)((inc >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((inc >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(inc & 0xFFU);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_rst_stream(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t err_code) {
  uint8_t frame[13];
  femu_h2_write_frame_header(frame, 4U, FEMU_H2_FRAME_RST_STREAM, 0U, sid);
  frame[9] = (uint8_t)((err_code >> 24U) & 0xFFU);
  frame[10] = (uint8_t)((err_code >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((err_code >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(err_code & 0xFFU);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_goaway(femu_server_t *srv, femu_conn_t *c, uint32_t err_code) {
  uint8_t frame[17];
  femu_h2_write_frame_header(frame, 8U, FEMU_H2_FRAME_GOAWAY, 0U, 0U);
  uint32_t last = c->h2_last_client_sid;
  frame[9] = (uint8_t)((last >> 24U) & 0x7FU);
  frame[10] = (uint8_t)((last >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((last >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(last & 0xFFU);
  frame[13] = (uint8_t)((err_code >> 24U) & 0xFFU);
  frame[14] = (uint8_t)((err_code >> 16U) & 0xFFU);
  frame[15] = (uint8_t)((err_code >> 8U) & 0xFFU);
  frame[16] = (uint8_t)(err_code & 0xFFU);
  c->h2_closing = true;
  c->close_after_write = true;
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
  conn_flush_writes(srv, c);
}

/* Whether the shared transport budget covers a frame. */
static bool h2_frame_fits(const femu_server_t *srv, size_t capacity) {
  return capacity <= 16U * 1024U * 1024U && femu_stream_initial_fits(srv->inflight_h2_data_bytes, capacity, FEMU_SERVER_MAX_H2_DATA_BYTES);
}

/* The stream owns the frame. Stream cleanup returns its transport budget. A finished answer over the budget is sent
 * all the same: it is already in memory, and refusing it would lose a large read. It is not counted, so it does not
 * make the server refuse the request bodies of other streams. A client that opens streams and reads none makes the
 * server hold each answer, as the reference does; only the stream and connection limits bound that. */
static void h2_stream_adopt_answer(femu_server_t *srv, femu_h2_stream_t *st, uint8_t *frame, size_t len, size_t capacity) {
  st->resp_wire = frame;
  st->resp_wire_len = len;
  st->resp_wire_cap = capacity;
  st->accounted_resp_bytes = h2_frame_fits(srv, capacity) ? capacity : 0U;
  srv->inflight_h2_data_bytes += st->accounted_resp_bytes;
}

/* The stream owns the frame on success. A listener's output is held to the budget: it goes to its backlog instead. */
static bool h2_stream_adopt_frame(femu_server_t *srv, femu_h2_stream_t *st, uint8_t *frame, size_t len, size_t capacity) {
  if (!h2_frame_fits(srv, capacity)) return false;
  st->resp_wire = frame;
  st->resp_wire_len = len;
  st->resp_wire_cap = st->accounted_resp_bytes = capacity;
  srv->inflight_h2_data_bytes += capacity;
  return true;
}

static size_t grpc_appcheck_denial_header(const femu_h2_stream_t *st, uint32_t status, femu_http_header_t *header) {
  if (status != FEMU_GRPC_PERMISSION_DENIED || !st->appcheck.denial_reason) return 0U;
  *header = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr(st->appcheck.denial_reason)};
  return 1U;
}

static bool refresh_listen_stream(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, femu_i128_t now);
static void close_bidi_stream_with_status(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st,
                                          uint32_t grpc_status, const char *msg);

/* Emit flow-controlled gRPC response (`HEADERS` + chunked `DATA` + optional `TRAILERS`), splitting
 * `DATA` across `min(peer_conn_window, stream_peer_window, peer_max_frame_size)` so small windows
 * never deadlock, and keeping bidirectional (`Listen` / `Write`) streams open until closed! */
static void try_flush_h2_stream_response(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (srv_h2_flush_action(c->active, st->active, st->resp_waiting_window, st->bidi_abort_due) != 2U) return;
  if (!st->resp_headers_sent) {
    if (st->is_rest) {
      uint8_t *hdr = st->rest_resp_hdr;
      size_t hdr_len = st->rest_resp_hdr_len;
      st->rest_resp_hdr = NULL;
      st->rest_resp_hdr_len = 0U;
      bool queued = hdr != NULL && conn_queue_write(srv, c, hdr, hdr_len);
      free(hdr);
      if (!queued) {
        conn_close(srv, c);
        return;
      }
      st->resp_headers_sent = true;
      if (st->rest_resp_end_stream_on_headers) {
        h2_stream_free(srv, st);
        return;
      }
    } else {
      femu_arena_reset_state(&srv->scratch_arena);
      femu_http_header_t warn_hdrs[FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS];
      size_t warn_cnt = 0U;
      size_t observed = srv_clamp(st->fs_limit_warning_count, FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS);
      for (size_t wi = 0U; wi < observed; wi++) {
        const char *wval = NULL;
        switch (st->fs_limit_warnings[wi]) {
          case FEMU_FS_LIMIT_WARN_NOT_IN: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-NOT-IN-VALUES"; break;
          case FEMU_FS_LIMIT_WARN_ARRAY_COMBO: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-ARRAY-CONTAINS-COMBINATION"; break;
          case FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-INEQUALITY-FIELDS"; break;
          case FEMU_FS_LIMIT_WARN_COMPONENTS: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-COMPONENTS"; break;
          default: break;
        }
        if (wval != NULL) {
          warn_hdrs[warn_cnt++] = (femu_http_header_t){femu_slice_from_cstr("fireemu-warning"), femu_slice_from_cstr(wval)};
        }
      }
      femu_slice_t hframe;
      if (!femu_grpc_encode_response_headers_with_metadata(&srv->scratch_arena, st->sid, warn_hdrs, warn_cnt, &hframe) ||
          !conn_queue_write(srv, c, hframe.ptr, hframe.len)) {
        conn_close(srv, c);
        return;
      }
      st->resp_headers_sent = true;
    }
  }

  const size_t wbudget = 15U * 1024U * 1024U;
  if (st->listen_backlog && !st->resp_wire) {
    if (!femu_h2_can_pull(st->peer_window, c->h2_peer_conn_window, c->wlen - c->wpos, wbudget)) return;
    uint8_t *block = NULL;
    size_t len = 0U;
    size_t available = FEMU_SERVER_MAX_H2_DATA_BYTES - srv->inflight_h2_data_bytes;
    if (!femu_listen_backlog_take(&st->listen_backlog, &srv->listen_backlog_bytes, available, &block, &len) ||
        (block && !h2_stream_adopt_frame(srv, st, block, len, len))) {
      free(block);
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
      return;
    }
  }
  if (st->listen_backlog && !st->resp_wire) return;
  uint32_t producer_status = FEMU_GRPC_OK;
  const char *producer_error = NULL;
  if (st->response_producer != NULL && st->resp_wire == NULL &&
      !femu_grpc_producer_done(st->response_producer)) {
    if (!femu_h2_can_pull(st->peer_window, c->h2_peer_conn_window, c->wlen - c->wpos, wbudget)) return;
    uint8_t *frame = NULL;
    size_t len = 0U, capacity = 0U;
    if (!femu_grpc_producer_next(st->response_producer, &frame, &len, &capacity)) {
      producer_status = FEMU_GRPC_INTERNAL;
      producer_error = "Out of memory";
      free(frame);
    } else {
      h2_stream_adopt_answer(srv, st, frame, len, capacity);
    }
  }
  while (st->resp_wire_pos < st->resp_wire_len) {
    uint64_t size = 0U;
    uint8_t next = flow_next_data(c->h2_peer_conn_window, st->peer_window, st->resp_wire_len - st->resp_wire_pos,
                                  c->h2_peer_max_frame_size, c->wlen - c->wpos, wbudget, &size);
    /* Output stops before `c->wbuf` hits its 16 MiB cap, which leaves 1 MiB for control frames and the headers and
     * trailers of sibling streams. `conn_flush_writes` resumes once the socket drains it. */
    if (next == FLOW_WAIT_SOCKET) femu_server_sync_conn_events(srv, c);
    if (next != FLOW_SEND) return;
    size_t chunk = (size_t)size;
    uint8_t header[9];
    uint8_t flags = (st->is_rest && !st->assertion_firestore && st->resp_wire_pos + chunk == st->resp_wire_len) ? FEMU_H2_FLAG_END_STREAM : 0U;
    femu_h2_write_frame_header(header, (uint32_t)chunk, FEMU_H2_FRAME_DATA, flags, st->sid);
    if (!conn_queue_write(srv, c, header, 9U) ||
        !conn_queue_write(srv, c, st->resp_wire + st->resp_wire_pos, chunk)) {
      return; /* `conn_queue_write` already closed `c` */
    }
    if (!st->is_rest) {
      st->resp_frame_rem =
          flow_message_left(st->resp_wire, st->resp_wire_len, st->resp_wire_pos, st->resp_frame_rem, chunk);
      if (st->write_state != NULL) st->write_responded = true;
    }
    c->h2_peer_conn_window -= (int64_t)chunk;
    st->peer_window -= (int64_t)chunk;
    st->resp_wire_pos += chunk;
  }

  /* Release `resp_wire` heap buffer & global budget immediately once drained so open idle
   * `Listen`/`Write` streams retain zero response buffer capacity! */
  h2_stream_release_resp_wire(srv, st);

  /* A pipeline's first gRPC message also carries a transaction token. Until all
   * its DATA chunks have been queued, stream teardown must still cancel it. */
  st->pending_rest_tx = 0U;
  /* Keep an assertion stream cancellable while its payload is in the socket queue.
   * Its success marker (empty REST DATA or gRPC trailers) follows the drain. */
  if (st->assertion_firestore && !st->is_bidi && !producer_error && c->wpos < c->wlen) return;
  if (st->is_rest) {
    bool finish = st->assertion_firestore;
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    if (finish) {
      uint8_t end[9];
      femu_h2_write_frame_header(end, 0U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
      (void)conn_queue_write(srv, c, end, sizeof(end));
    }
    return;
  }

  /* A socket drain or WINDOW_UPDATE resumes this stream after other ready streams can run. */
  if (st->listen_backlog) return;
  if (st->listen_refresh_due) {
    /* Clear the bit before queuing data. The queue can flush immediately on the same stack. */
    st->listen_refresh_due = false;
    if (!st->bidi_close_after_data &&
        refresh_listen_stream(srv, c, st, femu_vclock_sample(&srv->clock, os_monotonic_ns()))) return;
  }
  if (st->response_producer != NULL && producer_error == NULL &&
      !femu_grpc_producer_done(st->response_producer)) return;

  if (st->is_bidi && !st->bidi_close_after_data) {
    st->resp_waiting_window = false;
    return;
  }

  uint32_t t_status = st->is_bidi ? st->bidi_close_status : producer_status;
  femu_slice_t t_msg = (st->is_bidi && st->bidi_close_msg != NULL)
                           ? femu_slice_from_cstr(st->bidi_close_msg)
                           : femu_slice_from_bytes(NULL, 0U);
  femu_arena_reset_state(&srv->scratch_arena);
  if (producer_error != NULL) t_msg = femu_slice_from_cstr(producer_error);
  femu_slice_t tframe;
  femu_http_header_t header;
  size_t count = grpc_appcheck_denial_header(st, t_status, &header);
  bool production = srv->services.profile.kind == FEMU_PROFILE_STRICT || srv->services.profile.enforce_limits;
  bool empty_write = t_status == FEMU_GRPC_INVALID_ARGUMENT && st->write_state != NULL &&
                     femu_services_write_terminal(st->write_state) == FEMU_WRITE_TERMINAL_EMPTY_OPERATION;
  bool transaction_too_big = t_status == FEMU_GRPC_INVALID_ARGUMENT &&
                             femu_slice_eq(t_msg, femu_slice_from_cstr("Transaction too big. Decrease transaction size."));
  if (femu_write_attach_terminal(production, st->write_responded, t_status == FEMU_GRPC_OK, empty_write, transaction_too_big)) {
    header = (femu_http_header_t){femu_slice_from_cstr("content-disposition"), femu_slice_from_cstr("attachment")};
    count = 1U;
  } else if (!production && empty_write) {
    header = (femu_http_header_t){femu_slice_from_cstr("fireemu-reason"), femu_slice_from_cstr("FS_GW_DECODE")};
    count = 1U;
  }
  if (!femu_grpc_encode_response_trailers_with_metadata(&srv->scratch_arena, st->sid, t_status, t_msg, &header, count, &tframe) ||
      !conn_queue_write(srv, c, tframe.ptr, tframe.len)) {
    conn_close(srv, c);
    return;
  }
  h2_stream_free(srv, st);
}

static void flush_all_waiting_h2_streams(femu_server_t *srv, femu_conn_t *c) {
  uint32_t i = c->h2_flush_cursor;
  for (size_t left = c->h2_stream_slots; left && c->active; --left) {
    femu_h2_stream_t *st = &c->h2_streams[i];
    i = h2_next_slot(i, (uint32_t)c->h2_stream_slots);
    if (st->active && st->resp_waiting_window) {
      int64_t before = c->h2_peer_conn_window;
      try_flush_h2_stream_response(srv, c, st);
      if (c->active && c->h2_peer_conn_window < before) c->h2_flush_cursor = i;
    }
  }
}

static void send_trailers_only_and_close_stream(femu_server_t *srv,
                                                femu_conn_t *c,
                                                femu_h2_stream_t *st,
                                                uint32_t grpc_status,
                                                const char *msg) {
  if (st->resp_headers_sent) {
    if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
    st->bidi_close_after_data = true;
    st->bidi_close_status = grpc_status;
    char *copy = msg && *msg ? strndup(msg, 1023U) : NULL;
    if (msg && *msg && !copy) {
      conn_close(srv, c);
      return;
    }
    free(st->bidi_close_msg);
    st->bidi_close_msg = copy;
    st->is_bidi = true;
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    return;
  }
  /* `msg` may live in the scratch arena (a service's text such as `Document "<name>" not found.`): the reset below
     discards it, and the percent-encoding would then overwrite the bytes it is still reading. Keep a copy. */
  char *msg_copy = NULL;
  size_t msg_len = msg != NULL ? strlen(msg) : 0U;
  if (msg_len > 16000U) {
    msg_len = 16000U;
    while (msg_len && ((uint8_t)msg[msg_len] & 0xc0U) == 0x80U) --msg_len;
  }
  if (msg_len > 0U) {
    msg_copy = (char *)malloc(msg_len);
    if (msg_copy == NULL) {
      conn_close(srv, c);
      return;
    }
    memcpy(msg_copy, msg, msg_len);
  }
  femu_http_header_t headers[2];
  size_t header_count = grpc_appcheck_denial_header(st, grpc_status, headers);
  if (srv->unary_details.len) {
    headers[header_count++] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), srv->unary_details};
    srv->unary_details = (femu_slice_t){0};
  }
  if (header_count == 0U) header_count = femu_services_grpc_error_headers(st->path, grpc_status, msg, headers);
  femu_arena_reset_state(&srv->scratch_arena);
  femu_slice_t frames;
  femu_slice_t message = femu_slice_from_bytes((const uint8_t *)msg_copy, msg_len);
  bool production_scope = srv_grpc_production_scope(c->product_port != 0U, srv->services.profile.kind == FEMU_PROFILE_STRICT,
                                                    srv->services.profile.enforce_limits);
  /* Commit streaming refusals before reporting the status so the SDK does not retry them. */
  bool split = production_scope || !strcmp(st->path, "/google.firestore.v1.Firestore/ExecutePipeline");
  bool (*encode)(femu_arena_t *, uint32_t, uint32_t, femu_slice_t, const femu_http_header_t *, size_t, femu_slice_t *) =
      split ? femu_grpc_encode_response_trailers_with_metadata : femu_grpc_encode_unary_refusal;
  bool sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, headers, header_count, &frames);
  if (!sent && header_count) {
    femu_arena_reset_state(&srv->scratch_arena);
    sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, NULL, 0U, &frames);
  }
  /* Percent encoding can expand each byte to three. Keep a complete UTF-8 prefix even in that case. */
  if (!sent && message.len > 16000U / 3U) {
    femu_arena_reset_state(&srv->scratch_arena);
    message.len = 16000U / 3U;
    while (message.len && (message.ptr[message.len] & 0xc0U) == 0x80U) --message.len;
    sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, NULL, 0U, &frames);
  }
  if (sent && split) {
    femu_slice_t initial;
    sent = femu_grpc_encode_response_headers(&srv->scratch_arena, st->sid, &initial) &&
           conn_queue_write(srv, c, initial.ptr, initial.len);
  }
  if (sent) sent = conn_queue_write(srv, c, frames.ptr, frames.len);
  free(msg_copy);
  if (!sent) {
    conn_close(srv, c);
    return;
  }
  h2_stream_free(srv, st);
}

/* A different connection can return the shared credit while this stream has no socket events. */
static void resume_budgeted_listeners(femu_server_t *srv) {
  if (srv->listen_backlog_bytes == 0U) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *c = &srv->conns[ci];
    if (!c->active || c->proto != FEMU_CONN_PROTO_H2C) continue;
    for (size_t si = 0U; si < c->h2_stream_slots; si++) {
      femu_h2_stream_t *st = &c->h2_streams[si];
      if (st->active && st->listen_backlog && st->listen_backlog->waiting &&
          femu_stream_initial_fits(srv->inflight_h2_data_bytes, st->listen_backlog->waiting, FEMU_SERVER_MAX_H2_DATA_BYTES)) {
        conn_flush_writes(srv, c);
        break;
      }
    }
  }
}

static FILE *listen_temporary_file(void) {
  FILE *file = tmpfile();
  if (file && fcntl(fileno(file), F_SETFD, FD_CLOEXEC) < 0) {
    fclose(file);
    return NULL;
  }
  return file;
}

typedef struct {
  femu_server_t *server;
  femu_h2_stream_t *stream;
} listen_output_t;

static bool append_listen_output(void *ctx, const uint8_t *data, size_t len) {
  listen_output_t *output = (listen_output_t *)ctx;
  return femu_listen_backlog_put(&output->stream->listen_backlog, &output->server->listen_backlog_bytes,
                                 data, len, listen_temporary_file);
}

/* Puts a framed answer behind the output the stream still holds. False when it does not fit. */
static bool append_stream_output(femu_server_t *srv, femu_h2_stream_t *st, const uint8_t *framed, size_t len) {
  size_t rest = st->resp_wire_len - st->resp_wire_pos;
  if (st->resp_wire_pos > 0U) {
    if (rest > 0U) memmove(st->resp_wire, st->resp_wire + st->resp_wire_pos, rest);
    st->resp_wire_len = rest;
    st->resp_wire_pos = 0U;
  }
  if (len == 0U) return true;
  if (flow_room(rest, st->resp_wire_cap, len, FEMU_LISTEN_BLOCK_BYTES) == FLOW_ROOM_LIMIT) return false;
  size_t cap = buf_projected_cap(st->resp_wire_cap, rest + len, FEMU_LISTEN_BLOCK_BYTES);
  if (!flow_may_grow(cap, st->accounted_resp_bytes, srv->inflight_h2_data_bytes, FEMU_SERVER_MAX_H2_DATA_BYTES) ||
      buf_append_ex(&st->resp_wire, &st->resp_wire_len, &st->resp_wire_cap, FEMU_LISTEN_BLOCK_BYTES, framed, len) !=
          APPEND_OK) return false;
  srv->inflight_h2_data_bytes += flow_released(st->resp_wire_cap, st->accounted_resp_bytes);
  st->accounted_resp_bytes = st->resp_wire_cap;
  return true;
}

/* Queues a framed answer, which it owns, and sends what the peer's windows take. A stream whose answer has no room is
 * reset. */
static void queue_framed_grpc_or_wait_window(femu_server_t *srv,
                                             femu_conn_t *c,
                                             femu_h2_stream_t *st,
                                             uint8_t *framed_heap,
                                             size_t framed_len) {
  uint8_t place = flow_output_place(st->listen_backlog != NULL, st->listen_state != NULL,
                                    st->resp_wire_len - st->resp_wire_pos, framed_len, FEMU_LISTEN_BLOCK_BYTES,
                                    srv->inflight_h2_data_bytes, FEMU_SERVER_MAX_H2_DATA_BYTES, st->resp_wire != NULL,
                                    st->is_bidi);
  bool queued = true, adopted = place == FLOW_PUT_ANSWER;
  if (place == FLOW_PUT_ANSWER) {
    h2_stream_adopt_answer(srv, st, framed_heap, framed_len, framed_len);
  } else if (place == FLOW_PUT_FRAME) {
    queued = adopted = h2_stream_adopt_frame(srv, st, framed_heap, framed_len, framed_len);
  } else if (place == FLOW_PUT_APPEND) {
    queued = append_stream_output(srv, st, framed_heap, framed_len);
  } else {
    listen_output_t output = {srv, st};
    queued = framed_len == 0U || append_listen_output(&output, framed_heap, framed_len);
  }
  if (!adopted) free(framed_heap);
  if (!queued) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_FLOW_CONTROL_ERROR);
    return;
  }
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

static void close_bidi_stream_with_status(femu_server_t *srv,
                                          femu_conn_t *c,
                                          femu_h2_stream_t *st,
                                          uint32_t grpc_status,
                                          const char *msg) {
  if (st->bidi_abort_due) {
    st->bidi_abort_due = false;
    /* Preserve exact gRPC Length-Prefixed-Message boundary even across `memmove` compactions:
     * - `resp_frame_rem == 0` means no message is partially emitted on the wire -> release
     *   `resp_wire` immediately so `ABORTED` trailers flush even when peer window is 0!
     * - `resp_frame_rem > 0` means `resp_frame_rem` bytes remain of an already-started gRPC
     *   message -> drop all subsequent unsent messages (`resp_wire_len = pos + resp_frame_rem`)
     *   so `try_flush_h2_stream_response` completes that frame and then sends `ABORTED`! */
    if (st->resp_wire != NULL) {
      if (srv_abort_drops_output(st->resp_frame_rem, st->resp_wire_len, st->resp_wire_pos)) {
        h2_stream_release_resp_wire(srv, st);
      } else {
        st->resp_wire_len = st->resp_wire_pos + st->resp_frame_rem;
      }
    }
    femu_listen_backlog_drop(&st->listen_backlog, &srv->listen_backlog_bytes);
  }
  /* A stream that ends (a reset of the session included) while a write of it is held drops it. */
  tx_wait_abandon(srv, &st->paused_tx_lock, &st->tx_wait_owner, &st->tx_wait_deadline_ms);
  if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
  st->bidi_close_after_data = true;
  st->bidi_close_status = grpc_status;
  char *copy = msg && *msg ? strndup(msg, 1023U) : NULL;
  if (msg && *msg && !copy) {
    conn_close(srv, c);
    return;
  }
  free(st->bidi_close_msg);
  st->bidi_close_msg = copy;
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

static void abort_active_h2_bidi_streams(femu_server_t *srv, const femu_conn_t *exclude_flush,
                                         const femu_slice_t *project, const femu_slice_t *database,
                                         bool assertion_only) {
  femu_fs_webchannel_abort(srv, project, database, assertion_only);
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    /* A product's streams are its own: the session reset is Firestore's. */
    if (!srv_firestore_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C, oc->product_port != 0U)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      /* Assertion Write owns no database state. Check its generation on the next message. */
      if (ost->active && ost->assertion_firestore && ost->is_bidi && !ost->bidi_is_listen && !ost->route) continue;
      if (femu_fs_assertion_cancel(ost->active, ost->assertion_firestore, ost->resp_waiting_window,
                                   ost->assertion_generation, srv->assertion_generation)) {
        uint32_t sid = ost->sid;
        h2_stream_free(srv, ost);
        send_h2_rst_stream(srv, oc, sid, FEMU_H2_CANCEL);
        touched = true;
      } else if ((!assertion_only || ost->assertion_firestore) &&
                 srv_bidi_abortable(ost->active, ost->is_bidi, ost->bidi_close_after_data)) {
        if (project && !femu_services_stream_matches_database(ost->listen_state, ost->write_state, *project, *database)) continue;
        ost->bidi_abort_due = true;
        if (oc->paused_reentrant) continue;
        close_bidi_stream_with_status(srv, oc, ost, FEMU_GRPC_ABORTED, "the session was reset");
        touched = true;
      }
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
}

static bool refresh_listen_stream(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, femu_i128_t now) {
  femu_arena_reset_state(&srv->scratch_arena);
  uint32_t status = FEMU_GRPC_OK;
  const char *message = "";
  uint8_t *framed = NULL;
  size_t len = 0U;
  listen_output_t output = {srv, st};
  const femu_listen_sink_t sink = {&output, append_listen_output};
  if (!femu_services_listen_stream_sync_to(&srv->services, st->listen_state, now, &srv->scratch_arena,
                                          &status, &message, &framed, &len, &sink)) return false;
  if (close_dropped_request(srv, c)) return true;
  uint8_t output_step = srv_listen_output(status == FEMU_GRPC_OK, len);
  if (output_step == 1U) {
    free(framed);
    close_bidi_stream_with_status(srv, c, st, status, message);
  } else if (output_step == 2U) {
    queue_framed_grpc_or_wait_window(srv, c, st, framed, len);
  } else {
    free(framed);
    return false;
  }
  return true;
}

/* An inbound Listen command can publish a global boundary. Queue any earlier changes before
 * that boundary, or before a clean half-close fixes the last version the client may see. */
static bool settle_listen_refresh(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (!st->listen_refresh_due) return true;
  st->listen_refresh_due = false;
  (void)refresh_listen_stream(srv, c, st, femu_vclock_sample(&srv->clock, os_monotonic_ns()));
  return c->active && st->active && !st->bidi_close_after_data;
}

static size_t expire_h2_listen_streams(femu_server_t *srv, bool force_all, femu_i128_t now,
                                       const femu_conn_t *exclude_flush) {
  if (srv == NULL || srv->conns == NULL) return 0U;
  if (!force_all && !srv->services.profile.listen_stream_lifetime_one_hour) return 0U;
  size_t expired = 0U;
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t ci = 0U; ci < limit; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_live_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_listen_expirable(ost->active, ost->is_bidi, ost->bidi_is_listen, ost->bidi_close_after_data,
                                ost->listen_state != NULL)) {
        continue;
      }
      bool due = force_all ? femu_services_listen_stream_is_end_user(ost->listen_state)
                           : femu_services_listen_stream_deadline_reached(&srv->services, ost->listen_state, now);
      if (!due || ost->listen_expire_due) continue;
      if (oc->paused_reentrant) {
        ost->listen_expire_due = true;
        expired++;
        continue;
      }
      close_bidi_stream_with_status(srv, oc, ost, FEMU_GRPC_INTERNAL, "the stream reached its one-hour lifetime");
      expired++;
      touched = true;
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
  return expired;
}

static void notify_active_h2_listen_streams(femu_server_t *srv, const femu_conn_t *exclude_flush) {
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  femu_fs_webchannel_notify(srv, now);
  if (!srv->active_h2_listen_count) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_live_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_listen_expirable(ost->active, ost->is_bidi, ost->bidi_is_listen, ost->bidi_close_after_data,
                                ost->listen_state != NULL)) {
        continue;
      }
      if (oc->paused_reentrant || femu_listen_defer_refresh(ost->resp_wire_pos, ost->resp_wire_len, ost->listen_backlog != NULL)) {
        ost->listen_refresh_due = true;
      } else if (refresh_listen_stream(srv, oc, ost, now)) {
        touched = true;
      }
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
}

/* --- gRPC stream routes: the product's side --- */

static femu_h2_stream_t *routed_stream_at(const femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_conn_t **out_c) {
  if (srv == NULL || srv->conns == NULL || ref.conn_index >= srv->max_conns || ref.conn_gen == 0ULL) return NULL;
  femu_conn_t *c = &srv->conns[ref.conn_index];
  if (!c->active || c->gen != ref.conn_gen || c->proto != FEMU_CONN_PROTO_H2C) return NULL;
  femu_h2_stream_t *st = h2_find_stream(c, ref.sid);
  if (st == NULL || st->route == NULL || st->bidi_close_after_data) return NULL;
  *out_c = c;
  return st;
}

bool femu_server_grpc_stream_send(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t pb_msg) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL || pb_msg.len > FEMU_FIRESTORE_MAX_REQUEST_BYTES) return false;
  uint8_t *framed = (uint8_t *)malloc(5U + pb_msg.len);
  if (framed == NULL) return false;
  femu_grpc_write_frame_header(framed, 0U, (uint32_t)pb_msg.len);
  if (pb_msg.len > 0U) memcpy(framed + 5U, pb_msg.ptr, pb_msg.len);
  queue_framed_grpc_or_wait_window(srv, c, st, framed, 5U + pb_msg.len);
  if (c->active) conn_flush_writes(srv, c);
  /* Either call can close the connection, which ends the route and frees its state: `st` is stale here, look again. */
  return routed_stream_at(srv, ref, &c) != NULL;
}

bool femu_server_grpc_stream_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, uint32_t status, const char *message) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL) return false;
  close_bidi_stream_with_status(srv, c, st, status, message);
  if (c->active) conn_flush_writes(srv, c);
  return true;
}

size_t femu_server_grpc_stream_pending_bytes(const femu_server_t *srv, femu_grpc_stream_ref_t ref) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL) return 0U;
  return (st->resp_wire_len - st->resp_wire_pos) + (c->wlen - c->wpos);
}

void femu_server_grpc_stream_notify(femu_server_t *srv, const femu_grpc_stream_route_t *route) {
  if (srv == NULL || route == NULL || route->on_notify == NULL) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_product_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C, oc->product_port != 0U)) continue;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_stream_notified(ost->active, ost->route == route, ost->bidi_close_after_data)) continue;
      femu_grpc_stream_ref_t ref = {(uint32_t)ci, oc->gen, ost->sid};
      route->on_notify(srv, ref, ost->route_state);
    }
  }
}

static bool is_valid_grpc_content_type(const char *ct, size_t len) {
  if (len < 16U || memcmp(ct, "application/grpc", 16U) != 0) {
    return false;
  }
  return grpc_content_type_rest_ok(len, len > 16U ? (uint8_t)ct[16] : 0U);
}

/* The stream-level refusals of what a bidi stream received (an exhausted buffer, an oversized
 * payload, a `content-length` mismatch). `true` once the stream has been closed. */
static bool bidi_stream_input_refused(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (st->data_oom) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_RESOURCE_EXHAUSTED, "resource exhausted");
    return true;
  }
  if (st->data_overflow) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    close_bidi_stream_with_status(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return true;
  }
  if (st->end_stream_seen && st->has_content_length &&
      st->total_data_seen != st->expected_content_length) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return true;
  }
  return false;
}

/* The status and text a stream or a unary call ends with when `femu_grpc_decode` refuses its message. */
static const char *grpc_decode_refusal(femu_wire_err_t e, uint32_t *code) {
  static const char *const details[] = {
      "malformed gRPC message frame", "gRPC decompression limit exceeded",
      "Request payload size exceeds the limit: 11534336 bytes.",
      "protocol error: received message with compressed-flag but no grpc-encoding was specified",
      "out of memory while decompressing a gRPC message", "Unsupported grpc-encoding"};
  bool oom = e == FEMU_WIRE_ERR_OOM;
  *code = grpc_decode_status(e == FEMU_WIRE_ERR_INFLATED_LIMIT, oom, e == FEMU_WIRE_ERR_ENCODING,
                             e == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE);
  return details[grpc_error_detail(*code, oom, e == FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL)];
}

/* Handles the complete gRPC messages a bidi stream has received, in order. A `Write` message whose
 * writes another transaction's locks hold is held (reference `streams.rs` write_stream awaits
 * `retry_on_contention_async` before it reads the next message): it stays at the head of
 * `data_buf`, unconsumed, with every message behind it, and the stream is dispatched again by
 * `retry_tx_lock_waiters` until the write goes through or its wait passes (the stream then ends
 * ABORTED). While held, the stream takes no input: what arrives is buffered, its receive window is
 * not replenished, and a half-close is acted on only once the held write is answered. */
static void process_bidi_stream_data(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, bool buffered_input) {
  st->write_check_after_input = false;
  if (!c->active || !st->active || st->bidi_close_after_data || st->paused_tx_lock) return;
  if (st->bidi_abort_due) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_ABORTED, "Firestore state was cleared.");
    return;
  }
  /* A held write being dispatched again is answered before anything that arrived behind it. */
  const bool resuming_held = st->tx_wait_owner != 0ULL;
  if (!resuming_held && bidi_stream_input_refused(srv, c, st)) return;

  while (c->active && st->active && !st->bidi_close_after_data) {
    femu_slice_t input = femu_slice_from_bytes(st->data_buf, st->data_len);
    femu_slice_t pb_msg = {0};
    size_t frame_total = 0U;
    uint32_t declared;
    /* Only a whole message lets a pending Listen refresh go out before it. A refused one ends the stream at once. */
    femu_wire_err_t ge = femu_grpc_frame(input, st->grpc_encoding_kind, &declared);
    if (ge == FEMU_WIRE_NEED_MORE) break; /* Wait for remaining bytes of this gRPC message */
    if (ge == FEMU_WIRE_OK) {
      if (!settle_listen_refresh(srv, c, st)) return;
      femu_arena_reset_state(&srv->scratch_arena);
      ge = femu_grpc_decode(input, st->grpc_encoding_kind, &srv->scratch_arena, &pb_msg, &frame_total);
    }
    if (ge != FEMU_WIRE_OK) {
      uint32_t code;
      const char *detail = grpc_decode_refusal(ge, &code);
      if (code == FEMU_GRPC_INVALID_ARGUMENT)
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
      close_bidi_stream_with_status(srv, c, st, code, detail);
      return;
    }
    uint32_t mlen = (uint32_t)pb_msg.len;
    femu_slice_t auth_hdr = H2_AUTH_SLICE(st);

    femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
    uint32_t gstatus = FEMU_GRPC_INTERNAL;
    const char *gmsg = "Internal error";
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    bool mutated = false;

    if (st->route != NULL) {
      /* A product's stream: the route answers through its reference, now or later. */
      uint32_t sid = st->sid;
      femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, sid};
      if (st->route->on_message != NULL) st->route->on_message(srv, ref, st->route_state, pb_msg);
      if (!c->active || !st->active || st->sid != sid) return;
      gstatus = FEMU_GRPC_OK;
    } else if (st->bidi_is_listen) {
      listen_output_t output = {srv, st};
      const femu_listen_sink_t sink = {&output, append_listen_output};
      (void)femu_services_listen_stream_step_to(&srv->services,
                                             st->listen_state,
                                             auth_hdr,
                                             pb_msg,
                                             now,
                                             &srv->scratch_arena,
                                             &gstatus,
                                             &gmsg,
                                             &framed,
                                             &framed_len, &sink);
    } else if (st->assertion_firestore) {
      /* Never open a store-backed Write stream. Only inspect top-level WriteRequest fields. */
      if (st->assertion_generation != srv->assertion_generation) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Expired Firestore assertion token");
        return;
      }
      uint8_t *request = (uint8_t *)(uintptr_t)pb_msg.ptr;
      uint32_t pos = 0U, field = 0U;
      bool decoded = true;
      while (!st->assertion_write_handshaken && pos < mlen) {
        uint32_t payload;
        uint8_t wire;
        decoded = femu_pb_tag(request, mlen, pos, mlen, &field, &wire, &payload) == 0U;
        if (!decoded || field == 3U) break;
        decoded = femu_pb_skip(request, mlen, wire, payload, mlen, &pos) == 0U;
        if (!decoded) break;
      }
      if (!femu_fs_assertion_handshake(st->assertion_write_handshaken, decoded, field == 3U)) {
        FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
        return;
      }
      static const uint8_t response[] = "\x0a\x0c" "assertion-ro" "\x12\x01\x0a";
      framed_len = 5U + sizeof(response) - 1U;
      framed = malloc(framed_len);
      if (!framed) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return;
      }
      femu_grpc_write_frame_header(framed, 0U, (uint32_t)(sizeof(response) - 1U));
      memcpy(framed + 5U, response, sizeof(response) - 1U);
      st->assertion_write_handshaken = true;
      gstatus = FEMU_GRPC_OK;
    } else {
      tx_wait_saved_t tx_saved = tx_wait_prepare(srv, &st->tx_wait_owner, &st->tx_wait_deadline_ms, &st->tx_wait_virtual_start);
      bool previous_worker = srv->services.worker_firestore;
      bool previous_assertion = srv->services.assertion_firestore;
      srv->services.worker_firestore = c->worker_firestore;
      srv->services.assertion_firestore = st->assertion_firestore;
      (void)femu_services_write_stream_step(&srv->services,
                                            st->write_state,
                                            auth_hdr,
                                            pb_msg,
                                            now,
                                            &srv->scratch_arena,
                                            &gstatus,
                                            &gmsg,
                                            &framed,
                                            &framed_len,
                                            &mutated);
      srv->services.worker_firestore = previous_worker;
      srv->services.assertion_firestore = previous_assertion;
      if (tx_wait_settle(srv, tx_saved, &st->tx_wait_owner, &st->tx_wait_deadline_ms, st->tx_wait_virtual_start)) {
        /* Held: a contended step changes neither the store nor the stream's tokens, so the message
         * stays in `data_buf` and is stepped again (`retry_tx_lock_waiters`). */
        free(framed);
        st->paused_tx_lock = true;
        return;
      }
      femu_write_terminal_t terminal = femu_services_write_terminal(st->write_state);
      bool last_request = st->data_len == frame_total;
      if (terminal != FEMU_WRITE_TERMINAL_ORDINARY && last_request && st->end_stream_seen) {
        st->write_token_deadline_ms = 0U;
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_OK, "");
        return;
      }
      /* Rust polls inbound once for an empty operation. Decode frames already in this read
         before deciding whether its following item is the end, without waiting for more bytes. */
      if (femu_write_poll_buffered_end(terminal == FEMU_WRITE_TERMINAL_EMPTY_OPERATION, last_request, buffered_input)) {
        st->write_check_after_input = true;
        return;
      }
      if (terminal == FEMU_WRITE_TERMINAL_FIRST_TOKEN) {
        uint64_t clock_ms = tx_wait_now_ms();
        if (st->write_token_deadline_ms == 0U) st->write_token_deadline_ms = clock_ms + 100U;
        if (femu_write_wait_for_end(true, last_request, st->end_stream_seen, clock_ms, st->write_token_deadline_ms)) {
          srv->next_write_token_deadline_ms =
              flow_earlier_deadline(srv->next_write_token_deadline_ms, st->write_token_deadline_ms);
          return;
        }
      }
      st->write_token_deadline_ms = 0U;
    }

    if (close_dropped_request(srv, c)) return;
    /* Release consumed request bytes & shrink oversized trailing heap capacity so global
     * `inflight_h2_data_bytes` always equals actual allocated `sum(st->data_cap)`! */
    size_t rem = st->data_len - frame_total;
    size_t kept = flow_kept_capacity(st->data_cap, rem);
    if (rem > 0U) {
      memmove(st->data_buf, st->data_buf + frame_total, rem);
      st->data_len = rem;
      uint8_t *sb = kept < st->data_cap ? (uint8_t *)realloc(st->data_buf, kept) : NULL;
      if (sb != NULL) {
        srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->data_cap - kept);
        st->data_buf = sb;
        st->data_cap = kept;
        st->accounted_data_bytes = kept;
      }
    } else {
      free(st->data_buf);
      st->data_buf = NULL;
      st->data_len = 0U;
      st->data_cap = 0U;
      srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->accounted_data_bytes);
      st->accounted_data_bytes = 0U;
    }

    if (gstatus != FEMU_GRPC_OK) {
      free(framed);
      close_bidi_stream_with_status(srv, c, st, gstatus, gmsg);
      return;
    }
    if (framed_len > 0U) {
      queue_framed_grpc_or_wait_window(srv, c, st, framed, framed_len);
    } else {
      free(framed);
    }
    if (mutated && c->active) {
      notify_active_h2_listen_streams(srv, c);
    }
  }
  /* An answer or a notification above may have closed the connection, which frees its streams. */
  if (!c->active || !st->active) return;

  if (resuming_held && !st->bidi_close_after_data && bidi_stream_input_refused(srv, c, st)) return;
  uint8_t end = flow_input_end(!st->bidi_close_after_data, st->end_stream_seen, st->data_len,
                               st->route != NULL && st->route->on_half_close != NULL, st->route_half_closed);
  if (end == FLOW_END_TRUNCATED) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "truncated gRPC message frame");
  } else if (end == FLOW_END_TELL_ROUTE) {
    /* The product may go on sending after the client half-closed; it ends the stream itself. */
    st->route_half_closed = true;
    femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, st->sid};
    st->route->on_half_close(srv, ref, st->route_state);
  } else if (end == FLOW_END_CLOSE && settle_listen_refresh(srv, c, st)) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_OK, "");
  }
}

/* The HEADERS frames of a REST answer and a copy of its body (NULL when empty); false when either cannot be made. */
static bool encode_rest_answer(const femu_conn_t *c, const femu_h2_stream_t *st, uint16_t status, const char *content_type,
                               const femu_http_header_t *extra_headers, size_t extra_count, femu_slice_t body,
                               bool suppress_body, uint8_t **hdr_frames, size_t *hdr_frames_len, uint8_t **body_copy) {
  if (!femu_h2_encode_rest_headers_frames(st->sid, status, content_type, extra_headers, extra_count,
                                          body.len, c->h2_peer_max_frame_size, hdr_frames, hdr_frames_len)) {
    return false;
  }
  if (body.len == 0U || suppress_body) return true;
  *body_copy = (uint8_t *)malloc(body.len);
  if (*body_copy == NULL) {
    free(*hdr_frames);
    *hdr_frames = NULL;
    return false;
  }
  memcpy(*body_copy, body.ptr, body.len);
  return true;
}

static void queue_h2_rest_response(femu_server_t *srv,
                                   femu_conn_t *c,
                                   femu_h2_stream_t *st,
                                   uint16_t status,
                                   const char *content_type,
                                   const femu_http_header_t *extra_headers,
                                   size_t extra_count,
                                   femu_slice_t body) {
  c->h2_active_rest_stream = NULL;
  if (!c->active || !st->active) return;

  /* Encode response HEADERS and copy body BEFORE freeing request buffers, because `extra_headers`
   * may borrow slices from `st->rest_hdr_blob` (e.g., echoed `Origin` or CORS requested headers). */
  bool is_head = st->rest_req != NULL &&
                 srv_bytes_eq(st->rest_req->method.ptr, st->rest_req->method.len, (const uint8_t *)"HEAD", 4U);
  uint8_t *hdr_frames = NULL;
  size_t hdr_frames_len = 0U;
  uint8_t *body_copy = NULL;
  if (!encode_rest_answer(c, st, status, content_type, extra_headers, extra_count, body, is_head, &hdr_frames,
                          &hdr_frames_len, &body_copy)) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
    return;
  }

  /* Release request input storage and transport budget before adopting response payload. */
  h2_stream_release_request_data(srv, st);
  free(st->rest_hdr_blob);
  st->rest_hdr_blob = NULL;
  st->rest_hdr_blob_len = 0U;
  free(st->rest_req);
  st->rest_req = NULL;

  if (is_head && hdr_frames_len >= 9U) hdr_frames[4] |= 0x01U;
  if (body.len > 0U && !is_head) h2_stream_adopt_answer(srv, st, body_copy, body.len, body.len);
  free(st->rest_resp_hdr);
  st->rest_resp_hdr = hdr_frames;
  st->rest_resp_hdr_len = hdr_frames_len;
  st->rest_resp_end_stream_on_headers = (body.len == 0U || is_head);
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

/* The body limit of an HTTP/2 REST request: Auth has its own. */
static size_t h2_rest_body_limit(const femu_server_t *srv, const femu_http1_req_t *req) {
  bool auth = req != NULL && auth_service_at(req->path_raw.ptr, req->path_raw.len, 0U);
  return srv_body_limit(false, auth, false, false, 0U, srv != NULL && srv->services.profile.firestore_enterprise);
}

static void dispatch_h2_rest(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  /* DATA or trailers may finish the request while an early rejection waits for response credit. */
  if (st->resp_waiting_window) return;
  femu_arena_reset_state(&srv->scratch_arena);
  /* RFC 9113 section 8.1.1: if `content-length` header was sent, DATA payload sum MUST match exactly. */
  uint8_t refusal = srv_h2_rest_refusal(st->has_content_length, st->total_data_seen, st->expected_content_length,
                                        st->rest_req != NULL, st->data_oom, st->data_overflow);
  if (refusal == 1U || refusal == 2U) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, refusal == 1U ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_INTERNAL_ERROR);
    return;
  }
  if (refusal == 3U) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS + 1U];
    size_t cn = with_cors_headers(cors, request_origin(st->rest_req));
    cors[cn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    cors[cn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    queue_h2_rest_response(
        srv, c, st, 503U, "application/json", cors, cn,
        femu_slice_from_cstr("{\"error\":{\"code\":503,\"message\":\"too many concurrent Firestore REST requests\",\"status\":\"RESOURCE_EXHAUSTED\"}}"));
    return;
  }
  if (refusal == 4U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS + 1U];
    size_t cn = with_cors_headers(cors, request_origin(st->rest_req));
    cors[cn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    cors[cn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    if (h2_rest_body_limit(srv, st->rest_req) == FEMU_AUTH_MAX_BODY_BYTES) {
      queue_h2_rest_response(srv, c, st, 413U, "application/json", cors, cn,
                             femu_slice_from_cstr("{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}"));
      return;
    }
    queue_h2_rest_response(
        srv, c, st, 400U, "application/json", cors, cn,
        femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"Request payload size exceeds the limit: 11534336 bytes.\",\"status\":\"INVALID_ARGUMENT\"}}"));
    return;
  }
  if (srv_target_refused(srv->services.profile.kind == FEMU_PROFILE_STRICT, true, false, true, st->rest_req->target.len,
                         false, false)) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    bool storage = !srv->services.storage_disabled && srv_storage_target(st->rest_req->target.ptr, st->rest_req->target.len, 0U);
    queue_h2_rest_response(srv, c, st, 400U, storage ? "text/plain; charset=utf-8" : FEMU_GFE_HTML_TYPE, NULL, 0U,
                           femu_slice_from_cstr(storage ? "Bad Request" : FEMU_GFE_BAD_REQUEST_HTML));
    return;
  }
  /* Parity with reference `serve.rs`: HTTP/2 skips the DNS-rebinding Host guard. */
  (void)femu_host_guard_admits(true, NULL, 0U, false);

  if (st->assertion_firestore && st->assertion_generation != srv->assertion_generation) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(st->rest_req));
    queue_h2_rest_response(srv, c, st, 401U, "application/json", cors, count, femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR));
    return;
  }
  st->rest_req->body = femu_slice_from_bytes(st->data_buf, st->data_len);
  c->h2_active_rest_stream = st;
  bool scoped = st->assertion_firestore || femu_http1_get_header(st->rest_req, "x-fireemu-assertion-token", NULL);
  if (!scoped && !srv->services.storage_disabled &&
      femu_storage_request_needs_storage_handler(&srv->services, st->rest_req, &srv->scratch_arena)) {
    femu_http1_req_t dispatched_buf;
    const femu_http1_req_t *dispatched = NULL;
    if (prepare_data_request(srv, c, st->rest_req, is_shared_gcs_route(st->rest_req), &dispatched_buf, &dispatched))
      handle_storage_port_http1(srv, c, dispatched);
  } else {
    handle_firestore_http1(srv, c, st->rest_req, st->assertion_firestore);
  }
  if (c->active) c->h2_active_rest_stream = NULL;
}

/* Sends the result of a unary method. `framed` is owned. */
static void answer_grpc_unary(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, uint32_t status,
                              const char *message, uint8_t *framed, size_t framed_len, bool mutated) {
  if (status != FEMU_GRPC_OK) {
    free(framed);
    send_trailers_only_and_close_stream(srv, c, st, status, message);
  } else {
    queue_framed_grpc_or_wait_window(srv, c, st, framed, framed_len);
  }
  /* DML can publish rows before a later error. The response may have freed st or closed c. */
  if (mutated) notify_active_h2_listen_streams(srv, c->active ? c : NULL);
}

static void dispatch_grpc_unary(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (st->assertion_firestore && st->assertion_generation != srv->assertion_generation) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Expired Firestore assertion token");
    return;
  }
  femu_arena_reset_state(&srv->scratch_arena);
  /* RFC 9113 section 8.1.1: if `content-length` header was sent, DATA payload sum MUST match exactly */
  uint8_t method = srv_method_code((const uint8_t *)st->method, st->method_len);
  uint8_t refusal = srv_grpc_unary_refusal(st->data_oom, st->data_overflow, st->has_content_length, st->total_data_seen,
                                           st->expected_content_length, method,
                                           method == SRV_POST && is_valid_grpc_content_type(st->content_type, st->content_type_len));
  if (refusal == 1U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_RESOURCE_EXHAUSTED, "resource exhausted");
    return;
  }
  if (refusal == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return;
  }
  if (refusal == 3U) {
    /* Free first: a RST_STREAM that does not fit the output queue closes the connection and frees `h2_streams`. */
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return;
  }
  if (refusal == 4U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "gRPC requires :method POST");
    return;
  }
  if (refusal == 5U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "invalid content-type");
    return;
  }

  femu_slice_t grpc_in = femu_slice_from_bytes(st->data_buf, st->data_len);
  femu_slice_t pb_msg;
  size_t consumed = 0U;
  femu_wire_err_t ge = femu_grpc_decode(grpc_in, st->grpc_encoding_kind, &srv->scratch_arena, &pb_msg, &consumed);
  if (ge == FEMU_WIRE_ERR_INFLATED_LIMIT || ge == FEMU_WIRE_ERR_OOM || ge == FEMU_WIRE_ERR_ENCODING) {
    uint32_t code;
    const char *detail = grpc_decode_refusal(ge, &code);
    send_trailers_only_and_close_stream(srv, c, st, code, detail);
    return;
  }
  uint8_t frame = srv_grpc_frame_refusal(ge == FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL, ge == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE,
                                         ge == FEMU_WIRE_OK, consumed == grpc_in.len);
  if (frame == 1U) {
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INTERNAL, "protocol error: received message with compressed-flag but no grpc-encoding was specified");
    return;
  }
  if (frame == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return;
  }
  if (frame == 3U) {
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INTERNAL, "malformed gRPC message frame");
    return;
  }

  femu_slice_t path = femu_slice_from_bytes((const uint8_t *)st->path, st->path_len);
  femu_slice_t auth_hdr = H2_AUTH_SLICE(st);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  uint32_t gstatus = FEMU_GRPC_UNIMPLEMENTED;
  const char *gmsg = "";
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  bool mutated = false;
  if (st->appcheck.operation && !st->appcheck.decided) {
    femu_slice_t project = femu_firestore_grpc_appcheck_project(st->appcheck.operation, pb_msg);
    if (!femu_services_grpc_admit_appcheck(&srv->services, &st->appcheck, auth_hdr, project, now,
                                          &srv->scratch_arena, &gstatus, &gmsg)) {
      send_trailers_only_and_close_stream(srv, c, st, gstatus, gmsg);
      return;
    }
  }
  if (c->product_port != 0U) {
    /* A product port's unary methods are the product's alone: none reaches Firestore's. */
    femu_server_grpc_unary_route_fn_t fn = srv->product_ops[c->product_port - 1U]->grpc_unary;
    if (fn == NULL || !fn(srv, path, auth_hdr, pb_msg, now, &gstatus, &gmsg, &framed, &framed_len, &mutated)) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "");
    } else {
      answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, false);
      srv->unary_details = (femu_slice_t){0};
    }
    return;
  }
  for (size_t i = 0U; i < femu_server_grpc_unary_route_count(); i++) {
    if (!k_grpc_unary_routes[i](srv, path, auth_hdr, pb_msg, now, &gstatus, &gmsg, &framed, &framed_len, &mutated)) {
      continue;
    }
    answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, mutated);
    return;
  }
  tx_wait_saved_t tx_saved = tx_wait_prepare(srv, &st->tx_wait_owner, &st->tx_wait_deadline_ms, &st->tx_wait_virtual_start);
  srv->services.observed_limit_warning_count = 0U;
  bool previous_worker = srv->services.worker_firestore;
  bool previous_assertion = srv->services.assertion_firestore;
  srv->services.worker_firestore = c->worker_firestore;
  srv->services.assertion_firestore = st->assertion_firestore;
  uint64_t *previous_handoff = srv->services.rest_handoff;
  srv->services.rest_handoff = &st->pending_rest_tx;
  bool handled = femu_services_dispatch_grpc_streaming(&srv->services,
                                                    path,
                                                    auth_hdr,
                                                    pb_msg,
                                                    now,
                                                    &srv->scratch_arena,
                                                    &gstatus,
                                                    &gmsg,
                                                    &framed,
                                                    &framed_len,
                                                    &mutated,
                                                    &st->response_producer);
  srv->services.rest_handoff = previous_handoff;
  srv->services.worker_firestore = previous_worker;
  srv->services.assertion_firestore = previous_assertion;
  if (tx_wait_settle(srv, tx_saved, &st->tx_wait_owner, &st->tx_wait_deadline_ms, st->tx_wait_virtual_start)) {
    /* Held: the stream keeps its request and is dispatched again (`retry_tx_lock_waiters`). */
    free(framed);
    st->paused_tx_lock = true;
    return;
  }
  if (close_dropped_request(srv, c)) {
    free(framed);
    if (mutated) notify_active_h2_listen_streams(srv, NULL);
    return;
  }
  if (!handled) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "");
    return;
  }
  /* Sent with the response headers, so only with an answer that is OK. */
  st->fs_limit_warning_count = srv->services.observed_limit_warning_count;
  memcpy(st->fs_limit_warnings, srv->services.observed_limit_warnings, st->fs_limit_warning_count);
  answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, mutated);
}

/* The HPACK decoder borrows scratch storage. Preserve one token until the first request
 * resolves the project. Duplicate fields are malformed independently of their contents. */
static bool capture_grpc_appcheck(femu_h2_stream_t *st, const femu_h2_req_headers_t *hdrs) {
  char *auth = st->auth_hdr_inline;
  if (h2_auth_storage(hdrs->authorization.len) == 1U) {
    auth = st->auth_hdr_heap = malloc(hdrs->authorization.len + 1U);
    if (!auth) return false;
  }
  if (hdrs->authorization.len) memcpy(auth, hdrs->authorization.ptr, hdrs->authorization.len);
  auth[hdrs->authorization.len] = '\0';
  st->auth_hdr_len = hdrs->authorization.len;
  femu_grpc_appcheck_context_t *context = &st->appcheck;
  if (!context->operation) return true;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; i < hdrs->extra_count; i++) {
    if (!hdr_name_ieq(hdrs->extras[i].name, "x-firebase-appcheck")) continue;
    if (++context->value_count == 2U) return true;
    value = hdrs->extras[i].value;
  }
  if (!srv_token_len_ok(value.len, FEMU_APPCHECK_MAX_TOKEN_BYTES)) return true;
  context->value = malloc(value.len);
  if (!context->value) return false;
  memcpy(context->value, value.ptr, value.len);
  context->value_len = value.len;
  return true;
}

/* Ends a stream with an HTTP status and a short body, which is left out when a flow-control window does not admit it. */
static void end_h2_stream_with_status(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, uint16_t status,
                                      femu_slice_t body) {
  if (c->h2_peer_conn_window < (int64_t)body.len || st->peer_window < (int64_t)body.len) {
    body = femu_slice_from_bytes(NULL, 0U);
  }
  femu_arena_reset_state(&srv->scratch_arena);
  femu_slice_t frames;
  if (!femu_h2_encode_status_response(&srv->scratch_arena, st->sid, status, body, &frames) ||
      !conn_queue_write(srv, c, frames.ptr, frames.len)) {
    conn_close(srv, c);
    return;
  }
  c->h2_peer_conn_window -= (int64_t)body.len;
  h2_stream_free(srv, st);
}

/* The `Origin` gate of an HTTP/2 request (reference `serve.rs` `has_forbidden_origin`, ahead of gRPC): refused with HTTP
 * 403 and the body `forbidden origin` (sent only when both flow-control windows admit it), and the stream ends there.
 * Returns false when the request may go on. */
static bool refuse_h2_forbidden_origin(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st,
                                       const femu_h2_req_headers_t *hdrs) {
  if (hdrs->origin_count == 0U || (hdrs->origin_count == 1U && femu_origin_is_loopback(hdrs->origin))) return false;
  end_h2_stream_with_status(srv, c, st, 403U, femu_slice_from_cstr("forbidden origin"));
  return true;
}

static bool complete_h2_stream_headers(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  femu_arena_reset_state(&srv->scratch_arena);
  if (st->trailers_mode) {
    femu_wire_err_t te = femu_hpack_decode_request_trailers(
        femu_slice_from_bytes(st->hdr_buf, st->hdr_len), c->h2_hpack, &srv->scratch_arena);
    if (te == FEMU_WIRE_ERR_HPACK) {
      send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
      return false;
    }
    if (te != FEMU_WIRE_OK) {
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
      return c->active;
    }
    free(st->hdr_buf);
    st->hdr_buf = NULL;
    st->hdr_len = 0U;
    st->hdr_cap = 0U;
    st->end_stream_seen = true;
    if (st->is_bidi) {
      process_bidi_stream_data(srv, c, st, false);
    } else if (st->is_rest) {
      dispatch_h2_rest(srv, c, st);
    } else {
      dispatch_grpc_unary(srv, c, st);
    }
    return c->active;
  }

  femu_h2_req_headers_t hdrs;
  femu_wire_err_t he = femu_hpack_decode_request_headers_ex(
      femu_slice_from_bytes(st->hdr_buf, st->hdr_len), c->h2_hpack, &srv->scratch_arena, &hdrs);
  if (he == FEMU_WIRE_ERR_HPACK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  if (he == FEMU_WIRE_ERR_HEADER_TOO_LARGE) {
    /* More fields than a request may carry (RFC 9110 section 15.5.32, RFC 6585 section 5): none is dropped in silence. */
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    end_h2_stream_with_status(srv, c, st, 431U, femu_slice_from_cstr("too many header fields"));
    return c->active;
  }
  if (he != FEMU_WIRE_OK) {
    /* Semantic HTTP/2 header error (`RFC 9113 section 8.1.1`): `c->h2_hpack` already processed the full
     * block, so reset ONLY this stream and preserve concurrent RPCs on the connection! */
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return c->active;
  }
  if (refuse_h2_forbidden_origin(srv, c, st, &hdrs)) return c->active;

  bool grpc = is_valid_grpc_content_type((const char *)hdrs.content_type.ptr, hdrs.content_type.len);
  uint32_t mode = 0U;
  if (c->product_port == 0U) {
    mode = femu_fs_assertion_request(hdrs.extras, hdrs.extra_count, NULL, &srv->scratch_arena,
                                     srv->assertion_token, c->assertion_firestore, c->worker_firestore,
                                     srv->services.profile.production_exact);
    if (mode == 2U && grpc) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Invalid Firestore assertion token");
      return c->active;
    }
    st->assertion_firestore = mode == 1U;
    st->assertion_generation = srv->assertion_generation;
  }

  /* Firestore port (`product_port == 0`): non-gRPC HTTP/2 requests are served by the REST router,
   * matching reference `fireemu-adapter-grpc/src/serve.rs`. */
  if (c->product_port == 0U && !grpc) {
    if (!femu_h2_build_rest_request(&hdrs, &st->rest_hdr_blob, &st->rest_hdr_blob_len, &st->rest_req)) {
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
      return c->active;
    }
    st->is_rest = true;
    st->has_content_length = hdrs.has_content_length;
    st->expected_content_length = hdrs.content_length;
    free(st->hdr_buf);
    st->hdr_buf = NULL;
    st->hdr_len = 0U;
    st->hdr_cap = 0U;
    st->headers_done = true;
    if (mode == 2U) {
      femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
      size_t count = with_cors_headers(cors, request_origin(st->rest_req));
      queue_h2_rest_response(srv, c, st, 401U, "application/json", cors, count, femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR));
    } else if (st->end_stream_seen) {
      dispatch_h2_rest(srv, c, st);
    }
    return c->active;
  }
  /* Reject unary mutations before dispatch. Write has a rejection-only handshake. */
  bool is_listen = false, is_write = false;
  bool firestore_bidi = femu_services_grpc_classify_bidi(hdrs.path, &is_listen, &is_write);
  if (!femu_fs_assertion_route(st->assertion_firestore, FEMU_FS_ASSERTION_GRPC(hdrs.path) != 0U, firestore_bidi)) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
    return c->active;
  }
  if (hdrs.method.len >= sizeof(st->method) || hdrs.path.len >= sizeof(st->path) ||
      hdrs.content_type.len >= sizeof(st->content_type) ||
      h2_auth_storage(hdrs.authorization.len) == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INVALID_ARGUMENT, "Header too long");
    return c->active;
  }
  /* tonic rejects unsupported encodings before consuming the first DATA frame. */
  st->grpc_encoding_kind = FEMU_ENCODING_MISSING;
  if (grpc && (hdrs.grpc_encoding.ptr || hdrs.grpc_encoding_count > 1U)) {
    femu_grpc_status_t raw, status;
    char encoding[sizeof(status.message)];
    femu_slice_t value = hdrs.grpc_encoding;
    static const char *const refusals[] = {NULL, "Duplicate grpc-encoding headers", "Unsupported grpc-encoding"};
    const char *refused = refusals[grpc_encoding_refusal(hdrs.grpc_encoding_count,
                                                         femu_grpc_encoding_valid(value.ptr, value.len, sizeof(encoding)))];
    if (refused) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, refused);
      return c->active;
    }
    memcpy(encoding, value.ptr, value.len);
    encoding[value.len] = '\0';
    bool gzip = false;
#ifndef FEMU_NO_ZLIB
    gzip = !strcmp(encoding, "gzip");
#endif
    st->grpc_encoding_kind = grpc_encoding_kind(true, !strcmp(encoding, "identity"), gzip);
    if (st->grpc_encoding_kind == FEMU_ENCODING_UNKNOWN) {
      femu_grpc_diag_t diag = femu_grpc_diagnose((femu_slice_t){0}, encoding, false);
      bool rendered = femu_grpc_render(diag, &raw, &status);
      send_trailers_only_and_close_stream(srv, c, st, rendered ? status.code : FEMU_GRPC_UNIMPLEMENTED,
                                          rendered ? status.message : "Unsupported grpc-encoding");
      return c->active;
    }
  }
  memcpy(st->method, hdrs.method.ptr, hdrs.method.len);
  st->method[hdrs.method.len] = '\0';
  st->method_len = hdrs.method.len;

  memcpy(st->path, hdrs.path.ptr, hdrs.path.len);
  st->path[hdrs.path.len] = '\0';
  st->path_len = hdrs.path.len;

  if (hdrs.content_type.len > 0U) {
    memcpy(st->content_type, hdrs.content_type.ptr, hdrs.content_type.len);
  }
  st->content_type[hdrs.content_type.len] = '\0';
  st->content_type_len = hdrs.content_type.len;

  st->has_content_length = hdrs.has_content_length;
  st->expected_content_length = hdrs.content_length;
  if (c->product_port == 0U &&
      femu_appcheck_service_mode(srv->services.appcheck, FEMU_APPCHECK_SVC_FIRESTORE) != FEMU_APPCHECK_MODE_OFF) {
    st->appcheck.operation = femu_firestore_grpc_appcheck_operation(
        femu_slice_from_bytes((const uint8_t *)st->path, st->path_len));
  }
  if (!capture_grpc_appcheck(st, &hdrs)) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
    return c->active;
  }

  free(st->hdr_buf);
  st->hdr_buf = NULL;
  st->hdr_len = 0U;
  st->hdr_cap = 0U;
  st->headers_done = true;

  const femu_grpc_stream_route_t *route =
      femu_product_port_stream_route(srv, c, femu_slice_from_bytes((const uint8_t *)st->path, st->path_len));
  bool fs_stream = c->product_port == 0U && firestore_bidi;
  if (route != NULL || fs_stream) {
    if (st->method_len != 4U || memcmp(st->method, "POST", 4U) != 0) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "gRPC requires :method POST");
      return c->active;
    }
    if (!is_valid_grpc_content_type(st->content_type, st->content_type_len)) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "invalid content-type");
      return c->active;
    }
  }
  if (route != NULL) {
    uint32_t ostatus = FEMU_GRPC_INTERNAL;
    const char *omsg = "Internal error";
    void *state = NULL;
    femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, st->sid};
    if (route->on_open == NULL ||
        !route->on_open(srv, ref, H2_AUTH_SLICE(st), &state,
                        &ostatus, &omsg)) {
      send_trailers_only_and_close_stream(srv, c, st, ostatus, omsg);
      return c->active;
    }
    st->is_bidi = true;
    st->route = route;
    st->route_state = state;
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    if (c->active && st->active && st->end_stream_seen) process_bidi_stream_data(srv, c, st, false);
    return c->active;
  }

  if (fs_stream) {
    st->is_bidi = true;
    st->bidi_is_listen = is_listen;
    if (is_listen) {
      st->listen_state = femu_services_listen_stream_create_scoped(
          &srv->services, false, st->assertion_firestore, c->worker_firestore);
      if (st->listen_state == NULL) {
        send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return c->active;
      }
      femu_arena_reset_state(&srv->scratch_arena);
      srv->active_h2_listen_count++;
      femu_services_listen_stream_open(&srv->services, st->listen_state,
                                       H2_AUTH_SLICE(st),
                                       femu_slice_from_cstr(srv->project_id),
                                       femu_vclock_sample(&srv->clock, os_monotonic_ns()), &srv->scratch_arena);
    } else if (!st->assertion_firestore) {
      st->write_state = femu_services_write_stream_create(&srv->services);
      if (st->write_state == NULL) {
        send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return c->active;
      }
    }
    femu_services_grpc_stream_bind_appcheck(st->listen_state, st->write_state, &st->appcheck);
    /* Send initial HTTP/2 response `HEADERS` (`:status 200`, `content-type: application/grpc`) */
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    if (c->active && st->active && st->end_stream_seen) {
      process_bidi_stream_data(srv, c, st, false);
    }
    return c->active;
  }

  if (st->end_stream_seen) {
    dispatch_grpc_unary(srv, c, st);
  }
  return c->active;
}

static void replenish_h2_recv_windows(femu_server_t *srv, femu_conn_t *c, bool resume) {
  if (!c->active || c->h2_closing) return;
  if (h2_credit_due(c->h2_conn_consumed_pending)) {
    uint32_t inc = c->h2_conn_consumed_pending;
    c->h2_conn_consumed_pending = 0U;
    c->h2_local_conn_window += (int64_t)inc;
    send_h2_window_update(srv, c, 0U, inc);
  }
  for (size_t i = 0U; i < c->h2_stream_slots && c->active; i++) {
    femu_h2_stream_t *st = &c->h2_streams[i];
    /* A stream whose write is held takes no more input until it is answered (flow control holds the
     * client back, as the reference's unread inbound stream does). */
    if ((resume || h2_credit_due(st->consumed_pending)) &&
        srv_stream_replenishes(st->active, st->end_stream_seen, st->paused_tx_lock, st->consumed_pending)) {
      uint32_t sinc = st->consumed_pending;
      st->consumed_pending = 0U;
      st->local_window += (int64_t)sinc;
      send_h2_window_update(srv, c, st->sid, sinc);
    }
  }
}

static bool h2_ignore_field(void *ctx, femu_slice_t name, femu_slice_t val) {
  (void)ctx;
  (void)name;
  (void)val;
  return true;
}

/* Runs the buffered discarded block through HPACK and resets `sid`; false when the block broke HPACK (GOAWAY sent).
 * Only the table update matters: the fields are not kept, and a block that is not a valid request or trailer section
 * still resets just the stream. */
static bool h2_finish_discarded_block(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t rst_err) {
  femu_arena_reset_state(&srv->scratch_arena);
  bool rejected = false;
  femu_wire_err_t de = femu_hpack_decode_fields(femu_slice_from_bytes(c->h2_discard_hdr_buf, c->h2_discard_hdr_len),
                                                c->h2_hpack, &srv->scratch_arena, false, h2_ignore_field, NULL,
                                                &rejected);
  c->h2_discard_hdr_len = 0U;
  if (de == FEMU_WIRE_ERR_HPACK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  send_h2_rst_stream(srv, c, sid, rst_err);
  return true;
}

/* Minimal processing of a field block the server will not act on (RFC 9113 5.1): the block still goes through HPACK
 * so the connection's table stays in step with the client, even across CONTINUATION frames, and then only stream
 * `sid` is reset with `rst_err`. False when the connection is going away (the block broke HPACK). */
static bool h2_discard_field_block(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint8_t flags, const uint8_t *block,
                                   size_t len, uint32_t rst_err) {
  /* h2_finish_discarded_block leaves the buffer empty, and a connection error ends the connection */
  if (buf_append_ex(&c->h2_discard_hdr_buf, &c->h2_discard_hdr_len, &c->h2_discard_hdr_cap,
                    FEMU_HTTP1_MAX_HEADER_BYTES, block, len) != APPEND_OK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  if ((flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
    c->h2_continuation_sid = sid;
    c->h2_discard_continuation = true;
    c->h2_discard_rst_err = rst_err;
    return true;
  }
  return h2_finish_discarded_block(srv, c, sid, rst_err);
}

/* `FEMU_H2_CLIENT_SID_GAPS` ranges of client stream ids the client skipped (never opened) are remembered, so a HEADERS
 * frame that tries to open one of them late is told from one on a stream that has closed. */
_Static_assert(FEMU_H2_CLIENT_SID_GAPS == 8U, "h2_gap_next steps a ring of 8 records");
static void h2_note_skipped_sids(femu_conn_t *c, uint32_t new_sid) {
  uint32_t lo = h2_gap_low(c->h2_last_client_sid);
  if (new_sid <= lo) return;
  c->h2_sid_gaps[c->h2_sid_gap_next].lo = lo;
  c->h2_sid_gaps[c->h2_sid_gap_next].hi = new_sid - 2U;
  c->h2_sid_gap_next = h2_gap_next(c->h2_sid_gap_next);
  if (c->h2_sid_gap_count < FEMU_H2_CLIENT_SID_GAPS) c->h2_sid_gap_count++;
}

static bool h2_sid_never_opened(const femu_conn_t *c, uint32_t sid) {
  for (uint8_t i = 0U; i < c->h2_sid_gap_count; i++) {
    if (h2_sid_in_gap(sid, c->h2_sid_gaps[i].lo, c->h2_sid_gaps[i].hi)) return true;
  }
  return false;
}

/* The stream a HEADERS or PRIORITY frame's priority fields make `sid` depend on (the exclusive bit dropped). */
static uint32_t h2_priority_dependency(const uint8_t *fields) {
  return h2_priority_stream(fields[0], fields[1], fields[2], fields[3]);
}

static void process_h2c_buffer(femu_server_t *srv, femu_conn_t *c) {
  size_t off = 0U;
  bool check_writes_after_input = false;
  if (!c->h2_preface_done) {
    if (c->rlen < 24U) {
      if (c->peer_eof) conn_close(srv, c);
      return;
    }
    if (!femu_wire_is_h2_preface24(c->rbuf + c->roff, c->rlen)) {
      conn_close(srv, c);
      return;
    }
    c->h2_hpack = (femu_hpack_table_t *)malloc(sizeof(femu_hpack_table_t));
    if (c->h2_hpack == NULL) {
      conn_close(srv, c);
      return;
    }
    femu_hpack_table_init(c->h2_hpack, FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES);
    c->h2_peer_max_frame_size = 16384U;
    c->h2_peer_conn_window = H2_DEFAULT_WINDOW_SIZE;
    c->h2_peer_init_stream_window = H2_DEFAULT_WINDOW_SIZE;
    c->h2_local_conn_window = H2_RECV_WINDOW;
    c->h2_conn_consumed_pending = 0U;
    c->h2_preface_done = true;
    off = 24U;
    send_h2_settings(srv, c, false);
    if (!c->active) return;
  }

  while (c->active && !c->close_deferred && !c->h2_closing && c->rlen - off >= 9U) {
    femu_h2_frame_hdr_t fh;
    if (femu_h2_parse_frame_header(femu_slice_from_bytes(c->rbuf + c->roff + off, c->rlen - off), &fh) !=
        FEMU_WIRE_OK) {
      break;
    }
    if (fh.length > 16384U) {
      send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
      return;
    }
    if (c->rlen - off - 9U < (size_t)fh.length) {
      break;
    }
    const uint8_t *payload = c->rbuf + c->roff + off + 9U;
    off += 9U + (size_t)fh.length;

    /* RFC 9113 section 3.4: client's first frame after the 24-byte preface MUST be non-ACK `SETTINGS` */
    if (!c->h2_client_settings_seen) {
      if (fh.type != FEMU_H2_FRAME_SETTINGS || (fh.flags & FEMU_H2_FLAG_ACK) != 0U ||
          fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      c->h2_client_settings_seen = true;
    }

    if (c->h2_continuation_sid != 0U &&
        (fh.type != FEMU_H2_FRAME_CONTINUATION || fh.stream_id != c->h2_continuation_sid)) {
      send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
      return;
    }

    if (fh.type == FEMU_H2_FRAME_SETTINGS) {
      if (fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_ACK) != 0U) {
        if (fh.length != 0U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
      } else {
        if ((fh.length % 6U) != 0U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
        bool need_flush_waiting = false;
        for (uint32_t sp = 0U; sp < fh.length; sp += 6U) {
          uint16_t sid_opt = (uint16_t)(((uint16_t)payload[sp] << 8U) | payload[sp + 1U]);
          uint32_t sval = (((uint32_t)payload[sp + 2U]) << 24U) |
                          (((uint32_t)payload[sp + 3U]) << 16U) |
                          (((uint32_t)payload[sp + 4U]) << 8U) | ((uint32_t)payload[sp + 5U]);
          if (sid_opt == 0x02U && sval > 1U) {
            send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
            return;
          }
          if (sid_opt == 0x04U) {
            if (sval > (uint32_t)H2_MAX_WINDOW_SIZE) {
              send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
              return;
            }
            int64_t delta = (int64_t)sval - c->h2_peer_init_stream_window;
            c->h2_peer_init_stream_window = (int64_t)sval;
            for (size_t k = 0U; k < c->h2_stream_slots; k++) {
              if (c->h2_streams[k].active) {
                if (delta > 0LL && c->h2_streams[k].peer_window > H2_MAX_WINDOW_SIZE - delta) {
                  send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
                  return;
                }
                c->h2_streams[k].peer_window += delta;
              }
            }
            if (delta > 0LL) need_flush_waiting = true;
          } else if (sid_opt == 0x05U) {
            if (sval < 16384U || sval > 16777215U) {
              send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
              return;
            }
            c->h2_peer_max_frame_size = sval > 65536U ? 65536U : sval;
          }
        }
        /* Queue SETTINGS ACK and flush waiting streams AFTER finishing `payload` reads so an OOM /
         * queue-limit `conn_close` inside `flush_all_waiting_h2_streams` can never UAF `c->rbuf`! */
        if (c->active) send_h2_settings(srv, c, true);
        if (need_flush_waiting && c->active) flush_all_waiting_h2_streams(srv, c);
        if (!c->active) return;
      }
    } else if (fh.type == FEMU_H2_FRAME_PING) {
      if (fh.stream_id != 0U || fh.length != 8U) {
        send_h2_goaway(srv, c, fh.stream_id != 0U ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_ACK) == 0U) {
        send_h2_ping_ack(srv, c, payload);
      }
    } else if (fh.type == FEMU_H2_FRAME_WINDOW_UPDATE) {
      if (fh.length != 4U) {
        send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      uint32_t inc = (((uint32_t)(payload[0] & 0x7FU)) << 24U) | (((uint32_t)payload[1]) << 16U) |
                     (((uint32_t)payload[2]) << 8U) | ((uint32_t)payload[3]);
      if (inc == 0U) {
        if (fh.stream_id == 0U) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_PROTOCOL_ERROR);
        continue;
      }
      if (fh.stream_id == 0U) {
        if (c->h2_peer_conn_window > H2_MAX_WINDOW_SIZE - (int64_t)inc) {
          send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
          return;
        }
        c->h2_peer_conn_window += (int64_t)inc;
        flush_all_waiting_h2_streams(srv, c);
      } else {
        if (fh.stream_id > c->h2_last_client_sid) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) {
          if (st->peer_window > H2_MAX_WINDOW_SIZE - (int64_t)inc) {
            /* Free first: sending can close the connection and free `h2_streams`. */
            uint32_t sid = st->sid;
            h2_stream_free(srv, st);
            send_h2_rst_stream(srv, c, sid, FEMU_H2_FLOW_CONTROL_ERROR);
          } else {
            st->peer_window += (int64_t)inc;
            try_flush_h2_stream_response(srv, c, st);
          }
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_RST_STREAM) {
      if (fh.stream_id == 0U || fh.length != 4U || fh.stream_id > c->h2_last_client_sid) {
        send_h2_goaway(srv, c,
                       (fh.stream_id == 0U || fh.stream_id > c->h2_last_client_sid)
                           ? FEMU_H2_PROTOCOL_ERROR
                           : FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st != NULL) {
        h2_stream_free(srv, st);
      }
    } else if (fh.type == FEMU_H2_FRAME_HEADERS) {
      if (fh.stream_id == 0U || (fh.stream_id & 1U) == 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      size_t p_off = 0U;
      size_t p_len = (size_t)fh.length;
      if ((fh.flags & FEMU_H2_FLAG_PADDED) != 0U) {
        if (p_len < 1U || payload[0] >= p_len) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        p_len -= (size_t)payload[0] + 1U;
        p_off += 1U;
      }
      bool self_dependent = false;
      if ((fh.flags & FEMU_H2_FLAG_PRIORITY) != 0U) {
        if (p_len < 5U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
        /* RFC 9113 5.3.1: a stream cannot depend on itself (a stream error) */
        self_dependent = h2_priority_dependency(payload + p_off) == fh.stream_id;
        p_off += 5U;
        p_len -= 5U;
      }

      if (fh.stream_id <= c->h2_last_client_sid) {
        /* RFC 9113 5.1.1: a stream id the client skipped can no longer be opened (a connection error) */
        if (h2_sid_never_opened(c, fh.stream_id)) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *existing = h2_find_stream(c, fh.stream_id);
        if (existing == NULL || !existing->headers_done || existing->end_stream_seen) {
          /* A closed stream receiving late `HEADERS` (RFC 9113 5.1 lets this be a stream error): synchronize HPACK
           * and reset only this stream, so sibling RPCs survive */
          if (existing != NULL) {
            h2_stream_free(srv, existing);
          }
          if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                      FEMU_H2_STREAM_CLOSED)) {
            return;
          }
          continue;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_STREAM) == 0U || self_dependent) {
          /* Trailers missing `END_STREAM` (`RFC 9113 section 8.1`) or depending on their own stream: synchronize HPACK and
           * reset the stream */
          h2_stream_free(srv, existing);
          if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                      FEMU_H2_PROTOCOL_ERROR)) {
            return;
          }
          continue;
        }
        existing->trailers_mode = true;
        existing->end_stream_seen = true;
        if (buf_append_ex(&existing->hdr_buf, &existing->hdr_len, &existing->hdr_cap,
                          FEMU_HTTP1_MAX_HEADER_BYTES, payload + p_off, p_len) != APPEND_OK) {
          send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
          return;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
          c->h2_continuation_sid = fh.stream_id;
        } else if (!complete_h2_stream_headers(srv, c, existing)) {
          return;
        }
        continue;
      }

      h2_note_skipped_sids(c, fh.stream_id);
      c->h2_last_client_sid = fh.stream_id;
      femu_h2_stream_t *st = self_dependent ? NULL : h2_alloc_stream(c, fh.stream_id);
      if (st == NULL) {
        /* A request depending on its own stream, or one past the concurrency limit: the block still goes through
         * HPACK (even split across `CONTINUATION`), so active sibling RPCs are never killed (`RFC 9113 section 4.3`) */
        if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                    self_dependent ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_REFUSED_STREAM)) {
          return;
        }
        continue;
      }

      st->end_stream_seen = ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U);
      if (buf_append_ex(&st->hdr_buf, &st->hdr_len, &st->hdr_cap, FEMU_HTTP1_MAX_HEADER_BYTES,
                        payload + p_off, p_len) != APPEND_OK) {
        send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
        c->h2_continuation_sid = fh.stream_id;
      } else {
        if (!complete_h2_stream_headers(srv, c, st)) {
          return;
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_CONTINUATION) {
      if (c->h2_continuation_sid != fh.stream_id) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if (c->h2_discard_continuation) {
        if (buf_append_ex(&c->h2_discard_hdr_buf, &c->h2_discard_hdr_len, &c->h2_discard_hdr_cap,
                          FEMU_HTTP1_MAX_HEADER_BYTES, payload, (size_t)fh.length) != APPEND_OK) {
          send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
          return;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) != 0U) {
          c->h2_continuation_sid = 0U;
          c->h2_discard_continuation = false;
          if (!h2_finish_discarded_block(srv, c, fh.stream_id, c->h2_discard_rst_err)) {
            return;
          }
        }
        continue;
      }
      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st == NULL ||
          buf_append_ex(&st->hdr_buf, &st->hdr_len, &st->hdr_cap, FEMU_HTTP1_MAX_HEADER_BYTES,
                        payload, (size_t)fh.length) != APPEND_OK) {
        send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) != 0U) {
        c->h2_continuation_sid = 0U;
        if (!complete_h2_stream_headers(srv, c, st)) {
          return;
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_DATA) {
      if (fh.stream_id == 0U || fh.stream_id > c->h2_last_client_sid) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      /* Enforce connection receive window BEFORE stream lookup (`RFC 9113 section 6.9`) */
      if ((int64_t)fh.length > c->h2_local_conn_window) {
        send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
        return;
      }
      c->h2_local_conn_window -= (int64_t)fh.length;
      c->h2_conn_consumed_pending += fh.length;

      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st == NULL || !st->headers_done || st->end_stream_seen) {
        /* Stream-scoped `STREAM_CLOSED` error: preserve sibling concurrent RPCs on this connection! */
        if (st != NULL) {
          h2_stream_free(srv, st);
        }
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_STREAM_CLOSED);
        continue;
      }
      if ((int64_t)fh.length > st->local_window) {
        h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_FLOW_CONTROL_ERROR);
        continue;
      }
      st->local_window -= (int64_t)fh.length;
      st->consumed_pending += fh.length;

      size_t d_off = 0U;
      size_t d_len = (size_t)fh.length;
      if ((fh.flags & FEMU_H2_FLAG_PADDED) != 0U) {
        if (d_len < 1U || payload[0] >= d_len) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        d_len -= (size_t)payload[0] + 1U;
        d_off += 1U;
      }
      st->total_data_seen += (uint64_t)d_len;
      if (!(st->is_rest && st->resp_waiting_window) && !st->data_overflow && !st->data_oom && d_len > 0U) {
        size_t stream_buf_lim = st->is_bidi ? (2U * FEMU_FIRESTORE_MAX_REQUEST_BYTES + 64U)
                                            : (st->is_rest ? h2_rest_body_limit(srv, st->rest_req)
                                                           : (FEMU_FIRESTORE_MAX_REQUEST_BYTES + 16U));
        if (d_len > stream_buf_lim || st->data_len > stream_buf_lim - d_len) {
          st->data_overflow = true;
          if (st->is_rest) h2_stream_release_request_data(srv, st);
        } else {
          size_t ncap = buf_projected_cap(st->data_cap, st->data_len + d_len, stream_buf_lim);
          size_t delta_cap = ncap > st->accounted_data_bytes ? (ncap - st->accounted_data_bytes) : 0U;
          if (delta_cap > FEMU_SERVER_MAX_H2_DATA_BYTES - srv->inflight_h2_data_bytes) {
            st->data_oom = true;
            if (st->is_rest) h2_stream_release_request_data(srv, st);
          } else {
            append_res_t ar = buf_append_ex(&st->data_buf,
                                            &st->data_len,
                                            &st->data_cap,
                                            stream_buf_lim,
                                            payload + d_off,
                                            d_len);
            if (ar == APPEND_OK) {
              size_t actual_delta =
                  st->data_cap > st->accounted_data_bytes ? (st->data_cap - st->accounted_data_bytes) : 0U;
              st->accounted_data_bytes = st->data_cap;
              srv->inflight_h2_data_bytes += actual_delta;
            } else if (ar == APPEND_LIMIT) {
              st->data_overflow = true;
              if (st->is_rest) h2_stream_release_request_data(srv, st);
            } else {
              st->data_oom = true;
              if (st->is_rest) h2_stream_release_request_data(srv, st);
            }
          }
        }
      }
      if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
        st->end_stream_seen = true;
      }
      if (st->is_bidi) {
        process_bidi_stream_data(srv, c, st, c->rlen - off >= 9U);
        if (c->active && st->active && st->write_check_after_input) check_writes_after_input = true;
      } else if (st->is_rest && st->data_overflow && !st->end_stream_seen &&
                 st->total_data_seen > 32U * 1024U * 1024U) {
        /* Cap overflow draining at 32 MiB (reference `MAX_COMMIT_REJECTION_DRAIN_BYTES`). */
        dispatch_h2_rest(srv, c, st);
      } else if (st->end_stream_seen) {
        if (st->is_rest) {
          dispatch_h2_rest(srv, c, st);
        } else {
          dispatch_grpc_unary(srv, c, st);
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_PUSH_PROMISE) {
      send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
      return;
    } else if (fh.type == FEMU_H2_FRAME_PRIORITY) {
      /* RFC 9113 6.3: PRIORITY always names a stream, in any state; it changes no stream's state here, but a
       * malformed one or one making a stream depend on itself (5.3.1) resets that stream */
      if (fh.stream_id == 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      uint32_t rst = 0U;
      if (fh.length != 5U) {
        rst = FEMU_H2_FRAME_SIZE_ERROR;
      } else if (h2_priority_dependency(payload) == fh.stream_id) {
        rst = FEMU_H2_PROTOCOL_ERROR;
      }
      if (rst != 0U) {
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, rst);
      }
    } else if (fh.type == FEMU_H2_FRAME_GOAWAY) {
      /* RFC 9113 6.8: GOAWAY applies to the connection, and carries at least the last stream id and a code */
      if (fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if (fh.length < 8U) {
        send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
    }
  }

  if (check_writes_after_input && !c->h2_closing) {
    for (size_t i = 0U; c->active && i < c->h2_stream_slots; i++) {
      femu_h2_stream_t *st = &c->h2_streams[i];
      if (st->active && st->write_check_after_input) process_bidi_stream_data(srv, c, st, false);
    }
  }
  if (c->active && (off > 0U || c->roff > 0U)) {
    size_t rem = c->rlen - off;
    c->roff += off;
    c->rlen = rem;
    if (rem == 0U) {
      c->roff = 0U;
    } else if (c->roff > 0U) {
      memmove(c->rbuf, c->rbuf + c->roff, rem);
      c->roff = 0U;
    }
  }
  if (c->active) {
    replenish_h2_recv_windows(srv, c, false);
  }
  if (c->active) {
    conn_flush_writes(srv, c);
  }
}

static size_t storage_http_body_cap(const femu_server_t *srv) {
  const femu_profile_t *p = &srv->services.profile;
  return (size_t)femu_storage_object_limit(p) + (size_t)srv_body_overhead((uint64_t)p->storage_max_object_bytes);
}

static bool storage_reserve_body(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  femu_slice_t length = femu_slice_from_bytes(NULL, 0U);
  /* The wire parser has already validated Content-Length and the per-request cap. */
  bool has_length = femu_http1_get_header(req, "content-length", &length);
  uint64_t wanted = srv_body_wanted(req->body_chunked, (uint64_t)req->chunked_decoded_len, (uint64_t)req->body.len,
                                    has_length, length.ptr, length.len);
  uint64_t target = 0U, add = 0U;
  bool ok = srv_storage_reserve(wanted, (uint64_t)c->storage_body_reservation,
                                srv->services.profile.storage_buffered_body_budget_bytes,
                                (uint64_t)srv->storage_buffered_body_bytes, &target, &add);
  srv->storage_buffered_body_bytes += (size_t)add; /* 0 and the same reservation when nothing changes */
  c->storage_body_reservation = (size_t)target;
  return ok;
}


static void conn_rbuf_compact(femu_conn_t *c) {
  if (c->roff == 0U || c->wc_discard_remaining > 0U) return;
  if (c->rlen > 0U) memmove(c->rbuf, c->rbuf + c->roff, c->rlen);
  c->roff = 0U;
}

/* Advance the read cursor past a consumed request; the drain loop compacts once before returning. */
static void consume_http1_request(femu_conn_t *c, size_t consumed, bool storage) {
  memset(&c->http1_chunk_resume, 0, sizeof(c->http1_chunk_resume));
  c->roff += consumed;
  c->rlen -= consumed;
  if (c->rlen == 0U) c->roff = 0U;
  const size_t retained_cap = 65536U;
  uint32_t action = server_rbuf_after(storage, c->rcap, c->rlen, retained_cap);
  if (action == 0U) return;
  if (action == 1U) {
    free(c->rbuf);
    c->rbuf = NULL;
    c->roff = 0U;
    c->rlen = 0U;
    c->rcap = 0U;
    return;
  }
  conn_rbuf_compact(c);
  uint8_t *smaller = (uint8_t *)realloc(c->rbuf, retained_cap);
  if (smaller == NULL) {
    /* The current response remains queued. Close after it rather than holding an uncharged large buffer. */
    c->close_after_write = true;
    return;
  }
  c->rbuf = smaller;
  c->rcap = retained_cap;
}

static bool is_storage_http1_head(const femu_server_t *srv, const femu_conn_t *c, const uint8_t *buf, size_t len) {
  if (c->is_storage_port) return true;
  return femu_fs_assertion_shared_storage(c->is_control, c->is_functions_port, c->assertion_firestore, srv->services.storage_disabled) &&
         srv_storage_head(buf, len, request_method_end(buf, srv_clamp(len, 16U), 0U));
}

/* Whether a request head names an Auth service, whose bodies have their own limit. The target must be in origin-form. */
static bool is_auth_http1_head(const uint8_t *buf, size_t len) {
  size_t end = request_method_end(buf, srv_clamp(len, 16U), 0U);
  return end < len && buf[end] == ' ' && auth_service_at(buf, len, end + 1U);
}

/* The body limit of the request whose head starts at `buf`. */
static size_t http1_body_limit(const femu_server_t *srv, const femu_conn_t *c, const uint8_t *buf, size_t len, bool storage) {
  _Static_assert(FEMU_FN_MAX_REQUEST_BODY_BYTES == 33554432U && FEMU_AUTH_MAX_BODY_BYTES == 16777216U &&
                     FEMU_CONTROL_MAX_BODY_BYTES == 262144U && FEMU_FIRESTORE_MAX_REQUEST_BYTES == 11534336U &&
                     FEMU_FIRESTORE_ENTERPRISE_MAX_REQUEST_BYTES == 18874368U,
                 "the limits srv_body_limit answers");
  /* Apply the publish limit while receiving the body, before dispatch. */
  if (c->is_control) {
    static const uint8_t put[] = "PUT ", projects[] = "/v1/projects/";
    static const uint8_t client[] = "/remoteConfig", standard[] = "/namespaces/firebase/remoteConfig";
    static const uint8_t server[] = "/namespaces/firebase-server/remoteConfig";
    size_t target, project;
    if (femu_rc_take_at(buf, len, femu_rc_line_start(buf, len), put, sizeof(put) - 1U, &target)) {
      size_t authority = target + femu_rc_authority(buf + target, len - target);
      size_t path = authority == target ? target : femu_rc_segment_end(buf, len, authority);
      if (femu_rc_take_at(buf, len, path, projects, sizeof(projects) - 1U, &project)) {
        size_t tail = femu_rc_segment_end(buf, len, project);
        return femu_rc_body_limit(tail > project &&
            (femu_rc_publish_tail(buf, len, tail, client, sizeof(client) - 1U) ||
             femu_rc_publish_tail(buf, len, tail, standard, sizeof(standard) - 1U) ||
             femu_rc_publish_tail(buf, len, tail, server, sizeof(server) - 1U)));
      }
    }
  }
  return srv_body_limit(c->is_functions_port, !c->is_storage_port && !c->hosting_slot && is_auth_http1_head(buf, len),
                        c->is_control, storage, storage_http_body_cap(srv), srv->services.profile.firestore_enterprise);
}

/* `PUT /internal/setRules`, with or without a query: the one route of the Storage port that replaces the ruleset. */
static bool is_storage_set_rules_head(const uint8_t *buf, size_t len) {
  static const char k_head[] = "PUT /internal/setRules";
  size_t n = sizeof(k_head) - 1U;
  return len > n && memcmp(buf, k_head, n) == 0 && (buf[n] == ' ' || buf[n] == '?');
}

static void queue_http1_continue(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  if (req->http_minor != 1U || !req->expects_100_continue || c->sent_100_continue) return;
  c->sent_100_continue = true;
  static const uint8_t kContinue[] = "HTTP/1.1 100 Continue\r\n\r\n";
  (void)conn_queue_write(srv, c, kContinue, sizeof(kContinue) - 1U);
}

/* Commit consumes its oversized body before refusing it; other REST routes answer at the limit. */
static bool fs_http_commit_route(femu_server_t *srv, const femu_http1_req_t *req) {
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) return false;
  femu_rest_path_t path;
  if (femu_rest_split_and_decode_path(req->path_raw, &srv->scratch_arena, &path) != FEMU_WIRE_OK ||
      path.segment_count != 6U || !femu_slice_eq(path.custom_method, femu_slice_from_cstr("commit"))) return false;
  return femu_slice_eq(path.segments[0], femu_slice_from_cstr("v1")) &&
         femu_slice_eq(path.segments[1], femu_slice_from_cstr("projects")) && path.segments[2].len > 0U &&
         femu_slice_eq(path.segments[3], femu_slice_from_cstr("databases")) && path.segments[4].len > 0U &&
         femu_slice_eq(path.segments[5], femu_slice_from_cstr("documents"));
}

/* DNS-rebinding Host header refusal on HTTP/1 product listeners (reference `fireemu_core_session::host_guard`). */
static void send_host_refusal_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  size_t host_count = 0U;
  femu_slice_t host_val = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "host")) {
      host_count++;
      host_val = req->headers[i].value;
    }
  }
  char body[768];
  femu_host_format_refusal_json(host_val.ptr, host_val.len, host_count, body, sizeof(body));
  send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                   femu_slice_from_cstr(body), false);
}

/* The App Check exchange and public key endpoints are public even under the control API prefix. */
static bool remote_control_path(femu_slice_t path) {
  if (femu_appcheck_is_route(path)) return project_management_route(path);
  if (femu_bearer_is_jwks_path(path)) return false;
  return (path.len >= 4U && memcmp(path.ptr, "/v1/", 4U) == 0) ||
         (path.len >= 8U && memcmp(path.ptr, "/health/", 8U) == 0) ||
         femu_slice_eq(path, femu_slice_from_cstr("/reset"));
}

femu_wire_err_t femu_server_parse_http1(femu_server_t *srv, femu_conn_t *c, size_t max_body_bytes, femu_http1_req_t *req) {
  femu_slice_t input = femu_slice_from_bytes(c->rbuf + c->roff, c->rlen);
  femu_wire_err_t we = femu_http1_parse_request_resumable(input, max_body_bytes, &srv->host_policy, true,
                                                          &c->http1_origin, &c->http1_chunk_resume, req);
  if (we != FEMU_WIRE_ERR_OOM || c->http1_origin.needed == 0U || c->http1_origin.bytes != NULL) return we;
  /* Allocated once at the head limit, which bounds every origin-form, so the bytes never move while a request parsed
   * from this connection, or a copy of one, still points into them. */
  c->http1_origin.bytes = malloc(FEMU_HTTP1_MAX_HEADER_BYTES);
  if (c->http1_origin.bytes == NULL) return FEMU_WIRE_ERR_OOM;
  c->http1_origin.cap = FEMU_HTTP1_MAX_HEADER_BYTES;
  return femu_http1_parse_request_resumable(input, max_body_bytes, &srv->host_policy, true,
                                            &c->http1_origin, &c->http1_chunk_resume, req);
}

/* HTTP/1 owns the mode for one request. The shared REST router also serves
 * HTTP/2, where each stream captures its mode when HEADERS arrive. */
static void dispatch_firestore_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool listen;
  const femu_http1_req_t *channel = femu_wc_channel_path(req->path_raw, &listen) ? req : NULL;
  uint32_t mode = femu_fs_assertion_request(req->headers, req->header_count, channel, &srv->scratch_arena,
                                             srv->assertion_token, c->assertion_firestore, c->worker_firestore,
                                             srv->services.profile.production_exact);
  if (mode == 2U) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(req));
    send_http1_slice(srv, c, 401U, "Unauthorized", "application/json", cors, count,
                     femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR), req->keep_alive);
    return;
  }
  handle_firestore_http1(srv, c, req, mode == 1U);
}

static void drain_http1_requests(femu_server_t *srv, femu_conn_t *c, uint64_t generation) {
  while (c->active && !c->close_deferred && !c->close_after_write && !c->pending_rest_tx && !output_holds_input(c) && !c->paused_fn_proxy && !c->paused_await_idle &&
         !c->deferred_control && !c->paused_tx_lock && !webchannel_input_paused(c) && c->rlen > 0U) {
    c->cors_reply = false; /* Each request decides its own; a held reply was sent before the next one is read. */
    bool is_st_head = is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen);
    size_t max_body = http1_body_limit(srv, c, c->rbuf + c->roff, c->rlen, is_st_head);
    /* The Storage port's rules route is privileged and small: it gets the control port's bound, applied while the
     * body arrives, so a caller cannot make this port buffer a ruleset the size of an object. */
    bool is_st_set_rules = c->is_storage_port && is_storage_set_rules_head(c->rbuf + c->roff, c->rlen);
    if (is_st_set_rules) max_body = FEMU_CONTROL_MAX_BODY_BYTES;
    /* A WebChannel form body has its own bound (`femu_fs_webchannel_server.c`). */
    bool is_wc_head = !c->is_control && !c->is_functions_port && !c->is_storage_port &&
                      femu_fs_webchannel_is_head(c->rbuf + c->roff, c->rlen);
    if (is_wc_head) max_body = femu_fs_webchannel_max_body(srv);
    femu_arena_reset_state(&srv->scratch_arena);
    femu_http1_req_t req;
    femu_wire_err_t we = femu_server_parse_http1(srv, c, max_body, &req);
    c->http1_is_head = (req.method.len == 4U && memcmp(req.method.ptr, "HEAD", 4U) == 0) ||
                       (req.method.len == 0U && c->rlen >= 5U && memcmp(c->rbuf + c->roff, "HEAD ", 5U) == 0);
    /* A page on another site drives no route of this server, preflight included (reference `server.rs`, `serve.rs`
     * `has_forbidden_origin`, `storage_server.rs`): 403 as soon as the header block is in, before any route and before
     * the body (no `100 Continue`, no body limit), as hyper hands the request to the reference's service first. A body
     * already in is consumed and the connection kept; otherwise it is not read and the connection closes after the
     * answer, as hyper does with a body it was not asked to read. The Functions port forwards `Origin` to the user's
     * function like the reference's (`function_origin`), whose CORS is the function's own. */
    femu_slice_t gate_origin = femu_slice_from_bytes(NULL, 0U);
    if (c->remote_peer && c->is_control && req.headers_complete && we != FEMU_WIRE_ERR_HOST_FORBIDDEN &&
        remote_control_path(req.path_raw)) {
      bool whole = we == FEMU_WIRE_OK;
      c->cors_reply = true;
      c->cors_origin_len = 0U;
      static const char refusal[] =
          "{\"error\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not the control API, rule loading, data clearing or App Check debug-token management\"}";
      send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                       femu_slice_from_cstr(refusal), whole && req.keep_alive);
      if (!c->active) return;
      if (!whole) break;
      c->sent_100_continue = false;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      continue;
    }
    if (req.headers_complete && !c->is_functions_port && origin_forbidden(&req, &gate_origin, !c->hosting_slot, c->is_storage_port)) {
      bool whole = we == FEMU_WIRE_OK;
      bool management = project_management_route(req.path_raw) && !request_token_matches(srv, &req) &&
                        (femu_slice_eq(req.method, femu_slice_from_cstr("DELETE")) ||
                         femu_slice_eq(req.method, femu_slice_from_cstr("OPTIONS")));
      if (management && !srv->browser_token_warned) {
        srv->browser_token_warned = true;
        femu_diagnostic_line("CONTROL_TOKEN_REQUIRED route=%.*s origin=%.*s. Use a loopback origin and configure "
                             "FIREEMU_CONTROL_TOKEN for privileged routes.",
                             (int)(req.path_raw.len > 256U ? 256U : req.path_raw.len), (const char *)req.path_raw.ptr,
                             (int)(gate_origin.len > 128U ? 128U : gate_origin.len), (const char *)gate_origin.ptr);
      }
      send_http1_slice(srv, c, 403U, "Forbidden", management ? "application/json" : NULL, NULL, 0U,
                       femu_slice_from_cstr(management ? k_browser_token_error : "forbidden origin"), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active) return;
      if (!whole) break; /* Closing: nothing more is read from this connection. */
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      storage_body_release(srv, c);
      continue;
    }
    /* A function and a Hosting site have front ends of their own. */
    if (srv_target_refused(srv->services.profile.kind == FEMU_PROFILE_STRICT, !c->is_functions_port && !c->hosting_slot,
                           we == FEMU_WIRE_ERR_HOST_FORBIDDEN, req.headers_complete, req.target.len,
                           we == FEMU_WIRE_ERR_HEADER_TOO_LARGE,
                           femu_http1_target_over(c->rbuf + c->roff, srv_clamp(c->rlen, FEMU_HTTP1_MAX_HEADER_BYTES),
                                                  FEMU_GFE_MAX_TARGET_BYTES))) {
      FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
      bool whole = we == FEMU_WIRE_OK;
      send_http1_slice(srv, c, 400U, "Bad Request", is_st_head ? "text/plain; charset=utf-8" : FEMU_GFE_HTML_TYPE, NULL, 0U,
                       femu_slice_from_cstr(is_st_head ? "Bad Request" : FEMU_GFE_BAD_REQUEST_HTML), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active || !whole) break;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      storage_body_release(srv, c);
      continue;
    }
    if (is_st_head && !is_st_set_rules && req.headers_complete &&
        (we == FEMU_WIRE_OK || we == FEMU_WIRE_NEED_MORE) && !storage_reserve_body(srv, c, &req)) {
      static const femu_http_header_t k_retry[] = {
          {{(const uint8_t *)"Retry-After", 11U}, {(const uint8_t *)"1", 1U}}};
      bool whole = we == FEMU_WIRE_OK;
      send_http1_slice(srv, c, 503U, "Service Unavailable", "text/plain; charset=utf-8", k_retry, 1U,
                       femu_slice_from_cstr("storage upload memory budget exhausted"), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active || !whole) break;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      if (!c->close_after_write) storage_body_release(srv, c);
      continue;
    }
    if (we == FEMU_WIRE_OK && req.body_chunked) {
      /* Decode into scratch_arena rather than mutating c->rbuf in place, so a request deferred on a lock wait
       * can be re-parsed intact by resume_deferred_requests. */
      uint8_t *decoded = (uint8_t *)femu_arena_alloc(&srv->scratch_arena, req.body.len > 0U ? req.body.len : 1U);
      if (decoded == NULL) {
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", false);
        c->sent_100_continue = false;
        break;
      }
      size_t body_len = femu_http1_dechunk(req.body, decoded);
      req.body = femu_slice_from_bytes(decoded, body_len);
      req.body_chunked = false;
    }
    if (we == FEMU_WIRE_NEED_MORE) {
      if (c->peer_eof && req.headers_complete)
        send_http1_slice(srv, c, 400U, "Bad Request", NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), false);
      else
        queue_http1_continue(srv, c, &req);
      break;
    }
    if (we == FEMU_WIRE_ERR_HOST_FORBIDDEN) {
      send_host_refusal_http1(srv, c, &req);
      break;
    }
    if (we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) {
      uint32_t wc_act = femu_fs_assertion_wc_oversized(
          is_wc_head,
          femu_fs_assertion_request(req.headers, req.header_count,
                                    &(femu_http1_req_t){.query_raw = req.query_raw},
                                    &srv->scratch_arena, srv->assertion_token, c->assertion_firestore,
                                    c->worker_firestore, srv->services.profile.production_exact),
          c->is_control, c->is_functions_port, max_body == FEMU_AUTH_MAX_BODY_BYTES, is_st_set_rules, is_st_head);
      if (wc_act == 1U) {
        if (femu_fs_webchannel_start_discard(srv, c, &req)) queue_http1_continue(srv, c, &req);
      } else if (wc_act == 2U) {
        femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
        size_t count = with_cors_headers(cors, request_origin(&req));
        send_http1_slice(srv, c, 401U, "Unauthorized", "application/json", cors, count,
                         femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR), false);
      } else if (wc_act >= 3U) {
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
        static const char *const ct413[3] = {"application/json", NULL, "application/json"};
        static const char *const body413[3] = {
            "{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}",
            "payload too large",
            "{\"error\":{\"code\":413,\"message\":\"Object too large\",\"errors\":[{\"reason\":\"uploadTooLarge\"}]}}"};
        send_http1_slice(srv, c, 413U, "Payload Too Large", ct413[wc_act - 3U], NULL, 0U,
                         femu_slice_from_cstr(body413[wc_act - 3U]), false);
      } else {
        if (femu_fs_http_start_discard(srv, c, &req, fs_http_commit_route(srv, &req)) && !c->wc_discard_responded) queue_http1_continue(srv, c, &req);
      }
      break;
    }
    if (we != FEMU_WIRE_OK) {
      const char *reason;
      uint16_t status = femu_http1_parse_error_status(we, femu_slice_from_bytes(c->rbuf + c->roff, c->rlen), &reason);
      FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT && !c->is_control && !c->is_functions_port &&
          (status == 414U || status == 431U));
      send_http1_slice(srv, c, status, reason, NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), false);
      break;
    }

    c->sent_100_continue = false;
    size_t consumed = req.consumed_bytes;
    /* The control port's own routes answer with `with_cors`, deferred replies included (an origin longer than the
     * buffer, which no browser sends, gets no CORS headers). `gate_origin` is the one loopback origin, or empty. */
    bool auth_route = c->is_control && public_auth_route(req.path_raw);
    /* The root can stop a waiting world without touching a paused tenant's data; creates wait until the pump ends.
     * It still passes through the usual control token and origin checks. */
    bool world_delete = c->is_control && srv->nested_pump && srv->world_parent == NULL &&
                        femu_slice_eq(req.method, femu_slice_from_cstr("DELETE")) &&
                        rest_has_prefix(req.path_raw, "/v1/worlds/");
    if (c->is_control && femu_defer_control_request(srv->nested_pump, srv->admission_closed_for_startup,
                                                    (!srv->auth_disabled && auth_route) || world_delete)) {
      c->deferred_control = true;
      femu_server_sync_conn_events(srv, c);
      break;
    }
    femu_rc_reply_t rc;
    bool control_route = c->is_control && !auth_route && !project_management_route(req.path_raw);
    if (control_route && gate_origin.len <= sizeof(c->cors_origin)) {
      if (gate_origin.len > 0U) memcpy(c->cors_origin, gate_origin.ptr, gate_origin.len);
      c->cors_origin_len = gate_origin.len;
      c->cors_reply = true;
    }
    bool scoped = c->assertion_firestore || femu_http1_get_header(&req, "x-fireemu-assertion-token", NULL);
    if (c->hosting_slot) {
      femu_hosting_handle(srv, c, &req);
    } else if (c->is_functions_port) {
      femu_fn_runtime_handle_functions_port_http1(srv->fn_rt, c, &req);
    } else if (c->is_storage_port) {
      handle_storage_port_http1(srv, c, &req);
    } else if (!scoped && is_st_head && femu_storage_request_needs_storage_handler(&srv->services, &req, &srv->scratch_arena)) {
      femu_http1_req_t dispatched_buf;
      const femu_http1_req_t *dispatched = NULL;
      if (prepare_data_request(srv, c, &req, is_shared_gcs_route(&req), &dispatched_buf, &dispatched))
        handle_storage_port_http1(srv, c, dispatched);
    } else if (control_route && femu_slice_eq(req.method, femu_slice_from_cstr("OPTIONS"))) {
      /* A preflight of the control port's own routes is answered before any of them (reference `server.rs`). */
      femu_slice_t origin = request_origin(&req);
      femu_slice_t requested = {0};
      bool has_req_hdrs = false;
      for (size_t i = 0U; i < req.header_count; i++) {
        if (hdr_name_ieq(req.headers[i].name, "access-control-request-headers")) {
          requested = req.headers[i].value;
          has_req_hdrs = true;
          break;
        }
      }
      if (origin.len > 0U && has_req_hdrs && femu_rc_is_client_preflight(srv, &req)) {
        femu_http_header_t h[5];
        size_t hn = 0U;
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Origin"), origin};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Methods"),
                                       femu_slice_from_cstr("DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT")};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Headers"), requested};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Max-Age"), femu_slice_from_cstr("3600")};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Vary"),
                                       femu_slice_from_cstr("origin, referer, x-origin")};
        c->cors_reply = false;
        send_http1_slice(srv, c, 200U, "OK", NULL, h, hn, femu_slice_from_bytes(NULL, 0U), req.keep_alive);
      } else {
        send_cors_preflight(srv, c, &req, false);
      }
    } else if (c->is_control && serve_appcheck_route(srv, c, &req)) {
      /* App Check exchange, JWKS or debug-token management, served before the control API */
    } else if (control_route && femu_rc_dispatch(srv, &req, request_token_matches(srv, &req), false, &rc)) {
      if (rc.stream && rc.status == 200U) {
        char head[512];
        int hn;
        if (c->cors_reply && c->cors_origin_len > 0U && c->cors_origin_len < 256U) {
          hn = snprintf(head, sizeof(head),
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n"
                        "Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n"
                        "Access-Control-Allow-Origin: %.*s\r\nVary: Origin\r\n\r\n",
                        (int)c->cors_origin_len, c->cors_origin);
        } else {
          hn = snprintf(head, sizeof(head),
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n"
                        "Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n");
        }
        c->cors_reply = false;
        if (hn > 0 && (size_t)hn < sizeof(head) &&
            femu_server_queue_response(srv, c, femu_slice_from_bytes((const uint8_t *)head, (size_t)hn),
                                       femu_slice_from_bytes(NULL, 0U))) {
          c->rc_stream_active = true;
          c->rc_stream_first = true;
          c->rc_stream_sent = rc.stream_sent;
          c->rc_stream_gen = srv->remote_generation;
          femu_server_notify_rc_streams(srv);
        } else {
          conn_close(srv, c);
        }
      } else {
        femu_http_header_t headers[5];
        size_t count;
        if (femu_rc_wire(&srv->scratch_arena, &req, &rc, headers, &count)) {
          send_http1_slice(srv, c, rc.status, rc.reason, rc.type, headers, count, rc.body, req.keep_alive);
        } else {
          send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", req.keep_alive);
        }
      }
    } else if (control_route) {
      handle_control_http1(srv, c, &req);
    } else if (!scoped && !srv->auth_disabled &&
               (femu_slice_eq(req.path_raw, femu_slice_from_cstr("/emulator/auth/handler")) ||
                femu_slice_eq(req.path_raw, femu_slice_from_cstr("/emulator/auth/iframe")))) {
      uint16_t wst = 500U;
      const char *wreason = "Internal Server Error";
      const char *wct = "application/json; charset=utf-8";
      femu_slice_t wbody = femu_slice_from_bytes(NULL, 0U);
      (void)femu_auth_widget_handle(&srv->services, req.method, req.path_raw, req.query_raw,
                                    &srv->scratch_arena, &wst, &wreason, &wct, &wbody);
      femu_http_header_t wh[FEMU_CORS_MAX_HEADERS + 1U];
      size_t whn = with_cors_headers(wh, request_origin(&req));
      wh[whn++] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("no-store")};
      send_http1_slice(srv, c, wst, wreason, wct, wh, whn, wbody, req.keep_alive);
    } else {
      dispatch_firestore_http1(srv, c, &req);
    }
    if (!c->active || c->gen != generation) return;
    if (c->paused_tx_lock) {
      /* Held whole: nothing of the request is consumed, so the next dispatch parses it again. */
      femu_server_sync_conn_events(srv, c);
      break;
    }

    consume_http1_request(c, consumed, is_st_head);
    if (c->rc_stream_active) {
      c->roff = 0U;
      c->rlen = 0U;
    }
    if (!c->close_after_write) storage_body_release(srv, c);
    if (c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c)) {
      femu_server_sync_conn_events(srv, c); /* The deferred reply still carries this request's CORS headers. */
      break;
    }
    c->cors_reply = false; /* Answered: nothing sent before the next request is read (a 413) carries its CORS. */
  }
}

static void drain_http1_buffer(femu_server_t *srv, femu_conn_t *c) {
  if (c->paused_reentrant) return;
  /* A request dispatched below borrows rbuf until the handler returns and its bytes are consumed. */
  uint64_t generation = c->gen;
  c->paused_reentrant = true;
  bool storage = c->storage_body_reservation > 0U || is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen);
  drain_http1_requests(srv, c, generation);
  if (c->active && c->gen == generation) {
    c->paused_reentrant = false;
    if (c->close_deferred && srv_close_action(c->active, c->paused_reentrant) == 2U) {
      conn_close(srv, c);
      return;
    }
    if (storage && c->close_after_write) {
      free(c->rbuf);
      c->rbuf = NULL;
      c->roff = 0U;
      c->rlen = 0U;
      c->rcap = 0U;
      storage_body_release(srv, c);
    } else {
      /* Compact once per drain while keeping borrowed rbuf slices intact during oversized-body discard. */
      conn_rbuf_compact(c);
    }
  }
}

void femu_server_resume_conn(femu_server_t *srv, femu_conn_t *c) {
  if (srv == NULL || c == NULL || !c->active) return;
  if (srv->stop_requested) {
    c->close_after_write = true;
    conn_flush_writes(srv, c);
    return;
  }
  femu_server_sync_conn_events(srv, c);
  if (srv_resume_drains(c->paused_fn_proxy, c->paused_await_idle, c->paused_tx_lock, webchannel_input_paused(c),
                        c->close_after_write, c->rlen > 0U)) {
    drain_http1_buffer(srv, c);
  }
  if (srv_resume_flushes(c->active, c->wpos < c->wlen, c->close_after_write, c->peer_eof)) {
    conn_flush_writes(srv, c);
  }
}

void femu_server_process_h2c(femu_server_t *srv, femu_conn_t *c) {
  if (!c->active || c->h2_batching) return;
  c->h2_batching = true;
  process_h2c_buffer(srv, c);
  c->h2_batching = false;
  if (c->active && c->wpos < c->wlen) {
    femu_server_sync_conn_events(srv, c);
    if (!c->in_event_loop || !(c->registered_ev_mask & FEMU_EV_WRITE)) conn_close(srv, c);
  }
}

static void on_conn_readable(femu_server_t *srv, femu_conn_t *c) {
  if (c->close_draining) {
    conn_drain_close_step(srv, c);
    return;
  }
  uint8_t tmp[16384];
  if (c->product_port != 0U) {
    femu_product_port_on_readable(srv, c); /* a product port reads and answers in `femu_product_port.c` */
    return;
  }

  /* Allow one bounded socket read even while `paused_fn_proxy`/`paused_await_idle` when `rlen == 0`
   * so peer `FIN` (`r == 0`) or `RST` (`r < 0`) is detected immediately and disarmed without spinning. */
  for (size_t chunks = 0U;
       chunks < 8U && c->active && !c->close_after_write && !c->peer_eof &&
       !((output_holds_input(c) || c->deferred_control || c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c)) && c->rlen > 0U);
       chunks++) {
    /* Reuse the retained Storage buffer without changing the socket read quantum. */
    bool direct = c->is_storage_port && c->wc_discard_remaining == 0U &&
                  c->roff <= c->rcap && c->rlen <= c->rcap - c->roff &&
                  c->rcap - c->roff - c->rlen >= sizeof(tmp);
    ssize_t r = read(c->fd, direct ? c->rbuf + c->roff + c->rlen : tmp, sizeof(tmp));
    if (r > 0) {
      c->received_input = true;
      c->last_activity_ms = tx_wait_now_ms();
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      /* Rust classifies a failed body frame as an oversized form, even if the client has gone away. */
      if (c->wc_discard_remaining > 0U) femu_fs_webchannel_discarded(srv, c);
      if (c->active) conn_close(srv, c);
      return;
    }
    if (r == 0) {
      c->peer_eof = true;
      if (c->wc_discard_remaining > 0U) femu_fs_webchannel_discarded(srv, c);
      if (c->rc_stream_active) {
        c->rc_stream_active = false;
        conn_close(srv, c);
        return;
      }
      break;
    }
    if (c->rc_stream_active) {
      /* Discard any unexpected pipelined bytes so EV_READ stays armed for client disconnect detection. */
      continue;
    }
    if (c->wc_discard_remaining > 0U) {
      /* The rest of an over-bound WebChannel body: read and dropped, then refused (the answer closes the connection,
       * so nothing after the body is read). */
      uint64_t take = femu_http_drain_take(c->wc_discard_remaining, (uint64_t)r);
      c->wc_discard_ambiguous = c->wc_discard_ambiguous ||
                                (!c->wc_discard_rest && !c->wc_discard_listen &&
                                 femu_fs_assertion_form(tmp, take, c->wc_discard_key_start) < take);
      c->wc_discard_key_start = tmp[take - 1U] == '&';
      c->wc_discard_remaining -= take;
      if (c->wc_discard_remaining == 0U) {
        femu_fs_webchannel_discarded(srv, c);
        if (!c->active) return;
        uint64_t extra = (uint64_t)r - take;
        if (c->wc_discard_remaining > 0U && extra > 0U) {
          uint64_t tail = femu_http_drain_take(c->wc_discard_remaining, extra);
          c->wc_discard_remaining -= tail;
          if (c->wc_discard_remaining == 0U) femu_fs_webchannel_discarded(srv, c);
        }
      }
      if (!c->active) return;
      continue;
    }
    bool is_st_head = c->rlen > 0U ? is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen)
                                   : is_storage_http1_head(srv, c, tmp, (size_t)r);
    size_t body_limit = c->rlen > 0U ? http1_body_limit(srv, c, c->rbuf + c->roff, c->rlen, is_st_head)
                                     : http1_body_limit(srv, c, tmp, (size_t)r, is_st_head);
    size_t max_buf = body_limit + FEMU_HTTP1_MAX_HEADER_BYTES + 1024U;
    if (!c->is_control && !c->is_functions_port && !c->is_storage_port &&
        (c->rlen > 0U ? femu_fs_webchannel_is_head(c->rbuf + c->roff, c->rlen)
                      : femu_fs_webchannel_is_head(tmp, (size_t)r))) {
      max_buf = femu_fs_webchannel_max_body(srv) + FEMU_HTTP1_MAX_HEADER_BYTES + 1024U;
    }
    append_res_t ar;
    if (direct) {
      ar = c->rlen <= max_buf && (size_t)r <= max_buf - c->rlen ? APPEND_OK : APPEND_LIMIT;
      if (ar == APPEND_OK) c->rlen += (size_t)r;
    } else {
      uint32_t act = server_rbuf_append_action(c->roff, c->rlen, c->rcap, max_buf, (size_t)r);
      if (act == 0U) {
        ar = APPEND_LIMIT;
      } else if (act == 1U) {
        memcpy(c->rbuf + c->roff + c->rlen, tmp, (size_t)r);
        c->rlen += (size_t)r;
        ar = APPEND_OK;
      } else {
        conn_rbuf_compact(c);
        if (act == 2U) {
          memcpy(c->rbuf + c->rlen, tmp, (size_t)r);
          c->rlen += (size_t)r;
          ar = APPEND_OK;
        } else {
          ar = buf_append_ex(&c->rbuf, &c->rlen, &c->rcap, max_buf, tmp, (size_t)r);
        }
      }
    }
    if (ar != APPEND_OK && c->paused_tx_lock) {
      /* A held request cannot be answered out of turn: a client that floods it is dropped. */
      conn_close(srv, c);
      return;
    }
    if (ar != APPEND_OK) {
      if (ar == APPEND_LIMIT &&
          (c->proto == FEMU_CONN_PROTO_HTTP1 || c->is_control || c->is_functions_port)) {
        femu_arena_reset_state(&srv->scratch_arena);
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
        if (c->is_control || c->is_functions_port || body_limit == FEMU_AUTH_MAX_BODY_BYTES) {
          send_http1_json(srv, c, 413U, "Payload Too Large",
                          "{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}", false);
        } else if (is_st_head) {
          send_http1_json(srv, c, 413U, "Payload Too Large",
                          "{\"error\":{\"code\":413,\"message\":\"Object too large\",\"errors\":[{\"reason\":\"uploadTooLarge\"}]}}",
                          false);
        } else {
          send_http1_json(srv, c, 400U, "Bad Request",
                          "{\"error\":{\"code\":400,\"message\":\"Request payload size exceeds the limit: 11534336 bytes.\",\"status\":\"INVALID_ARGUMENT\"}}",
                          false);
        }
        if (c->active) conn_flush_writes(srv, c);
      } else {
        conn_close(srv, c);
      }
      return;
    }

    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) {
      if (c->is_control || c->is_functions_port) {
        c->proto = FEMU_CONN_PROTO_HTTP1;
      } else {
        c->proto = femu_wire_sniff_connection_proto(femu_slice_from_bytes(c->rbuf + c->roff, c->rlen));
        if (c->proto == FEMU_CONN_PROTO_INVALID) {
          conn_close(srv, c);
          return;
        }
      }
    }
    if (output_holds_input(c) || c->paused_fn_proxy || c->paused_await_idle || c->paused_tx_lock || webchannel_input_paused(c)) {
      break;
    }
    if (c->proto == FEMU_CONN_PROTO_HTTP1) {
      drain_http1_buffer(srv, c);
    } else if (c->proto == FEMU_CONN_PROTO_H2C) {
      femu_server_process_h2c(srv, c);
    }
    /* Level-triggered reactor: a short read means the kernel receive buffer is already drained. */
    if ((size_t)r < sizeof(tmp)) break;
  }

  if (!c->active || c->close_draining) return;

  if (c->paused_tx_lock) {
    /* A held request keeps reading so that its client going away is seen at once: the request is
     * then abandoned and its wait record dropped. */
    if (c->peer_eof) {
      conn_close(srv, c);
      return;
    }
    femu_server_sync_conn_events(srv, c);
    return;
  }

  if (c->deferred_control || c->paused_fn_proxy || c->paused_await_idle) {
    femu_server_sync_conn_events(srv, c);
    if (c->wpos < c->wlen) {
      conn_flush_writes(srv, c);
    }
    return;
  }
  if (webchannel_input_paused(c)) {
    /* Closing releases a held back channel or discards its pending resume. */
    if (c->peer_eof) {
      conn_close(srv, c);
      return;
    }
    femu_server_sync_conn_events(srv, c);
    return;
  }

  if (c->rlen > 0U) {
    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) {
      if (c->peer_eof) {
        conn_close(srv, c);
        return;
      }
    } else if (c->proto == FEMU_CONN_PROTO_H2C) {
      femu_server_process_h2c(srv, c);
      return;
    } else {
      drain_http1_buffer(srv, c);
    }
  }

  if (c->active && (c->wpos < c->wlen || c->close_after_write || c->peer_eof)) {
    conn_flush_writes(srv, c);
  }
}

#define PRODUCT_QUOTA_NOTE_INTERVAL_MS 10000U

/* Says on standard error that product port `index` refused a connection at its quota, at most once per interval. The
 * client only sees a closed connection, which an SDK retries in silence. */
static void note_product_quota(femu_server_t *srv, size_t index) {
  srv->product_refused[index]++;
  uint64_t now = tx_wait_now_ms();
  if (!srv_quota_note_due(srv->product_noted[index], now, srv->product_noted_ms[index], PRODUCT_QUOTA_NOTE_INTERVAL_MS)) return;
  fprintf(stderr, "warning: %s: the port holds its limit of %zu connections and refused %" PRIu64 " more; close unused "
                  "clients or raise daemon.maxConnections or FIREEMU_MAX_CONNECTIONS\n",
          srv->product_ops[index]->name, srv->product_max_conns[index], srv->product_refused[index]);
  srv->product_noted[index] = true;
  srv->product_noted_ms[index] = now;
  srv->product_refused[index] = 0U;
}

/* `product_slot` is `1 +` the product port's index, `0` for the shared ports. The shared ports hold at most
 * `shared_max_conns` connections together and each product port its own quota, so long-lived product connections
 * never take the shared ports' slots. At quota, only an idle connection of the same port can make room. */
static void accept_all(femu_server_t *srv, int listen_fd, bool is_control, bool is_functions_port,
                       bool is_storage_port, uint8_t product_slot, size_t hosting_slot) {
  const femu_product_ops_t *ops = product_slot != 0U ? srv->product_ops[product_slot - 1U] : NULL;
  size_t quota = ops != NULL ? srv->product_max_conns[product_slot - 1U] : srv->shared_max_conns;
  for (size_t batch = 0U; batch < 16U; batch++) {
    bool remote;
    int cfd;
#ifdef __APPLE__
    /* Darwin can dequeue the client before reporting EMFILE. Check capacity with CLOEXEC so
     * concurrent worker spawns on other shards cannot inherit the probe descriptor. */
    int probe = fcntl(listen_fd, F_DUPFD_CLOEXEC, 0);
    if (probe < 0) cfd = -1;
    else {
      close(probe);
      cfd = femu_tcp_accept_nonblocking(listen_fd, &remote);
    }
#else
    cfd = femu_tcp_accept_nonblocking(listen_fd, &remote);
#endif
    if (cfd < 0 && errno != EMFILE && errno != ENFILE) break;
    femu_conn_t *slot = NULL;
    size_t in_use = 0U;
    for (size_t i = 0U; i < srv->conn_high_water; i++) {
      if (srv->conns[i].active) {
        if (srv->conns[i].product_port == product_slot) in_use++;
      } else if (slot == NULL) {
        slot = &srv->conns[i];
      }
    }
    if (femu_pool_can_extend(slot != NULL, srv->conn_high_water, srv->max_conns)) slot = &srv->conns[srv->conn_high_water];
    if (cfd < 0 || !srv_accept_admits(slot != NULL, in_use, quota)) {
      femu_conn_t *oldest = NULL;
      for (size_t i = 0; i < srv->conn_high_water; ++i) {
        femu_conn_t *c = &srv->conns[i];
        if (!c->active || (in_use >= quota && c->product_port != product_slot)) continue;
        bool busy = !c->received_input || c->rlen || c->wpos != c->wlen || c->pending_rest_tx || c->paused_tx_lock ||
                    c->paused_fn_proxy || c->paused_await_idle || c->paused_reentrant || c->deferred_control ||
                    c->hosting_remaining || c->is_websocket || c->rc_stream_active || webchannel_input_paused(c) ||
                    c->wc_discard_remaining || c->wc_resume_pending || c->close_after_write || c->close_draining ||
                    c->peer_eof || c->h2_continuation_sid || c->h2_active_rest_stream || c->large_output;
        if (!busy && c->product) {
          femu_product_conn_mode_t mode;
          femu_conn_ref_t ref = {(uint32_t)i, c->gen};
          busy = !femu_product_conn_mode(srv, ref, &mode) || mode != FEMU_PRODUCT_CONN_HTTP1;
        }
        for (size_t j = 0; !busy && j < c->h2_stream_slots; ++j) busy = c->h2_streams[j].active;
        if (!srv_idle_precedes(busy, oldest != NULL, c->last_activity_ms, oldest ? oldest->last_activity_ms : 0U)) continue;
#ifndef _WIN32
        /* Preserve requests already queued in the kernel before this batch of events. */
        char byte;
        if (recv(c->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) >= 0 ||
            (errno != EAGAIN && errno != EWOULDBLOCK)) continue;
#endif
        oldest = c;
      }
      if (!oldest) {
        if (cfd >= 0) {
          close(cfd);
          if (ops != NULL && in_use >= quota) note_product_quota(srv, product_slot - 1U);
          continue;
        }
#ifndef _WIN32
        const struct timespec pause = {0, 10000000};
        (void)nanosleep(&pause, NULL);
#endif
        break;
      }
      conn_close(srv, oldest);
      if (cfd < 0) continue;
      slot = oldest;
    }
    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    slot->last_activity_ms = tx_wait_now_ms();
    size_t slot_idx = (size_t)(slot - srv->conns);
    if (slot_idx + 1U > srv->conn_high_water) srv->conn_high_water = slot_idx + 1U;
    slot->fd = cfd;
    slot->remote_peer = remote;
    slot->worker_firestore = listen_fd == srv->worker_firestore_listen_fd;
    slot->assertion_firestore = listen_fd == srv->assert_firestore_listen_fd;
    slot->is_control = is_control;
    /* Hosting shares the Functions HTTP framing, origin forwarding and body limits. */
    slot->hosting_slot = hosting_slot;
    slot->is_functions_port = is_functions_port || hosting_slot != 0;
    slot->is_storage_port = is_storage_port;
    if (is_storage_port) slot->storage_response_cap = (size_t)femu_storage_object_limit(&srv->services.profile);
    slot->proto = srv_accept_http1(is_control, slot->is_functions_port, is_storage_port) ? FEMU_CONN_PROTO_HTTP1
                                                                                     : FEMU_CONN_PROTO_NEED_MORE;
    slot->gen = ++srv->next_conn_gen;
    slot->h2_stream_cap = (uint32_t)srv_or_default(ops != NULL ? ops->h2_max_streams : 0U, srv->h2_max_streams);
    if (ops != NULL) {
      slot->product_port = product_slot;
      if (!femu_product_port_on_accept(srv, slot, product_slot - 1U)) {
        conn_close(srv, slot);
        continue;
      }
    }
    if (!femu_event_loop_add(&srv->loop, cfd, FEMU_EV_READ, slot)) {
      conn_close(srv, slot);
    } else {
      slot->in_event_loop = true;
      slot->registered_ev_mask = FEMU_EV_READ;
    }
  }
}

/* --- Public Server Lifecycle --- */

/* The pool: the shared ports' connections and each enabled product port's quota (all on the heap, so a large pool
 * costs only what its connections touch). False for a limit past its bound or a product port without handlers. */
static bool init_conn_pool(femu_server_t *srv, const femu_server_config_t *cfg) {
  _Static_assert(FEMU_SERVER_MAX_CONNS_LIMIT == 16384U && FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT == 4096U,
                 "srv_pool_limits_ok spells these limits out");
  size_t shared = (size_t)srv_or_default(cfg->max_conns, FEMU_SERVER_MAX_CONNS);
  uint32_t h2_streams = (uint32_t)srv_or_default(cfg->h2_max_concurrent_streams, FEMU_H2_MAX_CONCURRENT_STREAMS);
  if (cfg->max_active_tx > 16384U || !srv_pool_limits_ok(shared, h2_streams)) return false;
  size_t pool = shared;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const femu_server_product_port_t *pp = &cfg->product_ports[i];
    if (!pp->enabled) continue;
    if (!srv_product_port_ok(pp->ops != NULL, pp->ops != NULL && pp->ops->on_request != NULL,
                             pp->ops != NULL ? pp->ops->max_conns : 0U, pp->ops != NULL ? pp->ops->h2_max_streams : 0U)) {
      return false;
    }
    /* A product without a quota of its own follows the configured count, as the shared ports do. */
    srv->product_max_conns[i] =
        (size_t)srv_or_default(pp->ops->max_conns, srv_or_default(cfg->max_conns, FEMU_PRODUCT_DEFAULT_MAX_CONNS));
    pool += srv->product_max_conns[i];
  }
  srv->conns = (femu_conn_t *)calloc(pool, sizeof(femu_conn_t));
  if (srv->conns == NULL) return false;
  srv->max_conns = pool;
  srv->shared_max_conns = shared;
  srv->h2_max_streams = h2_streams;
  return true;
}

/* Opens the enabled product ports after the shared ones (reference `daemon.rs` binds each product's address only
 * when the product is enabled) and makes each product's context. */
static const char *product_host(const femu_server_config_t *cfg, size_t index) {
  /* One slot per product port and an empty one past the last for any other index. */
  const char *hosts[FEMU_HUB_SLOT + 2U] = {
      [FEMU_PRODUCT_DATABASE] = cfg->hosts.database, [FEMU_PRODUCT_PUBSUB] = cfg->hosts.pubsub,
      [FEMU_PRODUCT_TASKS] = cfg->hosts.tasks,       [FEMU_PRODUCT_EVENTARC] = cfg->hosts.eventarc,
      [FEMU_UI_PRODUCT_SLOT] = cfg->hosts.ui,        [FEMU_HUB_SLOT] = cfg->hosts.hub,
  };
  return hosts[srv_clamp(index, FEMU_HUB_SLOT + 1U)];
}

static int hub_ipv6_listener(uint16_t requested, uint16_t *bound) {
  return femu_tcp_listen_host("::1", requested, bound);
}

void femu_server_report_bind(femu_server_t *srv, const char *host, uint16_t port, const char *service, int error) {
  if (host == NULL || !*host) host = "127.0.0.1";
  bool v6 = strchr(host, ':') != NULL;
  srv->bind_failure_reported = true;
  fprintf(stderr, "error: bind %s%s%s:%u", v6 ? "[" : "", host, v6 ? "]" : "", (unsigned)port);
  if (error == 0) {
    fprintf(stderr, ": every ephemeral port offered was a configured one\n");
    return;
  }
  /* Preserve the unnamed bind errors used by the reference CLI. */
  bool automatic = service && (!strcmp(service, "hub") || !strcmp(service, "ui") || !strcmp(service, "logging"));
  if (!service || automatic || !strcmp(service, "eventarc") ||
      !strcmp(service, "tasks") || !strcmp(service, "hosting") || error != EADDRINUSE) {
    fprintf(stderr, ": %s (os error %d)\n", strerror(error), error);
    if (error != EADDRINUSE) return;
  } else {
    fprintf(stderr, " (%s): %s (os error %d) — ", service, strerror(error), error);
    long pid = femu_hub_live_suite(srv->project_id);
    if (pid == 0) fprintf(stderr, "port is already in use by another process\n");
    else fprintf(stderr, "another fireemu suite for project \"%s\" is already running (pid %ld); stop it, pass a different port, or run `fireemu env` / `fireemu exec --attach`\n",
                 srv->project_id, pid);
  }
  if (port && service)
    fprintf(stderr, "hint: In CI, use --%s-port %s to select a free service port.\n", service, automatic ? "auto" : "0");
}

static int listen_service(femu_server_t *srv, const char *service, const char *host, uint16_t port, uint16_t *bound) {
  int fd = femu_tcp_listen_host(host, port, bound);
  if (fd < 0) femu_server_report_bind(srv, host, port, service, errno);
  return fd;
}

int femu_server_listen_upward(femu_server_t *srv, const char *emulator, const char *host, uint16_t port, uint16_t *avoid,
                              size_t avoid_count, uint16_t *bound) {
  /* The reference takes a port that another service is configured on, and that service then fails to start. */
  for (uint32_t candidate = port; candidate <= UINT16_MAX;
       candidate = femu_next_unconfigured_port(avoid, avoid_count, candidate + 1U)) {
    int fd = femu_tcp_listen_host(host, (uint16_t)candidate, bound);
    if (fd < 0) continue;
    if (candidate != port)
      fprintf(stderr, "warning: %s unable to start on port %u, starting on %u instead\n", emulator, (unsigned)port,
              (unsigned)candidate);
    return fd;
  }
  femu_server_report_bind(srv, host, UINT16_MAX, NULL, errno);
  return -1;
}

static int listen_product(femu_server_t *srv, const femu_server_config_t *cfg, size_t i, const char *service,
                          uint16_t *configured, size_t count) {
  const femu_server_product_port_t *pp = &cfg->product_ports[i];
  const char *host = product_host(cfg, i);
  if (pp->relocatable != NULL && pp->port != 0U)
    return femu_server_listen_upward(srv, pp->relocatable, host, pp->port, configured, count, &srv->bound_product_port[i]);
  return listen_service(srv, service, host, pp->port, &srv->bound_product_port[i]);
}

static bool open_hub(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  const femu_server_product_port_t *hub = &cfg->product_ports[FEMU_HUB_SLOT];
  if (!hub->enabled || hub->ops != &femu_hub_ops || hub->best_effort) return true;
  bool v6 = strchr(cfg->hosts.hub, ':') != NULL;
  errno = 0;
  int fd = femu_choose_control_listener(hub->port == 0U, hub->port, configured, count,
                                        &srv->bound_product_port[FEMU_HUB_SLOT],
                                        v6 ? hub_ipv6_listener : femu_tcp_listen_loopback, femu_fd_close_safe);
  if (fd < 0) femu_server_report_bind(srv, v6 ? "::1" : "127.0.0.1", hub->port, "hub", errno);
  srv->product_listen_fd[FEMU_HUB_SLOT] = fd;
  return fd >= 0;
}

static bool open_control(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  if (!cfg->auth_disabled) {
    srv->control_listen_fd = listen_service(srv, "auth", cfg->hosts.auth, cfg->http_port, &srv->bound_http_port);
  } else {
    errno = 0;
    srv->control_listen_fd = femu_choose_control_listener(true, cfg->http_port, configured, count, &srv->bound_http_port,
                                                          femu_tcp_listen_loopback, femu_fd_close_safe);
    if (srv->control_listen_fd < 0) femu_server_report_bind(srv, NULL, 0U, NULL, errno);
  }
  return srv->control_listen_fd >= 0 &&
         femu_event_loop_add(&srv->loop, srv->control_listen_fd, FEMU_EV_READ, TAG_LISTEN_CONTROL);
}

/* A busy port stops the start only when it was asked for. */
static bool open_logging(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!cfg->logging_enabled) return true;
  char host[64];
  const char *name = femu_server_connect_host(cfg->logging_host, host);
  if (strcmp(name, "127.0.0.1") && strcmp(name, "[::1]")) return false;
  const char *bind = *name == '[' ? "::1" : "127.0.0.1";
  srv->logging_listen_fd = femu_tcp_listen_host(bind, cfg->logging_port, &srv->bound_logging_port);
  if (srv->logging_listen_fd >= 0 || !cfg->logging_pinned) return true;
  femu_server_report_bind(srv, bind, cfg->logging_port, "logging", errno);
  return false;
}

/* Opens every listener that must open, in the reference's order (`bind_listeners_with`), so that of two busy ports both
 * name the same one. An explicit Hub port comes first: no product may obtain it as an ephemeral listener. */
static bool open_listeners(femu_server_t *srv, const femu_server_config_t *cfg, uint16_t *configured, size_t count) {
  if (!fill_random_token_hex(srv->assertion_token)) return false;
  if (!open_hub(srv, cfg, configured, count)) return false;
  if (!cfg->firestore_disabled) {
    srv->firestore_listen_fd = listen_service(srv, "firestore", cfg->hosts.firestore, cfg->firestore_port,
                                              &srv->bound_firestore_port);
    if (srv->firestore_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->firestore_listen_fd, FEMU_EV_READ, TAG_LISTEN_FIRESTORE)) return false;
  }
  if (!open_control(srv, cfg, configured, count)) return false;
  if (!cfg->storage_disabled && cfg->storage_port_enabled) {
    srv->storage_listen_fd = listen_service(srv, "storage", cfg->hosts.storage, cfg->storage_port, &srv->bound_storage_port);
    if (srv->storage_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->storage_listen_fd, FEMU_EV_READ, TAG_LISTEN_STORAGE)) return false;
  }
  if (!femu_hosting_start(srv, cfg, configured, count)) return false;
  if (cfg->functions_dir != NULL && cfg->functions_dir[0] != '\0') {
    srv->functions_listen_fd = listen_service(srv, "functions", cfg->hosts.functions, cfg->functions_port,
                                              &srv->bound_functions_port);
    if (srv->functions_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->functions_listen_fd, FEMU_EV_READ, TAG_LISTEN_FUNCTIONS)) return false;
  }
  const struct { size_t slot; const char *service; } products[] = {
      {FEMU_PRODUCT_EVENTARC, "eventarc"}, {FEMU_PRODUCT_TASKS, "tasks"}, {FEMU_PRODUCT_PUBSUB, "pubsub"},
      {FEMU_PRODUCT_DATABASE, "database"}, {FEMU_UI_PRODUCT_SLOT, "ui"}};
  for (size_t i = 0U; i < sizeof(products) / sizeof(products[0]); i++) {
    size_t slot = products[i].slot;
    if (slot == FEMU_UI_PRODUCT_SLOT && !open_logging(srv, cfg)) return false;
    const femu_server_product_port_t *pp = &cfg->product_ports[slot];
    if (!pp->enabled || pp->best_effort) continue;
    srv->product_listen_fd[slot] = listen_product(srv, cfg, slot, products[i].service, configured, count);
    if (srv->product_listen_fd[slot] < 0) return false;
  }
  /* Root and cloned worlds bind independently, after the configured ports. No IPv6 companion or worker export. */
  if (srv->bound_firestore_port && srv->services.profile.firestore_assertion_port) {
    srv->assert_firestore_listen_fd = listen_service(srv, "firestore", "127.0.0.1", 0, &srv->assert_bound_firestore_port);
    if (srv->assert_firestore_listen_fd < 0 ||
        !femu_event_loop_add(&srv->loop, srv->assert_firestore_listen_fd, FEMU_EV_READ, TAG_ASSERT_FIRESTORE)) return false;
  }
  return true;
}

static bool init_product_ports(femu_server_t *srv, const femu_server_config_t *cfg, bool best_effort_pass) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const femu_server_product_port_t *pp = &cfg->product_ports[i];
    if (!srv_port_in_pass(pp->enabled, pp->best_effort, best_effort_pass)) continue;
    srv->product_ops[i] = pp->ops;
    srv->product_settings[i] = pp->settings;
    if (pp->ops->create != NULL) {
      srv->product_ctx[i] = pp->ops->create(srv);
      if (srv->product_ctx[i] == NULL) return false;
    }
    if (srv->product_listen_fd[i] < 0)
      srv->product_listen_fd[i] = femu_tcp_listen_host(product_host(cfg, i), pp->port, &srv->bound_product_port[i]);
    if (srv->product_listen_fd[i] < 0) {
      if (pp->best_effort) {
        if (pp->ops->destroy != NULL && srv->product_ctx[i] != NULL) pp->ops->destroy(srv->product_ctx[i]);
        srv->product_ctx[i] = NULL;
        srv->product_ops[i] = NULL;
        srv->product_settings[i] = NULL;
        srv->bound_product_port[i] = 0U;
        continue;
      }
      return false;
    }
    if (!femu_event_loop_add(&srv->loop, srv->product_listen_fd[i], FEMU_EV_READ,
                             (void *)(uintptr_t)(TAG_LISTEN_PRODUCT_BASE + i))) {
      return false;
    }
  }
  return true;
}

/* Opens the IPv6 companion of a listener on `localhost`, or answers -1: without ::1, or with its port taken, the service
 * stays on IPv4 alone. A `tag` of 0 is not watched by the server's loop. */
static int listen_companion(femu_server_t *srv, const char *host, uint16_t port, uintptr_t tag) {
  if (!femu_companion_wanted(host != NULL ? strlen(host) : 0U, port)) return -1;
  int fd = femu_tcp_listen_ipv6_loopback(port);
  if (fd >= 0 && tag != 0U &&
      !femu_event_loop_add(&srv->loop, fd, FEMU_EV_READ, (void *)(uintptr_t)(TAG_COMPANION_BASE + tag))) femu_fd_close_safe(&fd);
  return fd;
}

static void open_hosting_companions(femu_server_t *srv, const char *host) {
  if (srv->hosting == NULL) return;
  for (size_t i = 0U; i < srv->hosting->count; i++) {
    struct femu_site *s = &srv->hosting->sites[i];
    s->companion = listen_companion(srv, host, s->port, FEMU_HOSTING_TAG + i);
  }
}

/* Runs after every configured listener is bound, so that no companion takes a port of ::1 that a service asked for. */
static void open_companions(femu_server_t *srv, const femu_server_config_t *cfg) {
  const struct { void *tag; const char *host; uint16_t port; } shared[] = {
      {TAG_LISTEN_CONTROL, cfg->hosts.auth, srv->bound_http_port},
      {TAG_LISTEN_FIRESTORE, cfg->hosts.firestore, srv->bound_firestore_port},
      {TAG_LISTEN_FUNCTIONS, cfg->hosts.functions, srv->bound_functions_port},
      {TAG_LISTEN_STORAGE, cfg->hosts.storage, srv->bound_storage_port}};
  for (size_t i = 0U; i < sizeof(shared) / sizeof(shared[0]); i++) {
    uintptr_t tag = (uintptr_t)shared[i].tag;
    srv->companion_listen_fd[tag] = listen_companion(srv, shared[i].host, shared[i].port, tag);
  }
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    uintptr_t tag = TAG_LISTEN_PRODUCT_BASE + i;
    srv->companion_listen_fd[tag] = listen_companion(srv, product_host(cfg, i), srv->bound_product_port[i], tag);
  }
  open_hosting_companions(srv, cfg->hosts.hosting);
  if (srv->services.logging != NULL)
    femu_log_set_companion(srv->services.logging, listen_companion(srv, cfg->logging_host, srv->bound_logging_port, 0U));
}

/* The `environment` entries of the open product ports that name a variable, each with a leading comma (reference
 * `main.rs` 3388-3398: `PUBSUB_EMULATOR_HOST` and `FIREBASE_DATABASE_EMULATOR_HOST` are a bare `host:port`).
 * `false` when a name is not `[A-Z0-9_]` (it would need escaping) or the text does not fit. */
/* An unspecified bind address is advertised on loopback in the same address family. */
static const char *connectable_host(const char *host, char *buf, size_t cap) {
  if (host == NULL || srv_ipv4_wildcard((const uint8_t *)host, strlen(host))) return "127.0.0.1";
  struct in6_addr ip;
  if (inet_pton(AF_INET6, host, &ip) != 1) return host;
  if (srv_ipv6_unspecified(ip.s6_addr)) return "[::1]";
  char literal[INET6_ADDRSTRLEN];
  if (inet_ntop(AF_INET6, &ip, literal, sizeof(literal)) == NULL) return "[::1]";
  snprintf(buf, cap, "[%.*s]", (int)(cap > 3U ? cap - 3U : 0U), literal);
  return buf;
}

const char *femu_server_connect_host(const char *bind_host, char buf[64]) {
  return connectable_host(bind_host, buf, 64U);
}

const char *femu_server_connect_addr(const char *bind_host, char buf[64]) {
  if (bind_host == NULL || srv_ipv4_wildcard((const uint8_t *)bind_host, strlen(bind_host))) return "127.0.0.1";
  struct in6_addr ip;
  if (inet_pton(AF_INET6, bind_host, &ip) != 1) return bind_host;
  if (srv_ipv6_unspecified(ip.s6_addr)) return "::1";
  if (inet_ntop(AF_INET6, &ip, buf, 64U) == NULL) return "::1";
  return buf;
}

static bool format_product_env(const femu_server_t *srv, const femu_server_config_t *cfg, char *out, size_t cap,
                               char *assertion, size_t assertion_cap) {
  /* This descriptor field must stay outside the environment shared with clients and the Hub. */
  size_t used = 0U;
  if (srv->bound_firestore_port && !srv->services.profile.production_exact) {
    int n = snprintf(assertion, assertion_cap, ",\"assertionToken\":\"%s\"", srv->assertion_token);
    if (!srv_formatted_fits(n, assertion_cap)) return false;
    used = (size_t)n;
  }
  if (srv->assert_bound_firestore_port) {
    assertion_cap -= used;
    int n = snprintf(assertion + used, assertion_cap, ",\"firestoreAssertHost\":\"127.0.0.1:%u\"", (unsigned)srv->assert_bound_firestore_port);
    if (!srv_formatted_fits(n, assertion_cap)) return false;
  }
  size_t len = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    const char *name = cfg->product_ports[i].ready_env;
    if (srv->bound_product_port[i] == 0U || name == NULL) continue;
    if (!srv_env_name_ok((const uint8_t *)name, strlen(name))) return false;
    char buf[INET6_ADDRSTRLEN + 2];
    const char *prefix = (i == FEMU_PRODUCT_EVENTARC) ? "http://" : "";
    int n = snprintf(out + len, cap - len, ",\"%s\":\"%s%s:%u\"", name, prefix,
                     connectable_host(product_host(cfg, i), buf, sizeof(buf)), (unsigned)srv->bound_product_port[i]);
    if (!srv_formatted_fits((int32_t)n, cap - len)) return false;
    len += (size_t)n;
  }
  return true;
}

bool femu_server_init(femu_server_t *srv, const femu_server_config_t *cfg) {
  return femu_server_init_with_auth_import(srv, cfg, femu_slice_from_bytes(NULL, 0U), NULL);
}

bool femu_server_init_with_auth_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings) {
  return femu_server_init_with_suite_import(srv, cfg, auth_accounts, auth_settings, NULL, NULL);
}

static bool server_blocking_key(femu_server_t *srv, uint64_t seed) {
  if (!femu_rsa2048_generate_seeded(&srv->blocking_key, seed ^ 0xB10CU)) return false;
  uint8_t modulus[FEMU_RSA2048_BYTES], digest[FEMU_SHA256_DIGEST_BYTES];
  femu_rsa2048_public_modulus(&srv->blocking_key, modulus);
  femu_slice_t n = femu_slice_from_bytes(modulus, sizeof modulus), encoded;
  femu_sha256(n, digest);
  for (size_t i = 0; i < 8; ++i)
    snprintf(srv->blocking_kid + 2*i, 3, "%02x", (unsigned)digest[i]);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 512)) return false;
  int len = -1;
  if (femu_base64url_encode(n, &arena, &encoded) == FEMU_CRYPTO_OK)
    len = snprintf(srv->blocking_jwks, sizeof srv->blocking_jwks,
                   "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"%s\",\"kty\":\"RSA\",\"n\":\"%.*s\",\"use\":\"sig\"}]}",
                   srv->blocking_kid, (int)encoded.len, (const char *)encoded.ptr);
  femu_arena_destroy(&arena);
  return srv_formatted_fits((int32_t)len, sizeof srv->blocking_jwks);
}

/* --- The parts of a start that the daemon and a test world share --- */

/* An all-zero server names no descriptor: 0 is standard input. */
static void server_clear(femu_server_t *srv, bool root) {
  /* Another root with running shards may still be unwinding from this signal. */
  if (root && !femu_mt_shared_active()) atomic_store_explicit(&g_femu_sig_stop, 0, memory_order_relaxed);
  memset(srv, 0, sizeof(*srv));
  atomic_init(&srv->stop_requested, false);
  srv->tx_contention_wait_ms = FEMU_SERVER_TX_CONTENTION_WAIT_MS;
  srv->loop.backend_fd = -1;
  srv->control_listen_fd = -1;
  srv->worker_firestore_listen_fd = -1;
  srv->assert_firestore_listen_fd = -1;
  srv->firestore_listen_fd = -1;
  srv->functions_listen_fd = -1;
  srv->storage_listen_fd = -1;
  srv->logging_listen_fd = -1;
  srv->owner_stdin_fd = -1;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) srv->product_listen_fd[i] = -1;
  for (size_t i = 0U; i < FEMU_SERVER_LISTEN_TAGS; i++) srv->companion_listen_fd[i] = -1;
}

/* The arenas, the connection pool and empty stores under secrets of their own. */
static bool server_open_stores(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!femu_arena_init(&srv->scratch_arena, 65536U) || !femu_arena_init(&srv->product_reply_arena, 2048U) ||
      !init_conn_pool(srv, cfg)) return false;
  femu_btree_init(&srv->store);
  femu_timer_queue_init(&srv->timers);
  return femu_services_init(&srv->services, &srv->store);
}

/* What a test world of this server starts from: no option of the process itself (its signals, standard input, ready
 * file, Hub, UI, log) or of Hosting, and no fixed port or host. The strings of the Functions options stay the caller's,
 * which keeps them while this server runs. */
static bool server_keep_world_config(femu_server_t *srv, const femu_server_config_t *cfg) {
  femu_server_config_t *keep = &srv->world_config;
  keep->auth_disabled = cfg->auth_disabled;
  keep->firestore_disabled = cfg->firestore_disabled;
  keep->storage_disabled = cfg->storage_disabled;
  keep->storage_port_enabled = cfg->storage_port_enabled;
  keep->storage_settings = cfg->storage_settings;
  keep->max_worlds = cfg->max_worlds;
  keep->world_threads = cfg->world_threads;
  keep->world_threads_auto = cfg->world_threads_auto;
  static const char loopback[] = "127.0.0.1";
  memcpy(keep->hosts.firestore, loopback, sizeof(loopback));
  memcpy(keep->hosts.auth, loopback, sizeof(loopback));
  memcpy(keep->hosts.storage, loopback, sizeof(loopback));
  memcpy(keep->hosts.database, loopback, sizeof(loopback));
  memcpy(keep->hosts.pubsub, loopback, sizeof(loopback));
  memcpy(keep->hosts.functions, loopback, sizeof(loopback));
  memcpy(keep->hosts.tasks, loopback, sizeof(loopback));
  memcpy(keep->hosts.eventarc, loopback, sizeof(loopback));
  keep->functions_dir = cfg->functions_dir;
  keep->has_functions_seed = cfg->has_functions_seed;
  keep->functions_seed = cfg->functions_seed;
  keep->codebases = cfg->codebases;
  keep->codebase_count = cfg->codebase_count;
  keep->functions_runtime = cfg->functions_runtime;
  keep->functions_ignore = cfg->functions_ignore;
  keep->functions_runner = cfg->functions_runner;
  keep->functions_runner_script = cfg->functions_runner_script;
  keep->functions_manifest = cfg->functions_manifest;
  keep->max_conns = cfg->max_conns;
  keep->max_active_tx = cfg->max_active_tx;
  keep->h2_max_concurrent_streams = cfg->h2_max_concurrent_streams;
  static const size_t kept_ports[] = {FEMU_PRODUCT_DATABASE, FEMU_PRODUCT_PUBSUB, FEMU_PRODUCT_TASKS, FEMU_PRODUCT_EVENTARC};
  for (size_t i = 0U; i < sizeof(kept_ports) / sizeof(kept_ports[0]); i++) {
    femu_server_product_port_t *pp = &keep->product_ports[kept_ports[i]];
    *pp = cfg->product_ports[kept_ports[i]];
    pp->port = 0U;
    pp->best_effort = false;
  }
  if (cfg->appcheck_targets != NULL) {
    srv->world_appcheck_targets = *cfg->appcheck_targets;
    keep->appcheck_targets = &srv->world_appcheck_targets;
  }
  if (cfg->appcheck_config_json == NULL) return true;
  srv->world_appcheck_json = strdup(cfg->appcheck_config_json);
  keep->appcheck_config_json = srv->world_appcheck_json;
  return srv->world_appcheck_json != NULL;
}

femu_server_config_t femu_server_world_config(const femu_server_t *parent, bool functions) {
  femu_server_config_t cfg = parent->world_config;
  if (functions) return cfg;
  cfg.functions_dir = NULL;
  cfg.codebases = NULL;
  cfg.codebase_count = 0U;
  cfg.product_ports[FEMU_PRODUCT_TASKS].enabled = false;
  cfg.product_ports[FEMU_PRODUCT_EVENTARC].enabled = false;
  return cfg;
}

/* The Firestore port only the Functions worker is told of. */
static bool open_worker_firestore(femu_server_t *srv) {
  if (srv->bound_firestore_port == 0U) return true;
  srv->worker_firestore_listen_fd = listen_service(srv, "firestore", "127.0.0.1", 0, &srv->worker_bound_firestore_port);
  return srv->worker_firestore_listen_fd >= 0 &&
         femu_event_loop_add(&srv->loop, srv->worker_firestore_listen_fd, FEMU_EV_READ, TAG_WORKER_FIRESTORE);
}

bool femu_server_init_with_suite_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings,
                                       bool (*restore)(femu_server_t *, void *), void *context) {
  if (srv == NULL || cfg == NULL) return false;
  server_clear(srv, true);
  srv->started_ms = femu_diag_uptime_clock_ms();
#ifdef SIGPIPE
  (void)signal(SIGPIPE, SIG_IGN);
#endif
#ifdef _WIN32
  if (!femu_win_console(femu_on_term_signal)) return false;
#else
  struct sigaction sa_term;
  memset(&sa_term, 0, sizeof(sa_term));
  sa_term.sa_handler = femu_on_term_signal;
  sigemptyset(&sa_term.sa_mask);
  (void)sigaction(SIGTERM, &sa_term, NULL);
  (void)sigaction(SIGINT, &sa_term, NULL);
  (void)sigaction(SIGHUP, &sa_term, NULL);
  (void)sigaction(SIGQUIT, &sa_term, NULL);
#endif
  const char *proj = (cfg->project_id != NULL && cfg->project_id[0] != '\0') ? cfg->project_id
                                                                             : "demo-fireemu";
  size_t plen = strlen(proj);
  if (!is_valid_project_id(proj, plen) || plen >= sizeof(srv->project_id)) {
    return false;
  }
  memcpy(srv->project_id, proj, plen + 1U);
  srv->require_control_auth = cfg->require_control_auth;
  srv->functions_tasks_virtual = cfg->functions_tasks_virtual;
  srv->scheduler = cfg->scheduler;
  srv->functions_event_mode = cfg->functions_event_mode;
  srv->functions_max_running = cfg->functions_max_running == 0U ? FEMU_SERVER_DEFAULT_FUNCTIONS_CONCURRENCY : cfg->functions_max_running;
  srv->functions_date_configured = cfg->functions_date_configured;
  srv->clock_start_pinned = cfg->has_clock_start;
  srv->functions_source = cfg->functions_dir;
  srv->functions_date_virtual = cfg->functions_date_virtual;
  srv->functions_timers_virtual = cfg->functions_timers_virtual;
  srv->functions_task_deadline_seconds = cfg->functions_task_deadline_seconds;
  srv->events_max_attempts = cfg->events_max_attempts != 0U ? cfg->events_max_attempts : 4U;
  srv->functions_task_name_hold_ms = cfg->functions_task_name_hold_ms;
  srv->functions_task_name_hold_configured = cfg->functions_task_name_hold_configured;
  srv->task_clock_only_caller_times = cfg->task_clock_only_caller_times;
  srv->sessions_allow_non_demo_projects = cfg->sessions_allow_non_demo_projects;

  if (cfg->control_token_override != NULL && cfg->control_token_override[0] != '\0') {
    if (strlen(cfg->control_token_override) != 64U) return false;
    for (size_t i = 0U; i < 64U; i++) {
      char ch = cfg->control_token_override[i];
      if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
        return false;
      }
    }
    memcpy(srv->control_token, cfg->control_token_override, 65U);
  } else if (!fill_random_token_hex(srv->control_token)) {
    return false;
  }
  if (!server_open_stores(srv, cfg) || !server_keep_world_config(srv, cfg)) {
    femu_server_destroy(srv);
    return false;
  }
  if (cfg->max_active_tx != 0U) srv->services.max_active_tx = cfg->max_active_tx;
  /* The audience an ID token must name on Firestore, Storage and callables. */
  srv->services.project_id = femu_slice_from_cstr(srv->project_id);
  if (cfg->profile != NULL) srv->services.profile = *cfg->profile;
  for (size_t i = 0U; i < srv->services.profile.auth_config_override_count; i++) {
    const femu_auth_config_override_t *ov = &srv->services.profile.auth_config_overrides[i];
    bool bad = (ov->project_id.len > 0U && memchr(ov->project_id.ptr, '\\', ov->project_id.len) != NULL) ||
               (ov->tenant_id.len > 0U && memchr(ov->tenant_id.ptr, '\\', ov->tenant_id.len) != NULL);
    if (bad) {
      if (ov->tenant_id.len > 0U) {
        femu_diagnostic_line("cannot apply auth.configOverrides[%zu] to %.*s/tenants/%.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr,
                (int)ov->tenant_id.len, (const char *)ov->tenant_id.ptr);
      } else {
        femu_diagnostic_line("cannot apply auth.configOverrides[%zu] to %.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr);
      }
      femu_server_destroy(srv);
      return false;
    }
  }
  for (size_t i = 0U; i < srv->services.profile.auth_pw_override_count; i++) {
    const femu_auth_pw_override_t *ov = &srv->services.profile.auth_pw_overrides[i];
    bool bad = (ov->project_id.len > 0U && memchr(ov->project_id.ptr, '\\', ov->project_id.len) != NULL) ||
               (ov->tenant_id.len > 0U && memchr(ov->tenant_id.ptr, '\\', ov->tenant_id.len) != NULL);
    if (bad) {
      if (ov->tenant_id.len > 0U) {
        femu_diagnostic_line("cannot apply auth.passwordPolicyOverrides[%zu] to %.*s/tenants/%.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr,
                (int)ov->tenant_id.len, (const char *)ov->tenant_id.ptr);
      } else {
        femu_diagnostic_line("cannot apply auth.passwordPolicyOverrides[%zu] to %.*s", i,
                (int)ov->project_id.len, (const char *)ov->project_id.ptr);
      }
      femu_server_destroy(srv);
      return false;
    }
  }
  /* Reference `daemon.rs` `contention_for`: production showed a 20 s wait (STRICT_CONTENTION_WAIT). */
  if (srv->services.profile.kind == FEMU_PROFILE_STRICT) srv->tx_contention_wait_ms = FEMU_SERVER_TX_CONTENTION_WAIT_STRICT_MS;
  srv->services.storage_disabled = cfg->storage_disabled;
  srv->services.storage_targets = cfg->storage_targets;
  srv->services.storage_settings = cfg->storage_settings;
  srv->services.storage_bucket_project = server_bucket_project;
  srv->services.fault_server = srv;
  srv->services.storage_bucket_project_ctx = srv;
  /* Rules from the configuration are in force before the ready file says the server is up. */
  uint32_t rules_line = 0U, rules_col = 0U;
  srv->services.rules_disabled = cfg->rules_disabled;
  if ((cfg->firestore_rules.len > 0U &&
       femu_services_set_rules(&srv->services, cfg->firestore_rules, &rules_line, &rules_col) != FEMU_CEL_OK) ||
      (cfg->storage_rules.len > 0U &&
       femu_services_set_storage_rules(&srv->services, cfg->storage_rules, &rules_line, &rules_col) != FEMU_CEL_OK)) {
    femu_server_destroy(srv);
    return false;
  }
  /* Startup publishes generation zero. Subsequent successful loads advance the slot. */
  srv->services.rules_generation = 0;
  if (!init_appcheck(srv, cfg)) {
    femu_server_destroy(srv);
    return false;
  }

  femu_i128_t init_mono = os_monotonic_ns();
  femu_i128_t start = femu_server_config_clock_start(cfg);
  if (!is_rfc3339_representable(start) ||
      (cfg->has_firestore_create_time && femu_i128_cmp(cfg->firestore_create_time, start) > 0)) {
    femu_server_destroy(srv);
    return false;
  }
  if (cfg->pinned_clock) femu_vclock_init_frozen(&srv->clock, start, true);
  else femu_vclock_init_following(&srv->clock, start, init_mono);
  femu_clock_err_t range = cfg->extended_appcheck_clock
      ? femu_vclock_restrict_range(&srv->clock, femu_i128_from_sec_nanos(-62167219200LL, 0U),
                                   femu_i128_from_sec_nanos(9223372036854775LL, 807999999U), init_mono)
      : femu_vclock_restrict_rfc3339_range(&srv->clock, init_mono);
  if (range != FEMU_CLOCK_OK) {
    femu_server_destroy(srv);
    return false;
  }
  srv->baseline_clock = femu_vclock_capture(&srv->clock, init_mono);
  srv->services.has_grpc_fs_created_ns = true;
  srv->services.fs_created_configured = cfg->has_firestore_create_time;
  srv->services.grpc_fs_created_ns = cfg->has_firestore_create_time ? cfg->firestore_create_time
                                                                     : femu_vclock_sample(&srv->clock, init_mono);
  srv->services.auth_seed_clock_ns = start;

  if (!femu_auth_artifact_restore_project(&srv->services, &srv->scratch_arena, auth_settings)) {
    fprintf(stderr, "femu_cli up: cannot restore Auth artifact settings\n");
    femu_server_destroy(srv);
    return false;
  }
  if (auth_accounts.ptr != NULL) {
    const char *refusal = femu_auth_artifact_import_accounts_at(&srv->services, auth_accounts, &srv->scratch_arena, start);
    if (refusal != NULL) {
      femu_diagnostic_line("femu_cli up: cannot import Auth accounts: %s", refusal);
      femu_server_destroy(srv);
      return false;
    }
  }
  if (!femu_auth_seed_tenants(&srv->services, srv->services.project_id, &srv->services.auth_store, start,
                              &srv->scratch_arena)) {
    fprintf(stderr, "femu_cli up: cannot seed Auth tenants\n");
    femu_server_destroy(srv);
    return false;
  }
  if (!femu_auth_seed_providers(&srv->services, &srv->services.auth_store, &srv->scratch_arena)) {
    fprintf(stderr, "femu_cli up: cannot seed Auth providers\n");
    femu_server_destroy(srv);
    return false;
  }
  femu_arena_reset_state(&srv->scratch_arena);

  if (!femu_event_loop_init_direct(&srv->loop)) {
    femu_server_destroy(srv);
    return false;
  }

  uint16_t configured[6U + FEMU_SERVER_MAX_PRODUCT_PORTS] = {
      cfg->http_port, cfg->firestore_port, cfg->storage_port, cfg->functions_port,
      cfg->hosting_port, cfg->logging_port};
  const size_t configured_count = sizeof(configured) / sizeof(configured[0]);
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) configured[6U + i] = cfg->product_ports[i].port;
  srv->bind_hosts = cfg->hosts;
  if (cfg->auth_disabled) srv->bind_hosts.auth[0] = '\0';
  if (!open_listeners(srv, cfg, configured, configured_count)) {
    femu_server_destroy(srv);
    return false;
  }
  srv->ttl_sweep_interval_seconds = 86400U;
  srv->auth_disabled = cfg->auth_disabled;
  if (!init_product_ports(srv, cfg, false)) {
    femu_server_destroy(srv);
    return false;
  }

  /* Let implicit App Check generation overlap Blocking Auth signing key generation. */
  if (femu_appcheck_is_implicit(srv->services.appcheck) && !femu_appcheck_prewarm(srv->services.appcheck)) {
    fprintf(stderr, "femu_server_init: cannot start the App Check key worker\n");
    femu_server_destroy(srv);
    return false;
  }

  if (!cfg->auth_disabled && (cfg->functions_selected || (cfg->functions_dir && *cfg->functions_dir)) &&
      srv->services.profile.kind == FEMU_PROFILE_STRICT && srv->services.profile.functions_auth_blocking_token_production &&
      !server_blocking_key(srv, cfg->has_functions_seed ? cfg->functions_seed : 42U)) {
    fprintf(stderr, "femu_server_init: cannot prepare blocking key\n");
    femu_server_destroy(srv);
    return false;
  }
  if (srv->logging_listen_fd >= 0) {
    char host[64];
    const char *logging_name = connectable_host(cfg->logging_host, host, sizeof(host));
    uint16_t logging_port = srv->bound_logging_port;
    srv->services.logging = femu_log_create();
    if (!srv->services.logging || !femu_log_start(srv->services.logging, srv->logging_listen_fd)) {
      femu_server_destroy(srv);
      return false;
    }
    srv->logging_listen_fd = -1; /* The log owns it now. */
    snprintf(srv->logging_addr, sizeof(srv->logging_addr), "%s:%u", logging_name, (unsigned)logging_port);
    const struct { const char *name, *host; uint16_t port; } started[] = {
      {"firestore", cfg->hosts.firestore, srv->bound_firestore_port},
      {"auth", cfg->hosts.auth, cfg->auth_disabled ? 0 : srv->bound_http_port},
      {"storage", cfg->hosts.storage, srv->bound_storage_port},
      {"functions", cfg->hosts.functions, srv->bound_functions_port},
      {"tasks", cfg->hosts.tasks, srv->bound_product_port[FEMU_PRODUCT_TASKS]},
      {"eventarc", cfg->hosts.eventarc, srv->bound_product_port[FEMU_PRODUCT_EVENTARC]},
      {"pubsub", cfg->hosts.pubsub, srv->bound_product_port[FEMU_PRODUCT_PUBSUB]},
      {"database", cfg->hosts.database, srv->bound_product_port[FEMU_PRODUCT_DATABASE]},
    };
    for (size_t i = 0; i < sizeof(started) / sizeof(started[0]); i++) {
      if (!started[i].port) continue;
      char message[160];
      snprintf(message, sizeof(message), "%s emulator started on %s:%u", started[i].name,
               connectable_host(started[i].host, host, sizeof(host)), (unsigned)started[i].port);
      int64_t ms = (int64_t)(femu_i128_to_native(server_auth_now(srv)) / 1000000);
      femu_log_publish(srv->services.logging, &(femu_log_input_t){"info", femu_slice_from_cstr(message), ms, started[i].name, NULL, false, NULL});
    }
  }
  /* The first Functions worker inherits the bound Hub and Logging addresses. */
  if (!init_product_ports(srv, cfg, true)) {
    femu_server_destroy(srv);
    return false;
  }
  open_companions(srv, cfg);
  if (srv->bound_functions_port) {
    if (!open_worker_firestore(srv)) {
      femu_server_destroy(srv);
      return false;
    }
    srv->functions_max_outbox_records = cfg->functions_max_outbox_records;
    char fn_err[FEMU_FN_STARTUP_ERROR_CAP] = {0};
    srv->fn_rt = femu_fn_runtime_create(
        srv, cfg->functions_dir, cfg->codebases, cfg->codebase_count, cfg->functions_runtime, cfg->functions_ignore, cfg->functions_runner_script, cfg->functions_runner, cfg->functions_manifest,
        cfg->has_functions_seed ? &cfg->functions_seed : NULL, fn_err,
        sizeof(fn_err));
    if (srv->fn_rt == NULL) {
      if (!srv->refused_function_count) {
        if (cfg->codebase_count <= 1)
          femu_diagnostic_line("error: loading Functions codebase \"%s\"", cfg->codebase_count ? cfg->codebases->name : "default");
        const char *p = fn_err[0] ? fn_err : "unknown error";
        size_t len = strcspn(p, "\n");
        femu_diagnostic_line("femu_server_init: failed starting Functions runtime: %.*s", (int)len, p);
        while (p[len] && p[len + 1]) {
          p += len + 1;
          len = strcspn(p, "\n");
          femu_diagnostic_line("  %.*s", (int)len, p);
        }
      }
      femu_server_destroy(srv);
      return false;
    }
  }

  if (cfg->owner_stdin) {
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (fl < 0 || fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK) < 0) {
      femu_server_destroy(srv);
      return false;
    }
    if (!femu_event_loop_add(&srv->loop, STDIN_FILENO, FEMU_EV_READ, TAG_OWNER_STDIN)) {
      /* On Linux `epoll`, `/dev/null` or a regular file returns `EPERM`; if already at EOF, request
       * immediate clean shutdown, otherwise fail closed rather than running unsupervised! */
      uint8_t probe = 0U;
      ssize_t pr = read(STDIN_FILENO, &probe, 1U);
      if (pr == 0) {
        srv->stop_requested = true;
      } else {
        femu_server_destroy(srv);
        return false;
      }
    } else {
      srv->owner_stdin_fd = STDIN_FILENO;
    }
  }

  if (restore && !restore(srv, context)) {
    femu_server_destroy(srv);
    return false;
  }
  bool ready_requested = cfg->ready_file != NULL && cfg->ready_file[0] != '\0';
  bool hub_running = srv->product_ops[FEMU_HUB_SLOT] == &femu_hub_ops;
  if (ready_requested || hub_running) {
    char addresses[4][INET6_ADDRSTRLEN + 2];
    const char *control_host = connectable_host(cfg->auth_disabled ? NULL : cfg->hosts.auth, addresses[0], sizeof(addresses[0]));
    const char *fs_host = connectable_host(cfg->hosts.firestore, addresses[1], sizeof(addresses[1]));
    const char *fn_host = connectable_host(cfg->hosts.functions, addresses[2], sizeof(addresses[2]));
    const char *st_host = srv->bound_storage_port ? connectable_host(cfg->hosts.storage, addresses[3], sizeof(addresses[3])) : fs_host;
    char desc[65536 + 2 * sizeof(srv->project_id) + 64];
    char product_env[FEMU_SERVER_MAX_PRODUCT_PORTS * 96U];
    char assertion[192] = "";
    if (!format_product_env(srv, cfg, product_env, sizeof(product_env), assertion, sizeof(assertion))) {
      wipe_bytes(assertion, sizeof(assertion));
      femu_server_destroy(srv);
      return false;
    }
    char auth_keys[160] = "";
    snprintf(auth_keys, sizeof(auth_keys), ",\"FIREEMU_AUTH_JWKS_URL\":\"http://%s:%u/v1/jwks\"", control_host,
             (unsigned)srv->bound_http_port);
    char appcheck_env[160] = "";
    if (femu_appcheck_is_served(srv->services.appcheck)) {
      unsigned port = (unsigned)srv->bound_http_port;
      int n = snprintf(appcheck_env, sizeof(appcheck_env),
                       ",\"FIREEMU_APP_CHECK_EMULATOR_HOST\":\"%s:%u\","
                       "\"FIREEMU_APP_CHECK_JWKS_URL\":\"http://%s:%u/v1/jwks\"", control_host, port, control_host, port);
      if (n <= 0 || (size_t)n >= sizeof(appcheck_env)) {
        wipe_bytes(assertion, sizeof(assertion));
        femu_server_destroy(srv);
        return false;
      }
    }
    unsigned st_port =
        (unsigned)(srv->bound_storage_port != 0U ? srv->bound_storage_port : srv->bound_firestore_port);
    /* The userinfo of `STORAGE_EMULATOR_HOST`: the only channel the unmodified Google client forwards to a custom
     * endpoint (`http://fireemu:<capability>@host:port`), and empty in every other configuration. */
    char st_userinfo[48] = "";
    if (srv->storage_capability_published) {
      (void)snprintf(st_userinfo, sizeof(st_userinfo), "fireemu:%s@", srv->storage_capability);
    }
    char storage_env[256] = "";
    if (!cfg->storage_disabled) {
      int n = snprintf(storage_env, sizeof(storage_env),
                       ",\"FIREBASE_STORAGE_EMULATOR_HOST\":\"%s:%u\","
                       "\"STORAGE_EMULATOR_HOST\":\"http://%s%s:%u\"", st_host, st_port, st_userinfo, st_host, st_port);
      if (n <= 0 || (size_t)n >= sizeof(storage_env)) {
        wipe_bytes(assertion, sizeof(assertion));
        femu_server_destroy(srv);
        return false;
      }
    }
    char firestore_env[208] = "", auth_env[112] = "", functions_env[112] = "", functions_url[112] = "", ui_url[64] = "null";
    unsigned fs = (unsigned)srv->bound_firestore_port;
    unsigned auth = (unsigned)femu_selected_port(srv->auth_disabled, srv->bound_http_port);
    unsigned fn = (unsigned)srv->bound_functions_port;
    unsigned ui_p = 0U;
    for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
      if (srv->product_ops[i] != NULL && srv->product_ops[i]->name != NULL &&
          strcmp(srv->product_ops[i]->name, "ui") == 0 && srv->bound_product_port[i] != 0U) {
        ui_p = (unsigned)srv->bound_product_port[i];
        break;
      }
    }
    int nf = fs ? snprintf(firestore_env, sizeof(firestore_env),
                           ",\"FIRESTORE_EMULATOR_HOST\":\"%s:%u\","
                           "\"FIREBASE_FIRESTORE_EMULATOR_ADDRESS\":\"%s:%u\"", fs_host, fs, fs_host, fs) : 0;
    int na = auth ? snprintf(auth_env, sizeof(auth_env), ",\"FIREBASE_AUTH_EMULATOR_HOST\":\"%s:%u\"", control_host, auth) : 0;
    int ne = fn ? snprintf(functions_env, sizeof(functions_env), ",\"FIREEMU_FUNCTIONS_HOST\":\"%s:%u\"", fn_host, fn) : 0;
    int nu = fn ? snprintf(functions_url, sizeof(functions_url), ",\"functionsUrl\":\"http://%s:%u\"", fn_host, fn) : 0;
    char ui_host[64];
    int nui = ui_p ? snprintf(ui_url, sizeof(ui_url), "\"http://%s:%u/ui/\"",
                              connectable_host(cfg->hosts.ui, ui_host, sizeof(ui_host)), ui_p) : 4;
    /* Each enabled product contributes a leading comma after the two project variables. */
    char log_env[112] = "", log_urls[192] = "";
    if (*srv->logging_addr) {
      snprintf(log_env, sizeof(log_env), ",\"FIREBASE_LOGGING_EMULATOR_HOST\":\"%s\"", srv->logging_addr);
      snprintf(log_urls, sizeof(log_urls), ",\"loggingAddr\":\"%s\",\"loggingUrl\":\"ws://%s\"", srv->logging_addr, srv->logging_addr);
    }
    char discovery[768] = "";
    {
      const char *suffix = femu_storage_default_suffix(cfg->storage_settings);
      int used = snprintf(discovery, sizeof(discovery),
                          ",\"FIREEMU_CONTROL_TOKEN\":\"%s\",\"FIREEMU_CONTROL_URL\":\"http://%s:%u/v1/\"",
                          srv->control_token, control_host, (unsigned)srv->bound_http_port);
      if (used > 0 && (size_t)used < sizeof(discovery) && !getenv("FIREBASE_CONFIG"))
        snprintf(discovery + used, sizeof(discovery) - (size_t)used,
                 ",\"FIREBASE_CONFIG\":\"{\\\"databaseURL\\\":\\\"https://%s-default-rtdb.firebaseio.com\\\","
                 "\\\"projectId\\\":\\\"%s\\\",\\\"storageBucket\\\":\\\"%s.%s\\\"}\"",
                 srv->project_id, srv->project_id, srv->project_id, suffix);
    }
    char hosting_env[128] = "", hosting_host[64];
    if (srv->bound_hosting_port)
      snprintf(hosting_env, sizeof(hosting_env), ",\"FIREEMU_HOSTING_HOST\":\"%s:%u\"",
               connectable_host(cfg->hosts.hosting, hosting_host, sizeof(hosting_host)), srv->bound_hosting_port);
    char env[sizeof(hosting_env) + sizeof(firestore_env) + sizeof(auth_env) + sizeof(storage_env) + sizeof(functions_env) +
             sizeof(product_env) + sizeof(auth_keys) + sizeof(appcheck_env) + sizeof(discovery) + sizeof(log_env)];
    int count = snprintf(env, sizeof(env), "%s%s%.*s%s%s%s%s%s%s%s",
                         firestore_env, auth_env, (int)femu_auth_jwks_extent(femu_bearer_session_signs(&srv->services), sizeof(auth_keys)),
                         auth_keys, storage_env, functions_env, hosting_env, product_env, appcheck_env, discovery, log_env);
    int dn = -1;
    if ((size_t)nf < sizeof(firestore_env) && (size_t)na < sizeof(auth_env) &&
        (size_t)ne < sizeof(functions_env) && (size_t)nu < sizeof(functions_url) &&
        (size_t)nui < sizeof(ui_url) && (size_t)count < sizeof(env)) {
      dn = snprintf(desc, sizeof(desc),
                    "{\"schemaVersion\":1,\"pid\":%ld,\"projectId\":\"%s\",\"hostingUrl\":%s,"
                    "\"hostingSites\":%s,\"uiUrl\":%s%s%s,\"controlUrl\":\"http://%s:%u\","
                    "\"controlToken\":\"%s\"%s,\"environment\":{"
                    "\"GCLOUD_PROJECT\":\"%s\",\"GOOGLE_CLOUD_PROJECT\":\"%s\"%s}}",
                    (long)getpid(), srv->project_id, srv->hosting ? srv->hosting->url : "null",
                    srv->hosting ? srv->hosting->descriptor : "[]", ui_url, functions_url, log_urls, control_host, (unsigned)srv->bound_http_port,
                    srv->control_token, assertion, srv->project_id, srv->project_id, env);
    }
    if (hub_running && dn > 0 && (size_t)dn < sizeof(desc))
      femu_hub_publish(srv, control_host, env);
    wipe_bytes(assertion, sizeof(assertion));
    wipe_bytes(discovery, sizeof(discovery));
    wipe_bytes(env, sizeof(env));
    wipe_bytes(storage_env, sizeof(storage_env));
    wipe_bytes(st_userinfo, sizeof(st_userinfo));
    bool published = !ready_requested;
    if (ready_requested && dn > 0 && (size_t)dn < sizeof(desc)) {
      srv->ready_pending = malloc((size_t)dn);
      if (srv->ready_pending != NULL) {
        memcpy(srv->ready_pending, desc, (size_t)dn);
        srv->ready_pending_len = (size_t)dn;
        published = cfg->defer_ready || femu_server_publish_ready(srv, cfg->ready_file) == 0;
      }
    }
    wipe_bytes(desc, sizeof(desc));
    if (!published) {
      femu_server_destroy(srv);
      return false;
    }
  }

  return true;
}

static void drop_pending_ready(femu_server_t *srv) {
  if (srv->ready_pending != NULL) wipe_bytes(srv->ready_pending, srv->ready_pending_len);
  free(srv->ready_pending);
  srv->ready_pending = NULL;
  srv->ready_pending_len = 0U;
}

int femu_server_publish_ready(femu_server_t *srv, const char *path) {
  if (srv == NULL || srv->ready_pending == NULL) return EINVAL;
  errno = 0;
  bool published = femu_ready_file_publish(&srv->ready_file, path,
                                           femu_slice_from_bytes((const uint8_t *)srv->ready_pending, srv->ready_pending_len));
  int error = published ? 0 : (errno ? errno : EINVAL);
  drop_pending_ready(srv);
  return error;
}

/* Stop watching a descriptor and, when `owned`, close it; -1 means none. */
static void release_watched_fd(femu_server_t *srv, int *fd, bool owned) {
  if (*fd < 0) return;
  femu_event_loop_del(&srv->loop, *fd);
  if (owned) femu_fd_close_safe(fd);
  else *fd = -1;
}

static void release_companions(femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_LISTEN_TAGS; i++) release_watched_fd(srv, &srv->companion_listen_fd[i], true);
}

/* Close product port `i`: its listener, then its state. */
static void release_product_port(femu_server_t *srv, size_t i) {
  release_watched_fd(srv, &srv->product_listen_fd[i], true);
  if (srv->product_ops[i] != NULL && srv->product_ops[i]->destroy != NULL && srv->product_ctx[i] != NULL) {
    srv->product_ops[i]->destroy(srv->product_ctx[i]);
  }
  srv->product_ctx[i] = NULL;
  srv->product_ops[i] = NULL;
  srv->bound_product_port[i] = 0U;
}

void femu_server_close_endpoints(femu_server_t *srv) {
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *c = &srv->conns[i];
    /* A paused handler still borrows request bytes. End its reply now and release its buffers when it unwinds. */
    if (c->paused_reentrant && c->fd >= 0) (void)shutdown(c->fd, SHUT_WR);
    conn_close(srv, c);
  }
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) release_watched_fd(srv, &srv->product_listen_fd[i], true);
  release_companions(srv);
  release_watched_fd(srv, &srv->control_listen_fd, true);
  release_watched_fd(srv, &srv->worker_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->assert_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->firestore_listen_fd, true);
  release_watched_fd(srv, &srv->functions_listen_fd, true);
  release_watched_fd(srv, &srv->storage_listen_fd, true);
}

static void release_fn_runtime(femu_server_t *srv) {
  if (srv->fn_rt == NULL) return;
  femu_fn_runtime_destroy(srv->fn_rt);
  srv->fn_rt = NULL;
}

void femu_server_destroy(femu_server_t *srv) {
  if (srv == NULL) return;
  femu_worlds_destroy(srv); /* before anything a world borrows from this server */
  free(srv->world_appcheck_json);
  srv->world_appcheck_json = NULL;
  drop_pending_ready(srv);
  femu_rc_destroy(srv);
  femu_rc_clear(srv->remote_initial);
  femu_ready_file_withdraw(&srv->ready_file);
  femu_ready_file_withdraw(&srv->hub_locator);
  release_fn_runtime(srv);
  femu_rsa2048_wipe(&srv->blocking_key);
  srv->blocking_kid[0] = 0;
  femu_log_destroy(srv->services.logging);
  srv->services.logging = NULL;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    conn_close(srv, &srv->conns[i]);
  }
  free(srv->conns);
  srv->conns = NULL;
  srv->max_conns = 0U;
  femu_host_policy_destroy(&srv->host_policy);
  femu_fs_webchannel_destroy(srv);
  clear_fault_snapshots(srv);
  femu_sessions_destroy(srv->sessions);
  srv->sessions = NULL;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) release_product_port(srv, i);
  /* stdin is the owner's: only its registration goes (the loop is destroyed below anyway). */
  release_watched_fd(srv, &srv->owner_stdin_fd, false);
  release_companions(srv);
  release_watched_fd(srv, &srv->control_listen_fd, true);
  release_watched_fd(srv, &srv->worker_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->assert_firestore_listen_fd, true);
  release_watched_fd(srv, &srv->firestore_listen_fd, true);
  femu_hosting_stop(srv);
  release_watched_fd(srv, &srv->functions_listen_fd, true);
  femu_fd_close_safe(&srv->logging_listen_fd);
  release_watched_fd(srv, &srv->storage_listen_fd, true);
  femu_event_loop_destroy(&srv->loop);
  femu_appcheck_destroy(srv->services.appcheck);
  srv->services.appcheck = NULL;
  wipe_bytes(srv->storage_capability, sizeof(srv->storage_capability));
  wipe_bytes(srv->assertion_token, sizeof(srv->assertion_token));
  wipe_bytes(srv->control_token, sizeof(srv->control_token));
  srv->storage_capability_published = false;
  femu_services_destroy(&srv->services);
  femu_btree_destroy(&srv->store);
  femu_arena_destroy(&srv->product_reply_arena);
  femu_arena_destroy(&srv->scratch_arena);
}

/* The settings a world's own Functions run under. */
static void inherit_functions(femu_server_t *child, const femu_server_t *parent) {
  child->functions_source = parent->functions_source;
  child->functions_tasks_virtual = parent->functions_tasks_virtual;
  child->scheduler = parent->scheduler;
  child->functions_max_outbox_records = parent->functions_max_outbox_records;
  child->functions_event_mode = parent->functions_event_mode;
  child->functions_max_running = parent->functions_max_running;
  child->functions_date_configured = parent->functions_date_configured;
  child->functions_date_virtual = parent->functions_date_virtual;
  child->functions_timers_virtual = parent->functions_timers_virtual;
  child->functions_task_deadline_seconds = parent->functions_task_deadline_seconds;
  child->events_max_attempts = parent->events_max_attempts;
  child->functions_task_name_hold_ms = parent->functions_task_name_hold_ms;
  child->functions_task_name_hold_configured = parent->functions_task_name_hold_configured;
  child->task_clock_only_caller_times = parent->task_clock_only_caller_times;
  child->blocking_key = parent->blocking_key;
  memcpy(child->blocking_kid, parent->blocking_kid, sizeof(child->blocking_kid));
  memcpy(child->blocking_jwks, parent->blocking_jwks, sizeof(child->blocking_jwks));
  /* The debugger port is taken by the parent's worker. */
  child->services.profile.functions_inspector[0] = '\0';
}

bool femu_server_start_world_functions(femu_server_t *world, char *err, size_t err_cap) {
  const femu_server_config_t *cfg = &world->world_config;
  if (err_cap > 0U) err[0] = '\0';
  if (!open_worker_firestore(world)) {
    (void)snprintf(err, err_cap, "no port for the worker");
    return false;
  }
  world->fn_rt = femu_fn_runtime_create(world, cfg->functions_dir, cfg->codebases, cfg->codebase_count, cfg->functions_runtime,
                                        cfg->functions_ignore, cfg->functions_runner_script, cfg->functions_runner,
                                        cfg->functions_manifest, cfg->has_functions_seed ? &cfg->functions_seed : NULL,
                                        err, err_cap);
  return world->fn_rt != NULL;
}

bool femu_server_init_world(femu_server_t *child, femu_server_t *parent, bool functions, bool *rules_ready) {
  *rules_ready = false;
  server_clear(child, false);
  child->world_parent = parent;
  child->world_config = femu_server_world_config(parent, functions);
  const femu_server_config_t *cfg = &child->world_config;
  child->bind_hosts = cfg->hosts;
  memcpy(child->project_id, parent->project_id, sizeof(child->project_id));
  child->require_control_auth = parent->require_control_auth;
  child->non_loopback_control_auth = parent->non_loopback_control_auth;
  child->sessions_allow_non_demo_projects = parent->sessions_allow_non_demo_projects;
  child->browser_token_warned = parent->browser_token_warned;
  child->started_ms = parent->started_ms;
  child->tx_contention_wait_ms = parent->tx_contention_wait_ms;
  child->firestore_index_file = parent->firestore_index_file;
  child->clock_start_pinned = parent->clock_start_pinned;
  child->auth_disabled = parent->auth_disabled;
  child->remote_generation = parent->remote_generation;

  bool ok = fill_random_token_hex(child->control_token) && server_open_stores(child, cfg) &&
            femu_services_fork(&child->services, &parent->services, femu_slice_from_cstr(child->project_id));
  if (ok) {
    child->services.strict_divergences.daemon = FEMU_DIVERGENCES(&parent->services);
    if (functions) inherit_functions(child, parent);
    child->services.storage_bucket_project = server_bucket_project;
    child->services.storage_bucket_project_ctx = child;
    child->services.fault_server = child;
    /* Instants are the parent's at this reading; from here on each clock moves alone. */
    child->clock = parent->clock;
    child->baseline_clock = parent->baseline_clock;
    child->timers = parent->timers;
    child->ttl_sweep_interval_seconds = parent->ttl_sweep_interval_seconds;
    child->ttl_sweep_initialized = parent->ttl_sweep_initialized;
    child->next_ttl_sweep_ns = parent->next_ttl_sweep_ns;
    child->last_ttl_clock_ns = parent->last_ttl_clock_ns;
    child->sessions = parent->sessions != NULL ? femu_sessions_clone(parent->sessions) : NULL;
    child->services.profile.auth_sessions = child->sessions;
    ok = femu_world_part(parent->sessions != NULL, child->sessions != NULL) != FEMU_WORLD_PART_MISSING;
  }
  ok = ok && femu_rc_copy(child->remote_initial, parent->remote_initial) &&
       femu_rc_copy(child->remote_config, parent->remote_config) &&
       femu_host_policy_clone(&child->host_policy, &parent->host_policy) && init_appcheck(child, cfg);
  uint16_t configured[6U + FEMU_SERVER_MAX_PRODUCT_PORTS] = {0};
  /* Standalone callers may hand the child to a shard explicitly. Inline
   * worlds in an existing set never migrate and need no registration copy. */
  bool migratable = !parent->worlds || parent->world_config.world_threads_auto || parent->world_config.world_threads;
  ok = ok && (migratable ? femu_event_loop_init(&child->loop) : femu_event_loop_init_direct(&child->loop)) &&
       open_listeners(child, cfg, configured, sizeof(configured) / sizeof(configured[0])) &&
       init_product_ports(child, cfg, false);
  /* The listeners queue connections in the kernel by now, and nothing accepts one before the world is published. */
  *rules_ready = ok && femu_rtdb_server_clone_into(femu_server_rtdb_ctx(child), femu_server_rtdb_ctx(parent));
  ok = *rules_ready && femu_ps_port_clone(parent, child);
  if (!ok) {
    femu_server_destroy(child);
    return false;
  }
  if (!child->auth_disabled) {
    (void)snprintf(child->services.auth_link_host, sizeof(child->services.auth_link_host), "127.0.0.1:%u",
                   (unsigned)child->bound_http_port);
  }
  return true;
}

static bool is_valid_conn_udata(const femu_server_t *srv, const void *ud) {
  return srv != NULL && ud != NULL && srv->conns != NULL &&
         srv_udata_in_pool((uint64_t)(uintptr_t)ud, (uint64_t)(uintptr_t)&srv->conns[0],
                           (uint64_t)(uintptr_t)&srv->conns[srv->max_conns], (uint64_t)sizeof(femu_conn_t));
}

static void resume_deferred_requests(femu_server_t *srv);

static void server_pump_reentrant(femu_server_t *srv, int timeout_ms, bool ready_only) {
  if (srv == NULL) return;
  if (!srv->world_shard && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0) {
    srv->stop_requested = true;
  }
  if (srv->stop_requested) return;
  femu_arena_t saved_arena = srv->scratch_arena;
  if (!femu_arena_init(&srv->scratch_arena, 32768U)) {
    srv->scratch_arena = saved_arena;
    return;
  }
  bool nested = srv->nested_pump;
  srv->nested_pump = true;
  femu_io_event_t evs[FEMU_EVENT_LOOP_MAX_EVENTS];
  int n = (int)FEMU_EVENT_LOOP_MAX_EVENTS;
  if (!ready_only) {
    bool resumed_webchannel = femu_fs_webchannel_resume_pending(srv);
    int wait_ms = femu_worlds_turn_begin(srv, resumed_webchannel ? 0 : timeout_ms);
    if (srv->stop_requested) {
      n = 0;
    } else if (srv->loop.hub) {
      femu_ev_member_t *member = &srv->loop.hub->members[srv->loop.hub_member];
      if (member->ready_head != FEMU_EV_NONE) wait_ms = 0;
      n = femu_shard_poll(srv->world_shard, wait_ms) < 0 ? -1 : (int)FEMU_EVENT_LOOP_MAX_EVENTS;
    } else {
      n = femu_worlds_wait(srv, evs, FEMU_EVENT_LOOP_MAX_EVENTS, wait_ms);
    }
  }
  if (!srv->world_shard && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0) {
    srv->stop_requested = true;
  }
  if (n < 0) {
    srv->fatal_error = true;
    srv->stop_requested = true;
  }
  for (int i = 0; !srv->stop_requested && i < n; i++) {
    if (srv->loop.hub && femu_event_loop_wait(&srv->loop, &evs[i], 1, 0) <= 0) break;
    uint64_t tag;
    bool ipv6 = femu_companion_tag((uint64_t)(uintptr_t)evs[i].user_data, TAG_COMPANION_BASE, &tag);
    void *ud = (void *)(uintptr_t)tag;
    if (ud == FEMU_WORLD_LOOP_TAG) continue; /* It ended the wait; every world gets its turn after this batch. */
    if (ud == TAG_WORKER_FIRESTORE || ud == TAG_ASSERT_FIRESTORE) {
      int fd = ud == TAG_ASSERT_FIRESTORE ? srv->assert_firestore_listen_fd : srv->worker_firestore_listen_fd;
      if (!srv->admission_closed_for_startup) accept_all(srv, fd, false, false, false, 0U, 0U);
      continue;
    }
    uint8_t route = srv_event_route((uint64_t)(uintptr_t)ud, srv->hosting ? (uint64_t)srv->hosting->count : 0U,
                                    srv->admission_closed_for_startup, srv->functions_listen_fd >= 0,
                                    srv->storage_listen_fd >= 0, srv->auth_disabled);
    if (route == SRV_EV_STDIN) {
      uint8_t sink[64];
      ssize_t r = read(STDIN_FILENO, sink, sizeof(sink));
      if (r == 0 || (evs[i].events & (FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        srv->stop_requested = true;
        break;
      }
    } else if (route == SRV_EV_SKIP) {
      continue;
    } else if (route == SRV_EV_FIRESTORE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->firestore_listen_fd, srv->companion_listen_fd[tag]), false, false, false, 0U, 0U);
    } else if (route == SRV_EV_HOSTING) {
      size_t site = (size_t)((uintptr_t)ud - FEMU_HOSTING_TAG);
      accept_all(srv, femu_listener_pick(ipv6, femu_hosting_listener(srv, site), srv->hosting->sites[site].companion), false,
                 false, false, 0U, site + 1U);
    } else if (route == SRV_EV_FUNCTIONS) {
      accept_all(srv, femu_listener_pick(ipv6, srv->functions_listen_fd, srv->companion_listen_fd[tag]), false, true, false, 0U, 0U);
    } else if (route == SRV_EV_STORAGE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->storage_listen_fd, srv->companion_listen_fd[tag]), false, false, true, 0U, 0U);
    } else if (route == SRV_EV_PRODUCT) {
      size_t pi = (size_t)((uintptr_t)ud - TAG_LISTEN_PRODUCT_BASE);
      accept_all(srv, femu_listener_pick(ipv6, srv->product_listen_fd[pi], srv->companion_listen_fd[tag]), false, false, false, (uint8_t)(pi + 1U), 0U);
    } else if (route == SRV_EV_CONTROL) {
      accept_all(srv, femu_listener_pick(ipv6, srv->control_listen_fd, srv->companion_listen_fd[tag]), true, false, false, 0U, 0U);
    } else if (srv->fn_rt != NULL &&
               femu_fn_runtime_handle_io_event(srv->fn_rt, ud, evs[i].events)) {
      continue;
    } else if (is_valid_conn_udata(srv, ud) && !((const femu_conn_t *)ud)->paused_reentrant) {
      femu_conn_t *c = (femu_conn_t *)ud;
      if (c->active && (evs[i].events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        on_conn_readable(srv, c);
      }
      if (c->active && !c->close_draining && (evs[i].events & FEMU_EV_WRITE) != 0U) {
        conn_flush_writes(srv, c);
      }
    }
  }
  if (!ready_only) {
    /* Retry lock waiters and expire write tokens while the outer dispatch is still paused. */
    srv->next_write_token_deadline_ms = 0U;
    resume_deferred_requests(srv);
    /* The port layer expires held REST Pulls. Pub/Sub's own tick delivers newly available messages. */
    femu_product_port_tick(srv);
    femu_worlds_turn_end(srv);
  }
  srv->nested_pump = nested;
  femu_arena_destroy(&srv->scratch_arena);
  srv->scratch_arena = saved_arena;
  /* Nor may a world that waits hold up the root, whose only thread it runs on. */
  if (!ready_only) femu_worlds_yield(srv);
}

void femu_server_pump_reentrant_once(femu_server_t *srv, int timeout_ms) {
  server_pump_reentrant(srv, timeout_ms, false);
}

/* A hub member's wait only pops its ready queue. Never poll or yield back to the shard here. */
void femu_server_drain_ready(femu_server_t *srv) {
  if (srv->loop.hub) server_pump_reentrant(srv, 0, true);
}

/* Resume deferred control operations and retry lock waiters. A lock waiter either succeeds, waits or is
 * answered with its refusal. Runs once per reactor turn, which the run loop bounds at 100 ms, so a
 * release (a commit, a rollback, an expiry, a reset) is seen within one turn. */
static void resume_deferred_requests(femu_server_t *srv) {
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t i = 0U; i < limit && !srv->stop_requested; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (c->close_deferred && srv_close_action(c->active, c->paused_reentrant) == 2U) {
      conn_close(srv, c);
      continue;
    }
    uint8_t action = srv_resume_conn(c->active, c->paused_reentrant, c->deferred_control, srv->nested_pump,
                                     srv->admission_closed_for_startup, c->paused_tx_lock, c->proto == FEMU_CONN_PROTO_H2C);
    if (action == 1U || action == 2U) {
      c->deferred_control = false;
      c->paused_tx_lock = action == 1U && c->paused_tx_lock;
      femu_server_resume_conn(srv, c);
      continue;
    }
    if (action != 3U) continue;
    bool any = false;
    for (size_t s = 0U; s < c->h2_stream_slots && c->active; s++) {
      femu_h2_stream_t *st = &c->h2_streams[s];
      if (st->bidi_abort_due && srv_bidi_abortable(st->active, st->is_bidi, st->bidi_close_after_data)) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_ABORTED, "the session was reset");
        any = true;
        continue;
      }
      if ((st->listen_expire_due || st->listen_refresh_due) &&
          srv_listen_expirable(st->active, st->is_bidi, st->bidi_is_listen, st->bidi_close_after_data, st->listen_state != NULL)) {
        if (st->listen_expire_due) {
          st->listen_expire_due = st->listen_refresh_due = false;
          close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "the stream reached its one-hour lifetime");
          any = true;
          continue;
        }
        if (!femu_listen_defer_refresh(st->resp_wire_pos, st->resp_wire_len, st->listen_backlog != NULL)) {
          any = true;
          if (!settle_listen_refresh(srv, c, st)) continue;
        }
      }
      uint8_t step = srv_resume_stream(st->active, st->paused_tx_lock, st->write_token_deadline_ms != 0U, st->is_bidi,
                                       st->is_rest);
      if (step == 0U) continue;
      st->paused_tx_lock = false;
      if (step == 1U) {
        process_bidi_stream_data(srv, c, st, false);
      } else if (step == 2U) {
        dispatch_h2_rest(srv, c, st);
      } else {
        dispatch_grpc_unary(srv, c, st);
      }
      any = true;
    }
    /* A bidi stream that is no longer held may take input again. */
    if (any && c->active) replenish_h2_recv_windows(srv, c, true);
    if (any && c->active) conn_flush_writes(srv, c);
  }
}

/* A signal stops the daemon, which then destroys its worlds: a world does not read it. */
bool femu_server_stop_signalled(const femu_server_t *srv) {
  return srv->world_parent == NULL && atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed) != 0;
}

bool femu_server_turn_begin(femu_server_t *srv, int *timeout) {
  int timeout_ms = *timeout;
  if (femu_server_stop_signalled(srv)) {
    srv->stop_requested = true;
  }
  if (srv->stop_requested) {
    return false;
  }
  bool resumed_webchannel = femu_fs_webchannel_resume_pending(srv);
  if (srv->stop_requested) return false;

  /* Fire any virtual timers already due, and clamp `timeout_ms` when following real time */
  femu_i128_t now_pre = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  (void)femu_timer_queue_run_due(
      &srv->timers, now_pre, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  (void)expire_h2_listen_streams(srv, false, now_pre, NULL);

  resume_budgeted_listeners(srv);
  int eff_timeout = resumed_webchannel ? 0 : timeout_ms;
  femu_i128_t next_dl;
  if (eff_timeout != 0 && femu_timer_queue_peek_deadline(&srv->timers, &next_dl)) {
    if (femu_i128_cmp(next_dl, now_pre) <= 0) {
      eff_timeout = 0;
    } else if (srv->clock.following) {
      femu_i128_t rem;
      if (femu_i128_checked_sub(next_dl, now_pre, &rem) && rem.hi == 0LL) {
        uint64_t rem_ms = rem.lo / 1000000ULL + ((rem.lo % 1000000ULL) != 0ULL ? 1ULL : 0ULL);
        if (eff_timeout < 0 || rem_ms < (uint64_t)eff_timeout) {
          eff_timeout = rem_ms > 60000ULL ? 60000 : (int)rem_ms;
        }
      }
    }
  }

  if (srv->next_write_token_deadline_ms != 0U) {
    uint64_t clock_ms = tx_wait_now_ms();
    uint64_t deadline = srv->next_write_token_deadline_ms;
    int remaining = deadline <= clock_ms ? 0 : (int)(deadline - clock_ms);
    if (eff_timeout < 0 || remaining < eff_timeout) eff_timeout = remaining;
  }
  if (srv->conn_high_water > 0U) {
    uint64_t now_drain = tx_wait_now_ms();
    size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
    for (size_t i = 0U; i < limit; i++) {
      femu_conn_t *c = &srv->conns[i];
      if (!c->active || !c->close_draining) continue;
      if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                          now_drain, c->close_drain_deadline_ms, false)) {
        conn_close(srv, c);
        continue;
      }
      int remaining = (int)(c->close_drain_deadline_ms - now_drain);
      if (eff_timeout < 0 || remaining < eff_timeout) eff_timeout = remaining;
    }
  }
  *timeout = femu_fs_webchannel_poll_timeout(srv, eff_timeout);
  return true;
}

bool femu_server_turn_end(femu_server_t *srv, int timeout_ms) {
  femu_io_event_t evs[FEMU_EVENT_LOOP_MAX_EVENTS];
  /* Leave unhandled hub events linked so callbacks can cancel later entries in this batch. */
  int n = srv->loop.hub ? (int)FEMU_EVENT_LOOP_MAX_EVENTS
                        : femu_worlds_wait(srv, evs, FEMU_EVENT_LOOP_MAX_EVENTS, timeout_ms);
  if (femu_server_stop_signalled(srv)) {
    srv->stop_requested = true;
    return false;
  }
  if (n < 0) {
    srv->fatal_error = true;
    srv->stop_requested = true;
    return false;
  }
  for (int i = 0; i < n; i++) {
    if (srv->world_parent && srv->stop_requested) return false;
    if (srv->loop.hub && femu_event_loop_wait(&srv->loop, &evs[i], 1, 0) <= 0) break;
    uint64_t tag;
    bool ipv6 = femu_companion_tag((uint64_t)(uintptr_t)evs[i].user_data, TAG_COMPANION_BASE, &tag);
    void *ud = (void *)(uintptr_t)tag;
    if (ud == FEMU_WORLD_LOOP_TAG) continue; /* It ended the wait; every world gets its turn after this batch. */
    if (ud == TAG_WORKER_FIRESTORE || ud == TAG_ASSERT_FIRESTORE) {
      int fd = ud == TAG_ASSERT_FIRESTORE ? srv->assert_firestore_listen_fd : srv->worker_firestore_listen_fd;
      if (!srv->admission_closed_for_startup) accept_all(srv, fd, false, false, false, 0U, 0U);
      continue;
    }
    if (ud == TAG_LISTEN_CONTROL) {
      accept_all(srv, femu_listener_pick(ipv6, srv->control_listen_fd, srv->companion_listen_fd[tag]), true, false, false, 0U, 0U);
    } else if (ud == TAG_LISTEN_FIRESTORE) {
      accept_all(srv, femu_listener_pick(ipv6, srv->firestore_listen_fd, srv->companion_listen_fd[tag]), false, false, false, 0U, 0U);
    } else if (srv->hosting && (uintptr_t)ud - FEMU_HOSTING_TAG < srv->hosting->count) {
      size_t site = (size_t)((uintptr_t)ud - FEMU_HOSTING_TAG);
      if (!srv->admission_closed_for_startup)
        accept_all(srv, femu_listener_pick(ipv6, femu_hosting_listener(srv, site), srv->hosting->sites[site].companion), false,
                   false, false, 0U, site + 1U);
    } else if (ud == TAG_LISTEN_FUNCTIONS && srv->functions_listen_fd >= 0) {
      accept_all(srv, femu_listener_pick(ipv6, srv->functions_listen_fd, srv->companion_listen_fd[tag]), false, true, false, 0U, 0U);
    } else if (ud == TAG_LISTEN_STORAGE && srv->storage_listen_fd >= 0) {
      accept_all(srv, femu_listener_pick(ipv6, srv->storage_listen_fd, srv->companion_listen_fd[tag]), false, false, true, 0U, 0U);
    } else if (TAG_IS_LISTEN_PRODUCT(ud)) {
      size_t pi = (size_t)((uintptr_t)ud - TAG_LISTEN_PRODUCT_BASE);
      accept_all(srv, femu_listener_pick(ipv6, srv->product_listen_fd[pi], srv->companion_listen_fd[tag]), false, false, false, (uint8_t)(pi + 1U), 0U);
    } else if (ud == TAG_OWNER_STDIN) {
      uint8_t sink[64];
      ssize_t r = read(STDIN_FILENO, sink, sizeof(sink));
      if (r == 0 || (evs[i].events & (FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        srv->stop_requested = true;
        return false;
      }
    } else if (srv->fn_rt != NULL &&
               femu_fn_runtime_handle_io_event(srv->fn_rt, ud, evs[i].events)) {
      continue;
    } else if (is_valid_conn_udata(srv, ud) && !((const femu_conn_t *)ud)->paused_reentrant) {
      femu_conn_t *c = (femu_conn_t *)ud;
      if (c->active && (evs[i].events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
        on_conn_readable(srv, c);
      }
      if (c->active && !c->close_draining && (evs[i].events & FEMU_EV_WRITE) != 0U) {
        conn_flush_writes(srv, c);
      }
    }
  }
  if (srv->world_parent && srv->stop_requested) return false;
  if (srv->fault_clock_changed) {
    srv->fault_clock_changed = false;
    femu_ps_port_clock_changed(srv);
    (void)femu_fn_runtime_on_clock_changed(srv->fn_rt, true);
  } else if (srv->fn_rt != NULL) {
    femu_fn_runtime_tick(srv->fn_rt);
  }
  srv->next_write_token_deadline_ms = 0U;
  resume_deferred_requests(srv);
  femu_product_port_tick(srv);
  if (srv->fn_rt == NULL && femu_ps_port_service(srv) != NULL) femu_fn_await_poll(srv);
  femu_fs_webchannel_tick(srv);
  femu_i128_t now_post = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  if (srv->ttl_sweep_interval_seconds > 0U && srv->ttl_sweep_interval_seconds <= (uint64_t)INT64_MAX &&
      srv->bound_firestore_port != 0U) {
    femu_i128_t interval_ns = femu_i128_from_sec_nanos((int64_t)srv->ttl_sweep_interval_seconds, 0U);
    if (!srv->ttl_sweep_initialized || femu_i128_cmp(now_post, srv->last_ttl_clock_ns) < 0) {
      srv->ttl_sweep_initialized = true;
      if (!femu_i128_checked_add(now_post, interval_ns, &srv->next_ttl_sweep_ns)) {
        srv->ttl_sweep_interval_seconds = 0U;
      }
    } else if (femu_i128_cmp(now_post, srv->next_ttl_sweep_ns) >= 0) {
      /* Yield after four full batches. A due deadline resumes work even with a pinned clock. */
      bool changed = false;
      uint32_t batches = 0U, action;
      do {
        size_t swept = 0U;
        bool ok = femu_fs_admin_ttl_sweep(&srv->services, femu_slice_from_cstr(srv->project_id), now_post, &swept);
        changed |= swept > 0U;
        action = femu_tail_ttl_batch_action(ok, swept, FEMU_FS_MAX_SWEEP_DELETES, ++batches);
      } while (action == 1U);
      if (changed) notify_active_h2_listen_streams(srv, NULL);
      if (action == 0U && !femu_i128_checked_add(now_post, interval_ns, &srv->next_ttl_sweep_ns)) {
        srv->ttl_sweep_interval_seconds = 0U;
      }
    }
    srv->last_ttl_clock_ns = now_post;
  }
  (void)femu_timer_queue_run_due(
      &srv->timers, now_post, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
  return !srv->stop_requested;
}

bool femu_server_step(femu_server_t *srv, int timeout_ms) {
  if (srv == NULL) return false;
  srv->turn_depth++;
  bool running = femu_server_turn_begin(srv, &timeout_ms);
  if (running) {
    timeout_ms = femu_worlds_turn_begin(srv, timeout_ms);
    running = femu_server_turn_end(srv, timeout_ms);
    if (running) {
      femu_worlds_turn_end(srv);
      resume_deferred_requests(srv);
    }
  }
  srv->turn_depth--;
  femu_worlds_reap(srv); /* Nothing of this turn, its event batch included, can reach a freed world. */
  return running;
}

int femu_server_run(femu_server_t *srv) {
  if (srv == NULL) return 1;
  while (!srv->stop_requested) {
    if (!femu_server_step(srv, 100)) {
      break;
    }
  }
  srv->stop_signal = atomic_load_explicit(&g_femu_sig_stop, memory_order_relaxed);
  return (int)srv->fatal_error;
}

#endif /* !C2PULSE */
