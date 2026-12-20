#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "femu_process_group.h"
#include "femu_functions_pal.h"
#include "femu_auth_blocking.h"
#include "femu_functions.h"
#include "femu_eventarc_port.h"
#include "femu_functions_discovery.h"
#include "femu_functions_python.h"
#include "femu_hub.h"
#include "femu_storage_config.h"
#include "femu_fs_segment.h"
#include "femu_fn_event_format.h"
#include "femu_fn_clock.h"
#include "femu_dec2flt.h"
#include "femu_source_display.h"
#include "femu_fn_remote_config.h"
#include "femu_fn_message_data.h"
#include "FemuCrypto.h"
#include "femu_fn_await_options.h"
#include "femu_fn_await.h"
#include "femu_functions_control_test.h"
#include "femu_functions_control_view.h"
#include "femu_functions_task_lookup.h"
#include "femu_functions_task_route.h"
#include "femu_functions_runtime.h"
#include "femu_firebase_json.h"
#include "femu_fn_database.h"
#include "femu_rtdb_sse_value.h"
#include "femu_rtdb_key.h"
#include "femu_functions_worker_logs.h"
#include "femu_logging_emulator.h"
#include "femu_functions_ui_history.h"
#include "femu_functions_activity.h"
#include "femu_functions_event_trace.h"
#include "femu_fn_runtime_rules.h"
#include "femu_fn_runtime_policy.h"
#include "femu_fn_runtime_task_policy.h"
#include "femu_fn_runtime_decimal.h"
#include "femu_fn_runtime_delivery.h"
#include "femu_fn_runtime_worker_policy.h"
#include "femu_fn_runtime_schedule.h"
#include "femu_svc_decimal.h"
#include "femu_decimal_scan.h"

static inline uint16_t femu_fn_worker_storage_port(bool storage_disabled, uint16_t dedicated_port, uint16_t shared_port)
  _ensures(storage_disabled ==> return == 0U)
  _ensures(!storage_disabled ==> return == (dedicated_port != 0U ? dedicated_port : shared_port))
{
  if (storage_disabled) return 0U;
  return dedicated_port != 0U ? dedicated_port : shared_port;
}

/* User-supplied endpoint variables remain visible only when their emulator is absent. */
static inline bool femu_fn_worker_keep_dotenv_host(bool firestore_key, uint16_t firestore_port,
                                                  bool storage_key, uint16_t storage_port)
  _ensures(return == (!(firestore_key && firestore_port != 0U) && !(storage_key && storage_port != 0U)))
{
  if (firestore_key && firestore_port != 0U) return false;
  return !storage_key || storage_port == 0U;
}

typedef struct {
  int64_t at_ms;
  uint32_t job;
  uint32_t remaining;
} femu_fn_schedule_head_t;

/* Every job gets the same width, sampled once at the start of the sweep. */
static inline uint32_t femu_fn_schedule_chunk(uint32_t cap, uint32_t retained, bool pending)
  _requires(cap > 0U)
  _ensures(return <= cap)
  _ensures(retained < cap ==> return + retained == cap)
  _ensures(retained >= cap ==> return == (pending ? 0U : 1U))
{
  if (retained < cap) return cap - retained;
  return pending ? 0U : 1U;
}

static inline bool femu_fn_schedule_before(int64_t at, uint32_t job, int64_t other_at, uint32_t other_job)
  _ensures(return == (at < other_at || (at == other_at && job < other_job)))
{
  return at < other_at || (at == other_at && job < other_job);
}

/* Order equal instants by registry index. The stable tie-breaker also covers repeated indices in the input array. */
#define FEMU_FN_RT_NO_LATER(h, a, b) ((h)[a].at_ms < (h)[b].at_ms || ((h)[a].at_ms == (h)[b].at_ms && \
    ((h)[a].job < (h)[b].job || ((h)[a].job == (h)[b].job && (a) <= (b)))))

/* Keep exhausted heads in the merge. The first such head is the exclusive boundary for every job. */
static inline uint32_t femu_fn_schedule_pick(_array const femu_fn_schedule_head_t *heads, uint32_t count)
  _requires(count > 0U && count <= FEMU_FN_MAX_FUNCTIONS && heads._length >= count)
  _ensures(return <= count)
  _ensures(return < count ==> (heads[return].remaining > 0 &&
           _forall(uint32_t j, j < count ==> FEMU_FN_RT_NO_LATER(heads, return, j))))
  _ensures(return == count ==> _exists(uint32_t k, k < count && heads[k].remaining == 0 &&
           _forall(uint32_t j, j < count ==> FEMU_FN_RT_NO_LATER(heads, k, j))))
{
  uint32_t first = 0U;
  uint32_t i = 1U;
  while (i < count)
    _invariant(first < i && i <= count && heads._length >= count)
    _invariant(_forall(uint32_t j, j < i ==> FEMU_FN_RT_NO_LATER(heads, first, j)))
    _decreases(count - i)
  {
    if (femu_fn_schedule_before(heads[i].at_ms, heads[i].job, heads[first].at_ms, heads[first].job)) {
      first = i;
    }
    i++;
  }
  if (heads[first].remaining == 0U) {
    _assert(_exists(uint32_t k, k < count && heads[k].remaining == 0 &&
            _forall(uint32_t j, j < count ==> FEMU_FN_RT_NO_LATER(heads, k, j))));
    return count;
  }
  return first;
}

#undef FEMU_FN_RT_NO_LATER

/* Identity Platform's deadline for a blocking function (reference `functions.rs` `BLOCKING_AUTH_DEADLINE`). */
#define RT_BLOCKING_AUTH_DEADLINE_MS 7000U

uint64_t femu_fn_blocking_wait_ms(uint32_t function_timeout_ms, bool strict, bool *out_own_timeout_first) {
  return femu_fn_rt_blocking_wait(function_timeout_ms, strict, RT_BLOCKING_AUTH_DEADLINE_MS, out_own_timeout_first);
}

#ifndef C2PULSE
#include "femu_google_json.h"

/* A string literal as the bytes and length a proved kernel takes. */
#define RT_LIT(lit) (const uint8_t *)(lit), sizeof(lit) - 1U

/* The kernels of femu_fn_runtime_rules.h name trigger kinds, record states and Storage events by number. */
_Static_assert(FEMU_FN_TRIG_HTTPS == 0 && FEMU_FN_TRIG_CALLABLE == 1 && FEMU_FN_TRIG_AUTH_BLOCKING == 5 &&
                 FEMU_FN_TRIG_PUBSUB == 6 && FEMU_FN_TRIG_SCHEDULE == 7 && FEMU_FN_TRIG_TASKS == 8 && FEMU_FN_TRIG_DATABASE == 12,
               "trigger kinds of the runtime rules");
_Static_assert(FEMU_FN_AUTH_DELETE == 1, "Auth event labels");
_Static_assert(FEMU_FN_EV_PENDING == 0 && FEMU_FN_EV_RUNNING == 2 && FEMU_FN_EV_RETRY_WAITING == 3 && FEMU_FN_EV_SUCCEEDED == 4,
               "record states of the runtime rules");
_Static_assert(FEMU_FN_ST_FINALIZED == 0 && FEMU_FN_ST_ARCHIVED == 3, "Storage events of the runtime rules");
_Static_assert(FEMU_FN_FS_CREATED == 0 && FEMU_FN_FS_UPDATED == 1 && FEMU_FN_FS_DELETED == 2 && FEMU_FN_FS_WRITTEN == 3,
               "Firestore events of the runtime rules");
_Static_assert(FEMU_SCHED_CATCH_UP_ALL == 0 && FEMU_SCHED_CATCH_UP_LATEST == 1 && FEMU_SCHED_CATCH_UP_NONE == 2,
               "catch-up modes of the runtime rules");
_Static_assert(FEMU_SCHED_OVERLAP_DEFAULT == 0 && FEMU_SCHED_OVERLAP_ALLOW == 1 && FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT == 5,
               "overlap rules of the runtime rules");

/* The reasons of the statuses the runtime answers with, in the order of femu_fn_rt_status_index. */
static const char *const k_reasons[] = {"Internal Server Error", "OK", "Bad Request", "Not Found", "Conflict",
                                        "Too Many Requests", "Service Unavailable", "Gateway Timeout"};

#ifndef _WIN32
#include <poll.h>
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#ifndef _WIN32
#include <netinet/in.h>
#endif
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <sys/types.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>

#include "femu_appcheck.h"
#include "femu_config_port_source.h"
#include "femu_crypto.h"
#include "femu_fn_message_ids.h"
#include "femu_fn_subscription.h"
#include "femu_ps_delivery.h"
#include "femu_json.h"
#include "femu_serde_json.h"
#include "femu_product_registry.h"
#include "femu_ps_name.h"
#include "femu_ps_port.h"
#include "femu_ps_name.h"
#include "femu_ps_provision.h"
#include "femu_ps_event_bridge.h"
#include "femu_ps_schedule.h"
#include "femu_ps_schedule_id.h"
#include "femu_ps_pusher.h"
#include "femu_fn_await_scope.h"
#include "femu_services_internal.h"
#include "femu_fault_plan.h"
#include "femu_session_registry.h"
#include "femu_tzdb_bundle.h"

typedef struct {
  char *buf;
  size_t len;
  size_t cap;
  bool oom;
} fn_dynbuf_t;

typedef struct rt_python_lease {
  uint64_t generation;
  struct rt_python_lease *next;
} rt_python_lease_t;

typedef struct {
  bool active;
  rt_python_lease_t lease;
  int fd;
  bool client_keep_alive;
  bool req_is_head;
  femu_conn_t *client_conn;
  femu_fn_send_head_t send_head;
  char *rewrite_path;
  bool rewrite_options;
  char client_origin[256];
  size_t client_origin_len;
  char function_name[128];
  char history_method[32];
  uint64_t history_event;
  uint32_t timeout_ms;
  uint64_t deadline_mono_ms;

  uint8_t *req_buf;
  size_t req_len;
  size_t req_pos;

  uint8_t *resp_buf;
  size_t resp_len;
  size_t resp_cap;
  bool headers_parsed;
  bool framing_error;
  bool no_body_status;
  uint16_t status_code;
  size_t header_end;
  bool has_content_length;
  size_t content_length;
  bool is_chunked;
  size_t framed_total_len;

  /* Streaming (reference `http.rs` `forward_stream_body`): with a policy, once the head has arrived every byte is
   * relayed as it comes (`relayed_len` of `resp_buf` so far) instead of when the answer is complete. `body_seen` counts
   * the body's data bytes against `stream_limit`; a chunked body is scanned from `chunk_scan_off` (relative to
   * `header_end`), where its whole chunks so far end. */
  uint8_t stream_policy;
  bool streaming;
  size_t relayed_len;
  size_t stream_limit;
  size_t chunk_scan_off;
  size_t chunk_decoded;
} femu_fn_http_proxy_t;

/* `femu_fn_http_proxy_t.stream_policy` (reference `StreamResponsePolicy`). */
#define RT_STREAM_NONE 0U
/* A v2 callable called with exactly `Accept: text/event-stream`: every answer streams, under the 10 MiB limit, and a
 * non-identity `Content-Encoding` is refused. */
#define RT_STREAM_CALLABLE 1U
/* A v2 HTTP function whose caller accepts `text/event-stream`: every answer streams; an answer that is an event stream
 * has the callable's rules, any other keeps the buffered response limit and its encoding. */
#define RT_STREAM_PROGRESSIVE_SSE 2U

/* Production's limit on a streamed response of a second-generation function (reference
 * `MAX_STREAMING_FUNCTION_RESPONSE_BYTES`). */
#define RT_MAX_STREAMED_RESPONSE_BYTES (10U * 1024U * 1024U)

#ifndef FEMU_TASK_COMPLETED_NAMES
#define FEMU_TASK_COMPLETED_NAMES 65536U
#endif
#ifndef FEMU_TASK_COMPLETED_NAME_BYTES
#define FEMU_TASK_COMPLETED_NAME_BYTES (8U * 1024U * 1024U)
#endif

typedef struct {
  char *name;
  size_t length;
  size_t bytes;
  uint64_t finished_ms;
  uint64_t sequence;
} rt_task_tombstone_t;

#define RT_TASK_IMMEDIATE_LOOKUP_MS UINT64_C(3600000)

typedef struct {
  femu_fn_task_stat_window_t added;
  femu_fn_task_stat_window_t completed;
  femu_fn_task_stat_window_t failed;
} rt_task_statistics_t;

#define RT_TASK_STATS_ADDED_NS UINT64_C(300000000000)
#define RT_TASK_STATS_COMPLETED_NS UINT64_C(60000000000)

typedef struct {
  char invocation_id[FEMU_FN_REC_ID_CAP];
  uint32_t function_index;
  uint64_t sequence;
  uint32_t attempt;
} rt_late_event_t;

#define RT_CAUSAL_RETENTION 512U
#define RT_CAUSAL_PHASE_LIMIT 32U
#define RT_CAUSAL_PROJECTION_LIMIT 64U

typedef struct {
  const char *name;
  uint32_t attempt;
  femu_i128_t at;
} rt_causal_phase_t;

typedef struct {
  uint64_t id;
  char type[257];
  char source[FEMU_FN_REC_TRIG_CAP];
  char function[FEMU_FN_REC_NAME_CAP];
  bool terminal;
  uint32_t phase_count;
  uint64_t phases_dropped;
  rt_causal_phase_t phases[RT_CAUSAL_PHASE_LIMIT];
} rt_causal_entry_t;

typedef struct rt_auth_pending {
  struct rt_auth_pending *next;
  femu_i128_t at;
  femu_fn_auth_event_t kind;
  uint32_t count;
  size_t user_len;
  char targets[][FEMU_FN_REC_NAME_CAP];
} rt_auth_pending_t;

struct femu_fn_runtime {
  femu_server_t *srv;
  char functions_dir[PATH_MAX];
  femu_python_env_t python;
  bool supervise_sources;
  size_t source_count;
  struct {
    char name[64], path[PATH_MAX], ignore[8192], runtime[64];
    bool python;
    uint64_t revision;
  } sources[FEMU_FN_CODEBASE_LIMIT];
  uint8_t owner[FEMU_FN_MAX_FUNCTIONS];
  bool is_python;
  char python_ignore[8192];
  char *python_manifest;
  bool python_local_jwks;
  uint64_t python_generation;
  rt_python_lease_t *python_leases;
  uint64_t python_clock_sequence;
  char python_clock_id[48];
  bool python_clock_ack;
  bool python_clock_ok;
  char *pending_manifest;
  bool pending_local_jwks;
  uint16_t pending_http_port;
  uint16_t pending_ports[FEMU_FN_MAX_FUNCTIONS];
  uint16_t python_ports[FEMU_FN_MAX_FUNCTIONS];
  char python_script[PATH_MAX];
  char runner_script[PATH_MAX];
  char resolved_node[PATH_MAX];
  char *functions_source;
  char **runner_argv;
  size_t runner_argc;
  fn_dynbuf_t configured_manifest;
  char sandbox_dir[256];
  char runner_secret[65];

  femu_fn_env_t user_env;
  femu_fn_registry_t registry;
  femu_fn_outbox_t outbox;
  femu_fn_def_t *task_definitions;
  rt_task_statistics_t *task_statistics;
  femu_fn_task_rate_t task_rates[FEMU_FN_MAX_FUNCTIONS];
  uint32_t task_definition_count;
  uint32_t task_next_queue;
  uint64_t next_task;
  femu_cow_btree_t task_tombstone_index;
  rt_task_tombstone_t *task_tombstones;
  uint32_t task_tombstone_head;
  uint32_t task_tombstone_count;
  size_t task_tombstone_bytes;
  bool task_tombstone_failed;

  /* Supervised Node.js worker child & non-blocking stdio pipes */
  pid_t worker_pid;
  pid_t worker_pgid;
  int stdin_fd;
  int stdout_fd;
  int stderr_fd;
  uint16_t worker_http_port;
  bool hello_received;
  bool planned_current_worker;
  bool ever_discovered;
  bool waiting_recovery;
  bool started[FEMU_FN_MAX_FUNCTIONS];
  bool alive[FEMU_FN_MAX_FUNCTIONS];
  uint64_t worker_gen[FEMU_FN_MAX_FUNCTIONS];
  pid_t worker_pgids[FEMU_FN_MAX_FUNCTIONS];
  /* Detached groups come from worker:pid frames. The wire range is 2 through INT32_MAX even on hosts with a wider pid_t. */
  int32_t detached_pgids[FEMU_FN_MAX_FUNCTIONS * 2U];
  size_t detached_pgid_count;
  uint64_t next_blocking_req_id;
  uint64_t blocking_ids[4];
  bool shutting_down;
  bool startup_failed;
  char startup_err[FEMU_FN_STARTUP_ERROR_CAP];

  /* Worker IPC write queue (`stdin_fd`) */
  uint8_t *ipc_wbuf;
  size_t ipc_wpos;
  size_t ipc_wlen;
  size_t ipc_wcap;

  /* Worker IPC frame reader (`stdout_fd`) using `FemuFunctionsSpec_fn_frame_prefix_step` */
  uint32_t frame_expected_len;
  uint8_t frame_digits;
  bool frame_reading_body;
  uint8_t *frame_body_buf;
  size_t frame_body_off;
  size_t frame_body_cap;

  femu_worker_logs_t worker_logs, starting_worker_logs;
  femu_ui_history_t ui_history, ui_dead_letters;
  uint64_t ui_sequence, ui_last_history;
  uint64_t next_ui_event_id;

  /* Worker `stderr_fd` diagnostic line buffer */
  char stderr_line[4096];
  size_t stderr_len;

  /* An ordinary handler that timed out may still owe a reply and occupy a worker slot. */
  rt_late_event_t late_events[FEMU_FN_MAX_ACTIVE_RECORDS];
  uint32_t late_event_count;

  /* Pending `clock:runDue` IPC reply */
  bool waiting_clock_ran;
  uint64_t clock_request;
  char clock_invocation[48];
  fn_dynbuf_t *clock_report; /* Borrowed for the duration of a synchronous drain. */
  bool clock_failed;

  /* Restart storm limiter (`<= 5` auto-restarts in `30s`) */
  uint64_t restart_window_start_ms;
  uint32_t restarts_in_window;

  /* Event sequence counters for deterministic IDs */
  uint64_t next_fs_event_seq;
  uint64_t next_st_event_seq;
  uint64_t next_auth_event_seq;
  uint64_t pubsub_message_position;
  uint64_t pubsub_message_step;
  uint64_t next_sched_event_seq;
  uint64_t schedule_suffix;
  bool catch_up_clock_sampled;
  bool catch_up_backlog_pending;
  int64_t catch_up_clock_ms;
  uint64_t schedule_overlap_rejected;
  rt_causal_entry_t causal[RT_CAUSAL_RETENTION];
  uint32_t causal_head;
  uint32_t causal_count;
  uint64_t causal_evicted;
  uint64_t causal_reset_gaps;

  /* Two-phase atomic trigger staging transaction for Firestore / Storage / Auth mutations */
  bool has_staged_tx;
  femu_fn_outbox_tx_t staged_tx;
  uint64_t staged_fs_seq;
  uint64_t staged_st_seq;
  uint64_t staged_auth_seq;
  rt_auth_pending_t *auth_pending_staged;
  rt_auth_pending_t *auth_pending_head;
  rt_auth_pending_t *auth_pending_tail;
  uint32_t auth_pending_count;
  const char *auth_drop_staged;
  uint64_t auth_deferred_total;
  uint64_t auth_dropped_total;

  /* Non-blocking upstream HTTP/Callable proxy slots & active Blocking Auth depth */
  uint32_t active_http_count;
  uint32_t active_blocking_count;
  uint64_t trigger_generation;
  femu_fn_http_proxy_t proxies[FEMU_FN_MAX_HTTP_PROXIES];
};

const femu_fn_registry_t *femu_fn_runtime_registry(const femu_fn_runtime_t *rt) {
  return &rt->registry;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
const femu_fn_registry_t *femu_fn_test_registry(const femu_fn_runtime_t *rt) {
  return femu_fn_runtime_registry(rt);
}

const femu_fn_outbox_t *femu_fn_test_outbox(const femu_fn_runtime_t *rt) {
  return &rt->outbox;
}
#endif

/* Distinct pointer tags inside `rt` for `femu_event_loop_t` dispatch: */
#define RT_TAG_STDIN(rt)  ((void *)&(rt)->stdin_fd)
#define RT_TAG_STDOUT(rt) ((void *)&(rt)->stdout_fd)
#define RT_TAG_STDERR(rt) ((void *)&(rt)->stderr_fd)

/* Whether the daemon runs the strict profile (production's behaviour where the official emulator differs). */
static bool rt_strict(const femu_fn_runtime_t *rt) {
  return rt->srv->services.profile.kind == FEMU_PROFILE_STRICT;
}

/* --- Dynamic Byte/String Builder --- */

static void fn_db_init(fn_dynbuf_t *b, size_t init_cap) {
  b->buf = init_cap > 0U ? (char *)malloc(init_cap) : NULL;
  b->len = 0U;
  b->cap = b->buf ? init_cap : 0U;
  b->oom = (init_cap > 0U && !b->buf);
  if (b->buf) b->buf[0] = '\0';
}

static void fn_db_free(fn_dynbuf_t *b) {
  free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static bool fn_db_reserve(fn_dynbuf_t *b, size_t add) {
  if (b->oom) return false;
  uint64_t extra;
  uint32_t plan = femu_fn_rt_reservation(b->len, add, b->cap, SIZE_MAX, &extra);
  if (plan == 0U) return true;
  uint64_t ncap = b->cap;
  if (plan == 2U || femu_fn_rt_grow_cap(b->len, extra, b->cap, 256U, SIZE_MAX, &ncap) != 1U) {
    b->oom = true;
    return false;
  }
  char *nb = (char *)realloc(b->buf, (size_t)ncap);
  if (!nb) {
    b->oom = true;
    return false;
  }
  b->buf = nb;
  b->cap = (size_t)ncap;
  return true;
}

static void fn_db_append(fn_dynbuf_t *b, const char *s, size_t n) {
  if (n == 0U || !fn_db_reserve(b, n)) return;
  memcpy(b->buf + b->len, s, n);
  b->len += n;
  b->buf[b->len] = '\0';
}

static void fn_db_puts(fn_dynbuf_t *b, const char *s) {
  if (!s) return;
  fn_db_append(b, s, strlen(s));
}

static void fn_db_put_json_str(fn_dynbuf_t *b, const char *s, size_t n) {
  fn_db_append(b, "\"", 1U);
  size_t i = 0U;
  while (i < n) {
    size_t run = femu_fn_rt_json_run((const uint8_t *)s, i, n);
    fn_db_append(b, s + i, run - i);
    if (run == n) break;
    unsigned char c = (unsigned char)s[run];
    uint32_t escape = femu_fn_rt_json_escape(c);
    if (escape == 117U) {
      char esc[8];
      (void)snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
      fn_db_puts(b, esc);
    } else {
      char pair[2] = {'\\', (char)escape};
      fn_db_append(b, pair, 2U);
    }
    i = run + 1U;
  }
  fn_db_append(b, "\"", 1U);
}

static void fn_db_printf(fn_dynbuf_t *b, const char *fmt, ...) {
  char tmp[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n <= 0) return;
  if ((size_t)n < sizeof(tmp)) {
    fn_db_append(b, tmp, (size_t)n);
    return;
  }
  if (!fn_db_reserve(b, (size_t)n)) return;
  va_start(ap, fmt);
  (void)vsnprintf(b->buf + b->len, (size_t)n + 1U, fmt, ap);
  va_end(ap);
  b->len += (size_t)n;
}

/* --- Clock & Monotonic Helpers --- */

static uint64_t rt_mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return femu_fn_rt_clock_ms((uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

static femu_i128_t rt_mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

static int64_t rt_log_ms(const femu_fn_runtime_t *rt) {
  return (int64_t)(femu_i128_to_native(femu_vclock_sample(&rt->srv->clock, rt_mono_ns())) / 1000000);
}

static uint64_t rt_now_virtual_ms(const femu_fn_runtime_t *rt) {
  return femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(femu_vclock_sample(&rt->srv->clock, rt_mono_ns())));
}

static uint64_t rt_task_now_ms(const femu_fn_runtime_t *rt) {
  if (!rt->srv->functions_tasks_virtual) return rt_mono_ms();
  femu_u128_t elapsed = femu_vclock_elapsed_nanos(&rt->srv->clock, rt_mono_ns());
  return femu_fn_rt_elapsed_ms(elapsed.hi, elapsed.lo);
}

static femu_u128_t rt_task_stats_now(const femu_fn_runtime_t *rt) {
  femu_i128_t monotonic = rt_mono_ns();
  return rt->srv->functions_tasks_virtual ? femu_vclock_elapsed_nanos(&rt->srv->clock, monotonic)
                                          : (femu_u128_t){.hi = (uint64_t)monotonic.hi, .lo = monotonic.lo};
}

static unsigned __int128 rt_task_rate_now(const femu_fn_runtime_t *rt) {
  femu_u128_t now = rt_task_stats_now(rt);
  return ((unsigned __int128)now.hi << 64) | now.lo;
}

static void rt_task_rates_reset(femu_fn_runtime_t *rt) {
  unsigned __int128 now = rt_task_rate_now(rt);
  rt->task_next_queue = 0U;
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    femu_fn_task_rate_init(&rt->task_rates[i],
        rt->task_definitions[i].task_queue.max_dispatches_per_second, rt_strict(rt), now);
  }
}

static femu_i128_t rt_task_wall_time(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return femu_i128_zero();
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

static femu_i128_t rt_task_schedule_clock(const femu_fn_runtime_t *rt, femu_i128_t logical) {
  return rt_strict(rt) && !rt->srv->functions_tasks_virtual ? rt_task_wall_time() : logical;
}

static void rt_format_rfc3339_ms_cut(femu_i128_t inst, char out[40]) {
  char full[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(inst, false, full, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00.000Z");
    return;
  }
  /* `full` is `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` or `YYYY-MM-DDTHH:MM:SSZ` */
  const char *dot = strchr(full, '.');
  const char *z = strchr(full, 'Z');
  if (!z) {
    snprintf(out, 40U, "%s", full);
    return;
  }
  if (!dot) {
    size_t base_len = (size_t)(z - full);
    snprintf(out, 40U, "%.*s.000Z", (int)base_len, full);
    return;
  }
  size_t base_len = (size_t)(dot - full);
  const uint8_t *frac = (const uint8_t *)dot + 1;
  size_t frac_len = dot + 1 < z ? (size_t)(z - (dot + 1)) : 0U;
  char d0 = (char)femu_fn_rt_frac_digit(frac, frac_len, 0U);
  char d1 = (char)femu_fn_rt_frac_digit(frac, frac_len, 1U);
  char d2 = (char)femu_fn_rt_frac_digit(frac, frac_len, 2U);
  snprintf(out, 40U, "%.*s.%c%c%cZ", (int)base_len, full, d0, d1, d2);
}

static void rt_format_rfc3339_short_frac(femu_i128_t inst, size_t precision, char out[40]) {
  char full[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(inst, false, full, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00Z");
    return;
  }
  const char *dot = strchr(full, '.');
  const char *z = strchr(full, 'Z');
  if (!dot || !z) {
    snprintf(out, 40U, "%s", full);
    return;
  }
  const uint8_t *frac = (const uint8_t *)dot + 1;
  size_t frac_len = (size_t)femu_fn_rt_clip((uint64_t)(z - (dot + 1)), precision);
  if (frac_len > 6U) frac_len = femu_fn_rt_trim_byte(frac, 6U, frac_len, (uint8_t)'0');
  frac_len = femu_fn_rt_frac_cut(frac, frac_len, frac_len);
  size_t base_len = (size_t)(dot - full);
  if (frac_len == 0U) {
    snprintf(out, 40U, "%.*sZ", (int)base_len, full);
  } else {
    snprintf(out, 40U, "%.*s.%.*sZ", (int)base_len, full, (int)frac_len, dot + 1);
  }
}

static bool rt_fill_random_secret(char out_hex[65]) {
  uint8_t raw[32];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  femu_fn_rt_secret_hex(raw, (uint8_t *)out_hex);
  return true;
}

/* Queued events are compact objects without a traceparent. Append the extension only to this attempt's frame. */
static bool rt_append_delivery_event(fn_dynbuf_t *frame, const femu_fn_event_record_t *rec, bool strict) {
  const char *event = rec->event_json;
  size_t len = rec->event_json_len;
  if (!femu_fn_event_trace_enabled(strict, rec->generation, strcmp(rec->trigger_type, "remoteConfig") == 0)) {
    fn_db_append(frame, event, len);
    return !frame->oom;
  }
  size_t prefix = femu_fn_event_trace_prefix((const uint8_t *)event, len);
  if (prefix == 0U) return false;

  /* Disjoint slices of one fresh draw supply a 128-bit trace ID and a 64-bit parent ID. */
  char hex[65];
  do {
    if (!rt_fill_random_secret(hex)) return false;
  } while (!femu_fn_event_trace_nonzero((const uint8_t *)hex, 32U) ||
           !femu_fn_event_trace_nonzero((const uint8_t *)hex + 32U, 16U));

  fn_db_append(frame, event, prefix);
  fn_db_printf(frame, "%s\"traceparent\":\"00-%.32s-%.16s-01\"}", prefix == 1U ? "" : ",", hex, hex + 32U);
  return !frame->oom;
}

/* --- Worker Stdio Framing & Process Lifecycle --- */

static void rt_flush_ipc_writes(femu_fn_runtime_t *rt) {
  if (rt->stdin_fd < 0) return;
  while (rt->ipc_wpos < rt->ipc_wlen) {
    ssize_t w = write(rt->stdin_fd, rt->ipc_wbuf + rt->ipc_wpos, rt->ipc_wlen - rt->ipc_wpos);
    uint32_t wrote = femu_fn_rt_write_step((int64_t)w, w < 0 && errno == EINTR,
                                           w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (wrote == 1U) continue;
    if (wrote == 2U) {
      (void)femu_event_loop_mod(&rt->srv->loop, rt->stdin_fd, FEMU_EV_WRITE, RT_TAG_STDIN(rt));
      return;
    }
    if (wrote == 3U || !femu_fn_rt_advance_write(rt->ipc_wlen, (size_t)w, &rt->ipc_wpos)) {
      femu_event_loop_del(&rt->srv->loop, rt->stdin_fd);
      femu_fd_close_safe(&rt->stdin_fd);
      return;
    }
  }
  rt->ipc_wpos = 0U;
  rt->ipc_wlen = 0U;
  femu_event_loop_del(&rt->srv->loop, rt->stdin_fd);
}

static bool rt_send_ipc_json(femu_fn_runtime_t *rt, const char *json_str, size_t json_len) {
  if (!femu_fn_rt_frame_admits(rt->stdin_fd >= 0, json_len, FEMU_FN_MAX_FRAME_BYTES)) {
    return false;
  }
  char hdr[32];
  int hlen = snprintf(hdr, sizeof(hdr), "%zu\n", json_len);
  uint64_t keep, start, end;
  if (!femu_fn_rt_frame_layout(rt->ipc_wlen, rt->ipc_wpos, hlen, sizeof(hdr), json_len, SIZE_MAX,
                               &keep, &start, &end)) return false;

  if (rt->ipc_wpos > 0U) {
    if (keep > 0U) memmove(rt->ipc_wbuf, rt->ipc_wbuf + rt->ipc_wpos, (size_t)keep);
    rt->ipc_wlen = (size_t)keep;
    rt->ipc_wpos = 0U;
  }
  uint64_t ncap = rt->ipc_wcap;
  uint32_t room = femu_fn_rt_grow_cap(keep, end - keep, rt->ipc_wcap, 16384U, (uint64_t)SIZE_MAX, &ncap);
  if (room == 2U) return false;
  if (room == 1U) {
    uint8_t *nb = (uint8_t *)realloc(rt->ipc_wbuf, (size_t)ncap);
    if (!nb) return false;
    rt->ipc_wbuf = nb;
    rt->ipc_wcap = (size_t)ncap;
  }
  memcpy(rt->ipc_wbuf + rt->ipc_wlen, hdr, (size_t)hlen);
  memcpy(rt->ipc_wbuf + (size_t)start, json_str, json_len);
  rt->ipc_wlen = (size_t)end;

  /* Attempt immediate non-blocking flush; register `FEMU_EV_WRITE` only if backpressured. */
  while (rt->ipc_wpos < rt->ipc_wlen) {
    ssize_t w = write(rt->stdin_fd, rt->ipc_wbuf + rt->ipc_wpos, rt->ipc_wlen - rt->ipc_wpos);
    uint32_t wrote = femu_fn_rt_write_step((int64_t)w, w < 0 && errno == EINTR,
                                           w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (wrote != 0U) {
      if (wrote == 1U) continue;
      if (wrote == 2U) {
        (void)femu_event_loop_add(&rt->srv->loop, rt->stdin_fd, FEMU_EV_WRITE, RT_TAG_STDIN(rt));
        (void)femu_event_loop_mod(&rt->srv->loop, rt->stdin_fd, FEMU_EV_WRITE, RT_TAG_STDIN(rt));
        return true;
      }
      return false;
    }
    if (!femu_fn_rt_advance_write(rt->ipc_wlen, (size_t)w, &rt->ipc_wpos)) return false;
  }
  rt->ipc_wpos = 0U;
  rt->ipc_wlen = 0U;
  return true;
}

/* Include pending connects and reentrant Blocking Auth calls in the lifetime of the listener. */
static void rt_python_acquire(femu_fn_runtime_t *rt, rt_python_lease_t *lease) {
  if (!rt->is_python) return;
  lease->generation = rt->python_generation;
  lease->next = rt->python_leases;
  rt->python_leases = lease;
}

static void rt_python_drain(femu_fn_runtime_t *rt, uint64_t generation) {
  if (!femu_fn_rt_drain_due(generation, rt->python_generation, rt->hello_received)) return;
  for (rt_python_lease_t *it = rt->python_leases; it; it = it->next)
    if (it->generation == generation) return;
  char frame[96];
  int n = snprintf(frame, sizeof frame, "{\"type\":\"python:drain\",\"generation\":%" PRIu64 "}", generation);
  if (n > 0 && femu_fn_rt_printed(n, sizeof frame)) (void)rt_send_ipc_json(rt, frame, (size_t)n);
}

static void rt_python_release(femu_fn_runtime_t *rt, rt_python_lease_t *lease) {
  if (!rt->is_python) return;
  rt_python_lease_t **link = &rt->python_leases;
  while (*link && *link != lease) link = &(*link)->next;
  if (*link) {
    *link = lease->next;
    rt_python_drain(rt, lease->generation);
  }
}

static void rt_proxy_close_slot(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  if (!px->active) return;
  if (px->fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, px->fd);
    femu_fd_close_safe(&px->fd);
  }
  rt_python_release(rt, &px->lease);
  free(px->req_buf);
  free(px->rewrite_path);
  free(px->resp_buf);
  memset(px, 0, sizeof(*px));
  px->fd = -1;
  if (rt->active_http_count > 0U) rt->active_http_count--;
}

static void rt_send_http_text(femu_fn_runtime_t *rt,
                              femu_conn_t *c,
                              uint16_t status,
                              const char *reason,
                              const char *content_type,
                              const char *body,
                              size_t body_len,
                              bool keep_alive);

static void rt_bad_runner_response(femu_fn_runtime_t *rt, femu_conn_t *c, bool keep_alive) {
  static const char message[] = "malformed response from the functions runner";
  rt_send_http_text(rt, c, 502U, "Bad Gateway", "text/plain; charset=utf-8", message, sizeof(message) - 1U, keep_alive);
}

static void rt_abort_all_http_proxies(femu_fn_runtime_t *rt, bool worker_died) {
  bool closing_down = rt->shutting_down || (rt->srv && rt->srv->stop_requested);
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    femu_fn_http_proxy_t *px = &rt->proxies[i];
    if (!px->active) continue;
    femu_conn_t *c = px->client_conn;
    uint32_t plan = femu_fn_rt_abort_plan(closing_down, px->client_keep_alive, worker_died);
    bool ka = (plan & 4U) != 0U;
    rt_proxy_close_slot(rt, px);
    if (c && c->active) {
      c->paused_fn_proxy = false;
      if ((plan & 1U) != 0U) rt_bad_runner_response(rt, c, ka);
      else femu_server_send_conn_json(rt->srv, c, 500U, "Internal Server Error", "{\"code\":\"ECONNRESET\"}", ka);
      if ((plan & 8U) != 0U) {
        femu_server_resume_conn(rt->srv, c);
      }
    }
  }
}

static femu_worker_logs_t *rt_current_worker_log_input(femu_fn_runtime_t *rt) {
  return rt->hello_received ? &rt->worker_logs : &rt->starting_worker_logs;
}

static void rt_adopt_worker_logs(femu_fn_runtime_t *rt) {
  femu_worker_logs_start(&rt->worker_logs);
  uint64_t identity = rt->worker_logs.runner;
  rt->worker_logs = rt->starting_worker_logs;
  rt->worker_logs.runner = identity;
  rt->starting_worker_logs = (femu_worker_logs_t){0};
}

static void rt_stop_worker(femu_fn_runtime_t *rt) {
  femu_worker_logs_destroy(&rt->starting_worker_logs);
  if (rt->stdin_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stdin_fd);
    femu_fd_close_safe(&rt->stdin_fd);
  }
  if (rt->stdout_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stdout_fd);
    femu_fd_close_safe(&rt->stdout_fd);
  }
  if (rt->stderr_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stderr_fd);
    femu_fd_close_safe(&rt->stderr_fd);
  }
  rt->ipc_wpos = 0U;
  rt->ipc_wlen = 0U;
  rt->frame_expected_len = 0U;
  rt->frame_digits = 0U;
  rt->frame_reading_body = false;
  rt->frame_body_off = 0U;
  rt->stderr_len = 0U;
  free(rt->pending_manifest);
  rt->pending_manifest = NULL;
  rt->hello_received = false;
  rt->planned_current_worker = false;
  rt->worker_http_port = 0U;
  rt->late_event_count = 0U;
  rt->waiting_clock_ran = false;

  if (femu_fn_rt_pid_live(rt->worker_pid)) {
    pid_t pid = rt->worker_pid;
    pid_t pgid = femu_fn_rt_worker_group(rt->worker_pid, rt->worker_pgid);
    int status = 0;
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == 0) {
      (void)kill(-pgid, SIGTERM);
      uint64_t deadline = rt_mono_ms() + 250ULL;
      while (rt_mono_ms() < deadline) {
        r = waitpid(pid, &status, WNOHANG);
        if (r != 0) break;
        struct timespec req = {0, 5000000L}; /* 5ms */
        nanosleep(&req, NULL);
      }
      if (r == 0) {
        (void)kill(-pgid, SIGKILL);
        for (;;) {
          r = waitpid(pid, &status, 0);
          if (r >= 0 || errno != EINTR) break;
        }
      }
    }
    /* Ensure any descendant still in the worker's dedicated process group is reaped/terminated. */
    (void)kill(-pgid, SIGKILL);
  }
  /* Also reap any detached per-function worker process groups in case the supervisor died abruptly. */
  for (uint32_t i = 0U; i < FEMU_FN_MAX_FUNCTIONS; i++) {
    if (femu_fn_rt_pid_live(rt->worker_pgids[i])) {
      (void)kill(-rt->worker_pgids[i], SIGKILL);
      rt->worker_pgids[i] = 0;
    }
  }
  for (size_t i = 0U; i < rt->detached_pgid_count; i++) {
    if (femu_fn_rt_pid_live(rt->detached_pgids[i])) (void)kill(-rt->detached_pgids[i], SIGKILL);
  }
  rt->detached_pgid_count = 0U;
  rt->worker_pid = -1;
  rt->worker_pgid = -1;
}

static bool rt_daemon_route(const char *key) {
  static const char *const k_daemon_routes[] = {
      "FIREBASE_LOGGING_EMULATOR_HOST", "FIREEMU_APP_CHECK_EMULATOR_HOST", "FIREEMU_APP_CHECK_JWKS_URL", "FIREEMU_APP_CHECK_ADMIN",
      "FIREEMU_AUTH_BLOCKING_JWKS", "FIREEMU_HTTP_PROFILE", "CLOUD_TASKS_EMULATOR_HOST", "FIREEMU_DATE_MODE",
  };
  size_t key_len = strlen(key);
  for (size_t i = 0; i < sizeof k_daemon_routes / sizeof *k_daemon_routes; ++i) {
    if (femu_fn_rt_bytes_eq((const uint8_t *)key, key_len, (const uint8_t *)k_daemon_routes[i],
                            strlen(k_daemon_routes[i]))) return true;
  }
  return false;
}

static bool rt_spawn_worker(femu_fn_runtime_t *rt, char *err_buf, size_t err_cap) {
  rt_stop_worker(rt);
  if (!rt_fill_random_secret(rt->runner_secret)) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "failed generating runner secret");
    return false;
  }

  char executable[PATH_MAX];
  bool custom = rt->runner_argv != NULL;
  bool resolved = false;
  uint32_t program = femu_fn_rt_worker_program(custom, rt->supervise_sources, rt->is_python, rt->resolved_node[0] != '\0');
  if (program == 0U) {
    resolved = femu_resolve_custom_runner(rt->runner_argv[0], rt->functions_dir, executable);
  } else if (program == 1U) {
    strcpy(executable, rt->python.interpreter);
    resolved = true;
  } else if (program == 2U) {
    strcpy(executable, rt->resolved_node);
    resolved = true;
  } else {
    femu_node_location_t node;
    resolved = femu_find_worker_node(&node);
    if (resolved) {
      strcpy(executable, node.path);
      strcpy(rt->resolved_node, node.path);
    }
  }
  if (!resolved) {
    if (err_buf && err_cap > 0U) {
      snprintf(err_buf, err_cap, "%s", custom ? "functions.runner executable not found in PATH"
                                             : "node executable not found in PATH");
    }
    return false;
  }
  bool isolated = femu_function_workers(rt->srv->services.profile.functions_isolation_function, custom);
  static char *const k_modes[] = {NULL, "--isolate", "--sources", "--sources-isolated"};
  char *mode = k_modes[femu_fn_rt_worker_mode(rt->supervise_sources, isolated)];
  char *default_argv[] = {executable, rt->runner_script, "--source", rt->functions_dir, mode, NULL};
  char *inspector = rt->srv->services.profile.functions_inspector;
  char *debug_argv[] = {executable, inspector, rt->runner_script, "--source", rt->functions_dir, mode, NULL};
  char *python_argv[7];
  if (rt->is_python) {
    femu_python_argv(&rt->python, rt->runner_script, rt->functions_dir, python_argv);
    python_argv[5] = rt->sources[0].name;
  }
  char **const commands[] = {python_argv, rt->runner_argv, debug_argv, default_argv};
  char **argv_exec = commands[femu_fn_rt_worker_command(rt->is_python, custom, rt->supervise_sources, *inspector != '\0')];

  int p_in[2] = {-1, -1};
  int p_out[2] = {-1, -1};
  int p_err[2] = {-1, -1};
  if (pipe(p_in) != 0 || pipe(p_out) != 0 || pipe(p_err) != 0) {
    if (p_in[0] >= 0) { close(p_in[0]); close(p_in[1]); }
    if (p_out[0] >= 0) { close(p_out[0]); close(p_out[1]); }
    if (p_err[0] >= 0) { close(p_err[0]); close(p_err[1]); }
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "pipe() failed");
    return false;
  }

  /* Build sanitized environment array (`env_clear` + strict allowlist + emulator vars + user `.env`). */
  size_t max_envs = 80U + rt->user_env.count;
  char **envp = (char **)calloc(max_envs + 1U, sizeof(char *));
  if (!envp) {
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    close(p_err[0]); close(p_err[1]);
    return false;
  }
  size_t ecnt = 0U;

  static const char *const k_host_allow[] = {
      "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
      "TZ", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
  };
  for (size_t i = 0U; i < sizeof(k_host_allow) / sizeof(k_host_allow[0]); i++) {
    if (rt->is_python && (!strcmp(k_host_allow[i], "PATH") || !strcmp(k_host_allow[i], "TZ"))) continue;
    const char *v = getenv(k_host_allow[i]);
    if (v) {
      size_t need = strlen(k_host_allow[i]) + 1U + strlen(v) + 1U;
      char *kv = (char *)malloc(need);
      if (kv) {
        snprintf(kv, need, "%s=%s", k_host_allow[i], v);
        envp[ecnt++] = kv;
      }
    }
  }

  if (rt->is_python) {
    const char *path = getenv("PATH");
    char *vars[6] = {0};
    if (asprintf(&vars[0], "PATH=%s/bin%s%s", rt->python.venv, path ? ":" : "", path ? path : "") < 0 ||
        asprintf(&vars[1], "VIRTUAL_ENV=%s", rt->python.venv) < 0 ||
        asprintf(&vars[2], "PYTHONPATH=%s", rt->functions_dir) < 0 ||
        !(vars[3] = strdup("PYTHONUNBUFFERED=1")) || !(vars[4] = strdup("PYTHONDONTWRITEBYTECODE=1")) ||
        (*inspector && asprintf(&vars[5], "FIREEMU_PYTHON_INSPECT_PORT=%s", inspector + strlen("--inspect=")) < 0)) {
      for (size_t i = 0; i < 5; ++i) free(vars[i]);
      for (size_t i = 0; i < ecnt; ++i) free(envp[i]);
      free(envp);
      close(p_in[0]); close(p_in[1]);
      close(p_out[0]); close(p_out[1]);
      close(p_err[0]); close(p_err[1]);
      return false;
    }
    for (size_t i = 0; i < 6 && vars[i]; ++i) envp[ecnt++] = vars[i];
  }

  const uint16_t auth_port = femu_selected_port(rt->srv->auth_disabled, rt->srv->bound_http_port);
  const uint16_t firestore_port = rt->srv->bound_firestore_port;
  const uint16_t storage_port = femu_fn_worker_storage_port(
      rt->srv->services.storage_disabled, rt->srv->bound_storage_port, rt->srv->bound_firestore_port);

  /* Build JSON object of `.secret.local` entries for `FIREEMU_LOCAL_SECRETS_JSON` */
  fn_dynbuf_t sec_json;
  fn_db_init(&sec_json, 128U);
  fn_db_puts(&sec_json, "{");
  bool first_sec = true;
  /* These routes belong to this daemon, whether or not App Check is served: a value from the user's dotenv files
   * never reaches the runner (reference `functions.rs` `is_app_check_route`). */
  for (size_t i = 0U; !rt->is_python && i < rt->user_env.count; i++) {
    const femu_fn_env_entry_t *e = &rt->user_env.entries[i];
    if (rt_daemon_route(e->key)) continue;
    if (e->is_secret) {
      if (!first_sec) fn_db_puts(&sec_json, ",");
      first_sec = false;
      fn_db_put_json_str(&sec_json, e->key, strlen(e->key));
      fn_db_puts(&sec_json, ":");
      fn_db_put_json_str(&sec_json, e->value, strlen(e->value));
    } else if (femu_fn_worker_keep_dotenv_host(strcmp(e->key, "FIRESTORE_EMULATOR_HOST") == 0, firestore_port,
                                                strcmp(e->key, "STORAGE_EMULATOR_HOST") == 0, storage_port)) {
      size_t need = strlen(e->key) + 1U + strlen(e->value) + 1U;
      char *kv = (char *)malloc(need);
      if (kv) {
        snprintf(kv, need, "%s=%s", e->key, e->value);
        envp[ecnt++] = kv;
      }
    }
  }
  fn_db_puts(&sec_json, "}");

  femu_i128_t mono = rt_mono_ns();
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, mono);
  femu_u128_t now_el = femu_vclock_elapsed_nanos(&rt->srv->clock, mono);
  char inst_dec[48];
  char el_dec[48];
  rt_format_i128_decimal(now_inst.hi, now_inst.lo, (uint8_t *)inst_dec);
  rt_format_u128_decimal(now_el.hi, now_el.lo, false, (uint8_t *)el_dec);

  /* Includes the Python supervisor and App Check routes. */
  char fixed_vars[40][512];
  size_t n_fixed = 0U;
  snprintf(fixed_vars[n_fixed++], 512U, "FUNCTIONS_EMULATOR=true");
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_RUNNER=1");
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_RUNNER_SECRET=%s", rt->runner_secret);
  /* The profile the runner serves HTTP under (reference runner `FIREEMU_HTTP_PROFILE`): the strict profile leaves the
   * SDK's `enableCors` off and answers a body the parser refuses with production's page. */
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_HTTP_PROFILE=%s", rt_strict(rt) ? "strict" : "emulator");
  snprintf(fixed_vars[n_fixed++], 512U, "GCLOUD_PROJECT=%s", rt->srv->project_id);
  snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_CLOUD_PROJECT=%s", rt->srv->project_id);
  const char *project = rt->srv->project_id;
  const char *suffix = femu_storage_default_suffix(rt_strict(rt), rt->srv->services.storage_settings);
  if (rt->is_python) {
    snprintf(fixed_vars[n_fixed++], 512U,
             "FIREBASE_CONFIG={\"projectId\":\"%s\",\"storageBucket\":\"%s.%s\",\"databaseURL\":\"https://%s-default-rtdb.firebaseio.com\"}",
             project, project, suffix, project);
  } else {
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_CONFIG={\"projectId\":\"%s\",\"storageBucket\":\"%s.%s\"}",
             project, project, suffix);
  }
  char host_buf[64];
  if (firestore_port != 0U) {
    const char *h = femu_server_connect_host(rt->srv->bind_hosts.firestore, host_buf);
    snprintf(fixed_vars[n_fixed++], 512U, "FIRESTORE_EMULATOR_HOST=%s:%u", h, (unsigned)firestore_port);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_FIRESTORE_EMULATOR_ADDRESS=%s:%u", h, (unsigned)firestore_port);
  }
  if (auth_port != 0U) {
    const char *h = femu_server_connect_host(rt->srv->bind_hosts.auth, host_buf);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_AUTH_EMULATOR_HOST=%s:%u", h, (unsigned)auth_port);
  }
  if (storage_port != 0U) {
    const char *sh = rt->srv->bound_storage_port != 0U ? rt->srv->bind_hosts.storage : rt->srv->bind_hosts.firestore;
    const char *h = femu_server_connect_host(sh, host_buf);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_STORAGE_EMULATOR_HOST=%s:%u", h, (unsigned)storage_port);
    snprintf(fixed_vars[n_fixed++], 512U, "STORAGE_EMULATOR_HOST=http://%s:%u", h, (unsigned)storage_port);
  }
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_FUNCTIONS_HOST=%s:%u",
           femu_server_connect_host(rt->srv->bind_hosts.functions, host_buf), (unsigned)rt->srv->bound_functions_port);
  if (rt->srv->bound_product_port[FEMU_PRODUCT_TASKS] != 0U) {
    snprintf(fixed_vars[n_fixed++], 512U, "CLOUD_TASKS_EMULATOR_HOST=%s:%u",
             femu_server_connect_host(rt->srv->bind_hosts.tasks, host_buf),
             (unsigned)rt->srv->bound_product_port[FEMU_PRODUCT_TASKS]);
  }
  if (rt->srv->bound_product_port[FEMU_PRODUCT_EVENTARC] != 0U) {
    snprintf(fixed_vars[n_fixed++], 512U, "CLOUD_EVENTARC_EMULATOR_HOST=http://%s:%u",
             femu_server_connect_host(rt->srv->bind_hosts.eventarc, host_buf),
             (unsigned)rt->srv->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  }
  snprintf(fixed_vars[n_fixed++], 512U, "CLOUDSDK_CONFIG=%s/gcloud", rt->sandbox_dir);
  snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_APPLICATION_CREDENTIALS=%s/no-credentials.json", rt->sandbox_dir);
  if (rt->is_python) {
    if (rt->srv->blocking_kid[0])
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_AUTH_BLOCKING_JWKS=%s", rt->srv->blocking_jwks);
    snprintf(fixed_vars[n_fixed++], 512U, "METADATA_SERVER_DETECTION=none");
    snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_CLOUD_QUOTA_PROJECT=%s", rt->srv->project_id);
    snprintf(fixed_vars[n_fixed++], 512U, "K_REVISION=1");
    snprintf(fixed_vars[n_fixed++], 512U, "PORT=80");
    snprintf(fixed_vars[n_fixed++], 512U, "TZ=UTC");
    if (rt->srv->bound_product_port[FEMU_PRODUCT_DATABASE])
      snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_DATABASE_EMULATOR_HOST=%s:%u",
               femu_server_connect_host(rt->srv->bind_hosts.database, host_buf),
               (unsigned)rt->srv->bound_product_port[FEMU_PRODUCT_DATABASE]);
    if (rt->srv->bound_product_port[FEMU_PRODUCT_PUBSUB])
      snprintf(fixed_vars[n_fixed++], 512U, "PUBSUB_EMULATOR_HOST=%s:%u",
               femu_server_connect_host(rt->srv->bind_hosts.pubsub, host_buf),
               (unsigned)rt->srv->bound_product_port[FEMU_PRODUCT_PUBSUB]);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_SANDBOX=%s", rt->sandbox_dir);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_WATCH=1");
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_ISOLATE=%d", isolated);
    snprintf(fixed_vars[n_fixed++], 512U,
             "FIREEMU_CLOCK_JSON={\"date\":\"%s\",\"instantNanos\":\"%s\",\"elapsedNanos\":\"%s\",\"following\":%s}",
             rt->srv->functions_date_virtual ? "virtual" : "real", inst_dec, el_dec,
             rt->srv->clock.following ? "true" : "false");
  }
  if (rt->srv->bound_product_port[FEMU_HUB_SLOT])
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_EMULATOR_HUB=%s:%u",
             femu_server_connect_host(rt->srv->bind_hosts.hub, host_buf),
             (unsigned)rt->srv->bound_product_port[FEMU_HUB_SLOT]);
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_CLOCK_MODE=virtual");
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_TIMERS_MODE=%s", rt->srv->functions_timers_virtual ? "virtual" : "real");
  if (rt->srv->functions_date_configured) {
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_DATE_MODE=%s", rt->srv->functions_date_virtual ? "virtual" : "real");
  }
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_CLOCK_INSTANT_NANOS=%s", inst_dec);
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_CLOCK_ELAPSED_NANOS=%s", el_dec);
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_CLOCK_FOLLOWING=%d", rt->srv->clock.following ? 1 : 0);
  if (femu_appcheck_is_served(rt->srv->services.appcheck)) {
    /* The daemon owns the question and the answer; the runner only asks (reference `functions.rs`, and
     * `tools/runner-node/femu_admin_app_check.mjs`). Without App Check there are no tokens of this daemon to verify. */
    if (rt->is_python) {
      const char *host = femu_server_connect_host(rt->srv->bind_hosts.auth, host_buf);
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_EMULATOR_HOST=%s:%u", host, rt->srv->bound_http_port);
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_JWKS_URL=http://%s:%u/v1/jwks", host, rt->srv->bound_http_port);
    } else {
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_ADMIN=1");
    }
  }

  if (*rt->srv->logging_addr)
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_LOGGING_EMULATOR_HOST=%s", rt->srv->logging_addr);
  for (size_t i = 0U; i < n_fixed; i++) {
    envp[ecnt++] = strdup(fixed_vars[i]);
  }
  if (!first_sec && !sec_json.oom) {
    size_t slen = strlen("FIREEMU_LOCAL_SECRETS_JSON=") + sec_json.len + 1U;
    char *skv = (char *)malloc(slen);
    if (skv) {
      snprintf(skv, slen, "FIREEMU_LOCAL_SECRETS_JSON=%s", sec_json.buf);
      envp[ecnt++] = skv;
    }
  }
  fn_db_free(&sec_json);
  envp[ecnt] = NULL;

#ifdef _WIN32
  pid_t pid = femu_win_spawn(executable, argv_exec, envp, rt->functions_dir, p_in[0], p_out[1], p_err[1]);
#else
  /* Key preparation may be running on another thread; resolve the limit before the child calls execve. */
  long file_limit = sysconf(_SC_OPEN_MAX);
  int max_fd = femu_fn_rt_fd_limit(file_limit);
  pid_t pid = fork();
#endif
  if (pid < 0) {
    for (size_t i = 0U; i < ecnt; i++) free(envp[i]);
    free(envp);
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    close(p_err[0]); close(p_err[1]);
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "fork() failed");
    return false;
  }

#ifndef _WIN32
  if (pid == 0) {
    /* Dedicated worker process group so supervisor teardown kills all worker descendants cleanly. */
    if (femu_process_group_lead(0)) _exit(126); /* Outside its group, the worker would outlive the kill of `-pgid`. */
    (void)dup2(p_in[0], STDIN_FILENO);
    (void)dup2(p_out[1], STDOUT_FILENO);
    (void)dup2(p_err[1], STDERR_FILENO);

    for (int fd = 3; fd < max_fd; fd++) {
      (void)close(fd);
    }
    (void)chdir(rt->functions_dir);

    execve(executable, argv_exec, envp);
    _exit(127);
  }
#endif

  for (size_t i = 0U; i < ecnt; i++) free(envp[i]);
  free(envp);

  /* Also set the group in the parent to eliminate child startup race before signaling `-pgid`. */
#ifndef _WIN32
  (void)femu_process_group_lead(pid);
#endif

  close(p_in[0]);
  close(p_out[1]);
  close(p_err[1]);

  if (!femu_set_nonblocking_cloexec(p_in[1]) ||
      !femu_set_nonblocking_cloexec(p_out[0]) ||
      !femu_set_nonblocking_cloexec(p_err[0])) {
    close(p_in[1]);
    close(p_out[0]);
    close(p_err[0]);
    (void)kill(-pid, SIGKILL);
    (void)waitpid(pid, NULL, 0);
    return false;
  }

  rt->worker_pid = pid;
  rt->worker_pgid = pid;
  rt->stdin_fd = p_in[1];
  rt->stdout_fd = p_out[0];
  rt->stderr_fd = p_err[0];

  if (!femu_event_loop_add(&rt->srv->loop, rt->stdout_fd, FEMU_EV_READ, RT_TAG_STDOUT(rt)) ||
      !femu_event_loop_add(&rt->srv->loop, rt->stderr_fd, FEMU_EV_READ, RT_TAG_STDERR(rt))) {
    rt_stop_worker(rt);
    return false;
  }
  return true;
}

/* With App Check enabled, refuses a discovered codebase whose callable App Check contract cannot be honoured, as the
 * reference daemon does (`check_callable_app_check`, specification 13.4): the runner must report that it could read
 * the declared options, and no callable's options may be undetermined. Returns true (and the reason in `err`) to
 * refuse. Without App Check an undetermined callable is still served, fail-closed (it enforces and consumes). */
static bool rt_blocking_manifest_agrees(const femu_fn_registry_t *configured, const femu_fn_registry_t *discovered) {
  uint32_t next = 0U;
  for (uint32_t i = 0U; i < configured->count; i++) {
    const femu_fn_def_t *a = &configured->defs[i];
    if (a->kind != FEMU_FN_TRIG_AUTH_BLOCKING) continue;
    while (next < discovered->count && discovered->defs[next].kind != FEMU_FN_TRIG_AUTH_BLOCKING) next++;
    if (next == discovered->count) return false;
    const femu_fn_def_t *b = &discovered->defs[next++];
    if (!femu_fn_rt_blocking_same(strcmp(a->name, b->name) == 0, strcmp(a->region, b->region) == 0,
                                  (uint32_t)a->blocking_event, (uint32_t)b->blocking_event, a->blocking_id_token,
                                  b->blocking_id_token, a->blocking_access_token, b->blocking_access_token,
                                  a->blocking_refresh_token, b->blocking_refresh_token)) {
      return false;
    }
  }
  while (next < discovered->count && discovered->defs[next].kind != FEMU_FN_TRIG_AUTH_BLOCKING) next++;
  return next == discovered->count;
}

static bool rt_configured_manifest_agrees(const femu_fn_runtime_t *rt,
                                          femu_fn_registry_t *configured,
                                          const femu_fn_registry_t *discovered,
                                          char *err,
                                          size_t err_cap) {
  if (!rt_blocking_manifest_agrees(configured, discovered)) {
    snprintf(err, err_cap, "the configured functions manifest must match the discovered Blocking Auth hooks");
    return false;
  }

  bool appcheck = femu_appcheck_is_served(rt->srv->services.appcheck);
  for (uint32_t i = 0U; i < configured->count; i++) {
    femu_fn_def_t *a = &configured->defs[i];
    const femu_fn_def_t *b = femu_fn_registry_find(discovered, a->name);
    bool differ = b != NULL && (a->enforce_app_check != b->enforce_app_check ||
                                a->consume_app_check_token != b->consume_app_check_token ||
                                a->app_check_undetermined != b->app_check_undetermined);
    uint32_t verdict = femu_fn_rt_manifest_class(appcheck, (uint32_t)a->kind, b != NULL,
                                                 b != NULL ? (uint32_t)b->kind : 0U, differ);
    if (verdict == 1U) {
      snprintf(err, err_cap, "the configured functions manifest changes the HTTP classification of \"%s\"", a->name);
      return false;
    }
    if (verdict == 2U) {
      snprintf(err, err_cap, "the configured functions manifest gives callable \"%s\" App Check options that differ "
                             "from what the codebase declares", a->name);
      return false;
    }
    if (verdict == 3U) a->consume_app_check_token |= b->consume_app_check_token;
  }
  return true;
}

static bool rt_resolve_blocking_def(const femu_fn_registry_t *reg,
                                    const femu_profile_t *p,
                                    femu_fn_blocking_event_t ev,
                                    const femu_fn_def_t **out_def,
                                    char *err,
                                    size_t err_cap) {
  *out_def = NULL;
  if (!reg || !p) return true;
  if (!p->auth_blocking_functions_configured || !p->auth_blocking_triggers_present) {
    *out_def = femu_fn_registry_find_blocking(reg, ev);
    return true;
  }
  bool present = false;
  femu_slice_t want_fn = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t want_region = femu_slice_from_bytes(NULL, 0U);
  if (ev == FEMU_FN_BLOCK_BEFORE_CREATE) {
    present = p->auth_blocking_before_create_present;
    want_fn = p->auth_blocking_before_create_function;
    want_region = p->auth_blocking_before_create_region;
  } else if (ev == FEMU_FN_BLOCK_BEFORE_SIGN_IN) {
    present = p->auth_blocking_before_sign_in_present;
    want_fn = p->auth_blocking_before_sign_in_function;
    want_region = p->auth_blocking_before_sign_in_region;
  }
  if (!present) return true; /* explicitly disabled */
  const femu_fn_def_t *found = NULL;
  uint32_t match_count = 0U;
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *d = &reg->defs[i];
    if (femu_slice_eq(femu_slice_from_cstr(d->name), want_fn)) {
      if (!found) found = d;
      match_count++;
    }
  }
  int fn_shown = (int)femu_fn_rt_clip(want_fn.len, 120U);
  uint32_t choice = femu_fn_rt_blocking_choice(
      match_count, match_count == 1U && found->kind == FEMU_FN_TRIG_AUTH_BLOCKING && found->blocking_event == ev,
      want_region.len > 0U, match_count == 1U && femu_slice_eq(femu_slice_from_cstr(found->region), want_region));
  if (choice == 1U) {
    if (err && err_cap > 0U) {
      snprintf(err, err_cap, "auth.blockingFunctions: function %.*s was not found in the manifest",
               fn_shown, (const char *)want_fn.ptr);
    }
    return false;
  }
  if (choice == 2U) {
    if (err && err_cap > 0U) {
      snprintf(err, err_cap, "auth.blockingFunctions: function %.*s is ambiguous in the manifest",
               fn_shown, (const char *)want_fn.ptr);
    }
    return false;
  }
  if (choice == 3U) {
    if (err && err_cap > 0U) {
      snprintf(err, err_cap, "auth.blockingFunctions: function %.*s does not handle the configured blocking event",
               fn_shown, (const char *)want_fn.ptr);
    }
    return false;
  }
  if (choice == 4U) {
    if (err && err_cap > 0U) {
      snprintf(err, err_cap, "auth.blockingFunctions: function %.*s is in region %s, expected %.*s",
               fn_shown, (const char *)want_fn.ptr, found->region,
               (int)femu_fn_rt_clip(want_region.len, 60U), (const char *)want_region.ptr);
    }
    return false;
  }
  *out_def = found;
  return true;
}

static bool rt_validate_blocking_selections(const femu_fn_runtime_t *rt,
                                            const femu_fn_registry_t *reg,
                                            char *err,
                                            size_t err_cap) {
  const femu_profile_t *p = &rt->srv->services.profile;
  if (!p->auth_blocking_functions_configured || !p->auth_blocking_triggers_present) return true;
  const femu_fn_def_t *ignored = NULL;
  return rt_resolve_blocking_def(reg, p, FEMU_FN_BLOCK_BEFORE_CREATE, &ignored, err, err_cap) &&
         rt_resolve_blocking_def(reg, p, FEMU_FN_BLOCK_BEFORE_SIGN_IN, &ignored, err, err_cap);
}

static bool rt_load_worker_manifest(femu_fn_runtime_t *rt,
                                    femu_fn_registry_t *next,
                                    femu_slice_t discovery,
                                    char *err,
                                    size_t err_cap) {
  char default_bucket[sizeof(rt->srv->project_id) + sizeof(".firebasestorage.app")];
  snprintf(default_bucket, sizeof(default_bucket), "%s.%s", rt->srv->project_id,
           femu_storage_default_suffix(rt_strict(rt), rt->srv->services.storage_settings));
  int64_t now = (int64_t)rt_now_virtual_ms(rt);
  bool production = rt->srv->services.profile.functions_task_retry_defaults_production;
  const char *default_zone = rt->srv->scheduler.default_time_zone;
  bool ok = false;
  if (rt->configured_manifest.buf == NULL) {
    ok = femu_fn_registry_load_worker(next, false, production, rt_strict(rt), default_zone,
                                      (const char *)discovery.ptr, discovery.len, default_bucket, now, err, err_cap) &&
         rt_validate_blocking_selections(rt, next, err, err_cap);
  } else {
    femu_fn_registry_t discovered;
    femu_fn_registry_init(&discovered);
    ok = femu_fn_registry_load_manifest_json(&discovered, (const char *)discovery.ptr, discovery.len,
                                             default_bucket, now, err, err_cap) &&
         femu_fn_registry_load_worker(next, true, production, rt_strict(rt), default_zone,
                                      rt->configured_manifest.buf, rt->configured_manifest.len, default_bucket, now,
                                      err, err_cap) &&
         rt_configured_manifest_agrees(rt, next, &discovered, err, err_cap) &&
         rt_validate_blocking_selections(rt, next, err, err_cap);
    femu_fn_registry_destroy(&discovered);
  }
  if (ok && rt->srv->events_max_attempts > 0U) {
    for (uint32_t i = 0U; i < next->count; i++) {
      if (femu_fn_rt_attempts_override(rt->srv->events_max_attempts, next->defs[i].retry_enabled,
                                       (uint32_t)next->defs[i].kind)) {
        next->defs[i].retry_policy.max_attempts = rt->srv->events_max_attempts;
      }
    }
  }
  return ok;
}

static bool rt_refuse_callable_app_check(const femu_fn_runtime_t *rt,
                                         const femu_fn_registry_t *reg,
                                         const femu_json_val_t *hello,
                                         char *err,
                                         size_t err_cap) {
  bool served = femu_appcheck_is_served(rt->srv->services.appcheck);
  const femu_json_val_t *report = served ? femu_json_object_get(hello, femu_slice_from_cstr("appCheck")) : NULL;
  const femu_json_val_t *instr =
      (report && report->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(report, femu_slice_from_cstr("instrumentation")) : NULL;
  bool reported = instr != NULL && instr->kind == FEMU_JSON_STRING;
  uint32_t verdict = femu_fn_rt_appcheck_report(served, rt->is_python, reported,
                                                reported && femu_slice_eq(instr->u.str_val, femu_slice_from_cstr("ok")));
  if (verdict == 0U) return false;
  if (verdict == 1U) {
    snprintf(err, err_cap,
             "the functions runner did not report its callable App Check support; App Check cannot be enabled for "
             "callables");
    return true;
  }
  if (verdict == 2U) {
    snprintf(err, err_cap, "the functions runner could not read the callable App Check options: %.*s",
             (int)femu_fn_rt_clip(instr->u.str_val.len, 160U), (const char *)instr->u.str_val.ptr);
    return true;
  }
  char names[96]; /* keeps the whole message within the startup error buffer */
  size_t used = 0U;
  bool any = false;
  names[0] = '\0';
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *def = &reg->defs[i];
    if (def->kind != FEMU_FN_TRIG_CALLABLE || !def->app_check_undetermined) continue;
    int n = snprintf(names + used, sizeof(names) - used, "%s%s", any ? ", " : "", def->name);
    any = true;
    if (!femu_fn_rt_printed(n, sizeof(names) - used)) {
      used = sizeof(names) - 1U;
      break;
    }
    used += (size_t)n;
  }
  if (!any) return false;
  snprintf(err, err_cap,
           "consumeAppCheckToken could not be determined for callable(s) %s; App Check for callables fails closed "
           "rather than assuming false",
           names);
  return true;
}

/* The public Tasks manifest is fixed for this runtime. A recovery hello only describes the new worker. */
static int rt_task_definition_order(const void *left, const void *right) {
  const femu_fn_def_t *a = left;
  const femu_fn_def_t *b = right;
  int by_name = strcmp(a->name, b->name);
  return by_name != 0 ? by_name : strcmp(a->region, b->region);
}

static bool rt_capture_task_definitions(femu_fn_runtime_t *rt, const femu_fn_registry_t *initial,
                                        char *error, size_t cap) {
  if (rt->ever_discovered) return true;
  uint32_t count = 0U;
  for (uint32_t i = 0U; i < initial->count; i++) {
    if (femu_fn_rt_kind_is(initial->defs[i].kind, FEMU_FN_TRIG_TASKS)) count++;
  }
  if (count == 0U) return true;
  femu_fn_def_t *tasks = calloc(count, sizeof(*tasks));
  rt_task_statistics_t *statistics = calloc(count, sizeof(*statistics));
  if (tasks == NULL || statistics == NULL) {
    free(tasks);
    free(statistics);
    snprintf(error, cap, "out of memory preserving Tasks queue definitions");
    return false;
  }
  uint32_t dst = 0U;
  for (uint32_t i = 0U; i < initial->count; i++) {
    if (femu_fn_rt_kind_is(initial->defs[i].kind, FEMU_FN_TRIG_TASKS)) tasks[dst++] = initial->defs[i];
  }
  qsort(tasks, count, sizeof(*tasks), rt_task_definition_order);
  rt->task_definitions = tasks;
  rt->task_statistics = statistics;
  rt->task_definition_count = count;
  rt_task_rates_reset(rt);
  return true;
}

static void rt_attempt_id(const femu_fn_event_record_t *rec, char id[FEMU_FN_REC_ID_CAP]) {
  uint32_t form = femu_fn_rt_attempt_form(rec->task_dispatch, rec->attempt);
  if (form == 0U) {
    (void)snprintf(id, FEMU_FN_REC_ID_CAP, "task-%" PRIu64 "-%u", rec->seq_id, rec->attempt);
  } else if (form == 1U) {
    memcpy(id, rec->invocation_id, FEMU_FN_REC_ID_CAP);
  } else {
    (void)snprintf(id, FEMU_FN_REC_ID_CAP, "inv-%" PRIu64 "-%" PRIu64 "-a%u",
                   rec->epoch, rec->seq_id, rec->attempt);
  }
}

static femu_fn_event_record_t *rt_result_record(femu_fn_runtime_t *rt, const femu_json_val_t *value) {
  if (!value || value->kind != FEMU_JSON_STRING) return NULL;
  femu_slice_t id = value->u.str_val;
  for (uint32_t i = 0U; i < rt->late_event_count; i++) {
    if (!femu_slice_eq(id, femu_slice_from_cstr(rt->late_events[i].invocation_id))) continue;
    uint32_t last = 0U;
    if (femu_fn_rt_swap_remove(i, rt->late_event_count, &last)) rt->late_events[i] = rt->late_events[last];
    rt->late_event_count = last;
    return NULL;
  }
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (rec->state != FEMU_FN_EV_RUNNING) continue;
    char expected[FEMU_FN_REC_ID_CAP];
    rt_attempt_id(rec, expected);
    if (femu_slice_eq(id, femu_slice_from_cstr(expected))) return rec;
  }
  return NULL;
}

static void rt_advance_due_schedules(femu_fn_runtime_t *rt, int64_t now_ms_i64,
                                     uint64_t now_ms, bool forward_progress, const char *completing);

static uint64_t rt_ui_next_event(femu_fn_runtime_t *rt) {
  rt->schedule_suffix = femu_ps_schedule_next(rt->schedule_suffix);
  rt->next_ui_event_id = femu_fn_rt_sat_inc(rt->next_ui_event_id);
  return rt->next_ui_event_id;
}

static void rt_ui_record_invocation(femu_fn_runtime_t *rt, const femu_ui_invocation_t *record,
                                    bool history, bool dead_letter) {
  femu_ui_invocation_t entry = *record;
  uint64_t history_sequence;
  rt->ui_sequence = femu_fn_rt_history_sequence(rt->ui_sequence, history, dead_letter, &history_sequence);
  if (history) {
    entry.sequence = history_sequence;
    femu_ui_history_append(&rt->ui_history, FEMU_UI_HISTORY_LIMIT, &entry);
    if (rt->ui_history.count != 0U) rt->ui_last_history = entry.sequence;
  }
  if (dead_letter) {
    entry.sequence = rt->ui_sequence;
    femu_ui_history_append(&rt->ui_dead_letters, FEMU_UI_DEAD_LETTER_LIMIT, &entry);
  }
}

static void rt_ui_history_http(femu_fn_runtime_t *rt, const femu_fn_http_proxy_t *proxy, const char *outcome) {
  if (proxy->history_event == 0U) return;
  femu_ui_invocation_t record = {.event_id = proxy->history_event, .attempt = 1U};
  snprintf(record.function, sizeof(record.function), "%s", proxy->function_name);
  snprintf(record.http_method, sizeof(record.http_method), "%s", proxy->history_method);
  snprintf(record.outcome, sizeof(record.outcome), "%s", outcome);
  rt_ui_record_invocation(rt, &record, true, false);
}

static void rt_causal_add_phase(rt_causal_entry_t *entry, const char *phase, uint32_t attempt,
                                femu_i128_t at, bool terminal) {
  if (femu_fn_rt_phase_slot(entry->phase_count, RT_CAUSAL_PHASE_LIMIT, terminal, &entry->terminal, &entry->phases_dropped)) {
    entry->phases[entry->phase_count++] = (rt_causal_phase_t){phase, attempt, at};
  }
}

static void rt_causal_transition(femu_fn_runtime_t *rt, uint64_t id, const char *phase,
                                 uint32_t attempt, femu_i128_t at, bool terminal) {
  for (uint32_t i = rt->causal_count; i > 0U; i--) {
    rt_causal_entry_t *entry = &rt->causal[femu_fn_rt_ring_slot(rt->causal_head, i - 1U, RT_CAUSAL_RETENTION)];
    uint32_t probe = femu_fn_rt_causal_probe(entry->id, id);
    if (probe == 1U) {
      rt_causal_add_phase(entry, phase, attempt, at, terminal);
      return;
    }
    if (probe == 2U) return;
  }
}

static void rt_causal_register(femu_fn_runtime_t *rt, const femu_fn_event_record_t *record, bool manual) {
  if (record->causal_event_type[0] == '\0') return;
  uint32_t slot = femu_fn_rt_ring_slot(rt->causal_head, rt->causal_count, RT_CAUSAL_RETENTION);
  if (rt->causal_count == RT_CAUSAL_RETENTION) {
    rt->causal_head = femu_fn_rt_ring_slot(rt->causal_head, 1U, RT_CAUSAL_RETENTION);
    rt->causal_evicted = femu_fn_rt_sat_inc(rt->causal_evicted);
  } else {
    rt->causal_count++;
  }
  rt_causal_entry_t *entry = &rt->causal[slot];
  entry->id = record->ui_event_id;
  memcpy(entry->type, record->causal_event_type, sizeof(entry->type));
  snprintf(entry->source, sizeof(entry->source), "%s", manual ? "manual" : record->trigger_type);
  memcpy(entry->function, record->function_name, sizeof(entry->function));
  entry->phase_count = 0U;
  entry->phases_dropped = 0U;
  entry->terminal = false;
  rt_causal_add_phase(entry, "registered", 0U, record->causal_at, false);
}

static void rt_causal_mark_staged(femu_fn_outbox_tx_t *tx, const char *type, femu_i128_t at) {
  femu_fn_event_record_t *record = &tx->items[tx->count - 1U];
  snprintf(record->causal_event_type, sizeof(record->causal_event_type), "%s", type ? type : "");
  record->causal_at = at;
}

static void rt_commit_trigger_batch(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx) {
  /* Staging a copy may move the batch. Keep source metadata by value and let the outbox own each payload. */
  uint32_t originals = tx->count;
  for (uint32_t i = 0; i < originals; i++) {
    const femu_fn_event_record_t source = tx->items[i];
    femu_fault_t fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id, "functions.deliver",
                                          source.function_name, source.causal_event_type);
    if (!fault.copies) continue;
    const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, source.function_name);
    for (unsigned j = 0; j < fault.copies; j++) {
      uint32_t before = tx->count;
      bool added = femu_fn_outbox_stage_add(&rt->outbox, tx, def, source.trigger_type, source.event_id,
                                            source.event_json, source.event_json_len, source.params_json,
                                            source.params_json_len, source.created_ms);
      if (!femu_fn_rt_copy_staged(added, before, tx->count)) break;
      rt_causal_mark_staged(tx, source.causal_event_type, source.causal_at);
      tx->items[before].eventarc_retained_bytes = source.eventarc_retained_bytes;
    }
  }
  uint32_t first = rt->outbox.active_count;
  femu_fn_outbox_stage_commit(&rt->outbox, tx);
  for (uint32_t i = first; i < rt->outbox.active_count; i++) {
    femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (!record->task_dispatch) record->ui_event_id = rt_ui_next_event(rt);
    rt_causal_register(rt, record, strcmp(record->trigger_type, "remoteConfig") == 0);
  }
}

static void rt_auth_admit_pending(femu_fn_runtime_t *rt);

static bool rt_complete_attempt_inner(femu_fn_runtime_t *rt, bool sweep, femu_fn_event_record_t *rec, bool ok,
    const char *failure, uint64_t now_ms, uint16_t status, bool has_response, bool history_timeout, const char *history_error) {
  char completing[FEMU_FN_REC_NAME_CAP] = "";
  if (!rec->task_dispatch && rt->srv->scheduler.max_catch_up_runs != 0U) {
    memcpy(completing, rec->function_name, sizeof(completing));
  }
  const uint64_t seq = rec->seq_id;
  const uint32_t attempt = rec->attempt;
  const bool causal = rec->causal_event_type[0] != '\0';
  const uint64_t task_now = rt_task_now_ms(rt);
  const bool observe = rec->task_strict;
  femu_i128_t epoch_now = femu_i128_zero();
  if (observe) {
    epoch_now = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
    if (has_response) {
      rec->task_response_count++;
      rec->task_response_status = status;
      rec->task_last_response = epoch_now;
    }
  }
  const bool task = rec->task_dispatch;
  femu_ui_invocation_t invocation = {.event_id = rec->ui_event_id, .attempt = rec->attempt};
  snprintf(invocation.function, sizeof(invocation.function), "%s", rec->function_name);
  if (task) snprintf(invocation.http_method, sizeof(invocation.http_method), "POST");
  uint32_t outcome = femu_fn_rt_outcome_form(task, has_response, ok, history_timeout);
  if (outcome == 0U) {
    snprintf(invocation.outcome, sizeof(invocation.outcome), "http %u", (unsigned)status);
  } else if (outcome == 1U) {
    snprintf(invocation.outcome, sizeof(invocation.outcome), "ok");
  } else if (outcome == 2U) {
    snprintf(invocation.outcome, sizeof(invocation.outcome), "timeout");
  } else {
    snprintf(invocation.outcome, sizeof(invocation.outcome), "failed: %s", history_error ? history_error :
             failure ? failure : "invocation failed");
  }
  const uint32_t previous_count = rt->outbox.active_count;
  bool settled = femu_fn_outbox_complete_at(&rt->outbox, seq, ok, failure, now_ms, task_now, status);
  bool terminal = rt->outbox.active_count < previous_count;
  uint32_t plan = femu_fn_rt_settle_plan(settled, causal, invocation.event_id != 0U, ok, task, terminal, observe,
                                         settled && !terminal && rec->state == FEMU_FN_EV_RETRY_WAITING, sweep,
                                         rt->catch_up_backlog_pending, completing[0] != '\0');
  if ((plan & 1U) != 0U) {
    const char *phase = terminal ? (ok ? "completed" : "failed") : "retry";
    rt_causal_transition(rt, invocation.event_id, phase, attempt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()), terminal);
  }
  if ((plan & 2U) != 0U) {
    rt_ui_record_invocation(rt, &invocation, true, (plan & 4U) != 0U);
  }
  if ((plan & 8U) != 0U) {
    uint64_t delay = femu_fn_rt_delay_until(rec->next_due_ms, task_now);
    femu_i128_t offset = femu_i128_from_sec_nanos((int64_t)(delay / 1000U), (uint32_t)(delay % 1000U) * 1000000U);
    rec->task_has_retry_schedule = femu_i128_checked_add(epoch_now, offset, &rec->task_retry_schedule);
  }
  if ((plan & 16U) != 0U) rt_auth_admit_pending(rt);
  if ((plan & 32U) != 0U) {
    int64_t instant = rt_i128_to_epoch_ms(femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
    rt_advance_due_schedules(rt, instant, now_ms, true, completing);
  }
  return settled;
}

static bool rt_complete_attempt(femu_fn_runtime_t *rt, femu_fn_event_record_t *rec, bool ok,
    const char *failure, uint64_t now_ms, uint16_t status, bool has_response, bool history_timeout, const char *history_error) {
  return rt_complete_attempt_inner(rt, true, rec, ok, failure, now_ms, status, has_response, history_timeout, history_error);
}

static void fn_db_diagnostic(fn_dynbuf_t *out, femu_slice_t field) {
  size_t start = 0U;
  while (start < field.len) {
    size_t i = femu_fn_rt_diag_end(field.ptr, start, field.len);
    if (i > start) fn_db_append(out, (const char *)field.ptr + start, i - start);
    if (i == field.len) return;
    fn_db_printf(out, "\\x%02x", (unsigned)field.ptr[i]);
    start = i + 1U;
  }
}

/* Use the final registry so a manifest override replaces the discovery warnings too. */
static bool rt_check_ignored(const femu_fn_registry_t *reg, bool report, femu_arena_t *arena,
                             char *error, size_t cap) {
  if (!reg->ignored_json) return true;
  femu_json_val_t entries;
  if (femu_json_parse(femu_slice_from_cstr(reg->ignored_json), arena, &entries) != FEMU_JSON_OK ||
      entries.kind != FEMU_JSON_ARRAY) {
    snprintf(error, cap, "cannot read ignored functions");
    return false;
  }
  fn_dynbuf_t warnings, failures;
  fn_db_init(&warnings, 0U);
  fn_db_init(&failures, 0U);
  size_t fatal = 0U;
  for (size_t i = 0U; i < entries.u.array_val.count; ++i) {
    const femu_json_val_t *item = &entries.u.array_val.items[i];
    const char *const keys[] = {"scope", "region", "name", "triggerType", "reason"};
    femu_slice_t fields[5];
    for (size_t j = 0U; j < 5U; ++j) {
      const femu_json_val_t *text = femu_json_object_get(item, femu_slice_from_cstr(keys[j]));
      if (!text || text->kind != FEMU_JSON_STRING) {
        snprintf(error, cap, "invalid ignored function");
        goto done;
      }
      fields[j] = text->u.str_val;
    }
    bool reject = femu_fn_unserved_refused(report, femu_slice_eq(fields[0], femu_slice_from_cstr("unsupported")));
    fn_dynbuf_t *out = reject ? &failures : &warnings;
    if (reject) {
      if (fatal++ != 0U) fn_db_puts(out, "; ");
    } else {
      fn_db_puts(out, "warning: functions[");
      fn_db_diagnostic(out, fields[1]);
      fn_db_puts(out, "-");
    }
    fn_db_diagnostic(out, fields[2]);
    fn_db_puts(out, reject ? " (" : "]: function ignored (");
    fn_db_diagnostic(out, fields[3]);
    fn_db_puts(out, "): ");
    fn_db_diagnostic(out, fields[4]);
    if (!reject) fn_db_puts(out, "\n");
  }
  uint32_t outcome = femu_fn_rt_ignored_outcome(failures.oom, warnings.oom, fatal, warnings.len);
  if (outcome == 3U) {
    snprintf(error, cap, "out of memory reporting ignored functions");
  } else if (outcome == 2U) {
    /* The complete list can exceed the fixed-size startup error buffer. */
    fprintf(stderr, "the functions codebase exports %zu trigger(s) that belong to a product fireemu does not serve, so they would never run: ", fatal);
    (void)fwrite(failures.buf, 1U, failures.len, stderr);
    fputs(". Remove them, or set functions.unservedTriggers = \"report\" to start anyway with each one named\n", stderr);
    snprintf(error, cap, "unserved function triggers");
  } else if (outcome == 1U) {
    (void)fwrite(warnings.buf, 1U, warnings.len, stderr);
    fprintf(stderr, "warning: functions: %zu export(s) are not served and will never run locally, although a deploy may serve them in production\n",
            entries.u.array_val.count);
  }
done:
  fn_db_free(&warnings);
  fn_db_free(&failures);
  return error[0] == '\0';
}

static bool rt_sync_worker_clock(femu_fn_runtime_t *rt, femu_i128_t now_inst, femu_u128_t now_el) {
  char inst_dec[48];
  char el_dec[48];
  rt_format_i128_decimal(now_inst.hi, now_inst.lo, (uint8_t *)inst_dec);
  rt_format_u128_decimal(now_el.hi, now_el.lo, false, (uint8_t *)el_dec);
  char frame[256];
  int n = snprintf(frame,
                   sizeof(frame),
                   "{\"type\":\"clock:set\",\"invocationId\":\"clk-%" PRIu64
                   "\",\"instantNanos\":\"%s\",\"elapsedNanos\":\"%s\",\"revision\":\"%" PRIu64
                   "\",\"following\":%s}",
                   femu_fn_rt_clock_sequence(rt->is_python, rt->srv->clock.revision, &rt->python_clock_sequence),
                   inst_dec,
                   el_dec,
                   rt->srv->clock.revision,
                   rt->srv->clock.following ? "true" : "false");
  return n > 0 && femu_fn_rt_printed(n, sizeof(frame)) && rt_send_ipc_json(rt, frame, (size_t)n);
}

static bool rt_plan_put_configured_secrets(fn_dynbuf_t *plan,
                                           const femu_json_val_t *cfg_funcs,
                                           const char *name) {
  fn_db_puts(plan, ",\"secrets\":[");
  if (cfg_funcs && cfg_funcs->kind == FEMU_JSON_ARRAY) {
    femu_slice_t want = femu_slice_from_cstr(name);
    for (size_t i = 0U; i < cfg_funcs->u.array_val.count; i++) {
      const femu_json_val_t *item = &cfg_funcs->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *jn = femu_json_object_get(item, femu_slice_from_cstr("name"));
      if (!jn || jn->kind != FEMU_JSON_STRING || !femu_slice_eq(jn->u.str_val, want)) continue;
      const femu_json_val_t *po = femu_json_object_get(item, femu_slice_from_cstr("platformOptions"));
      const femu_json_val_t *sec = (po && po->kind == FEMU_JSON_OBJECT)
                                       ? femu_json_object_get(po, femu_slice_from_cstr("secrets"))
                                       : NULL;
      if (sec) {
        if (!femu_fn_rt_kind_is((uint32_t)sec->kind, FEMU_JSON_ARRAY)) return false;
        for (size_t j = 0U; j < sec->u.array_val.count; j++) {
          const femu_json_val_t *s = &sec->u.array_val.items[j];
          if (!femu_fn_rt_kind_is((uint32_t)s->kind, FEMU_JSON_STRING)) return false;
          if (j != 0U) fn_db_puts(plan, ",");
          fn_db_put_json_str(plan, (const char *)s->u.str_val.ptr, s->u.str_val.len);
        }
      }
      break;
    }
  }
  fn_db_puts(plan, "]");
  return true;
}

/* The configured registry, not the list of SDK exports, determines which processes to start. */
static bool rt_plan_function_workers(femu_fn_runtime_t *rt, const femu_fn_registry_t *registry) {
  femu_arena_t cfg_arena;
  bool has_cfg_manifest = false;
  bool cfg_arena_inited = false;
  const femu_json_val_t *cfg_funcs = NULL;
  if (rt->configured_manifest.buf != NULL) {
    if (!femu_arena_init(&cfg_arena, 8192U)) return false;
    cfg_arena_inited = true;
    femu_json_val_t cfg_root;
    if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)rt->configured_manifest.buf,
                                              rt->configured_manifest.len),
                        &cfg_arena,
                        &cfg_root) != FEMU_JSON_OK ||
        !femu_fn_rt_kind_is(cfg_root.kind, FEMU_JSON_OBJECT)) {
      femu_arena_destroy(&cfg_arena);
      return false;
    }
    cfg_funcs = femu_json_object_get(&cfg_root, femu_slice_from_cstr("functions"));
    has_cfg_manifest = true;
  }
  fn_dynbuf_t plan;
  fn_db_init(&plan, 512U);
  fn_db_puts(&plan, "{\"type\":\"isolation:plan\",\"names\":[");
  for (uint32_t i = 0U; i < registry->count; i++) {
    if (i != 0U) fn_db_puts(&plan, ",");
    const char *name = registry->defs[i].name;
    fn_db_put_json_str(&plan, name, strlen(name));
  }
  fn_db_puts(&plan, "],\"functions\":[");
  bool secrets_ok = true;
  for (uint32_t i = 0U; i < registry->count; i++) {
    const femu_fn_def_t *def = &registry->defs[i];
    if (i != 0U) fn_db_puts(&plan, ",");
    fn_db_puts(&plan, "{\"name\":");
    fn_db_put_json_str(&plan, def->name, strlen(def->name));
    fn_db_puts(&plan, ",\"entryPoint\":");
    const char *ep = (has_cfg_manifest && def->entry_point[0]) ? def->entry_point : def->name;
    fn_db_put_json_str(&plan, ep, strlen(ep));
    fn_db_puts(&plan, ",\"signature\":");
    const char *sig = rt_fn_signature_type(femu_fn_rt_signature((uint32_t)def->kind, def->generation));
    fn_db_put_json_str(&plan, sig, strlen(sig));
    fn_db_puts(&plan, def->kind == FEMU_FN_TRIG_AUTH_BLOCKING ? ",\"blockingAuth\":true" : ",\"blockingAuth\":false");
    if (has_cfg_manifest && !rt_plan_put_configured_secrets(&plan, cfg_funcs, def->name)) {
      secrets_ok = false;
      break;
    }
    fn_db_puts(&plan, "}");
  }
  fn_db_puts(&plan, "]}");
  femu_i128_t mono = rt_mono_ns();
  bool ok = secrets_ok && !plan.oom && rt_sync_worker_clock(rt, femu_vclock_sample(&rt->srv->clock, mono),
                                                            femu_vclock_elapsed_nanos(&rt->srv->clock, mono)) &&
            rt_send_ipc_json(rt, plan.buf, plan.len);
  fn_db_free(&plan);
  if (cfg_arena_inited) femu_arena_destroy(&cfg_arena);
  return ok;
}

static void rt_append_environment(fn_dynbuf_t *frame, const femu_fn_env_t *env) {
  for (int secret = 0; secret <= 1; ++secret) {
    fn_db_puts(frame, secret ? ",\"secrets\":{" : ",\"variables\":{");
    bool first = true;
    for (size_t i = 0; i < env->count; ++i) {
      const femu_fn_env_entry_t *e = &env->entries[i];
      size_t key_len = strlen(e->key);
      if (e->is_secret != secret || rt_daemon_route(e->key) ||
          femu_fn_rt_has_prefix((const uint8_t *)e->key, key_len, RT_LIT("FIREEMU_PYTHON_")) ||
          femu_fn_rt_bytes_eq((const uint8_t *)e->key, key_len, RT_LIT("FIREEMU_CLOCK_JSON")) ||
          femu_fn_rt_bytes_eq((const uint8_t *)e->key, key_len, RT_LIT("FIREEMU_LOCAL_SECRETS_JSON"))) continue;
      if (!first) fn_db_puts(frame, ",");
      first = false;
      fn_db_put_json_str(frame, e->key, strlen(e->key));
      fn_db_puts(frame, ":");
      fn_db_put_json_str(frame, e->value, strlen(e->value));
    }
    fn_db_puts(frame, "}");
  }
}

/* Resolve dotenv in the daemon so workers never inherit another source's variables. */
static void rt_source_plan(femu_fn_runtime_t *rt) {
  fn_dynbuf_t plan;
  fn_db_init(&plan, 512U);
  fn_db_puts(&plan, "{\"type\":\"sources:plan\",\"sources\":[");
  for (size_t i = 0; i < rt->source_count; ++i) {
    if (i) fn_db_puts(&plan, ",");
    fn_db_printf(&plan, "{\"name\":\"%s\",\"ignore\":%s,\"source\":", rt->sources[i].name, rt->sources[i].ignore);
    fn_db_put_json_str(&plan, rt->sources[i].path, strlen(rt->sources[i].path));
    const char *inspect = rt->srv->services.profile.functions_inspector;
    if (*inspect) {
      fn_db_puts(&plan, ",\"inspect\":");
      fn_db_put_json_str(&plan, inspect, strlen(inspect));
    }
    uint32_t starter = femu_fn_rt_source_runner(rt->sources[i].python, rt->runner_argv != NULL);
    if (starter == 1U) {
      fn_db_puts(&plan, ",\"python\":");
      fn_db_put_json_str(&plan, rt->python_script, strlen(rt->python_script));
      if (femu_appcheck_is_served(rt->srv->services.appcheck)) {
        char host[64];
        fn_db_printf(&plan, ",\"appCheckHost\":\"%s:%u\"",
                     femu_server_connect_host(rt->srv->bind_hosts.auth, host), rt->srv->bound_http_port);
      }
    } else if (starter == 2U) {
      char executable[PATH_MAX];
      if (!femu_resolve_custom_runner(rt->runner_argv[0], rt->sources[i].path, executable)) {
        fn_db_puts(&plan, ",\"error\":\"functions.runner executable not found\"");
      } else {
        fn_db_puts(&plan, ",\"command\":[");
        fn_db_put_json_str(&plan, executable, strlen(executable));
        for (size_t j = 1; j < rt->runner_argc; ++j) {
          fn_db_puts(&plan, ",");
          fn_db_put_json_str(&plan, rt->runner_argv[j], strlen(rt->runner_argv[j]));
        }
        fn_db_puts(&plan, "]");
      }
    }
    femu_fn_env_t env;
    char error[512] = {0};
    if (femu_fn_dotenv_load_dir(rt->sources[i].path, rt->srv->project_id, &env, error, sizeof error)) {
      rt_append_environment(&plan, &env);
      femu_fn_env_destroy(&env);
    } else {
      fn_db_puts(&plan, ",\"error\":");
      fn_db_put_json_str(&plan, error, strlen(error));
    }
    fn_db_puts(&plan, "}");
  }
  fn_db_puts(&plan, "]}");
  if (!plan.oom) (void)rt_send_ipc_json(rt, plan.buf, plan.len);
  fn_db_free(&plan);
}

static void rt_source_owners(femu_fn_runtime_t *rt, const femu_json_val_t *frame, const femu_fn_registry_t *registry) {
  memset(rt->owner, 0, sizeof rt->owner);
  const femu_json_val_t *owners = femu_json_object_get(frame, femu_slice_from_cstr("owners"));
  if (!owners || owners->kind != FEMU_JSON_OBJECT) return;
  for (uint32_t i = 0; i < registry->count; ++i) {
    const femu_json_val_t *id = femu_json_object_get(owners, femu_slice_from_cstr(registry->defs[i].name));
    bool is_int = id != NULL && id->kind == FEMU_JSON_INT64;
    if (femu_fn_rt_owner_index(is_int, is_int ? id->u.int64_val : 0, rt->source_count)) {
      rt->owner[i] = (uint8_t)id->u.int64_val;
    }
  }
}

/* The supervisor inherits only daemon-owned variables. Rebuild dotenv for each immutable generation. */
static void rt_python_refresh(femu_fn_runtime_t *rt, const femu_json_val_t *request) {
  const femu_json_val_t *name = femu_json_object_get(request, femu_slice_from_cstr("snapshot"));
  char path[512];
  if (!name || name->kind != FEMU_JSON_STRING ||
      !femu_fn_rt_snapshot_name_ok(name->u.str_val.ptr, name->u.str_val.len)) return;
  snprintf(path, sizeof path, "%s/%.*s", rt->sandbox_dir, (int)name->u.str_val.len, (const char *)name->u.str_val.ptr);
  femu_fn_env_t env;
  char error[512] = {0};
  fn_dynbuf_t frame;
  fn_db_init(&frame, 512U);
  fn_db_printf(&frame, "{\"type\":\"python:environment\",\"ignore\":%s", rt->python_ignore);
  if (femu_fn_dotenv_load_dir(path, rt->srv->project_id, &env, error, sizeof error)) {
    rt_append_environment(&frame, &env);
    femu_fn_env_destroy(&env);
  }
  fn_db_puts(&frame, "}");
  femu_i128_t mono = rt_mono_ns();
  if (!frame.oom && rt_sync_worker_clock(rt, femu_vclock_sample(&rt->srv->clock, mono),
                                         femu_vclock_elapsed_nanos(&rt->srv->clock, mono)))
    (void)rt_send_ipc_json(rt, frame.buf, frame.len);
  fn_db_free(&frame);
}

static bool rt_python_capabilities(const femu_fn_runtime_t *rt, const femu_json_val_t *hello, char *error, size_t cap) {
  const femu_json_val_t *clock = femu_json_object_get(hello, femu_slice_from_cstr("clock"));
  if (clock && clock->kind != FEMU_JSON_OBJECT) clock = NULL;
  const femu_json_val_t *version = clock ? femu_json_object_get(clock, femu_slice_from_cstr("version")) : NULL;
  const femu_json_val_t *date = clock ? femu_json_object_get(clock, femu_slice_from_cstr("date")) : NULL;
  const femu_json_val_t *timers = clock ? femu_json_object_get(clock, femu_slice_from_cstr("timers")) : NULL;
  if (femu_python_clock_supported(rt->srv->functions_date_virtual, rt->srv->functions_timers_virtual,
                                  version && version->kind == FEMU_JSON_INT64 && version->u.int64_val == 1,
                                  date && date->kind == FEMU_JSON_BOOL && date->u.bool_val,
                                  timers && timers->kind == FEMU_JSON_BOOL && timers->u.bool_val)) return true;
  snprintf(error, cap, "runner does not support the requested virtual clock (Python virtual timers are unavailable)");
  return false;
}

static bool rt_python_accept(femu_fn_runtime_t *rt, const femu_json_val_t *hello, femu_slice_t manifest,
                             const femu_fn_registry_t *registry) {
  if (rt->pending_manifest) return false;
  uint16_t ports[FEMU_FN_MAX_FUNCTIONS] = {0};
  if (rt->srv->services.profile.functions_isolation_function) {
    const femu_json_val_t *map = femu_json_object_get(hello, femu_slice_from_cstr("ports"));
    if (!map || map->kind != FEMU_JSON_OBJECT) return false;
    for (uint32_t i = 0; i < registry->count; ++i) {
      const femu_json_val_t *port = femu_json_object_get(map, femu_slice_from_cstr(registry->defs[i].name));
      bool is_int = port != NULL && port->kind == FEMU_JSON_INT64;
      if (!femu_fn_rt_port_value(is_int, is_int ? port->u.int64_val : 0)) return false;
      ports[i] = (uint16_t)port->u.int64_val;
    }
  }
  char *copy = strndup((const char *)manifest.ptr, manifest.len);
  char accept[96];
  uint64_t old = rt->python_generation;
  int n = snprintf(accept, sizeof accept, "{\"type\":\"python:accept\",\"generation\":%" PRIu64 "}", old + 1U);
  if (!copy || n == 0 || !femu_fn_rt_printed(n, sizeof accept) || !rt_send_ipc_json(rt, accept, (size_t)n)) {
    free(copy);
    return false;
  }
  rt->pending_manifest = copy;
  const femu_json_val_t *jwks = femu_json_object_get(hello, femu_slice_from_cstr("localJwks"));
  rt->pending_local_jwks = jwks && jwks->kind == FEMU_JSON_BOOL && jwks->u.bool_val;
  memcpy(rt->pending_ports, ports, sizeof ports);
  return true;
}

static void rt_python_activated(femu_fn_runtime_t *rt, const femu_json_val_t *frame) {
  const femu_json_val_t *gen = femu_json_object_get(frame, femu_slice_from_cstr("generation"));
  const femu_json_val_t *ok = femu_json_object_get(frame, femu_slice_from_cstr("ok"));
  bool gen_is_int = gen != NULL && gen->kind == FEMU_JSON_INT64;
  uint32_t step = femu_fn_rt_activation(rt->pending_manifest != NULL, gen_is_int, gen_is_int ? gen->u.int64_val : 0,
                                        rt->python_generation, ok != NULL && ok->kind == FEMU_JSON_BOOL && ok->u.bool_val);
  if (step == 0U) return;
  if (step == 1U) {
    free(rt->pending_manifest);
    rt->pending_manifest = NULL;
    if (!rt->hello_received) {
      rt->startup_failed = true;
      snprintf(rt->startup_err, sizeof rt->startup_err, "Python worker exited before activation");
      rt_stop_worker(rt);
    }
    return;
  }
  uint64_t old = rt->python_generation++;
  rt->sources[0].revision = old;
  rt->trigger_generation = old;
  free(rt->python_manifest);
  rt->python_manifest = rt->pending_manifest;
  rt->pending_manifest = NULL;
  rt->python_local_jwks = rt->pending_local_jwks;
  rt->worker_http_port = rt->pending_http_port;
  memcpy(rt->python_ports, rt->pending_ports, sizeof rt->python_ports);
  if (!rt->hello_received) rt_adopt_worker_logs(rt);
  rt->hello_received = true;
  rt_python_drain(rt, old);
}

static void rt_handle_worker_frame(femu_fn_runtime_t *rt, const uint8_t *payload, size_t len) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) return;

  femu_json_val_t root;
  if (femu_json_parse(femu_slice_from_bytes(payload, len), &arena, &root) != FEMU_JSON_OK ||
      root.kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    return;
  }

  const femu_json_val_t *jtype = femu_json_object_get(&root, femu_slice_from_cstr("type"));
  if (!jtype || jtype->kind != FEMU_JSON_STRING) {
    femu_arena_destroy(&arena);
    return;
  }
  femu_slice_t mtype = jtype->u.str_val;

  if (rt->supervise_sources && femu_slice_eq(mtype, femu_slice_from_cstr("sources:refresh"))) {
    rt_source_plan(rt);
    femu_arena_destroy(&arena);
    return;
  }
  if (rt->supervise_sources && rt->hello_received && femu_slice_eq(mtype, femu_slice_from_cstr("sources:published"))) {
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("index"));
    bool given = id && id->kind == FEMU_JSON_INT64;
    if (femu_fn_rt_owner_index(given, given ? id->u.int64_val : 0, rt->source_count)) {
      size_t index = (size_t)id->u.int64_val;
      ++rt->sources[index].revision;
      ++rt->trigger_generation;
      fprintf(stderr, "note: functions[%s]: reloaded generation %" PRIu64 "\n", rt->sources[index].name, rt->sources[index].revision);
    }
    femu_arena_destroy(&arena);
    return;
  }
  if (rt->is_python && femu_slice_eq(mtype, femu_slice_from_cstr("python:refresh"))) {
    rt_python_refresh(rt, &root);
    femu_arena_destroy(&arena);
    return;
  }
  if (rt->is_python && femu_slice_eq(mtype, femu_slice_from_cstr("python:activated"))) {
    rt_python_activated(rt, &root);
    femu_arena_destroy(&arena);
    return;
  }
  bool planning = !rt->hello_received && femu_slice_eq(mtype, femu_slice_from_cstr("isolation:discovery")) &&
                  femu_function_workers(rt->srv->services.profile.functions_isolation_function, rt->runner_argv != NULL);
  if (planning || femu_slice_eq(mtype, femu_slice_from_cstr("hello"))) {
    const femu_json_val_t *jport = femu_json_object_get(&root, femu_slice_from_cstr("httpPort"));
    const femu_json_val_t *jman = femu_json_object_get(&root, femu_slice_from_cstr("manifest"));
    bool port_given = jport && jport->kind == FEMU_JSON_INT64;
    uint32_t serving = femu_fn_rt_hello_port(rt->is_python, jport && jport->kind == FEMU_JSON_NULL, port_given,
                                             port_given ? jport->u.int64_val : 0);
    bool events_only = serving == 2U;
    if (serving != 0U && jman && jman->kind == FEMU_JSON_OBJECT) {
      femu_slice_t man_json;
      if (femu_json_write(jman, &arena, &man_json) == FEMU_JSON_OK) {
        char merr[FEMU_FN_STARTUP_ERROR_CAP] = {0};
        femu_fn_registry_t next_reg;
        femu_fn_registry_init(&next_reg);
        bool inspect, capture, accept;
        bool reload = femu_fn_rt_hello_plan(planning, rt->is_python, rt->hello_received, rt->planned_current_worker,
                                             &inspect, &capture, &accept);
        if ((!rt->is_python || rt_python_capabilities(rt, &root, merr, sizeof merr)) &&
            (!reload || (rt->python_manifest && femu_slice_eq(man_json, femu_slice_from_cstr(rt->python_manifest)))) &&
            rt_load_worker_manifest(rt, &next_reg, man_json, merr, sizeof(merr)) &&
            (!inspect ||
             rt_check_ignored(&next_reg, rt->srv->services.profile.functions_report_unserved, &arena, merr, sizeof(merr))) &&
            !rt_refuse_callable_app_check(rt, &next_reg, &root, merr, sizeof(merr)) &&
            (!capture || rt_capture_task_definitions(rt, &next_reg, merr, sizeof(merr))) &&
            (!accept || rt_python_accept(rt, &root, man_json, &next_reg))) {
          if (accept)
            rt->pending_http_port = events_only ? 0 : (uint16_t)jport->u.int64_val;
          if (reload) {
            /* The registry is unchanged. Keep schedule state and references held by pending requests. */
            femu_fn_registry_destroy(&next_reg);
            femu_arena_destroy(&arena);
            return;
          }
          rt_source_owners(rt, &root, &next_reg);
          if (planning) {
            uint32_t counts[FEMU_FN_CODEBASE_LIMIT] = {0}, largest = 0;
            for (uint32_t i = 0; i < next_reg.count; ++i) {
              uint32_t count = ++counts[rt->owner[i]];
              if (count > largest) largest = count;
            }
            if (femu_function_limit(true, largest)) {
              rt->srv->refused_function_count = largest;
              rt->startup_failed = true;
              snprintf(rt->startup_err, sizeof(rt->startup_err), "too many isolated functions");
              rt_stop_worker(rt);
            } else if (!rt_plan_function_workers(rt, &next_reg)) {
              rt->startup_failed = true;
              snprintf(rt->startup_err, sizeof(rt->startup_err), "failed to send Functions worker plan");
              rt_stop_worker(rt);
            } else {
              rt->planned_current_worker = true;
            }
            femu_fn_registry_destroy(&next_reg);
            femu_arena_destroy(&arena);
            return;
          }
          if (rt->ever_discovered) {
            for (uint32_t ni = 0U; ni < next_reg.count; ni++) {
              if (next_reg.defs[ni].kind == FEMU_FN_TRIG_SCHEDULE) {
                const femu_fn_def_t *prev = femu_fn_registry_find(&rt->registry, next_reg.defs[ni].name);
                if (prev && prev->kind == FEMU_FN_TRIG_SCHEDULE && prev->has_last_scheduled) {
                  next_reg.defs[ni].has_last_scheduled = true;
                  next_reg.defs[ni].last_scheduled_ms = prev->last_scheduled_ms;
                }
              }
            }
          }
          femu_fn_registry_destroy(&rt->registry);
          rt->registry = next_reg;
          femu_eventarc_sync_manifest(rt->srv, &rt->registry);
          memset(rt->started, 0, sizeof(rt->started));
          memset(rt->alive, 0, sizeof(rt->alive));
          memset(rt->worker_gen, 0, sizeof(rt->worker_gen));
          memset(rt->worker_pgids, 0, sizeof(rt->worker_pgids));
          rt->ever_discovered = true;
          rt->startup_failed = false;
          rt->startup_err[0] = '\0';
          if (!rt->is_python) {
            rt->worker_http_port = (uint16_t)jport->u.int64_val;
            if (!rt->hello_received) rt_adopt_worker_logs(rt);
            rt->hello_received = true;
          }
        } else {
          femu_fn_registry_destroy(&next_reg);
          if (reload) {
            const char reject[] = "{\"type\":\"python:reject\"}";
            (void)rt_send_ipc_json(rt, reject, sizeof reject - 1U);
            fprintf(stderr, "[functions] reload refused: %s\n", merr[0] ? merr : "trigger manifest changed");
            femu_arena_destroy(&arena);
            return;
          }
          rt->startup_failed = true;
          snprintf(rt->startup_err, sizeof(rt->startup_err), "%s", merr[0] ? merr : "invalid manifest");
          rt_stop_worker(rt);
        }
      }
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("worker:pid"))) {
    const femu_json_val_t *jpid = femu_json_object_get(&root, femu_slice_from_cstr("pid"));
    const femu_json_val_t *alive = femu_json_object_get(&root, femu_slice_from_cstr("alive"));
    bool given = jpid && jpid->kind == FEMU_JSON_INT64;
    if (femu_fn_rt_pid_value(given, given ? jpid->u.int64_val : 0) && alive && alive->kind == FEMU_JSON_BOOL) {
      int32_t pgid = jpid->u.int64_val;
      size_t held = femu_fn_rt_find_group(rt->detached_pgids, rt->detached_pgid_count, pgid);
      size_t capacity = sizeof(rt->detached_pgids) / sizeof(rt->detached_pgids[0]);
      rt->detached_pgid_count = femu_fn_rt_group_members(rt->detached_pgids, rt->detached_pgid_count,
                                                         capacity, held, pgid, alive->u.bool_val);
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("worker:state"))) {
    const femu_json_val_t *name = femu_json_object_get(&root, femu_slice_from_cstr("name"));
    const femu_json_val_t *alive = femu_json_object_get(&root, femu_slice_from_cstr("alive"));
    bool isolated = femu_function_workers(rt->srv->services.profile.functions_isolation_function, rt->runner_argv != NULL);
    uint32_t report = femu_fn_rt_worker_report(rt->hello_received, isolated, name && name->kind == FEMU_JSON_STRING,
                                               alive && alive->kind == FEMU_JSON_BOOL, rt->is_python);
    if (report != 0U) {
      for (uint32_t i = 0U; i < rt->registry.count; i++) {
        if (!femu_slice_eq(name->u.str_val, femu_slice_from_cstr(rt->registry.defs[i].name))) continue;
        rt->started[i] = true;
        rt->alive[i] = alive->u.bool_val;
        if (report == 2U) {
          const femu_json_val_t *port = femu_json_object_get(&root, femu_slice_from_cstr("httpPort"));
          bool given = port && port->kind == FEMU_JSON_INT64;
          rt->python_ports[i] = (uint16_t)femu_fn_rt_port_update(rt->alive[i], given, given ? port->u.int64_val : 0,
                                                                 rt->python_ports[i]);
        }
        const femu_json_val_t *gen = femu_json_object_get(&root, femu_slice_from_cstr("generation"));
        bool supplied = gen && gen->kind == FEMU_JSON_INT64;
        rt->worker_gen[i] = femu_fn_rt_reported_generation(supplied, supplied ? gen->u.int64_val : 0, rt->worker_gen[i]);
        const femu_json_val_t *jpid = femu_json_object_get(&root, femu_slice_from_cstr("pid"));
        bool pid_given = jpid && jpid->kind == FEMU_JSON_INT64;
        int64_t reported = pid_given ? jpid->u.int64_val : 0;
        uint32_t update = femu_fn_rt_group_update(rt->is_python, alive->u.bool_val, pid_given, reported, rt->worker_pgids[i]);
        if (update != 0U) rt->worker_pgids[i] = update == 1U ? (pid_t)reported : 0;
        break;
      }
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("appCheck:verify"))) {
    /* An HTTP function's `getAppCheck().verifyToken()` (reference `runner.rs` `dispatch_admin_verify`). The pipe is
     * the runner's identity, so the project it may ask about is this runtime's, never one the frame names. The
     * answer is synchronous: a reset cannot run between the decision and its reply in this single-threaded loop. */
    femu_slice_t reply;
    if (femu_appcheck_answer_admin_frame(rt->srv->services.appcheck, femu_slice_from_cstr(rt->srv->project_id), &root,
                                         femu_vclock_sample(&rt->srv->clock, rt_mono_ns()), &arena, &reply)) {
      (void)rt_send_ipc_json(rt, (const char *)reply.ptr, reply.len);
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("log"))) {
    const femu_json_val_t *jlev = femu_json_object_get(&root, femu_slice_from_cstr("level"));
    const femu_json_val_t *jmsg = femu_json_object_get(&root, femu_slice_from_cstr("message"));
    const femu_json_val_t *jfn = femu_json_object_get(&root, femu_slice_from_cstr("functionName"));
    const femu_json_val_t *jinv = femu_json_object_get(&root, femu_slice_from_cstr("invocationId"));
    char sev[16] = "INFO";
    char fn_name[128] = "";
    char inv_id[64] = "";
    if (jlev && jlev->kind == FEMU_JSON_STRING && jlev->u.str_val.len > 0U) {
      size_t n = femu_fn_rt_clip(jlev->u.str_val.len, 15U);
      memcpy(sev, jlev->u.str_val.ptr, n);
      sev[n] = '\0';
    }
    if (jfn && jfn->kind == FEMU_JSON_STRING) {
      size_t n = femu_fn_rt_clip(jfn->u.str_val.len, 127U);
      memcpy(fn_name, jfn->u.str_val.ptr, n);
      fn_name[n] = '\0';
    }
    if (jinv && jinv->kind == FEMU_JSON_STRING) {
      size_t n = femu_fn_rt_clip(jinv->u.str_val.len, 63U);
      memcpy(inv_id, jinv->u.str_val.ptr, n);
      inv_id[n] = '\0';
    }
    const char *mptr = (jmsg && jmsg->kind == FEMU_JSON_STRING) ? (const char *)jmsg->u.str_val.ptr : "";
    size_t mlen = (jmsg && jmsg->kind == FEMU_JSON_STRING) ? jmsg->u.str_val.len : 0U;
    femu_fn_outbox_append_log(&rt->outbox, rt_now_virtual_ms(rt), sev, fn_name, inv_id, mptr, mlen);
    const femu_json_val_t *level = femu_json_object_get(&root, femu_slice_from_cstr("displayLevel"));
    const femu_json_val_t *fields = femu_json_object_get(&root, femu_slice_from_cstr("fields"));
    femu_slice_t fields_json = femu_slice_from_cstr("{}");
    if (fields != NULL && fields->kind == FEMU_JSON_OBJECT) {
      if (femu_json_write(fields, &arena, &fields_json) != FEMU_JSON_OK) fields_json.len = SIZE_MAX;
    }
    const femu_json_val_t *user = femu_json_object_get(&root, femu_slice_from_cstr("user"));
    char display[32];
    const char *severity = sev;
    if (level && level->kind == FEMU_JSON_STRING && level->u.str_val.len < sizeof(display)) {
      memcpy(display, level->u.str_val.ptr, level->u.str_val.len);
      display[level->u.str_val.len] = 0;
      severity = display;
    }
    if (fields && fields->kind != FEMU_JSON_OBJECT) fields = NULL;
    femu_slice_t marker = femu_worker_logs_structured(rt_current_worker_log_input(rt),
        level != NULL && level->kind == FEMU_JSON_STRING ? level->u.str_val :
        jlev != NULL && jlev->kind == FEMU_JSON_STRING ? jlev->u.str_val : femu_slice_from_cstr("info"),
        femu_slice_from_bytes((const uint8_t *)mptr, mlen),
        jfn != NULL && jfn->kind == FEMU_JSON_STRING ? jfn->u.str_val : (femu_slice_t){0},
        jinv != NULL && jinv->kind == FEMU_JSON_STRING ? jinv->u.str_val : (femu_slice_t){0},
        fields_json.len);
    if (marker.ptr) {
      femu_log_publish(rt->srv->services.logging, &(femu_log_input_t){
          "warning", marker, rt_log_ms(rt), "functions", NULL, false, NULL});
    } else {
      femu_log_publish(rt->srv->services.logging, &(femu_log_input_t){
          severity, femu_slice_from_bytes((const uint8_t *)mptr, mlen), rt_log_ms(rt),
          "functions", *fn_name ? fn_name : NULL, user && user->kind == FEMU_JSON_BOOL && user->u.bool_val, fields});
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("result"))) {
    const femu_json_val_t *jinv = femu_json_object_get(&root, femu_slice_from_cstr("invocationId"));
    const femu_json_val_t *jok = femu_json_object_get(&root, femu_slice_from_cstr("ok"));
    const femu_json_val_t *jerr = femu_json_object_get(&root, femu_slice_from_cstr("error"));
    femu_fn_event_record_t *record = rt_result_record(rt, jinv);
    if (record != NULL) {
      bool ok = (jok && jok->kind == FEMU_JSON_BOOL && jok->u.bool_val);
      char err_cstr[256] = "";
      if (!ok && jerr && jerr->kind == FEMU_JSON_STRING) {
        size_t n = femu_fn_rt_clip(jerr->u.str_val.len, 255U);
        memcpy(err_cstr, jerr->u.str_val.ptr, n);
        err_cstr[n] = '\0';
      }
      const femu_json_val_t *status = femu_json_object_get(&root, femu_slice_from_cstr("taskStatus"));
      bool given = status && status->kind == FEMU_JSON_INT64;
      uint16_t code = (uint16_t)femu_fn_rt_task_code(given, given ? status->u.int64_val : 0);
      const femu_json_val_t *timed_out = femu_json_object_get(&root, femu_slice_from_cstr("taskTimedOut"));
      bool history_timeout = timed_out && timed_out->kind == FEMU_JSON_BOOL && timed_out->u.bool_val;
      bool has_response = code != 0U && !history_timeout;
      char detail[256];
      const char *history_error = NULL;
      const femu_json_val_t *history = femu_json_object_get(&root, femu_slice_from_cstr("historyError"));
      if (history && history->kind == FEMU_JSON_STRING) {
        size_t n = femu_fn_rt_clip(history->u.str_val.len, sizeof(detail) - 1U);
        if (n != 0U) memcpy(detail, history->u.str_val.ptr, n);
        detail[n] = '\0';
        history_error = detail;
      }
      (void)rt_complete_attempt(rt, record, ok, err_cstr, rt_now_virtual_ms(rt), code, has_response, history_timeout, history_error);
    }
  } else if (rt->is_python && femu_slice_eq(mtype, femu_slice_from_cstr("clock:ack"))) {
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("invocationId"));
    if (id && id->kind == FEMU_JSON_STRING && femu_slice_eq(id->u.str_val, femu_slice_from_cstr(rt->python_clock_id))) {
      const femu_json_val_t *ok = femu_json_object_get(&root, femu_slice_from_cstr("ok"));
      rt->python_clock_ok = ok && ok->kind == FEMU_JSON_BOOL && ok->u.bool_val;
      rt->python_clock_ack = true;
    }
  } else if (femu_slice_eq(mtype, femu_slice_from_cstr("clock:ran"))) {
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("invocationId"));
    const femu_json_val_t *timers = femu_json_object_get(&root, femu_slice_from_cstr("timers"));
    if (rt->waiting_clock_ran && id && id->kind == FEMU_JSON_STRING &&
        femu_slice_eq(id->u.str_val, femu_slice_from_cstr(rt->clock_invocation))) {
      const femu_json_val_t *error = femu_json_object_get(&root, femu_slice_from_cstr("error"));
      const femu_json_val_t *rows = femu_json_object_get(&root, femu_slice_from_cstr("codebases"));
      bool isolated = femu_function_workers(rt->srv->services.profile.functions_isolation_function, rt->runner_argv != NULL);
      fn_dynbuf_t *reply = rt->clock_report;
      femu_slice_t text;
      if (reply && error && error->kind == FEMU_JSON_STRING) {
        rt->clock_failed = true;
        fn_db_puts(reply, "{\"error\":{\"code\":503,\"message\":");
        fn_db_put_json_str(reply, (const char *)error->u.str_val.ptr, error->u.str_val.len);
        fn_db_puts(reply, "}}");
      } else if (reply && femu_function_timer_rows(isolated || rt->supervise_sources, rows && rows->kind == FEMU_JSON_ARRAY) &&
                 femu_json_write(rows, &arena, &text) == FEMU_JSON_OK) {
        fn_db_puts(reply, "{\"codebases\":");
        fn_db_append(reply, (const char *)text.ptr, text.len);
        fn_db_puts(reply, "}");
      } else if (reply && timers && timers->kind == FEMU_JSON_OBJECT &&
                 femu_json_write(timers, &arena, &text) == FEMU_JSON_OK) {
        fn_db_puts(reply, "{\"codebases\":[{\"codebase\":\"default\",\"timers\":");
        fn_db_append(reply, (const char *)text.ptr, text.len);
        fn_db_puts(reply, "}]}");
      }
      rt->waiting_clock_ran = false;
    }
  }

  femu_arena_destroy(&arena);
}

static bool rt_is_stopping(const femu_fn_runtime_t *rt) {
  return !rt || rt->shutting_down || (rt->srv && rt->srv->stop_requested);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_fn_test_database_destroy(femu_fn_runtime_t *rt) {
  femu_fn_registry_destroy(&rt->registry);
  femu_fn_outbox_destroy(&rt->outbox);
  free(rt);
}

femu_fn_runtime_t *femu_fn_test_database_create(femu_server_t *srv, const char *manifest) {
  femu_fn_runtime_t *rt = calloc(1, sizeof(*rt));
  if (!rt) return NULL;
  rt->srv = srv;
  femu_fn_outbox_init(&rt->outbox);
  femu_fn_registry_init(&rt->registry);
  if (!femu_fn_registry_load_manifest_json(&rt->registry, manifest, strlen(manifest), NULL, 0, NULL, 0)) {
    femu_fn_test_database_destroy(rt);
    return NULL;
  }
  return rt;
}

void femu_fn_test_log_frame(femu_server_t *srv, femu_slice_t frame) {
  femu_fn_runtime_t *rt = calloc(1, sizeof(*rt));
  if (!rt) return;
  rt->srv = srv;
  femu_fn_outbox_init(&rt->outbox);
  rt_handle_worker_frame(rt, frame.ptr, frame.len);
  femu_worker_logs_destroy(&rt->starting_worker_logs);
  femu_fn_outbox_destroy(&rt->outbox);
  free(rt);
}
#endif

_Static_assert(FEMU_FN_EV_LEASED == 1 && FEMU_FN_EV_RUNNING == 2, "states interrupted by worker loss");

static void rt_recover_after_worker_death(femu_fn_runtime_t *rt, const char *reason) {
  uint64_t now_v_ms = rt_now_virtual_ms(rt);
  rt_abort_all_http_proxies(rt, true);
  uint64_t task_now_ms = rt_task_now_ms(rt);
  uint32_t i = 0U;
  while (i < rt->outbox.active_count) {
    femu_fn_event_record_t *record = &rt->outbox.active[i];
    uint32_t action = femu_fn_rt_interrupted(record->state, record->task_dispatch);
    if (action == 0U) {
      i++;
      continue;
    }
    uint64_t sequence = record->seq_id;
    if (action == 2U) {
      (void)femu_fn_outbox_complete_at(&rt->outbox, sequence, false, reason, now_v_ms, task_now_ms, 0U);
    } else {
      (void)rt_complete_attempt(rt, record, false, reason, now_v_ms, 0U, false, false, NULL);
    }
    uint64_t current = i < rt->outbox.active_count ? rt->outbox.active[i].seq_id : 0U;
    i = femu_fn_rt_completion_cursor(i, rt->outbox.active_count, sequence, current);
  }
  rt_stop_worker(rt);
  if (rt_is_stopping(rt)) {
    return;
  }

  uint64_t window_start = 0U;
  uint32_t restarts = 0U;
  bool restart = femu_fn_rt_restart_plan(rt_mono_ms(), rt->restart_window_start_ms, rt->restarts_in_window, &window_start,
                                         &restarts);
  rt->restart_window_start_ms = window_start;
  rt->restarts_in_window = restarts;
  if (!restart) {
    femu_fn_outbox_append_log(&rt->outbox,
                              now_v_ms,
                              "ERROR",
                              "",
                              "",
                              "Functions worker exceeded 5 crashes within 30s; supervisor halted restarts",
                              74U);
    return;
  }
  char serr[256] = {0};
  (void)rt_spawn_worker(rt, serr, sizeof(serr));
}

static void rt_on_stdout_readable(femu_fn_runtime_t *rt) {
  uint8_t buf[16384];
  for (int iter = 0; iter < 16 && rt->stdout_fd >= 0; iter++) {
    ssize_t r = read(rt->stdout_fd, buf, sizeof(buf));
    uint32_t got = femu_fn_rt_read_step((int64_t)r, r < 0 && errno == EINTR,
                                        r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (got == 1U) continue;
    if (got == 2U) return;
    if (got == 3U) {
      rt_recover_after_worker_death(rt, "worker stdout pipe read error");
      return;
    }
    if (got == 4U) {
      if (!rt->hello_received) {
        rt->startup_failed = true;
        if (rt->startup_err[0] == '\0') {
          snprintf(rt->startup_err, sizeof(rt->startup_err), "worker exited before sending hello");
        }
        rt_stop_worker(rt);
      } else {
        rt_recover_after_worker_death(rt, "worker exited unexpectedly");
      }
      return;
    }

    size_t pos = 0U;
    size_t n = (size_t)r;
    while (pos < n) {
      if (!rt->frame_reading_body) {
        uint32_t next_len = 0U;
        uint8_t next_dig = 0U;
        uint8_t rc = FemuFunctionsSpec_fn_frame_prefix_step(
            buf[pos++], rt->frame_expected_len, rt->frame_digits, &next_len, &next_dig);
        uint32_t action = femu_fn_rt_prefix_action(rc, next_len, rt->frame_body_cap);
        if (action == 0U) {
          rt->frame_expected_len = next_len;
          rt->frame_digits = next_dig;
        } else if (action == 1U || action == 2U) {
          rt->frame_expected_len = next_len;
          rt->frame_digits = 0U;
          rt->frame_reading_body = true;
          rt->frame_body_off = 0U;
          if (action == 2U) {
            uint8_t *nb = (uint8_t *)realloc(rt->frame_body_buf, next_len);
            if (!nb) {
              rt_recover_after_worker_death(rt, "out of memory reading worker frame");
              return;
            }
            rt->frame_body_buf = nb;
            rt->frame_body_cap = next_len;
          }
        } else {
          rt_recover_after_worker_death(rt, action == 3U ? "worker sent empty frame" : "malformed worker frame prefix");
          return;
        }
      } else {
        size_t from = pos, to = rt->frame_body_off;
        size_t take = femu_fn_rt_frame_fragment(n, rt->frame_expected_len, &pos, &rt->frame_body_off);
        memcpy(rt->frame_body_buf + to, buf + from, take);
        if (rt->frame_body_off == (size_t)rt->frame_expected_len) {
          size_t flen = (size_t)rt->frame_expected_len;
          rt->frame_reading_body = false;
          rt->frame_expected_len = 0U;
          rt->frame_body_off = 0U;
          rt_handle_worker_frame(rt, rt->frame_body_buf, flen);
          if (rt->stdout_fd < 0) return;
        }
      }
    }
  }
}

/* Reuse the worker log decoder's UTF-8 repair and truncation rules. */
static void rt_publish_stderr(femu_fn_runtime_t *rt, const char *bytes, size_t n) {
  femu_worker_logs_t *logs = rt_current_worker_log_input(rt);
  uint64_t start = logs->next_cursor;
  if (n) femu_worker_logs_stderr(logs, bytes, n);
  else femu_worker_logs_stderr_eof(logs);
  size_t first = (size_t)femu_fn_rt_log_start(start, logs->next_cursor, logs->count);
  for (size_t i = first; i < logs->count; i++) {
    const femu_worker_log_record_t *line = femu_worker_logs_at(logs, i);
    femu_log_publish(rt->srv->services.logging, &(femu_log_input_t){
        "info", line->display, rt_log_ms(rt), "functions", NULL, false, NULL});
  }
}

static void rt_on_stderr_readable(femu_fn_runtime_t *rt) {
  char buf[4096];
  for (int iter = 0; iter < 8 && rt->stderr_fd >= 0; iter++) {
    ssize_t r = read(rt->stderr_fd, buf, sizeof(buf));
    uint32_t got = femu_fn_rt_read_step((int64_t)r, r < 0 && errno == EINTR,
                                        r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (got == 1U) continue;
    if (got == 2U) return;
    if (got == 3U) {
      femu_event_loop_del(&rt->srv->loop, rt->stderr_fd);
      femu_fd_close_safe(&rt->stderr_fd);
      return;
    }
    if (got == 4U) {
      rt_publish_stderr(rt, NULL, 0);
      if (rt->stderr_len > 0U) {
        if (rt->startup_err[0] == '\0') {
          snprintf(rt->startup_err, sizeof(rt->startup_err), "%.*s", (int)rt->stderr_len, rt->stderr_line);
        }
        femu_fn_outbox_append_log(
            &rt->outbox, rt_now_virtual_ms(rt), "STDERR", "", "", rt->stderr_line, rt->stderr_len);
        rt->stderr_len = 0U;
      }
      femu_event_loop_del(&rt->srv->loop, rt->stderr_fd);
      femu_fd_close_safe(&rt->stderr_fd);
      return;
    }
    rt_publish_stderr(rt, buf, (size_t)r);
    for (ssize_t i = 0; i < r; i++) {
      char c = buf[i];
      uint32_t kept = femu_fn_rt_stderr_byte((uint8_t)c, rt->stderr_len, sizeof(rt->stderr_line));
      if (kept == 0U) {
        if (rt->stderr_len > 0U) {
          if (!rt->hello_received && rt->startup_err[0] == '\0') {
            snprintf(rt->startup_err, sizeof(rt->startup_err), "%.*s", (int)rt->stderr_len, rt->stderr_line);
          }
          femu_fn_outbox_append_log(
              &rt->outbox, rt_now_virtual_ms(rt), "STDERR", "", "", rt->stderr_line, rt->stderr_len);
          rt->stderr_len = 0U;
        }
      } else if (kept == 1U) {
        rt->stderr_line[rt->stderr_len++] = c;
      }
    }
  }
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool femu_fn_test_python_hellos(const char **frames, size_t count, bool timers, bool isolated,
                                femu_fn_test_python_state_t *states) {
  femu_fn_runtime_t *rt = calloc(1, sizeof *rt);
  femu_server_t *srv = calloc(1, sizeof *srv);
  if (!rt || !srv) {
    free(rt);
    free(srv);
    return false;
  }
  rt->srv = srv;
  rt->is_python = true;
  strcpy(rt->python_clock_id, "clk-1");
  rt->stdin_fd = open("/dev/null", O_WRONLY);
  rt->stdout_fd = rt->stderr_fd = -1;
  srv->functions_date_virtual = true;
  srv->functions_timers_virtual = timers;
  srv->services.profile.functions_isolation_function = isolated;
  srv->services.appcheck = femu_appcheck_create();
  femu_appcheck_select(srv->services.appcheck, FEMU_APPCHECK_TARGET_ALL, true);
  for (size_t i = 0; i < count; ++i) {
    rt_handle_worker_frame(rt, (const uint8_t *)frames[i], strlen(frames[i]));
    states[i] = (femu_fn_test_python_state_t){rt->worker_http_port, rt->python_ports[0], rt->python_ports[1],
                                             rt->python_local_jwks, rt->python_clock_ack, rt->python_clock_ok};
  }
  bool ready = rt->hello_received && !rt->startup_failed && femu_appcheck_is_served(srv->services.appcheck);
  if (rt->stdin_fd >= 0) close(rt->stdin_fd);
  femu_appcheck_destroy(srv->services.appcheck);
  femu_fn_registry_destroy(&rt->registry);
  femu_worker_logs_destroy(&rt->worker_logs);
  free(rt->ipc_wbuf);
  free(rt->pending_manifest);
  free(rt->python_manifest);
  free(rt);
  free(srv);
  return ready;
}
#endif

static bool rt_wait_for_hello(femu_fn_runtime_t *rt, uint64_t timeout_ms, char *err_buf, size_t err_cap) {
  /* A reset can pump an HTTP request from the very worker whose hello we await. */
  bool was_waiting = rt->waiting_recovery;
  rt->waiting_recovery = true;
  uint64_t deadline = rt_mono_ms() + timeout_ms;
  while (femu_fn_rt_hello_wait(rt_is_stopping(rt), rt->hello_received, rt->startup_failed, rt_mono_ms() < deadline)) {
    if (rt->stdout_fd >= 0) rt_on_stdout_readable(rt);
    if (rt->stderr_fd >= 0) rt_on_stderr_readable(rt);
    if (rt->hello_received || rt->startup_failed || rt_is_stopping(rt)) break;
    /* Admission is closed during startup, so a waiting client keeps its listener readable and the event
     * loop would return at once. Sleep on the worker's pipes instead, then let the server notice a stop
     * request without blocking. */
    struct pollfd worker_fds[2];
    nfds_t worker_fd_count = 0U;
    if (rt->stdout_fd >= 0) worker_fds[worker_fd_count++] = (struct pollfd){.fd = rt->stdout_fd, .events = POLLIN};
    if (rt->stderr_fd >= 0) worker_fds[worker_fd_count++] = (struct pollfd){.fd = rt->stderr_fd, .events = POLLIN};
    (void)poll(worker_fds, worker_fd_count, 10);
    femu_server_pump_reentrant_once(rt->srv, 0);
  }
  rt->waiting_recovery = was_waiting;
  if (!rt->hello_received) {
    if (err_buf && err_cap > 0U) {
      uint32_t cause = femu_fn_rt_hello_failure(rt_is_stopping(rt), rt->startup_err[0] != '\0');
      snprintf(err_buf,
               err_cap,
               "%s",
               cause == 0U ? "server stop requested while waiting for Node worker hello"
                           : (cause == 1U ? rt->startup_err : "timed out waiting for Node worker hello"));
    }
    return false;
  }
  return true;
}

/* --- Non-Blocking Upstream HTTP Proxy (`onRequest` & `onCall`) --- */

/* How much of a chunked body has arrived, for a body forwarded while it streams: `complete_wire` bytes hold
 * `complete_decoded` data bytes in whole chunks, and the chunk after them has `partial_data` of its data bytes so far. */
typedef struct {
  size_t complete_wire;
  size_t complete_decoded;
  size_t partial_data;
  /* The zero-size last chunk has been read; only the trailer section (or its terminating empty line) remains. */
  bool last_chunk_seen;
} rt_chunk_progress_t;

/* RFC 9112 §7.1 chunked body validator and optional decoder:
 *   0 = valid prefix so far, need more bytes (`progress_opt` set if non-NULL)
 *   1 = complete valid chunked body (`*out_wire_consumed` set; `decoded_opt` populated if non-NULL)
 *  -1 = malformed chunked encoding */
static int rt_parse_chunked_body(const uint8_t *body,
                                 size_t body_len,
                                 fn_dynbuf_t *decoded_opt,
                                 size_t *out_wire_consumed,
                                 rt_chunk_progress_t *progress_opt) {
  size_t pos = 0U;
  size_t total_decoded = 0U;
  if (progress_opt != NULL) memset(progress_opt, 0, sizeof(*progress_opt));
  for (;;) {
    if (progress_opt != NULL) {
      progress_opt->complete_wire = pos;
      progress_opt->complete_decoded = total_decoded;
    }
    size_t line_end = pos;
    uint32_t line = femu_fn_rt_crlf_scan(body, body_len, pos, pos, 256U, &line_end);
    if (line != 1U) return line == 0U ? 0 : -1;

    size_t hex_end = femu_fn_rt_hex_end(body, pos, line_end);
    uint64_t chunk_sz = 0U;
    if (!femu_fn_rt_hex_size(body, pos, hex_end, FEMU_FN_MAX_RESPONSE_BYTES, &chunk_sz)) return -1;
    size_t ext_at = hex_end;
    if (!femu_fn_rt_chunk_ext_ok(body, hex_end, line_end, &ext_at)) return -1;

    pos = line_end + 2U;
    if (chunk_sz > 0U) {
      uint32_t room = femu_fn_rt_chunk_room(total_decoded, chunk_sz, body_len - pos, FEMU_FN_MAX_RESPONSE_BYTES);
      if (room == 0U) return -1;
      if (room == 1U) {
        if (progress_opt != NULL) progress_opt->partial_data = (size_t)femu_fn_rt_clip(body_len - pos, chunk_sz);
        return 0;
      }
      if (!femu_fn_rt_crlf_at(body, body_len, pos + (size_t)chunk_sz)) return -1;
      if (decoded_opt) {
        fn_db_append(decoded_opt, (const char *)(body + pos), (size_t)chunk_sz);
        if (decoded_opt->oom) return -1;
      }
      total_decoded += (size_t)chunk_sz;
      pos += (size_t)chunk_sz + 2U;
    } else {
      if (progress_opt != NULL) progress_opt->last_chunk_seen = true;
      /* Parse optional trailer-section terminated by CRLF */
      size_t trailer_start = pos;
      for (;;) {
        if (body_len - pos < 2U) return 0;
        if (femu_fn_rt_crlf_at(body, body_len, pos)) {
          pos += 2U;
          if (out_wire_consumed) *out_wire_consumed = pos;
          return 1;
        }
        size_t tr_end = pos;
        uint32_t field = femu_fn_rt_crlf_scan(body, body_len, pos, trailer_start, 16384U, &tr_end);
        if (field != 1U) return field == 0U ? 0 : -1;
        if (femu_fn_rt_find_byte(body, pos, tr_end, (uint8_t)':') == tr_end) return -1;
        pos = tr_end + 2U;
      }
    }
  }
}

typedef struct {
  uint16_t status_code;
  size_t header_end;
  bool has_content_length;
  size_t content_length;
  bool is_chunked;
} rt_http_resp_hdr_t;

/* Parses HTTP/1.x status line and framing headers (`Content-Length` / `Transfer-Encoding: chunked`):
 *   0 = need more header bytes
 *   1 = valid header block parsed into `*out_hdr`
 *  -1 = malformed status line or conflicting/invalid framing headers */
static int rt_parse_http_resp_headers(const uint8_t *buf, size_t len, rt_http_resp_hdr_t *out_hdr) {
  memset(out_hdr, 0, sizeof(*out_hdr));
  out_hdr->header_end = femu_fn_rt_head_end(buf, len);
  int32_t prefix = femu_fn_rt_head_prefix(len, out_hdr->header_end);
  if (prefix <= 0) return prefix;

  size_t first_crlf = 0U;
  if (!femu_fn_rt_line_scan(buf, 0U, out_hdr->header_end, &first_crlf)) return -1;
  uint32_t st = femu_fn_rt_status_code(buf, first_crlf);
  if (st == 0U) return -1;
  out_hdr->status_code = (uint16_t)st;

  size_t line_start = first_crlf + 2U;
  while (line_start + 2U <= out_hdr->header_end) {
    size_t crlf = line_start;
    if (!femu_fn_rt_line_scan(buf, line_start, out_hdr->header_end, &crlf)) return -1;
    size_t colon = femu_fn_rt_find_byte(buf, line_start, crlf, (uint8_t)':');
    int32_t shape = femu_fn_rt_field_shape(line_start, crlf, colon);
    if (shape == 0) break;
    if (shape < 0) return -1;
    size_t voff = femu_fn_rt_skip_ows(buf, colon + 1U, crlf);
    size_t vend = femu_fn_rt_trim_ows(buf, voff, crlf);
    size_t name_len = colon - line_start;
    const uint8_t *name = buf + line_start;

    if (femu_fn_rt_ascii_ieq(name, name_len, RT_LIT("content-length"))) {
      uint64_t cl = 0U;
      bool parsed = vend - voff <= 16U && femu_svc_decimal_bounded(buf, voff, vend, FEMU_FN_MAX_RESPONSE_BYTES, &cl);
      if (!femu_fn_rt_content_length(parsed, out_hdr->has_content_length, out_hdr->content_length, cl)) return -1;
      out_hdr->has_content_length = true;
      out_hdr->content_length = (size_t)cl;
    } else if (femu_fn_rt_ascii_ieq(name, name_len, RT_LIT("transfer-encoding"))) {
      if (!femu_fn_rt_ascii_ieq(buf + voff, vend - voff, RT_LIT("chunked"))) {
        return -1;
      }
      out_hdr->is_chunked = true;
    }
    line_start = crlf + 2U;
  }

  if (out_hdr->is_chunked && out_hdr->has_content_length) {
    return -1;
  }
  return 1;
}

/* Parses the upstream head once it has arrived (after dropping any interim `1xx` heads). `false` while it has not, or
 * when it is malformed (`framing_error`). */
static bool rt_parse_upstream_head(femu_fn_http_proxy_t *px) {
  if (px->framing_error) return false;
  if (!px->headers_parsed) {
    for (size_t interim = femu_fn_http_interim_head_len(px->resp_buf, px->resp_len); interim > 0U;
         interim = femu_fn_http_interim_head_len(px->resp_buf, px->resp_len)) {
      memmove(px->resp_buf, px->resp_buf + interim, px->resp_len - interim);
      px->resp_len -= interim;
    }
    rt_http_resp_hdr_t hdr;
    int hrc = rt_parse_http_resp_headers(px->resp_buf, px->resp_len, &hdr);
    if (hrc == 0) return false;
    if (hrc < 0) {
      px->framing_error = true;
      return false;
    }
    px->headers_parsed = true;
    px->header_end = hdr.header_end;
    px->has_content_length = hdr.has_content_length;
    px->content_length = hdr.content_length;
    px->is_chunked = hdr.is_chunked;
    px->status_code = hdr.status_code;
    px->no_body_status = femu_fn_rt_no_body(px->req_is_head, hdr.status_code);
  }
  return true;
}

static bool rt_parse_upstream_response_complete(femu_fn_http_proxy_t *px) {
  if (!rt_parse_upstream_head(px)) return false;
  uint32_t framing = femu_fn_rt_framing(px->no_body_status, px->has_content_length, px->is_chunked);
  if (framing == 0U) {
    px->framed_total_len = px->header_end;
    return true;
  }
  if (framing == 1U) {
    uint64_t total = 0U;
    if (!femu_fn_rt_length_frame(px->resp_len, px->header_end, px->content_length, &total)) return false;
    px->framed_total_len = (size_t)total;
    return true;
  }
  if (framing == 2U) {
    size_t consumed = 0U;
    int crc = rt_parse_chunked_body(
        px->resp_buf + px->header_end, px->resp_len - px->header_end, NULL, &consumed, NULL);
    if (crc < 0) {
      px->framing_error = true;
      return false;
    }
    if (crc == 1) {
      px->framed_total_len = px->header_end + consumed;
      return true;
    }
  }
  return false;
}

static bool rt_head_field(const uint8_t *buf, size_t header_end, const char *name, size_t index, femu_slice_t *out);

/* Strict: a `204`, or an answer relayed as a stream, that names no `Content-Type` gets `text/html` (reference `http.rs`
 * `strict_default_content_type`, recorded from production's front end). The field goes in before the blank line that
 * ends the head; nothing of the answer may have been relayed yet. On an allocation failure the answer stays untyped. */
static void rt_strict_default_content_type(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  static const char k_field[] = "Content-Type: text/html\r\n";
  const size_t add = sizeof(k_field) - 1U;
  femu_slice_t existing;
  if (!femu_fn_rt_default_type(rt_strict(rt), px->status_code, px->streaming) ||
      rt_head_field(px->resp_buf, px->header_end, "content-type", 0U, &existing)) {
    return;
  }
  /* Sized to exactly what it holds; the upstream reader grows it again from `resp_cap` when more arrives. */
  uint64_t slot, cap;
  if (!femu_fn_rt_type_insert(px->resp_len, px->header_end, add, SIZE_MAX, &slot, &cap)) return;
  uint8_t *grown = (uint8_t *)realloc(px->resp_buf, (size_t)cap);
  if (grown == NULL) return;
  px->resp_buf = grown;
  px->resp_cap = (size_t)cap;
  size_t at = (size_t)slot;
  memmove(px->resp_buf + at + add, px->resp_buf + at, px->resp_len - at);
  memcpy(px->resp_buf + at, k_field, add);
  px->header_end += add;
  px->resp_len = (size_t)cap;
  /* A complete buffered answer has its framed length already; a stream's is measured later (`rt_stream_scan`). */
  if (!px->streaming) px->framed_total_len += add;
}

/* Keep offsets in the original runner buffer even when the outgoing head changes length. */
static void rt_relay_http(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, size_t from, size_t end, bool close_after) {
  femu_conn_t *c = px->client_conn;
  if (!from && px->send_head) {
    if (!femu_fn_rt_head_relayable(px->header_end, end) ||
        !px->send_head(rt->srv, c, px->rewrite_path, px->rewrite_options, px->status_code,
                       femu_slice_from_bytes(px->resp_buf, px->header_end))) {
      (void)femu_server_send_conn_raw(rt->srv, c, NULL, 0U, true);
      return;
    }
    if (!px->active || !femu_fn_rt_relay_owner(px->resp_buf != NULL, px->client_conn == c, px->header_end, end) ||
        !c->active) return;
    from = px->header_end;
  }
  size_t length;
  if (femu_fn_rt_relay_span(from, end, close_after, &length))
    (void)femu_server_send_conn_raw(rt->srv, c, px->resp_buf + from, length, close_after);
}

static void rt_complete_http_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  char outcome[32];
  snprintf(outcome, sizeof(outcome), "http %u", (unsigned)px->status_code);
  rt_ui_history_http(rt, px, outcome);
  if (!px->streaming) rt_strict_default_content_type(rt, px);
  femu_conn_t *c = px->client_conn;
  bool close_after = femu_fn_rt_close_after(px->client_keep_alive, px->has_content_length, px->is_chunked,
                                            px->no_body_status);
  size_t wire_len = (size_t)femu_fn_rt_wire_len(px->framed_total_len, px->resp_len);
  size_t from = (size_t)femu_fn_rt_clip(px->relayed_len, wire_len); /* What a stream already relayed */
  if (c && c->active) {
    /* A header flush must not close a half-closed client before the body is queued. */
    rt_relay_http(rt, px, from, wire_len, close_after);
    if (c->active) {
      c->paused_fn_proxy = false;
      femu_server_resume_conn(rt->srv, c);
    }
  }
  rt_proxy_close_slot(rt, px);
}

static void rt_fail_http_proxy(femu_fn_runtime_t *rt,
                               femu_fn_http_proxy_t *px,
                               uint16_t status,
                               const char *reason,
                               const char *json_err) {
  femu_conn_t *c = px->client_conn;
  bool ka = px->client_keep_alive;
  char orig_copy[256];
  size_t orig_len = (size_t)femu_fn_rt_whole_or_none(px->client_origin_len, sizeof(orig_copy));
  if (orig_len > 0U) memcpy(orig_copy, px->client_origin, orig_len);
  bool empty_response = px->resp_len == 0U && status == 502U;
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    if (empty_response) {
      rt_bad_runner_response(rt, c, ka);
      femu_server_resume_conn(rt->srv, c);
      return;
    }
    femu_server_send_conn_json_cors(
        rt->srv,
        c,
        status,
        reason,
        femu_slice_from_bytes((const uint8_t *)orig_copy, orig_len),
        json_err,
        ka);
    femu_server_resume_conn(rt->srv, c);
  }
}

/* Ends an exchange whose head the caller may already have: nothing more is sent and its connection is closed, so the
 * caller sees the body stop before its end (reference `pump_stream`: a stream's terminal error aborts the response
 * body; a caller that went away gets nothing more). The runner sees its connection closed. */
static void rt_drop_streamed_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  femu_conn_t *c = px->client_conn;
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    (void)femu_server_send_conn_raw(rt->srv, c, NULL, 0U, true);
  }
}

/* The `index`-th field `name` of the upstream head, its value without surrounding blanks. */
static bool rt_head_field(const uint8_t *buf, size_t header_end, const char *name, size_t index, femu_slice_t *out) {
  size_t name_len = strlen(name);
  size_t seen = 0U;
  const uint8_t *status_end = (const uint8_t *)memchr(buf, '\n', header_end);
  if (status_end == NULL) return false;
  size_t pos = (size_t)(status_end - buf) + 1U;
  while (pos < header_end) {
    const uint8_t *nl = (const uint8_t *)memchr(buf + pos, '\n', header_end - pos);
    if (nl == NULL) break;
    size_t end = (size_t)(nl - buf);
    size_t line_end = femu_fn_rt_field_line_end(buf, pos, end);
    size_t start;
    if (femu_fn_rt_field_value(buf, pos, line_end, name_len, &start) &&
        femu_fn_rt_ascii_ieq(buf + pos, name_len, (const uint8_t *)name, name_len) && seen++ == index) {
      size_t v = femu_fn_rt_skip_ows(buf, start, line_end);
      line_end = femu_fn_rt_trim_ows(buf, v, line_end);
      *out = femu_slice_from_bytes(buf + v, line_end - v);
      return true;
    }
    pos = end + 1U;
  }
  return false;
}

/* Whether the answer gets the callable stream's rules (reference `forward_stream_body` `strict_stream_checks`): always
 * for a callable, and for an HTTP function when the answer's first `Content-Type` is an event stream. */
static bool rt_stream_strict_checks(const femu_fn_http_proxy_t *px) {
  if (px->stream_policy == RT_STREAM_CALLABLE) return true;
  femu_slice_t ct;
  if (!rt_head_field(px->resp_buf, px->header_end, "content-type", 0U, &ct) || !femu_fn_rt_field_text(ct.ptr, ct.len)) {
    return false;
  }
  size_t end, cut;
  size_t start = femu_fn_rt_media_span(ct.ptr, 0U, ct.len, &end, &cut);
  return femu_fn_rt_ascii_ieq(ct.ptr + start, end - start, RT_LIT("text/event-stream"));
}

/* Whether any `Content-Encoding` field of the answer is other than `identity` (an unrenderable one counts). */
static bool rt_stream_encoded(const femu_fn_http_proxy_t *px) {
  femu_slice_t v;
  for (size_t i = 0U; rt_head_field(px->resp_buf, px->header_end, "content-encoding", i, &v); i++) {
    if (!femu_fn_rt_field_text(v.ptr, v.len) || !femu_fn_rt_ascii_ieq(v.ptr, v.len, RT_LIT("identity"))) return true;
  }
  return false;
}

/* Starts relaying a streamed answer whose head has arrived. `false` when it is refused instead (a `502` with the text
 * the reference's `simple(BAD_GATEWAY, ...)` answers); the slot is then closed. */
static bool rt_begin_stream(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  bool strict = rt_stream_strict_checks(px);
  size_t budget;
  if (!femu_fn_rt_open_stream(strict, strict && rt_stream_encoded(px), RT_MAX_STREAMED_RESPONSE_BYTES,
                              FEMU_FN_MAX_RESPONSE_BYTES, &budget)) {
    static const char k_refusal[] = "refusing a streamed response with a non-identity content encoding";
    femu_conn_t *c = px->client_conn;
    bool ka = px->client_keep_alive;
    rt_proxy_close_slot(rt, px);
    if (c && c->active) {
      c->paused_fn_proxy = false;
      rt_send_http_text(rt, c, 502U, "Bad Gateway", "text/plain; charset=utf-8", k_refusal, sizeof(k_refusal) - 1U, ka);
      femu_server_resume_conn(rt->srv, c);
    }
    return false;
  }
  px->streaming = true;
  px->stream_limit = budget;
  rt_strict_default_content_type(rt, px);
  return true;
}

/* How far a streamed body has come: whether it is complete (`framed_total_len` set) and how many of its data bytes have
 * arrived. `false` on malformed framing. A close-delimited body completes only at the upstream's end. */
static bool rt_stream_scan(femu_fn_http_proxy_t *px, bool *out_complete, size_t *out_seen) {
  size_t body_len = px->resp_len - px->header_end;
  *out_complete = false;
  *out_seen = body_len;
  uint32_t framing = femu_fn_rt_framing(px->no_body_status, px->has_content_length, px->is_chunked);
  if (framing == 0U) {
    px->framed_total_len = px->header_end;
    *out_complete = true;
    *out_seen = 0U;
  } else if (framing == 1U) {
    uint64_t total = 0U;
    if (femu_fn_rt_length_frame(px->resp_len, px->header_end, px->content_length, &total)) {
      px->framed_total_len = (size_t)total;
      *out_complete = true;
      *out_seen = px->content_length;
    }
  } else if (framing == 2U) {
    rt_chunk_progress_t progress;
    size_t consumed = 0U;
    size_t offset, remaining, next;
    if (!femu_fn_rt_chunk_window(px->resp_len, px->header_end, px->chunk_scan_off, &offset, &remaining)) return false;
    int crc = rt_parse_chunked_body(px->resp_buf + offset, remaining, NULL, &consumed, &progress);
    if (crc < 0 || !femu_fn_rt_chunk_progress(px->chunk_decoded, progress.complete_decoded, progress.partial_data,
                                              body_len, &next, out_seen)) return false;
    if (crc == 1) {
      px->framed_total_len = offset + consumed;
      *out_complete = true;
    } else {
      px->chunk_scan_off += progress.complete_wire;
      px->chunk_decoded = next;
    }
  }
  return true;
}

/* Relays what arrived since the last call, and ends the exchange once the answer is complete. A body past the limit,
 * with broken framing or cut short by the runner is dropped (reference `StreamCompletion::TooLarge` and `Upstream`). */
static void rt_pump_stream(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, bool upstream_ended) {
  bool complete = false;
  size_t seen = 0U;
  bool scanned = rt_stream_scan(px, &complete, &seen);
  uint32_t step = femu_fn_rt_stream_step(scanned, seen, px->stream_limit, complete, upstream_ended,
                                         px->has_content_length || px->is_chunked);
  if (step == 0U) {
    rt_drop_streamed_proxy(rt, px);
    return;
  }
  if (step == 2U) px->framed_total_len = px->resp_len;
  if (step != 3U) {
    rt_complete_http_proxy(rt, px);
    return;
  }
  femu_conn_t *c = px->client_conn;
  if (px->resp_len > px->relayed_len && c && c->active) {
    size_t from = px->relayed_len;
    px->relayed_len = px->resp_len;
    rt_relay_http(rt, px, from, px->resp_len, false);
  }
}

static void rt_on_proxy_io(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, uint32_t events) {
  if (!px->active) return;

  if ((events & FEMU_EV_WRITE) != 0U && px->req_pos < px->req_len) {
    while (px->req_pos < px->req_len) {
      ssize_t w = write(px->fd, px->req_buf + px->req_pos, px->req_len - px->req_pos);
      uint32_t wrote = femu_fn_rt_write_step((int64_t)w, w < 0 && errno == EINTR,
                                             w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (wrote == 1U) continue;
      if (wrote == 2U) break;
      if (wrote == 3U) {
        rt_fail_http_proxy(rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream write failed\"}");
        return;
      }
      px->req_pos += (size_t)w;
    }
    if (px->req_pos == px->req_len) {
      (void)femu_event_loop_mod(&rt->srv->loop, px->fd, FEMU_EV_READ, px);
    }
  }

  if ((events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
    uint8_t tmp[16384];
    for (;;) {
      ssize_t r = read(px->fd, tmp, sizeof(tmp));
      uint32_t got = femu_fn_rt_read_step((int64_t)r, r < 0 && errno == EINTR,
                                          r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (got == 1U) continue;
      if (got == 2U) break;
      if (got == 3U) {
        if (px->streaming) {
          rt_drop_streamed_proxy(rt, px);
        } else {
          rt_fail_http_proxy(rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream read failed\"}");
        }
        return;
      }
      if (got == 4U && px->streaming) {
        rt_pump_stream(rt, px, true);
        return;
      }
      if (got == 4U) {
        /* Only close-delimited responses (no `Content-Length` and no `Transfer-Encoding: chunked`)
         * are complete on upstream EOF. Framed responses that hit EOF early were truncated! */
        if (femu_fn_rt_eof_completes(px->resp_len, px->headers_parsed, px->framing_error, px->has_content_length,
                                     px->is_chunked)) {
          px->framed_total_len = px->resp_len;
          rt_complete_http_proxy(rt, px);
        } else {
          rt_fail_http_proxy(
              rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream truncated response\"}");
        }
        return;
      }

      uint64_t ncap = px->resp_cap;
      uint32_t room = femu_fn_rt_grow_cap(px->resp_len, (uint64_t)r, px->resp_cap, 8192U, FEMU_FN_MAX_RESPONSE_BYTES, &ncap);
      if (room == 2U && px->streaming) {
        rt_drop_streamed_proxy(rt, px);
        return;
      }
      if (room == 2U) {
        rt_fail_http_proxy(
            rt, px, 502U, "Bad Gateway", "{\"error\":\"function response exceeded 64 MiB limit\"}");
        return;
      }

      if (room == 1U) {
        uint8_t *nb = (uint8_t *)realloc(px->resp_buf, (size_t)ncap);
        if (!nb && px->streaming) {
          rt_drop_streamed_proxy(rt, px);
          return;
        }
        if (!nb) {
          rt_fail_http_proxy(rt, px, 500U, "Internal Server Error", "{\"error\":\"out of memory\"}");
          return;
        }
        px->resp_buf = nb;
        px->resp_cap = (size_t)ncap;
      }
      memcpy(px->resp_buf + px->resp_len, tmp, (size_t)r);
      px->resp_len += (size_t)r;

      if (px->stream_policy != RT_STREAM_NONE && !px->streaming && rt_parse_upstream_head(px) &&
          !rt_begin_stream(rt, px)) {
        return;
      }
      if (px->streaming) {
        rt_pump_stream(rt, px, false);
        if (!px->active) return;
        continue;
      }
      if (rt_parse_upstream_response_complete(px)) {
        rt_complete_http_proxy(rt, px);
        return;
      }
      if (px->framing_error) {
        rt_fail_http_proxy(
            rt, px, 502U, "Bad Gateway", "{\"error\":\"malformed upstream HTTP response\"}");
        return;
      }
    }
  }
}

/* Sends a response whose body is not JSON, or that carries no `Content-Type` at all
 * (`content_type == NULL`). The body is bytes this runtime chose; nothing in it becomes a header. */
static void rt_send_http_text(femu_fn_runtime_t *rt,
                              femu_conn_t *c,
                              uint16_t status,
                              const char *reason,
                              const char *content_type,
                              const char *body,
                              size_t body_len,
                              bool keep_alive) {
  if (c == NULL || !c->active) return;
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!femu_arena_init(&tmp, body_len + 512U)) return;
  if (femu_http1_format_response_head(&tmp,
                                      status,
                                      reason,
                                      content_type,
                                      NULL,
                                      0U,
                                      body_len,
                                      keep_alive,
                                      &wire)) {
    c->close_after_write = (bool)(c->close_after_write | !keep_alive);
    femu_slice_t wire_body = {(const uint8_t *)body, (size_t)!c->http1_is_head * body_len};
    (void)femu_server_queue_response(rt->srv, c, wire, wire_body);
    femu_server_flush_conn(rt->srv, c);
  }
  femu_arena_destroy(&tmp);
}

static uint16_t rt_function_port(const femu_fn_runtime_t *rt, const femu_fn_def_t *def) {
  if (rt->is_python && rt->srv->services.profile.functions_isolation_function) {
    for (uint32_t i = 0; i < rt->registry.count; ++i)
      if (!strcmp(def->name, rt->registry.defs[i].name)) return rt->python_ports[i];
    return 0;
  }
  return rt->worker_http_port;
}

static const femu_fn_def_t *rt_find_http_def(const femu_fn_registry_t *reg,
                                             femu_slice_t region,
                                             femu_slice_t function) {
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *d = &reg->defs[i];
    if (femu_fn_rt_is_http(d->kind) &&
        femu_fn_rt_bytes_eq(region.ptr, region.len, (const uint8_t *)d->region, strlen(d->region)) && femu_fn_rt_bytes_eq(function.ptr, function.len, (const uint8_t *)d->name, strlen(d->name))) {
      return d;
    }
  }
  return NULL;
}

/* Every trigger key as the official emulator spells them (`runtime.rs` `trigger_keys`): grouped by
 * region in order of first appearance, in manifest order within a region; `<region>-<name>` for an
 * HTTP or callable function and `<region>-<name>-<generation>` for an event one. The generation
 * counts successful source reloads. */
static void rt_append_trigger_keys(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  const femu_fn_registry_t *reg = &rt->registry;
  bool first = true;
  for (uint32_t r = 0U; r < reg->count; r++) {
    const char *region = reg->defs[r].region;
    bool seen_before = false;
    for (uint32_t k = 0U; k < r && !seen_before; k++) {
      seen_before = (strcmp(reg->defs[k].region, region) == 0);
    }
    if (seen_before) continue;
    for (uint32_t i = r; i < reg->count; i++) {
      const femu_fn_def_t *d = &reg->defs[i];
      if (strcmp(d->region, region) != 0) continue;
      if (!first) fn_db_puts(out, ", ");
      first = false;
      fn_db_puts(out, d->region);
      fn_db_puts(out, "-");
      fn_db_puts(out, d->name);
      if (femu_fn_rt_key_has_generation((uint32_t)d->kind)) {
        fn_db_printf(out, "-%" PRIu64, rt->sources[rt->owner[i]].revision);
      }
    }
  }
}

/* Answers a function that overran `timeoutSeconds` the way the official emulator does: a bare
 * `500` whose body is `{"code":"ECONNRESET"}` and which has no `Content-Type`
 * (`runtime.rs` `http_timeout_response`). Only the upstream connection is dropped: one worker
 * hosts the whole codebase, so stopping it would abort every other function's in-flight work. */
static void rt_timeout_http_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, uint64_t now_v_ms) {
  rt_ui_history_http(rt, px, "timeout");
  static const char k_body[] = "{\"code\":\"ECONNRESET\"}";
  femu_conn_t *c = px->client_conn;
  bool ka = px->client_keep_alive;
  char msg[512];
  int mlen = snprintf(msg,
                      sizeof(msg),
                      "Your function \"%s\" timed out after ~%us. To configure this timeout, see\n"
                      "      https://firebase.google.com/docs/functions/manage-functions#set_timeout_and_memory_allocation.",
                      px->function_name,
                      (unsigned)(px->timeout_ms / 1000U));
  if (mlen > 0) {
    femu_fn_outbox_append_log(&rt->outbox, now_v_ms, "WARN", px->function_name, "", msg,
                              (size_t)femu_fn_rt_printed_len(mlen, sizeof(msg)));
  }
  if (px->streaming) {
    /* The head is out: the stream is cut off (reference `StreamCompletion::TimedOut`). */
    rt_drop_streamed_proxy(rt, px);
    return;
  }
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    if (rt_strict(rt)) {
      /* Production's front end (reference `runtime.rs` `http_timeout_response`, strict). */
      static const char k_strict_body[] = "upstream request timeout";
      rt_send_http_text(rt, c, 504U, "Gateway Timeout", "text/plain", k_strict_body, sizeof(k_strict_body) - 1U, ka);
    } else {
      rt_send_http_text(rt, c, 500U, "Internal Server Error", NULL, k_body, sizeof(k_body) - 1U, ka);
    }
    femu_server_resume_conn(rt->srv, c);
  }
}

/* Whether a callable call asks for the stream: its first `Accept` field is exactly `text/event-stream` (reference
 * `http.rs` `accepts_callable_stream`; the SDK compares the same text). */
static bool rt_accepts_callable_stream(const femu_http1_req_t *req) {
  for (size_t i = 0U; i < req->header_count; i++) {
    if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("accept"))) {
      return femu_fn_rt_bytes_eq(req->headers[i].value.ptr, req->headers[i].value.len, RT_LIT("text/event-stream"));
    }
  }
  return false;
}

/* Whether `v` parses as a Rust `f64` (`str::parse`: an optional sign, then `inf`, `infinity`, `nan` in any case, or
 * decimal digits with an optional fraction and exponent) whose value is not above zero. Text that does not parse is
 * `false`, so it never refuses anything. */
static bool rt_q_not_positive(femu_slice_t v) {
  double q = 0.0;
  /* Rust's float grammar, an underflow read as zero; `nan` is never `<= 0`. */
  return femu_parse_f64(v.ptr, v.len, &q) && q <= 0.0;
}

/* Whether a caller of an HTTP function accepts an event stream (reference `http.rs` `accepts_event_stream`): some
 * `Accept` field renderable as text has a list member whose media type is `text/event-stream` and whose `q`, when it
 * parses as a number, is above zero. */
static bool rt_accepts_event_stream(const femu_http1_req_t *req) {
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t value = req->headers[i].value;
    if (!femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("accept")) ||
        !femu_fn_rt_field_text(value.ptr, value.len)) continue;
    size_t start = 0U;
    while (start <= value.len) {
      size_t end = femu_fn_rt_find_byte(value.ptr, start, value.len, (uint8_t)',');
      size_t type_end, param;
      size_t type = femu_fn_rt_media_span(value.ptr, start, end, &type_end, &param);
      bool accepted = femu_fn_rt_ascii_ieq(value.ptr + type, type_end - type, RT_LIT("text/event-stream"));
      while (accepted && param < end) {
        size_t p_start = param + 1U;
        size_t next = femu_fn_rt_find_byte(value.ptr, p_start, end, (uint8_t)';');
        size_t eq = femu_fn_rt_find_byte(value.ptr, p_start, next, (uint8_t)'=');
        if (eq < next) {
          size_t name_end, text_end, cut;
          size_t name = femu_fn_rt_media_span(value.ptr, p_start, eq, &name_end, &cut);
          size_t text = femu_fn_rt_media_span(value.ptr, eq + 1U, next, &text_end, &cut);
          if (femu_fn_rt_ascii_ieq(value.ptr + name, name_end - name, RT_LIT("q")) &&
              rt_q_not_positive(femu_slice_from_bytes(value.ptr + text, text_end - text))) {
            accepted = false;
          }
        }
        param = next;
      }
      if (accepted) return true;
      start = end + 1U;
    }
  }
  return false;
}

/* The runtime's own refusal of a callable call (reference `http.rs` `callable_credential_refusal`, with the callable
 * CORS headers of `with_local_cors`): the JSON envelope under `status` (`application/json; charset=utf-8`, reference
 * `callable.rs`), or, on a streaming call, the SDK wrapper's one SSE record of it under the `200` it never replaces and
 * without a `Content-Type` (`streaming_callable_refusal`). */
static void rt_send_callable_refusal(femu_fn_runtime_t *rt,
                                     femu_conn_t *c,
                                     femu_slice_t origin,
                                     bool streaming,
                                     uint16_t status,
                                     const char *reason,
                                     const char *json_envelope,
                                     bool vary_always,
                                     bool keep_alive) {
  if (c == NULL || !c->active) return;
  bool valid_origin = femu_fn_rt_origin_ok(origin.ptr, origin.len);
  /* `Vary: Origin` goes with a reflected origin; `vary_always` sends it without one too (the wrapper's CORS middleware
   * answers every request, reference `strict_callable_credential_refusal`). */
  femu_http_header_t cors_fields[2];
  cors_fields[0].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  cors_fields[0].value = origin;
  cors_fields[1].name = femu_slice_from_cstr("Vary");
  cors_fields[1].value = femu_slice_from_cstr("Origin");
  const femu_http_header_t *cors = valid_origin ? cors_fields : (vary_always ? cors_fields + 1 : NULL);
  size_t cors_count = valid_origin ? 2U : (vary_always ? 1U : 0U);
  fn_dynbuf_t body;
  fn_db_init(&body, strlen(json_envelope) + 8U);
  if (streaming) fn_db_puts(&body, "data: ");
  fn_db_puts(&body, json_envelope);
  if (streaming) fn_db_puts(&body, "\n\n");
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!body.oom && femu_arena_init(&tmp, body.len + origin.len + 512U)) {
    if (femu_http1_format_response_head(&tmp, streaming ? 200U : status, streaming ? "OK" : reason,
                                        streaming ? NULL : "application/json; charset=utf-8", cors, cors_count,
                                        body.len, keep_alive, &wire)) {
      if (!keep_alive) c->close_after_write = true;
      femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U)
                                                : femu_slice_from_bytes((const uint8_t *)body.buf, body.len);
      if (femu_server_queue_response(rt->srv, c, wire, wire_body) && c->active) femu_server_flush_conn(rt->srv, c);
    }
    femu_arena_destroy(&tmp);
  }
  fn_db_free(&body);
}

/* The caller's address as dotted text (`std::net::IpAddr` `Display`). The listeners are IPv4 only
 * (`femu_event_loop.c`), so an IPv4 peer is the only kind; false when the socket cannot name one, and nothing is then
 * claimed about where the request came from. */
static bool rt_peer_address(const femu_conn_t *c, char *out, size_t cap) {
  struct sockaddr_in peer;
  socklen_t len = (socklen_t)sizeof(peer);
  memset(&peer, 0, sizeof(peer));
  if (getpeername(c->fd, (struct sockaddr *)&peer, &len) != 0 || peer.sin_family != AF_INET) return false;
  return inet_ntop(AF_INET, &peer.sin_addr, out, (socklen_t)cap) != NULL;
}

void femu_fn_runtime_handle_functions_port_http1(femu_fn_runtime_t *rt,
                                                 femu_conn_t *client_conn,
                                                 const femu_http1_req_t *req) {
  femu_fn_runtime_handle_rewrite(rt, client_conn, req, NULL, NULL);
}

void femu_fn_route_missing(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                           const char *path, femu_fn_send_head_t send_head, const char *type,
                           const char *body, size_t len) {
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!femu_arena_init(&tmp, len + 512U)) return;
  if (femu_http1_format_response(&tmp, 404U, "Not Found", type, NULL, 0U,
                                 femu_slice_from_bytes((const uint8_t *)body, len), req->keep_alive, &wire)) {
    bool head = femu_fn_rt_ascii_ieq(req->method.ptr, req->method.len, RT_LIT("HEAD"));
    if (!send_head) {
      (void)femu_server_send_conn_raw(srv, c, wire.ptr, head ? wire.len - len : wire.len, !req->keep_alive);
    } else if (send_head(srv, c, path, femu_fn_rt_ascii_ieq(req->method.ptr, req->method.len, RT_LIT("OPTIONS")), 404U,
                femu_slice_from_bytes(wire.ptr, wire.len - len))) {
      (void)femu_server_send_conn_raw(srv, c, (const uint8_t *)body, head ? 0 : len, !req->keep_alive);
    } else {
      (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
    }
  } else {
    (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
  }
  femu_arena_destroy(&tmp);
}

/* The entities femu_fn_rt_html_entity names. */
static const char *const k_html_entities[] = {"", "&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};

void femu_fn_runtime_handle_rewrite(femu_fn_runtime_t *rt, femu_conn_t *client_conn,
                                    const femu_http1_req_t *req, const char *path, femu_fn_send_head_t send_head) {
  bool ka = req->keep_alive;
  /* The `Origin` a reply echoes: every field joined with `, `, as Node hands them to the SDK's CORS middleware
   * (reference functions `http.rs` `function_origin`). Nothing is refused here; a set longer than the buffer (the
   * proxied reply keeps 256 bytes of it) is echoed as no origin. */
  uint8_t joined_origin[256];
  size_t joined_len = 0U;
  bool joined_fits = true;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("origin"))) continue;
    femu_slice_t v = req->headers[i].value;
    size_t sep;
    joined_fits = femu_fn_rt_join_room(joined_fits, joined_len, v.len, sizeof(joined_origin), &sep);
    if (!joined_fits) continue;
    if (sep > 0U) memcpy(joined_origin + joined_len, ", ", 2U);
    if (v.len > 0U) memcpy(joined_origin + joined_len + sep, v.ptr, v.len);
    joined_len += sep + v.len;
  }
  femu_slice_t origin_val = femu_slice_from_bytes(joined_fits ? joined_origin : NULL, joined_fits ? joined_len : 0U);

  if (!rt || !rt->srv || rt_is_stopping(rt)) {
    if (rt && rt->srv) {
      femu_server_send_conn_json_cors(
          rt->srv,
          client_conn,
          503U,
          "Service Unavailable",
          origin_val,
          "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions runtime shutting down\"}}",
          false);
    }
    return;
  }
  if (femu_function_wait_recovery(rt->ever_discovered && rt->worker_pid > 0, rt->hello_received, rt->waiting_recovery)) {
    (void)rt_wait_for_hello(rt, 5000ULL, NULL, 0U);
  }
  if (!rt->hello_received || rt->worker_http_port == 0U) {
    static const char missing[] = "{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\",\"message\":\"no HTTP functions active\"}}";
    if (send_head) {
      femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "application/json", missing, sizeof(missing) - 1U);
    } else {
      femu_server_send_conn_json_cors(rt->srv, client_conn, 404U, "Not Found", origin_val, missing, ka);
    }
    return;
  }

  /* Resolve `/{project}/{region}/{name}[/{rest...}]`, or answer one of the two 404s of the official
   * emulator (`http.rs` `resolve_route`): a path that is not a function route gets the bare status
   * text, and a route whose function does not exist gets the sentence naming the key it looked for
   * and every key that exists. Neither carries CORS headers. The path is split RAW: nothing is
   * percent-decoded, so an escaped name is a different name. */
  femu_slice_t route_project = {0};
  femu_slice_t route_region = {0};
  femu_slice_t route_function = {0};
  const uint8_t *raw = req->path_raw.ptr;
  size_t a, b, c, d;
  bool routed = femu_fn_rt_route_split(raw, req->path_raw.len, &a, &b, &c, &d);
  if (routed) {
    route_project = femu_slice_from_bytes(raw + a, b - a);
    route_region = femu_slice_from_bytes(raw + b + 1U, c - b - 1U);
    route_function = femu_slice_from_bytes(raw + c + 1U, d - c - 1U);
  }
  if (!routed || !femu_fn_rt_bytes_eq(route_project.ptr, route_project.len, (const uint8_t *)rt->srv->project_id, strlen(rt->srv->project_id))) {
    femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "text/plain; charset=utf-8", "Not Found", 9U);
    return;
  }
  const femu_fn_def_t *def = rt_find_http_def(&rt->registry, route_region, route_function);
  if (!def) {
    fn_dynbuf_t sentence;
    fn_db_init(&sentence, 256U);
    fn_db_puts(&sentence, "Function ");
    fn_db_append(&sentence, (const char *)route_region.ptr, route_region.len);
    fn_db_puts(&sentence, "-");
    fn_db_append(&sentence, (const char *)route_function.ptr, route_function.len);
    fn_db_puts(&sentence, " does not exist, valid functions are: ");
    rt_append_trigger_keys(rt, &sentence);
    if (sentence.oom) {
      femu_server_send_conn_json(
          rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
    } else {
      femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "text/html; charset=utf-8", sentence.buf, sentence.len);
    }
    fn_db_free(&sentence);
    return;
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 500U, "Internal Server Error", origin_val, "{\"error\":\"OOM\"}", ka);
    return;
  }

  bool is_callable = (def->kind == FEMU_FN_TRIG_CALLABLE);
  bool is_preflight = femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"));
  if (rt_strict(rt) && def->invoker_restricted) {
    const char *ctl = rt->srv->control_token;
    size_t ctl_len = strlen(ctl);
    bool owner_ok = false;
    bool saw_auth = false;
    bool auth_ok = false;
    for (size_t i = 0U; i < req->header_count; i++) {
      if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("x-fireemu-owner-token"))) {
        femu_slice_t v = req->headers[i].value;
        if (ctl_len > 0U && v.len == ctl_len) {
          uint8_t diff = 0U;
          for (size_t j = 0U; j < ctl_len; j++) diff |= (uint8_t)(v.ptr[j] ^ (uint8_t)ctl[j]);
          if (diff == 0U) owner_ok = true;
        }
      } else if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("authorization"))) {
        saw_auth = true;
        femu_slice_t v = req->headers[i].value;
        if (v.len > 7U && femu_fn_rt_ascii_ieq(v.ptr, 7U, RT_LIT("Bearer "))) {
          const uint8_t *token = v.ptr + 7U;
          size_t d1, d2;
          if (femu_fn_rt_jwt_dots(token, v.len - 7U, &d1, &d2)) {
            femu_slice_t pay_b64 = {token + d1 + 1U, d2 - d1 - 1U};
            femu_slice_t pay_dec;
            femu_json_val_t claims;
            if (femu_base64url_decode(pay_b64, &arena, &pay_dec) == FEMU_CRYPTO_OK &&
                femu_json_parse(pay_dec, &arena, &claims) == FEMU_JSON_OK && claims.kind == FEMU_JSON_OBJECT) {
              const femu_json_val_t *iss = femu_json_object_get(&claims, femu_slice_from_cstr("iss"));
              if (iss && iss->kind == FEMU_JSON_STRING &&
                  (femu_slice_eq(iss->u.str_val, femu_slice_from_cstr("https://accounts.google.com")) ||
                   femu_slice_eq(iss->u.str_val, femu_slice_from_cstr("accounts.google.com")))) {
                auth_ok = true;
              }
            }
          }
        }
      }
    }
    uint32_t refused = femu_fn_rt_invoker_refusal(owner_ok, auth_ok, saw_auth);
    if (refused != 0U) {
      if (refused == 403U) {
        fn_dynbuf_t page;
        fn_db_init(&page, femu_fn_rt_allocation_hint(req->path_raw.len, 0U, 320U, SIZE_MAX));
        fn_db_puts(&page,
                   "<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n"
                   "<title>403 Forbidden</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n"
                   "<h1>Error: Forbidden</h1>\n<h2>Your client does not have permission to get URL <code>");
        for (size_t i = 0U; i < req->path_raw.len; i++) {
          uint8_t ch = req->path_raw.ptr[i];
          uint32_t entity = femu_fn_rt_html_entity(ch, false);
          if (entity != 0U) fn_db_puts(&page, k_html_entities[entity]);
          else fn_db_append(&page, (const char *)&ch, 1U);
        }
        fn_db_puts(&page, "</code> from this server.</h2>\n<h2></h2>\n</body></html>\n");
        femu_arena_destroy(&arena);
        if (!page.oom) {
          rt_send_http_text(rt, client_conn, 403U, "Forbidden", "text/html; charset=UTF-8", page.buf, page.len, ka);
        } else {
          femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
        }
        fn_db_free(&page);
        return;
      }
      static const char k_invoker_unauth[] =
          "\n<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<title>401 "
          "Unauthorized</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n<h1>Error: Unauthorized</h1>\n<h2>Your "
          "client does not have permission to the requested URL <code>/</code>.</h2>\n<h2></h2>\n</body></html>\n";
      femu_arena_destroy(&arena);
      rt_send_http_text(rt, client_conn, 401U, "Unauthorized", "text/html; charset=UTF-8", k_invoker_unauth,
                        sizeof(k_invoker_unauth) - 1U, ka);
      return;
    }
  }
  /* Reference `http.rs` `respond`: a second-generation callable streams for exactly `Accept: text/event-stream`
   * (never its CORS preflight), a second-generation HTTP function for any caller that accepts an event stream. */
  uint8_t stream_policy = RT_STREAM_NONE;
  uint32_t ask = femu_fn_rt_stream_ask(is_callable, is_preflight, def->generation);
  if (ask == 1U && rt_accepts_callable_stream(req)) {
    stream_policy = RT_STREAM_CALLABLE;
  } else if (ask == 2U && rt_accepts_event_stream(req)) {
    stream_policy = RT_STREAM_PROGRESSIVE_SSE;
  }
  femu_slice_t cors_origin = is_callable ? origin_val : femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_auth_b64 = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_auth_hdr = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_appcheck_b64 = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_appcheck_hdr = femu_slice_from_bytes(NULL, 0U);

  if (is_callable && !is_preflight) {
    size_t appcheck_cnt = 0U;
    femu_slice_t appcheck_val = femu_slice_from_bytes(NULL, 0U);
    size_t auth_cnt = 0U;
    femu_slice_t auth_val = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < req->header_count; i++) {
      if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("x-firebase-appcheck"))) {
        appcheck_cnt++;
        appcheck_val = req->headers[i].value;
      } else if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("authorization"))) {
        auth_cnt++;
        auth_val = req->headers[i].value;
      }
    }

    /* `X-Firebase-AppCheck` goes through the one App Check verifier every product uses (RS256 with this process's
     * key, project, audience, virtual clock, registered and enabled app, current project epoch). Zero values,
     * several values, a folded or malformed value and any failed check all leave the request without an app. */
    bool appcheck_admitted = false;
    {
      /* Only the count matters once there are several: two or more values are malformed. */
      femu_slice_t presented[2] = {appcheck_val, appcheck_val};
      femu_appcheck_decision_t acd;
      femu_appcheck_admit(rt->srv->services.appcheck, FEMU_APPCHECK_SVC_FUNCTIONS,
                          femu_slice_from_cstr(rt->srv->project_id), "http", femu_slice_from_cstr(def->name),
                          FEMU_APPCHECK_BYPASS_NONE, presented, appcheck_cnt > 2U ? 2U : appcheck_cnt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()),
                          &arena, &acd);
      if (acd.has_identity) {
        fn_dynbuf_t app_json;
        fn_db_init(&app_json, femu_fn_rt_allocation_hint(acd.claims_json.len, acd.app_id.len, 64U, SIZE_MAX));
        fn_db_puts(&app_json, "{\"appId\":");
        fn_db_put_json_str(&app_json, (const char *)acd.app_id.ptr, acd.app_id.len);
        fn_db_puts(&app_json, ",\"token\":");
        fn_db_append(&app_json, (const char *)acd.claims_json.ptr, acd.claims_json.len);
        fn_db_puts(&app_json, "}");
        if (!app_json.oom &&
            femu_base64_std_encode(femu_slice_from_bytes((const uint8_t *)app_json.buf, app_json.len), &arena,
                                   &verified_appcheck_b64) == FEMU_CRYPTO_OK) {
          verified_appcheck_hdr = appcheck_val;
          appcheck_admitted = true;
        }
        fn_db_free(&app_json);
      }
    }

    static const char k_unauthenticated[] = "{\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}";
    /* `CallableTrust`: one `Bearer` value that is an ID token of an enabled account of this project, verified
     * against the account (`femu_auth_verify_callable_token`); `Bearer owner` and App Check tokens are not one. */
    if (auth_cnt == 1U && auth_val.len > 7U && femu_fn_rt_has_prefix(auth_val.ptr, auth_val.len, RT_LIT("Bearer "))) {
      femu_i128_t now_ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
      femu_slice_t raw_jwt = {auth_val.ptr + 7U, auth_val.len - 7U};
      femu_slice_t vuid = femu_slice_from_bytes(NULL, 0U);
      femu_json_val_t vclaims;
      bool verified = femu_auth_verify_callable_token(&rt->srv->services, femu_slice_from_cstr(rt->srv->project_id),
                                                      raw_jwt, now_ns, &arena, &vuid, &vclaims);
      if (verified && femu_json_object_get(&vclaims, femu_slice_from_cstr("fireemu_epoch")) == NULL) {
        femu_slice_t tok_json = femu_slice_from_cstr("{}");
        (void)femu_json_write(&vclaims, &arena, &tok_json);
        fn_dynbuf_t vjson;
        fn_db_init(&vjson, femu_fn_rt_allocation_hint(tok_json.len, vuid.len, 64U, SIZE_MAX));
        fn_db_puts(&vjson, "{\"uid\":");
        fn_db_put_json_str(&vjson, (const char *)vuid.ptr, vuid.len);
        fn_db_puts(&vjson, ",\"token\":");
        fn_db_append(&vjson, (const char *)tok_json.ptr, tok_json.len);
        fn_db_puts(&vjson, "}");
        if (!vjson.oom &&
            femu_base64_std_encode(
                femu_slice_from_bytes((const uint8_t *)vjson.buf, vjson.len),
                &arena,
                &verified_auth_b64) == FEMU_CRYPTO_OK) {
          verified_auth_hdr = auth_val;
        }
        fn_db_free(&vjson);
      }
    }

    /* Strict ingress judges the credential before anything else (reference `http.rs` `respond` and
     * `strict_callable_credential`): no credential, or an empty one, goes on unauthenticated; the one Bearer ID token
     * of a user of this project verified above goes on as that user; any other single credential is the callable
     * wrapper's own `401 UNAUTHENTICATED` envelope (production's wrapper refuses it), and more than one
     * `Authorization` field is the front end's 401 page (the runner's HTTP server would keep only one of them). */
    uint32_t credential = femu_fn_rt_credential_verdict(rt_strict(rt), auth_cnt, auth_val.len, verified_auth_b64.len > 0U);
    if (credential == 1U) {
      static const char k_unauthorized_page[] =
          "\n<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<title>401 "
          "Unauthorized</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n<h1>Error: Unauthorized</h1>\n<h2>Your "
          "client does not have permission to the requested URL <code>/</code>.</h2>\n<h2></h2>\n</body></html>\n";
      femu_arena_destroy(&arena);
      rt_send_http_text(rt, client_conn, 401U, "Unauthorized", "text/html; charset=UTF-8", k_unauthorized_page,
                        sizeof(k_unauthorized_page) - 1U, ka);
      return;
    }
    if (credential == 2U) {
      femu_arena_destroy(&arena);
      rt_send_callable_refusal(rt, client_conn, cors_origin, stream_policy == RT_STREAM_CALLABLE, 401U, "Unauthorized",
                               k_unauthenticated, true, ka);
      return;
    }

    /* Keys in the order `serde_json::json!` writes them (sorted; reference `callable.rs`
     * `replay_unsupported_response`). */
    static const char k_replay_unsupported[] =
        "{\"error\":{\"details\":{\"reason\":\"APP_CHECK_REPLAY_UNSUPPORTED\"},\"message\":\"consumeAppCheckToken needs "
        "limited-use token consumption (APPCHECK-REPLAY-1), which this runtime does not implement\",\"status\":"
        "\"UNIMPLEMENTED\"}}";
    const char *refusal = NULL;
    uint16_t refusal_status = (uint16_t)femu_fn_rt_app_check_refusal(appcheck_admitted, def->enforce_app_check,
                                                                     def->consume_app_check_token);
    const char *refusal_reason = NULL;
    if (refusal_status == 401U) {
      refusal = k_unauthenticated;
      refusal_reason = "Unauthorized";
    } else if (refusal_status == 501U) {
      refusal = k_replay_unsupported;
      refusal_reason = "Not Implemented";
    }
    if (refusal != NULL) {
      femu_arena_destroy(&arena);
      rt_send_callable_refusal(rt, client_conn, cors_origin, stream_policy == RT_STREAM_CALLABLE, refusal_status,
                               refusal_reason, refusal, false, ka);
      return;
    }
  }

  femu_fault_t fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id,
                                        "functions.invoke", def->name, NULL);
  if (fault.http) {
    femu_arena_destroy(&arena);
    if (fault.drop) femu_server_close_conn(rt->srv, client_conn);
    else rt_send_http_text(rt, client_conn, fault.http, "Injected failure", "text/plain; charset=utf-8",
                           fault.message, strlen(fault.message), ka);
    if (fault.crash) rt_recover_after_worker_death(rt, "fault plan: crashRunner");
    return;
  }
  uint32_t occupied = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count);
  if (femu_fn_rt_run_refusal(occupied, rt->srv->functions_max_running, 0U) != 0U) {
    char message[256];
    (void)snprintf(message, sizeof(message), "function %s is at its concurrency limit; retry later", def->name);
    femu_arena_destroy(&arena);
    rt_send_http_text(rt, client_conn, 502U, "Bad Gateway", "text/plain; charset=utf-8",
                      message, strlen(message), ka);
    return;
  }

  femu_fn_http_proxy_t *px = NULL;
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    if (!rt->proxies[i].active) {
      px = &rt->proxies[i];
      break;
    }
  }
  if (!px) {
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 503U, "Service Unavailable", cors_origin, "{\"error\":\"proxy slots full\"}", ka);
    return;
  }

  int ufd = socket(AF_INET, SOCK_STREAM, 0);
  if (ufd < 0 || !femu_set_nonblocking_cloexec(ufd)) {
    if (ufd >= 0) close(ufd);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 502U, "Bad Gateway", cors_origin, "{\"error\":\"socket failed\"}", ka);
    return;
  }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(rt_function_port(rt, def));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int cr = connect(ufd, (struct sockaddr *)&addr, sizeof(addr));
  if (cr < 0 && errno != EINPROGRESS) {
    close(ufd);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 502U, "Bad Gateway", cors_origin, "{\"error\":\"connect failed\"}", ka);
    return;
  }

  /* Serialize sanitized HTTP/1.1 upstream request with `Connection: close` and `X-Fireemu-Runner-Secret`. */
  fn_dynbuf_t ureq;
  fn_db_init(&ureq, femu_fn_rt_allocation_hint(req->body.len, 0U, 1024U, SIZE_MAX));
  fn_db_append(&ureq, (const char *)req->method.ptr, req->method.len);
  fn_db_puts(&ureq, " ");
  fn_db_append(&ureq, (const char *)req->target.ptr, req->target.len);
  fn_db_puts(&ureq, " HTTP/1.1\r\n");
  fn_db_printf(&ureq, "Host: 127.0.0.1:%u\r\n", (unsigned)rt_function_port(rt, def));
  fn_db_printf(&ureq, "X-Fireemu-Runner-Secret: %s\r\n", rt->runner_secret);
  fn_db_puts(&ureq, "Connection: close\r\n");
  fn_db_printf(&ureq, "Content-Length: %zu\r\n", req->body.len);
  const bool strict = rt_strict(rt);

  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t hn = req->headers[i].name;
    femu_slice_t hv = req->headers[i].value;
    if (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("host")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("connection")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("content-length")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("transfer-encoding")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("expect")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-runner-secret")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-blocking-request-id")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-task-dispatch")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-verified-auth")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-verified-appcheck")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-owner-token")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-callable-context-auth")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-original-auth"))) {
      continue;
    }
    if (is_callable && (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("authorization")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-firebase-appcheck")))) {
      continue;
    }
    if (strict && (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-forwarded-for")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-forwarded-proto")))) {
      continue;
    }
    fn_db_append(&ureq, (const char *)hn.ptr, hn.len);
    fn_db_puts(&ureq, ": ");
    fn_db_append(&ureq, (const char *)hv.ptr, hv.len);
    fn_db_puts(&ureq, "\r\n");
  }
  if (strict) {
    /* Where the request came from, as production's front end sets it (reference `http.rs`
     * `add_strict_forwarding_headers`); the caller's own fields were dropped above. */
    char peer[INET_ADDRSTRLEN];
    if (rt_peer_address(client_conn, peer, sizeof(peer))) fn_db_printf(&ureq, "X-Forwarded-For: %s\r\n", peer);
    fn_db_puts(&ureq, "X-Forwarded-Proto: https\r\n");
  }
  if (is_callable && verified_auth_b64.len > 0U) {
    fn_db_puts(&ureq, "Authorization: ");
    fn_db_append(&ureq, (const char *)verified_auth_hdr.ptr, verified_auth_hdr.len);
    fn_db_puts(&ureq, "\r\nX-Fireemu-Verified-Auth: ");
    fn_db_append(&ureq, (const char *)verified_auth_b64.ptr, verified_auth_b64.len);
    fn_db_puts(&ureq, "\r\n");
  }
  if (is_callable && verified_appcheck_b64.len > 0U && (!rt->is_python || rt->python_local_jwks)) {
    fn_db_puts(&ureq, "X-Firebase-AppCheck: ");
    fn_db_append(&ureq, (const char *)verified_appcheck_hdr.ptr, verified_appcheck_hdr.len);
    fn_db_puts(&ureq, "\r\nX-Fireemu-Verified-AppCheck: ");
    fn_db_append(&ureq, (const char *)verified_appcheck_b64.ptr, verified_appcheck_b64.len);
    fn_db_puts(&ureq, "\r\n");
  }
  fn_db_puts(&ureq, "\r\n");
  if (req->body.len > 0U) {
    fn_db_append(&ureq, (const char *)req->body.ptr, req->body.len);
  }
  bool req_is_head = femu_slice_eq(req->method, femu_slice_from_cstr("HEAD"));
  char saved_orig[256];
  size_t saved_orig_len = 0U;
  if (cors_origin.len > 0U && cors_origin.len <= sizeof(saved_orig)) {
    memcpy(saved_orig, cors_origin.ptr, cors_origin.len);
    saved_orig_len = cors_origin.len;
  }
  femu_arena_destroy(&arena);

  if (ureq.oom) {
    fn_db_free(&ureq);
    close(ufd);
    femu_server_send_conn_json_cors(
        rt->srv,
        client_conn,
        500U,
        "Internal Server Error",
        femu_slice_from_bytes((const uint8_t *)saved_orig, saved_orig_len),
        "{\"error\":\"OOM\"}",
        ka);
    return;
  }

  memset(px, 0, sizeof(*px));
  px->active = true;
  px->fd = ufd;
  px->client_conn = client_conn;
  px->client_keep_alive = ka;
  px->req_is_head = req_is_head;
  if (saved_orig_len > 0U) {
    memcpy(px->client_origin, saved_orig, saved_orig_len);
    px->client_origin_len = saved_orig_len;
  }
  snprintf(px->function_name, sizeof(px->function_name), "%s", def->name);
  px->timeout_ms = def->timeout_ms;
  px->stream_policy = stream_policy;
  px->deadline_mono_ms = rt_mono_ms() + (uint64_t)def->timeout_ms;
  px->req_buf = (uint8_t *)ureq.buf;
  px->req_len = ureq.len;
  px->req_pos = 0U;

  px->send_head = send_head;
  px->rewrite_options = is_preflight;
  if (send_head) px->rewrite_path = strdup(path);
  if ((send_head && !px->rewrite_path) ||
      !femu_event_loop_add(&rt->srv->loop, ufd, FEMU_EV_READ | FEMU_EV_WRITE, px)) {
    free(px->rewrite_path);
    free(px->req_buf);
    memset(px, 0, sizeof(*px));
    px->fd = -1;
    close(ufd);
    femu_server_send_conn_json_cors(
        rt->srv,
        client_conn,
        502U,
        "Bad Gateway",
        femu_slice_from_bytes((const uint8_t *)saved_orig, saved_orig_len),
        "{\"error\":\"event loop full\"}",
        ka);
    return;
  }

  px->history_event = rt_ui_next_event(rt);
  size_t method_length = femu_fn_rt_clip(req->method.len, sizeof(px->history_method) - 1U);
  if (method_length != 0U) memcpy(px->history_method, req->method.ptr, method_length);
  rt_python_acquire(rt, &px->lease);
  rt->active_http_count++;
  client_conn->paused_fn_proxy = true;
  femu_server_sync_conn_events(rt->srv, client_conn);
}

/* --- Synchronous Blocking Auth Bridge (with Non-Blocking Re-Entrant Reactor Pump!) --- */


static bool rt_append_filtered_blocking_context(fn_dynbuf_t *body,
                                                femu_slice_t event_context_json,
                                                const femu_profile_t *p,
                                                const femu_fn_def_t *def) {
  if (event_context_json.len == 0U) {
    fn_db_puts(body, "{}");
    return !body->oom;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, event_context_json.len + 1024U)) {
    return false;
  }
  femu_json_val_t ctx;
  if (femu_json_parse(event_context_json, &arena, &ctx) != FEMU_JSON_OK || ctx.kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    return false;
  }
  const femu_json_val_t *cred = femu_json_object_get(&ctx, femu_slice_from_cstr("credential"));
  if (!cred || cred->kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    fn_db_append(body, (const char *)event_context_json.ptr, event_context_json.len);
    return !body->oom;
  }
  bool allow_id = femu_auth_blocking_token_allowed(
      p->auth_forward_inbound_credentials ? 1U : 0U, def->blocking_id_token ? 1U : 0U,
      p->auth_blocking_forward_present ? 1U : 0U, p->auth_blocking_forward_id_token ? 1U : 0U) != 0U;
  bool allow_acc = femu_auth_blocking_token_allowed(
      p->auth_forward_inbound_credentials ? 1U : 0U, def->blocking_access_token ? 1U : 0U,
      p->auth_blocking_forward_present ? 1U : 0U, p->auth_blocking_forward_access_token ? 1U : 0U) != 0U;
  bool allow_ref = femu_auth_blocking_token_allowed(
      p->auth_forward_inbound_credentials ? 1U : 0U, def->blocking_refresh_token ? 1U : 0U,
      p->auth_blocking_forward_present ? 1U : 0U, p->auth_blocking_forward_refresh_token ? 1U : 0U) != 0U;
  const femu_json_val_t *ev_type = femu_json_object_get(&ctx, femu_slice_from_cstr("eventType"));
  const femu_json_val_t *prov = femu_json_object_get(cred, femu_slice_from_cstr("providerId"));
  const femu_json_val_t *jid = allow_id ? femu_json_object_get(cred, femu_slice_from_cstr("idToken")) : NULL;
  const femu_json_val_t *jacc = allow_acc ? femu_json_object_get(cred, femu_slice_from_cstr("accessToken")) : NULL;
  const femu_json_val_t *jref = allow_ref ? femu_json_object_get(cred, femu_slice_from_cstr("refreshToken")) : NULL;
  fn_db_puts(body, "{");
  bool first = true;
  if (ev_type && ev_type->kind == FEMU_JSON_STRING) {
    fn_db_puts(body, "\"eventType\":");
    fn_db_put_json_str(body, (const char *)ev_type->u.str_val.ptr, ev_type->u.str_val.len);
    first = false;
  }
  const femu_json_val_t *method = femu_json_object_get(&ctx, femu_slice_from_cstr("signInMethod"));
  if (method && method->kind == FEMU_JSON_STRING) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"signInMethod\":");
    fn_db_put_json_str(body, (const char *)method->u.str_val.ptr, method->u.str_val.len);
    first = false;
  }
  const femu_json_val_t *profile = femu_json_object_get(&ctx, femu_slice_from_cstr("rawUserInfo"));
  if (profile && profile->kind == FEMU_JSON_STRING) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"rawUserInfo\":");
    fn_db_put_json_str(body, (const char *)profile->u.str_val.ptr, profile->u.str_val.len);
    first = false;
  }
  if ((jid && jid->kind == FEMU_JSON_STRING) || (jacc && jacc->kind == FEMU_JSON_STRING) ||
      (jref && jref->kind == FEMU_JSON_STRING)) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"credential\":{");
    bool cfirst = true;
    if (prov && prov->kind == FEMU_JSON_STRING) {
      fn_db_puts(body, "\"providerId\":");
      fn_db_put_json_str(body, (const char *)prov->u.str_val.ptr, prov->u.str_val.len);
      cfirst = false;
    }
    if (jid && jid->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"idToken\":");
      fn_db_put_json_str(body, (const char *)jid->u.str_val.ptr, jid->u.str_val.len);
      cfirst = false;
    }
    if (jacc && jacc->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"accessToken\":");
      fn_db_put_json_str(body, (const char *)jacc->u.str_val.ptr, jacc->u.str_val.len);
      cfirst = false;
    }
    if (jref && jref->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"refreshToken\":");
      fn_db_put_json_str(body, (const char *)jref->u.str_val.ptr, jref->u.str_val.len);
    }
    fn_db_puts(body, "}");
  }
  fn_db_puts(body, "}");
  femu_arena_destroy(&arena);
  return !body->oom;
}

static uint8_t rt_cb_auth_blocking_policy(void *ctx, uint8_t blocking_kind) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || rt_is_stopping(rt)) return 0U;
  const femu_profile_t *p = &rt->srv->services.profile;
  if (!p->auth_forward_inbound_credentials) return 0U;
  const femu_fn_def_t *def = NULL;
  if (!rt_resolve_blocking_def(&rt->registry, p, (femu_fn_blocking_event_t)blocking_kind, &def, NULL, 0U) || !def) {
    return 0U;
  }
  uint8_t mask = 0U;
  if (femu_auth_blocking_token_allowed(1U, def->blocking_id_token ? 1U : 0U,
                                       p->auth_blocking_forward_present ? 1U : 0U,
                                       p->auth_blocking_forward_id_token ? 1U : 0U) != 0U) {
    mask |= 1U;
  }
  if (femu_auth_blocking_token_allowed(1U, def->blocking_access_token ? 1U : 0U,
                                       p->auth_blocking_forward_present ? 1U : 0U,
                                       p->auth_blocking_forward_access_token ? 1U : 0U) != 0U) {
    mask |= 2U;
  }
  if (femu_auth_blocking_token_allowed(1U, def->blocking_refresh_token ? 1U : 0U,
                                       p->auth_blocking_forward_present ? 1U : 0U,
                                       p->auth_blocking_forward_refresh_token ? 1U : 0U) != 0U) {
    mask |= 4U;
  }
  return mask;
}

static void rt_append_json_str_member(fn_dynbuf_t *b, const char *key, const femu_json_val_t *v, bool *first) {
  if (v == NULL || v->kind != FEMU_JSON_STRING) return;
  if (!*first) fn_db_puts(b, ",");
  *first = false;
  fn_db_put_json_str(b, key, strlen(key));
  fn_db_puts(b, ":");
  fn_db_put_json_str(b, (const char *)v->u.str_val.ptr, v->u.str_val.len);
}

static void rt_append_prod_blocking_user_record(fn_dynbuf_t *b, const femu_json_val_t *uval) {
  fn_db_puts(b, "{");
  bool first = true;
  rt_append_json_str_member(b, "uid", femu_json_object_get(uval, femu_slice_from_cstr("uid")), &first);
  const femu_json_val_t *email = femu_json_object_get(uval, femu_slice_from_cstr("email"));
  if (email != NULL && email->kind == FEMU_JSON_STRING) {
    rt_append_json_str_member(b, "email", email, &first);
    const femu_json_val_t *ev = femu_json_object_get(uval, femu_slice_from_cstr("emailVerified"));
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"email_verified\":");
    fn_db_puts(b, (ev != NULL && ev->kind == FEMU_JSON_BOOL && ev->u.bool_val) ? "true" : "false");
  }
  rt_append_json_str_member(b, "display_name", femu_json_object_get(uval, femu_slice_from_cstr("displayName")), &first);
  rt_append_json_str_member(b, "photo_url", femu_json_object_get(uval, femu_slice_from_cstr("photoURL")), &first);
  rt_append_json_str_member(b, "phone_number", femu_json_object_get(uval, femu_slice_from_cstr("phoneNumber")), &first);
  const femu_json_val_t *dis = femu_json_object_get(uval, femu_slice_from_cstr("disabled"));
  if (dis != NULL && dis->kind == FEMU_JSON_BOOL && dis->u.bool_val) {
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"disabled\":true");
  }
  const femu_json_val_t *cc = femu_json_object_get(uval, femu_slice_from_cstr("customClaims"));
  if (cc != NULL && cc->kind == FEMU_JSON_OBJECT && cc->u.object_val.count > 0U) {
    femu_arena_t ca;
    if (femu_arena_init(&ca, 1024U)) {
      femu_slice_t cc_raw;
      if (femu_json_write(cc, &ca, &cc_raw) == FEMU_JSON_OK) {
        if (!first) fn_db_puts(b, ",");
        first = false;
        fn_db_puts(b, "\"custom_claims\":");
        fn_db_append(b, (const char *)cc_raw.ptr, cc_raw.len);
      }
      femu_arena_destroy(&ca);
    }
  }
  rt_append_json_str_member(b, "tenant_id", femu_json_object_get(uval, femu_slice_from_cstr("tenantId")), &first);
  const femu_json_val_t *ef = femu_json_object_get(uval, femu_slice_from_cstr("mfaInfo"));
  if (ef != NULL && ef->kind == FEMU_JSON_ARRAY && ef->u.array_val.count > 0U) {
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"multi_factor\":{\"enrolled_factors\":[");
    size_t factors = 0U;
    for (size_t i = 0U; i < ef->u.array_val.count; i++) {
      const femu_json_val_t *fe = &ef->u.array_val.items[i];
      if (!femu_fn_rt_kind_is((uint32_t)fe->kind, FEMU_JSON_OBJECT)) continue;
      if (factors++ != 0U) fn_db_puts(b, ",");
      fn_db_puts(b, "{");
      bool ff = true;
      const femu_json_val_t *phone = femu_json_object_get(fe, femu_slice_from_cstr("phoneInfo"));
      rt_append_json_str_member(b, "uid", femu_json_object_get(fe, femu_slice_from_cstr("mfaEnrollmentId")), &ff);
      if (!ff) fn_db_puts(b, ",");
      fn_db_puts(b, phone ? "\"factor_id\":\"phone\"" : "\"factor_id\":\"totp\"");
      ff = false;
      rt_append_json_str_member(b, "display_name", femu_json_object_get(fe, femu_slice_from_cstr("displayName")), &ff);
      rt_append_json_str_member(b, "enrollment_time", femu_json_object_get(fe, femu_slice_from_cstr("enrolledAt")), &ff);
      rt_append_json_str_member(b, "phone_number", phone, &ff);
      fn_db_puts(b, "}");
    }
    fn_db_puts(b, "]}");
  }
  const femu_json_val_t *pds = femu_json_object_get(uval, femu_slice_from_cstr("providerData"));
  if (!first) fn_db_puts(b, ",");
  first = false;
  fn_db_puts(b, "\"provider_data\":[");
  if (pds != NULL && pds->kind == FEMU_JSON_ARRAY) {
    size_t providers = 0U;
    for (size_t i = 0U; i < pds->u.array_val.count; i++) {
      const femu_json_val_t *pe = &pds->u.array_val.items[i];
      if (!femu_fn_rt_kind_is((uint32_t)pe->kind, FEMU_JSON_OBJECT)) continue;
      if (providers++ != 0U) fn_db_puts(b, ",");
      fn_db_puts(b, "{");
      bool pf = true;
      rt_append_json_str_member(b, "provider_id", femu_json_object_get(pe, femu_slice_from_cstr("providerId")), &pf);
      rt_append_json_str_member(b, "uid", femu_json_object_get(pe, femu_slice_from_cstr("uid")), &pf);
      rt_append_json_str_member(b, "display_name", femu_json_object_get(pe, femu_slice_from_cstr("displayName")), &pf);
      rt_append_json_str_member(b, "email", femu_json_object_get(pe, femu_slice_from_cstr("email")), &pf);
      rt_append_json_str_member(b, "photo_url", femu_json_object_get(pe, femu_slice_from_cstr("photoURL")), &pf);
      rt_append_json_str_member(b, "phone_number", femu_json_object_get(pe, femu_slice_from_cstr("phoneNumber")), &pf);
      fn_db_puts(b, "}");
    }
  }
  fn_db_puts(b, "]");
  const femu_json_val_t *meta = femu_json_object_get(uval, femu_slice_from_cstr("metadata"));
  if (meta != NULL && meta->kind == FEMU_JSON_OBJECT) {
    fn_db_puts(b, ",\"metadata\":{");
    const femu_json_val_t *created = femu_json_object_get(meta, femu_slice_from_cstr("creationTime"));
    const femu_json_val_t *last = femu_json_object_get(meta, femu_slice_from_cstr("lastSignInTime"));
    if (created && created->kind == FEMU_JSON_INT64) {
      fn_db_printf(b, "\"creation_time\":%" PRId64, created->u.int64_val);
      if (last && last->kind == FEMU_JSON_INT64)
        fn_db_printf(b, ",\"last_sign_in_time\":%" PRId64, last->u.int64_val);
    }
    fn_db_puts(b, "}");
  }
  fn_db_puts(b, "}");
}

static bool rt_cb_auth_blocking(void *ctx,
                                uint8_t blocking_kind,
                                femu_slice_t user_record_json,
                                femu_slice_t event_context_json,
                                uint16_t *out_http_status,
                                char *out_err_status,
                                size_t err_status_cap,
                                char *out_err_msg,
                                size_t err_msg_cap,
                                char *out_overrides_json,
                                size_t overrides_cap) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (out_http_status) *out_http_status = 200U;
  if (out_err_status && err_status_cap > 0U) out_err_status[0] = '\0';
  if (out_err_msg && err_msg_cap > 0U) out_err_msg[0] = '\0';
  if (out_overrides_json && overrides_cap >= 3U) {
    out_overrides_json[0] = '{';
    out_overrides_json[1] = '}';
    out_overrides_json[2] = '\0';
  } else if (out_overrides_json && overrides_cap > 0U) {
    out_overrides_json[0] = '\0';
  }

  if (!rt) {
    return true;
  }
  if (rt_is_stopping(rt)) {
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Functions runtime shutting down");
    return false;
  }
  const femu_fn_def_t *def = NULL;
  char sel_err[256] = {0};
  bool sel_ok = rt_resolve_blocking_def(&rt->registry, &rt->srv->services.profile,
                                        (femu_fn_blocking_event_t)blocking_kind, &def, sel_err, sizeof(sel_err));
  uint32_t ready = femu_fn_rt_blocking_ready(rt->ever_discovered, rt->hello_received, rt->worker_http_port, sel_ok, def != NULL);
  if (ready == 2U) {
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "%s", sel_err[0] ? sel_err : "Blocking function selection invalid");
    return false;
  }
  if (ready == 4U) {
    if (!rt_is_stopping(rt)) {
      char serr[256] = {0};
      if (rt->worker_pid <= 0) {
        rt->startup_failed = false;
        rt->startup_err[0] = '\0';
        (void)rt_spawn_worker(rt, serr, sizeof(serr));
      }
      if (rt->worker_pid > 0) {
        (void)rt_wait_for_hello(rt, 5000ULL, serr, sizeof(serr));
      }
    }
    sel_err[0] = '\0';
    sel_ok = rt_resolve_blocking_def(&rt->registry, &rt->srv->services.profile,
                                     (femu_fn_blocking_event_t)blocking_kind, &def, sel_err, sizeof(sel_err));
    ready = femu_fn_rt_blocking_woken(rt_is_stopping(rt), rt->ever_discovered, rt->hello_received, rt->worker_http_port, sel_ok,
                                      def != NULL);
    if (ready == 2U) {
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "%s", sel_err[0] ? sel_err : "Blocking function selection invalid");
      return false;
    }
    if (ready == 3U) {
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function worker unavailable");
      return false;
    }
  }
  if (ready == 1U) {
    return true;
  }
  uint32_t occupied = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count);
  uint32_t full = femu_fn_rt_run_refusal(occupied, rt->srv->functions_max_running, rt->active_blocking_count);
  if (full == 1U) {
    if (out_http_status) *out_http_status = FEMU_SVC_AUTH_BLOCKING_CAPACITY;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "function %s is at its concurrency limit; retry later", def->name);
    return false;
  }
  if (full == 2U) {
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function recursion limit exceeded");
    return false;
  }

  int bfd = socket(AF_INET, SOCK_STREAM, 0);
  if (bfd < 0 || !femu_set_nonblocking_cloexec(bfd)) {
    if (bfd >= 0) close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function unavailable");
    return false;
  }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(rt_function_port(rt, def));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int cr = connect(bfd, (struct sockaddr *)&addr, sizeof(addr));
  if (cr < 0 && errno != EINPROGRESS) {
    close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function unreachable");
    return false;
  }

  fn_dynbuf_t body;
  fn_db_init(&body, femu_fn_rt_allocation_hint(user_record_json.len, event_context_json.len, 512U, SIZE_MAX));
  bool prod_token = rt->srv->blocking_kid[0] != 0;
  if (prod_token) {
    fn_dynbuf_t ctx_buf;
    fn_db_init(&ctx_buf, femu_fn_rt_allocation_hint(event_context_json.len, 0U, 64U, SIZE_MAX));
    if (ctx_buf.oom ||
        !rt_append_filtered_blocking_context(&ctx_buf, event_context_json, &rt->srv->services.profile, def) ||
        ctx_buf.oom) {
      fn_db_free(&ctx_buf);
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function context filtering failed");
      return false;
    }
    int64_t iat = (int64_t)time(NULL);
    int64_t exp = iat + 300;
    uint64_t seq = rt->trigger_generation;
    const char *ev_name = blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_CREATE       ? "beforeCreate"
                          : blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_SIGN_IN    ? "beforeSignIn"
                          : blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_SEND_EMAIL ? "beforeSendEmail"
                                                                                       : "beforeSendSms";
    fn_dynbuf_t aud_buf, iss_buf, ev_id_buf, claims;
    fn_db_init(&aud_buf, 256U);
    fn_db_init(&iss_buf, 128U);
    fn_db_init(&ev_id_buf, 64U);
    fn_db_init(&claims, femu_fn_rt_allocation_hint(user_record_json.len, ctx_buf.len, 512U, SIZE_MAX));
    fn_db_printf(&aud_buf, "https://%s-%s.cloudfunctions.net/%s", def->region, rt->srv->project_id, def->name);
    fn_db_printf(&iss_buf, "https://securetoken.google.com/%s", rt->srv->project_id);
    fn_db_printf(&ev_id_buf, "fireemu-blocking-%" PRIu64, seq);

    fn_db_puts(&claims, "{\"aud\":");
    fn_db_put_json_str(&claims, aud_buf.buf ? aud_buf.buf : "", aud_buf.len);
    fn_db_puts(&claims, ",\"iss\":");
    fn_db_put_json_str(&claims, iss_buf.buf ? iss_buf.buf : "", iss_buf.len);
    fn_db_printf(&claims, ",\"iat\":%" PRId64 ",\"exp\":%" PRId64 ",\"event_id\":", iat, exp);
    fn_db_put_json_str(&claims, ev_id_buf.buf ? ev_id_buf.buf : "", ev_id_buf.len);
    fn_db_puts(&claims, ",\"event_type\":");
    fn_db_put_json_str(&claims, ev_name, strlen(ev_name));
    fn_db_puts(&claims, ",\"user_agent\":\"NotYetSupportedInFirebaseAuthEmulator\",\"ip_address\":\"127.0.0.1\",\"locale\":\"und\"");

    bool claims_ok = !aud_buf.oom && !iss_buf.oom && !ev_id_buf.oom && !claims.oom;
    fn_db_free(&aud_buf);
    fn_db_free(&iss_buf);
    fn_db_free(&ev_id_buf);

    femu_arena_t parse_arena;
    bool arena_ready = claims_ok && femu_arena_init(&parse_arena, user_record_json.len + ctx_buf.len + 1024U);
    if (claims_ok && !arena_ready) claims_ok = false;

    if (claims_ok && user_record_json.len > 0U) {
      femu_json_val_t uval;
      if (femu_json_parse(user_record_json, &parse_arena, &uval) != FEMU_JSON_OK || uval.kind != FEMU_JSON_OBJECT) {
        claims_ok = false;
      } else if (uval.u.object_val.count > 0U) {
        const femu_json_val_t *uid = femu_json_object_get(&uval, femu_slice_from_cstr("uid"));
        if (uid != NULL && uid->kind == FEMU_JSON_STRING && uid->u.str_val.len > 0U) {
          fn_db_puts(&claims, ",\"sub\":");
          fn_db_put_json_str(&claims, (const char *)uid->u.str_val.ptr, uid->u.str_val.len);
        }
        fn_db_puts(&claims, ",\"user_record\":");
        rt_append_prod_blocking_user_record(&claims, &uval);
        bool first = false;
        rt_append_json_str_member(&claims, "tenant_id", femu_json_object_get(&uval, femu_slice_from_cstr("tenantId")), &first);
      }
    }
    if (claims_ok && ctx_buf.len > 0U) {
      femu_json_val_t cval;
      if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)ctx_buf.buf, ctx_buf.len), &parse_arena, &cval) != FEMU_JSON_OK ||
          cval.kind != FEMU_JSON_OBJECT) {
        claims_ok = false;
      } else {
        bool dummy = false;
        rt_append_json_str_member(&claims, "email", femu_json_object_get(&cval, femu_slice_from_cstr("email")), &dummy);
        rt_append_json_str_member(&claims, "email_type", femu_json_object_get(&cval, femu_slice_from_cstr("emailType")), &dummy);
        rt_append_json_str_member(&claims, "sign_in_method", femu_json_object_get(&cval, femu_slice_from_cstr("signInMethod")), &dummy);
        rt_append_json_str_member(&claims, "tenant_id", femu_json_object_get(&cval, femu_slice_from_cstr("tenantId")), &dummy);
        const femu_json_val_t *profile = femu_json_object_get(&cval, femu_slice_from_cstr("rawUserInfo"));
        rt_append_json_str_member(&claims, "raw_user_info", profile, &dummy);
        const femu_json_val_t *method = femu_json_object_get(&cval, femu_slice_from_cstr("signInMethod"));
        if (profile && profile->kind == FEMU_JSON_STRING && method && method->kind == FEMU_JSON_STRING &&
            method->u.str_val.len >= 5U && (!memcmp(method->u.str_val.ptr, "oidc.", 5) || !memcmp(method->u.str_val.ptr, "saml.", 5))) {
          femu_json_val_t attributes;
          if (femu_json_parse(profile->u.str_val, &parse_arena, &attributes) != FEMU_JSON_OK ||
              attributes.kind != FEMU_JSON_OBJECT) claims_ok = false;
          else {
            fn_db_puts(&claims, ",\"sign_in_attributes\":");
            fn_db_append(&claims, (const char *)profile->u.str_val.ptr, profile->u.str_val.len);
          }
        }
        const femu_json_val_t *cred = femu_json_object_get(&cval, femu_slice_from_cstr("credential"));
        if (cred != NULL && cred->kind == FEMU_JSON_OBJECT) {
          rt_append_json_str_member(&claims, "oauth_access_token", femu_json_object_get(cred, femu_slice_from_cstr("accessToken")), &dummy);
          rt_append_json_str_member(&claims, "oauth_id_token", femu_json_object_get(cred, femu_slice_from_cstr("idToken")), &dummy);
          rt_append_json_str_member(&claims, "oauth_refresh_token", femu_json_object_get(cred, femu_slice_from_cstr("refreshToken")), &dummy);
        }
      }
    }
    if (arena_ready) femu_arena_destroy(&parse_arena);
    fn_db_free(&ctx_buf);
    fn_db_puts(&claims, "}");
    if (claims.oom) claims_ok = false;

    femu_arena_t jwt_arena;
    bool signed_ok = false;
    femu_slice_t hdr_b64 = {0}, pay_b64 = {0}, sig_b64 = {0};
    if (claims_ok && femu_arena_init(&jwt_arena, claims.len * 2U + 1024U)) {
      char kHdr[80];
      snprintf(kHdr, sizeof kHdr, "{\"alg\":\"RS256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", rt->srv->blocking_kid);
      if (femu_base64url_encode(femu_slice_from_cstr(kHdr), &jwt_arena, &hdr_b64) == FEMU_CRYPTO_OK &&
          femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)claims.buf, claims.len), &jwt_arena, &pay_b64) ==
              FEMU_CRYPTO_OK) {
        fn_dynbuf_t signing_input;
        fn_db_init(&signing_input, femu_fn_rt_allocation_hint(hdr_b64.len, pay_b64.len, 4U, SIZE_MAX));
        fn_db_append(&signing_input, (const char *)hdr_b64.ptr, hdr_b64.len);
        fn_db_puts(&signing_input, ".");
        fn_db_append(&signing_input, (const char *)pay_b64.ptr, pay_b64.len);
        uint8_t sig_raw[FEMU_RSA2048_BYTES];
        if (!signing_input.oom &&
            femu_rsa2048_sign_pkcs1_sha256(&rt->srv->blocking_key,
                                           femu_slice_from_bytes((const uint8_t *)signing_input.buf, signing_input.len),
                                           sig_raw) &&
            femu_base64url_encode(femu_slice_from_bytes(sig_raw, sizeof(sig_raw)), &jwt_arena, &sig_b64) ==
                FEMU_CRYPTO_OK) {
          fn_db_puts(&body, "{\"data\":{\"jwt\":\"");
          fn_db_append(&body, (const char *)hdr_b64.ptr, hdr_b64.len);
          fn_db_puts(&body, ".");
          fn_db_append(&body, (const char *)pay_b64.ptr, pay_b64.len);
          fn_db_puts(&body, ".");
          fn_db_append(&body, (const char *)sig_b64.ptr, sig_b64.len);
          fn_db_puts(&body, "\"}}");
          signed_ok = !body.oom;
        }
        fn_db_free(&signing_input);
      }
      femu_arena_destroy(&jwt_arena);
    }
    fn_db_free(&claims);
    if (!signed_ok) {
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function token signing failed");
      return false;
    }
  } else {
    fn_db_puts(&body, "{\"data\":{\"user\":");
    if (user_record_json.len > 0U) {
      fn_db_append(&body, (const char *)user_record_json.ptr, user_record_json.len);
    } else {
      fn_db_puts(&body, "{}");
    }
    fn_db_puts(&body, ",\"context\":");
    if (!rt_append_filtered_blocking_context(&body, event_context_json, &rt->srv->services.profile, def)) {
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function context filtering failed");
      return false;
    }
    fn_db_puts(&body, "}}");
  }

  uint64_t blocking_req_id = ++rt->next_blocking_req_id;
  fn_dynbuf_t req_wire;
  fn_db_init(&req_wire, femu_fn_rt_allocation_hint(body.len, 0U, 512U, SIZE_MAX));
  fn_db_printf(&req_wire,
               "POST /%s/%s/%s HTTP/1.1\r\n"
               "Host: 127.0.0.1:%u\r\n"
               "X-Fireemu-Runner-Secret: %s\r\n"
               "X-Fireemu-Blocking-Request-Id: %" PRIu64 "\r\n"
               "Content-Type: %s\r\n"
               "%s"
               "Connection: close\r\n"
               "Content-Length: %zu\r\n\r\n",
               rt->srv->project_id,
               def->region,
               def->name,
               (unsigned)rt_function_port(rt, def),
               rt->runner_secret,
               blocking_req_id,
               prod_token ? "application/json; charset=utf-8" : "application/json",
               prod_token ? "User-Agent: Google-Firebase\r\n" : "",
               body.len);
  fn_db_append(&req_wire, body.buf, body.len);
  fn_db_free(&body);
  if (req_wire.oom) {
    fn_db_free(&req_wire);
    close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function request allocation failed");
    return false;
  }

  bool own_timeout_first = true;
  uint64_t deadline = rt_mono_ms() + femu_fn_blocking_wait_ms(def->timeout_ms, rt_strict(rt), &own_timeout_first);
  size_t wpos = 0U;
  fn_dynbuf_t resp;
  fn_db_init(&resp, 2048U);
  bool eof_seen = false;
  bool io_err = false;
  rt_python_lease_t lease = {0};
  rt_python_acquire(rt, &lease);
  rt->blocking_ids[rt->active_blocking_count++] = blocking_req_id;

  while (!rt_is_stopping(rt) && rt_mono_ms() < deadline && !eof_seen && !io_err) {
    bool made_progress = false;
    while (wpos < req_wire.len) {
      ssize_t w = write(bfd, req_wire.buf + wpos, req_wire.len - wpos);
      uint32_t step = femu_fn_rt_write_step(w, errno == EINTR, errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOTCONN);
      if (w > 0) {
        wpos += (size_t)w;
        made_progress = true;
      } else if (step == 1U) {
        continue;
      } else if (step == 2U) {
        break;
      } else {
        io_err = true;
        break;
      }
    }

    char rbuf[4096];
    for (;;) {
      ssize_t r = read(bfd, rbuf, sizeof(rbuf));
      uint32_t step = femu_fn_rt_read_step(r, errno == EINTR, errno == EAGAIN || errno == EWOULDBLOCK);
      if (step == 0U) {
        if ((size_t)r > FEMU_AUTH_BLOCKING_RESPONSE_LIMIT - resp.len) {
          io_err = true;
          break;
        }
        fn_db_append(&resp, rbuf, (size_t)r);
        made_progress = true;
      } else if (step == 4U) {
        eof_seen = true;
        break;
      } else if (step == 1U) {
        continue;
      } else if (step == 2U) {
        break;
      } else {
        io_err = true;
        break;
      }
    }

    if (!eof_seen && !io_err && !rt_is_stopping(rt)) {
      /* Pump re-entrant server connections + worker stdio pipes so SDK calls inside Blocking Auth complete! */
      femu_server_pump_reentrant_once(rt->srv, made_progress ? 0 : 5);
    }
  }

  rt_python_release(rt, &lease);
  if (rt->active_blocking_count > 0U) rt->active_blocking_count--;
  fn_db_free(&req_wire);
  close(bfd);

  if (rt_is_stopping(rt) || !eof_seen || io_err || resp.oom) {
    fn_db_free(&resp);
    bool elapsed = !rt_is_stopping(rt) && !eof_seen && !io_err;
    if (elapsed) {
      bool isolated = femu_function_workers(rt->srv->services.profile.functions_isolation_function,
                                            rt->runner_argv != NULL);
      /* A timed-out retired worker must not recycle its replacement. */
      uint32_t action = femu_fn_rt_timeout_action(rt->is_python && lease.generation != rt->python_generation, isolated);
      if (action == 1U) {
        fn_dynbuf_t kill_msg;
        fn_db_init(&kill_msg, 128U);
        fn_db_puts(&kill_msg, "{\"type\":\"worker:recycle\",\"function\":");
        fn_db_put_json_str(&kill_msg, def->name, strlen(def->name));
        char rbuf[64];
        (void)snprintf(rbuf, sizeof(rbuf), ",\"requestId\":\"%" PRIu64 "\"", blocking_req_id);
        fn_db_puts(&kill_msg, rbuf);
        fn_db_puts(&kill_msg, "}");
        bool sent = !kill_msg.oom && rt_send_ipc_json(rt, kill_msg.buf, kill_msg.len);
        fn_db_free(&kill_msg);
        if (!sent) rt_recover_after_worker_death(rt, "blocking auth function timed out");
      } else if (action == 2U) {
        rt_recover_after_worker_death(rt, "blocking auth function timed out");
      }
    }
    uint32_t failure = femu_fn_rt_blocking_failure(elapsed, rt_strict(rt), own_timeout_first);
    if (failure != 503U) {
      /* Production's answers (reference `BlockingFunctionFailure::function_timeout` and `::timeout`): the function's
       * own platform stops it first with a 5xx, or Identity Platform's deadline elapses with its own 400. */
      if (out_http_status) *out_http_status = (uint16_t)failure;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "DEADLINE_EXCEEDED");
      if (out_err_msg) {
        snprintf(out_err_msg, err_msg_cap, "%s",
                 own_timeout_first ? "Function timeout exceeded." : "Cloud function deadline exceeded.");
      }
      return false;
    }
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
    return false;
  }

  /* Only a clean EOF reaches here. Explicit framing must still be complete, and
   * a successful response must contain a full JSON object even when close-delimited. */
  rt_http_resp_hdr_t bhdr;
  int hrc = rt_parse_http_resp_headers((const uint8_t *)(resp.buf ? resp.buf : ""), resp.len, &bhdr);
  if (hrc != 1) {
    fn_db_free(&resp);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
    return false;
  }

  fn_dynbuf_t chunk_dec;
  fn_db_init(&chunk_dec, 0U);
  const char *json_body = NULL;
  size_t json_len = 0U;
  if (!bhdr.is_chunked) {
    uint64_t body_len;
    if (!femu_fn_rt_body_window(resp.len - bhdr.header_end, bhdr.has_content_length, bhdr.content_length, &body_len)) {
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    json_body = resp.buf + bhdr.header_end;
    json_len = (size_t)body_len;
  } else {
    size_t consumed = 0U;
    rt_chunk_progress_t chunk_progress;
    fn_db_init(&chunk_dec, 256U);
    int chunk_rc = rt_parse_chunked_body((const uint8_t *)(resp.buf + bhdr.header_end),
                                         resp.len - bhdr.header_end,
                                         &chunk_dec,
                                         &consumed,
                                         &chunk_progress);
    /* The reference's decoder (`fireemu-adapter-functions` `http.rs` `decode_chunked`) ends the body at the zero-size
     * last chunk: every data chunk before it arrived whole, and what follows it (trailers, the final empty line) is
     * not read. A body cut inside a data chunk never reaches the last chunk and is still refused. */
    if ((chunk_rc != 1 && !chunk_progress.last_chunk_seen) || chunk_dec.oom) {
      fn_db_free(&chunk_dec);
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    json_body = chunk_dec.buf ? chunk_dec.buf : "";
    json_len = chunk_dec.len;
  }

  uint16_t st_code = bhdr.status_code;
  if (st_code == 200U) {
    bool valid_obj = false;
    if (femu_fn_rt_overrides_fit(json_len, out_overrides_json != NULL, overrides_cap)) {
      femu_arena_t varena;
      if (femu_arena_init(&varena, json_len * 2U + 1024U)) {
        femu_json_val_t jroot;
        if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)json_body, json_len), &varena, &jroot) ==
                FEMU_JSON_OK &&
            jroot.kind == FEMU_JSON_OBJECT) {
          valid_obj = true;
        }
        femu_arena_destroy(&varena);
      }
    }
    if (!valid_obj) {
      fn_db_free(&chunk_dec);
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    if (out_http_status) *out_http_status = 200U;
    if (out_overrides_json && overrides_cap > 0U) {
      memcpy(out_overrides_json, json_body, json_len);
      out_overrides_json[json_len] = '\0';
    }
    fn_db_free(&chunk_dec);
    fn_db_free(&resp);
    return true;
  }

  femu_arena_t arena;
  if (femu_arena_init(&arena, 4096U)) {
    femu_json_val_t jroot;
    if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)json_body, json_len), &arena, &jroot) ==
            FEMU_JSON_OK &&
        jroot.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jerr = femu_json_object_get(&jroot, femu_slice_from_cstr("error"));
      if (jerr && jerr->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jst = femu_json_object_get(jerr, femu_slice_from_cstr("status"));
        const femu_json_val_t *jmsg = femu_json_object_get(jerr, femu_slice_from_cstr("message"));
        if (jst && jst->kind == FEMU_JSON_STRING && out_err_status && err_status_cap > 0U) {
          size_t n = femu_fn_rt_clip(jst->u.str_val.len, err_status_cap - 1U);
          memcpy(out_err_status, jst->u.str_val.ptr, n);
          out_err_status[n] = '\0';
        }
        if (jmsg && jmsg->kind == FEMU_JSON_STRING && out_err_msg && err_msg_cap > 0U) {
          size_t n = femu_fn_rt_clip(jmsg->u.str_val.len, err_msg_cap - 1U);
          memcpy(out_err_msg, jmsg->u.str_val.ptr, n);
          out_err_msg[n] = '\0';
        }
      }
    }
    femu_arena_destroy(&arena);
  }
  if (out_http_status) *out_http_status = st_code;
  if (out_err_status && err_status_cap > 0U && out_err_status[0] == '\0') {
    snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
  }
  if (out_err_msg && err_msg_cap > 0U && out_err_msg[0] == '\0') {
    snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
  }
  fn_db_free(&chunk_dec);
  fn_db_free(&resp);
  return false;
}

/* --- Cross-Service Trigger Payload Builders (Firestore, Storage, Auth, Pub/Sub, Schedule) --- */

static void rt_pb_append_varint(fn_dynbuf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = 0U;
  do {
    tmp[n++] = femu_fn_rt_varint_byte(v, &v);
  } while (v != 0ULL);
  fn_db_append(b, (const char *)tmp, n);
}

static void rt_pb_append_bytes_field(fn_dynbuf_t *b, uint32_t field_no, const uint8_t *data, size_t len) {
  rt_pb_append_varint(b, ((uint64_t)field_no << 3U) | 2ULL);
  rt_pb_append_varint(b, (uint64_t)len);
  if (len > 0U) fn_db_append(b, (const char *)data, len);
}

static int rt_mask_order(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* A stored key is one segment even when it contains a dot. Sorting happens after quoting. */
static bool rt_collect_update_mask_paths(const femu_fs_doc_t *before, const femu_fs_doc_t *after,
                                         femu_arena_t *arena, femu_slice_t **paths, size_t *count) {
  *paths = NULL;
  *count = 0U;
  if (!before || !after || before->fields_map.kind != FEMU_VAL_MAP ||
      after->fields_map.kind != FEMU_VAL_MAP) return true;
  const femu_map_entry_t *bm = before->fields_map.u.map_val.entries;
  size_t bcnt = before->fields_map.u.map_val.count;
  const femu_map_entry_t *am = after->fields_map.u.map_val.entries;
  size_t acnt = after->fields_map.u.map_val.count;

  if (!femu_fn_rt_items_fit(bcnt, acnt, sizeof(femu_slice_t), (uint64_t)SIZE_MAX)) return false;
  if (bcnt + acnt == 0U) return true;
  femu_slice_t *out = femu_arena_alloc(arena, (bcnt + acnt) * sizeof(*out));
  if (!out) return false;
  size_t bi = 0U;
  size_t ai = 0U;
  size_t used = 0U;
  bool quoted = false;
  while (bi < bcnt || ai < acnt) {
    bool both = bi < bcnt && ai < acnt;
    int cmp = both ? femu_slice_cmp(bm[bi].key, am[ai].key) : 0;
    uint32_t step = femu_fn_rt_mask_step(bi < bcnt, ai < acnt, cmp,
                                         both && cmp == 0 && femu_fs_stored_equal(bm[bi].value, am[ai].value));
    femu_slice_t key = step == 1U ? bm[bi].key : am[ai].key;
    if (step != 2U) bi++;
    if (step != 1U) ai++;
    if (step == 0U) continue;
    if (!femu_fs_segment_simple(key.ptr, key.len)) {
      if (key.len > (SIZE_MAX - 2U) / 2U) return false;
      uint8_t *buf = femu_arena_alloc(arena, key.len * 2U + 2U);
      if (!buf) return false;
      key = femu_slice_from_bytes(buf, femu_fs_quote_segment(buf, key.ptr, key.len));
      quoted = true;
    }
    out[used++] = key;
  }
  if (quoted && used > 1U) qsort(out, used, sizeof(*out), rt_mask_order);
  *paths = out;
  *count = used;
  return true;
}

static void rt_ensure_staged_tx(femu_fn_runtime_t *rt) {
  if (!rt->has_staged_tx) {
    femu_fn_outbox_stage_begin(&rt->staged_tx);
    rt->staged_fs_seq = rt->next_fs_event_seq;
    rt->staged_st_seq = rt->next_st_event_seq;
    rt->staged_auth_seq = rt->next_auth_event_seq;
    rt->has_staged_tx = true;
  }
}

static void rt_auth_pending_clear(femu_fn_runtime_t *rt) {
  free(rt->auth_pending_staged);
  rt->auth_pending_staged = NULL;
  rt->auth_drop_staged = NULL;
  while (rt->auth_pending_head != NULL) {
    rt_auth_pending_t *head = rt->auth_pending_head;
    rt->auth_pending_head = head->next;
    free(head);
  }
  rt->auth_pending_tail = NULL;
  rt->auth_pending_count = 0U;
}

static void rt_cb_trigger_batch_commit(void *ctx) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt) return;
  if (rt->auth_pending_staged != NULL) {
    rt_auth_pending_t *held = rt->auth_pending_staged;
    if (rt->auth_pending_tail == NULL) rt->auth_pending_head = held;
    else rt->auth_pending_tail->next = held;
    rt->auth_pending_tail = held;
    rt->auth_pending_staged = NULL;
    rt->auth_pending_count++;
    rt->auth_deferred_total = femu_fn_rt_sat_inc(rt->auth_deferred_total);
  }
  if (rt->auth_drop_staged != NULL) {
    rt->auth_dropped_total = femu_fn_rt_sat_inc(rt->auth_dropped_total);
    fprintf(stderr, "[functions] an Auth user event was dropped: %s\n", rt->auth_drop_staged);
    rt->auth_drop_staged = NULL;
  }
  if (!rt->has_staged_tx) return;
  rt_commit_trigger_batch(rt, &rt->staged_tx);
  rt->next_fs_event_seq = rt->staged_fs_seq;
  rt->next_st_event_seq = rt->staged_st_seq;
  rt->next_auth_event_seq = rt->staged_auth_seq;
  rt->has_staged_tx = false;
}

static void rt_cb_trigger_batch_abort(void *ctx) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt) return;
  free(rt->auth_pending_staged);
  rt->auth_pending_staged = NULL;
  rt->auth_drop_staged = NULL;
  if (!rt->has_staged_tx) return;
  femu_fn_outbox_stage_abort(&rt->staged_tx);
  rt->has_staged_tx = false;
}

static bool rt_cb_fs_stage_mutated(void *ctx,
                                   femu_slice_t doc_name,
                                   const femu_fs_doc_t *before_opt,
                                   const femu_fs_doc_t *after_opt,
                                   const femu_cel_auth_t *auth_opt,
                                   bool is_admin_bypass,
                                   femu_i128_t commit_ns) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled) return true;
  if (!before_opt && !after_opt) return true;

  /* Parse `projects/{proj}/databases/{db}/documents/{rel_path}` */
  const char *raw = (const char *)doc_name.ptr;
  size_t rlen = doc_name.len;
  size_t docs = femu_fn_rt_find_text(doc_name.ptr, rlen, RT_LIT("/documents/"));
  if (docs == rlen) return true;
  const char *rel_path = raw + docs + 11U;
  size_t rel_len = rlen - docs - 11U;

  /* Extract database id between `/databases/` and `/documents/` */
  femu_slice_t db_id = femu_slice_from_cstr("(default)");
  size_t base = femu_fn_rt_find_text(doc_name.ptr, docs, RT_LIT("/databases/"));
  if (base < docs) {
    size_t db_l = docs - base - 11U;
    if (db_l > 0U) db_id = femu_slice_from_bytes((const uint8_t *)raw + base + 11U, db_l);
  }

  femu_fn_fs_event_t concrete_kind = (femu_fn_fs_event_t)femu_fn_rt_change_kind(before_opt != NULL, after_opt != NULL);

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) {
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  femu_slice_t val_json = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t old_json = femu_slice_from_bytes(NULL, 0U);
  if ((after_opt && !femu_fs_doc_to_json(after_opt, NULL, &arena, &val_json)) ||
      (before_opt && !femu_fs_doc_to_json(before_opt, NULL, &arena, &old_json))) {
    femu_arena_destroy(&arena);
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  femu_slice_t *mask_paths;
  size_t mask_cnt;
  if (!rt_collect_update_mask_paths(before_opt, after_opt, &arena, &mask_paths, &mask_cnt)) {
    femu_arena_destroy(&arena);
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  char time_str[40];
  rt_format_rfc3339_short_frac(commit_ns, 9U, time_str);
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_ensure_staged_tx(rt);

  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_FIRESTORE) continue;
    if (!femu_slice_eq(db_id, femu_slice_from_cstr(def->fs_database))) continue;
    if (!femu_fn_rt_change_wanted(def->fs_event, concrete_kind)) continue;

    femu_fn_captures_t caps;
    if (!femu_fn_pattern_match(&def->fs_pattern, rel_path, rel_len, &caps)) continue;

    char seed[64];
    snprintf(seed, sizeof(seed), "default-fs-%" PRIu64, ++rt->staged_fs_seq);
    char ev_uuid[37];
    femu_fn_event_id_uuid(seed, ev_uuid);

    const char *base_ev_type =
        (def->fs_event == FEMU_FN_FS_WRITTEN)
            ? "google.cloud.firestore.document.v1.written"
            : ((concrete_kind == FEMU_FN_FS_CREATED)
                   ? "google.cloud.firestore.document.v1.created"
                   : ((concrete_kind == FEMU_FN_FS_UPDATED)
                          ? "google.cloud.firestore.document.v1.updated"
                          : "google.cloud.firestore.document.v1.deleted"));

    fn_dynbuf_t params_buf;
    fn_db_init(&params_buf, 128U);
    fn_db_puts(&params_buf, "{");
    for (uint32_t c = 0U; c < caps.count; c++) {
      if (c > 0U) fn_db_puts(&params_buf, ",");
      fn_db_put_json_str(&params_buf, caps.items[c].name, strlen(caps.items[c].name));
      fn_db_puts(&params_buf, ":");
      fn_db_put_json_str(&params_buf, caps.items[c].value_ptr, caps.items[c].value_len);
    }
    fn_db_puts(&params_buf, "}");

    fn_dynbuf_t ce;
    fn_db_init(&ce, 1024U);
    fn_db_puts(&ce, "{\"specversion\":\"1.0\",\"id\":");
    fn_db_put_json_str(&ce, ev_uuid, strlen(ev_uuid));
    /* The manifest may name a database with a quote or a line of its own. */
    fn_db_puts(&ce, ",\"source\":");
    {
      fn_dynbuf_t source;
      fn_db_init(&source, 128U);
      fn_db_printf(&source, "//firestore.googleapis.com/projects/%s/databases/%s", rt->srv->project_id, def->fs_database);
      if (source.oom) ce.oom = true;
      fn_db_put_json_str(&ce, source.buf ? source.buf : "", source.len);
      fn_db_free(&source);
    }
    fn_db_puts(&ce, ",\"subject\":");
    {
      fn_dynbuf_t subj;
      fn_db_init(&subj, femu_fn_rt_allocation_hint(rel_len, 0U, 16U, SIZE_MAX));
      fn_db_puts(&subj, "documents/");
      fn_db_append(&subj, rel_path, rel_len);
      if (subj.oom) ce.oom = true;
      fn_db_put_json_str(&ce, subj.buf ? subj.buf : "", subj.len);
      fn_db_free(&subj);
    }
    fn_db_printf(&ce,
                 ",\"type\":\"%s%s\",\"time\":\"%s\"",
                 base_ev_type,
                 def->fs_with_auth_context ? ".withAuthContext" : "",
                 time_str);
    femu_slice_t fs_loc =
        (rt->srv->services.profile.kind == FEMU_PROFILE_STRICT &&
         rt->srv->services.profile.firestore_location.len > 0U)
            ? rt->srv->services.profile.firestore_location
            : femu_slice_from_cstr("nam5");
    fn_db_printf(&ce, ",\"project\":\"%s\",\"database\":", rt->srv->project_id);
    fn_db_put_json_str(&ce, def->fs_database, strlen(def->fs_database));
    fn_db_puts(&ce, ",\"namespace\":\"(default)\",\"location\":");
    fn_db_put_json_str(&ce, (const char *)fs_loc.ptr, fs_loc.len);
    fn_db_puts(&ce, ",\"document\":");
    fn_db_put_json_str(&ce, rel_path, rel_len);
    if (def->fs_with_auth_context) {
      uint32_t author = femu_fn_rt_write_author(auth_opt && auth_opt->present, auth_opt ? auth_opt->uid.len : 0U, is_admin_bypass);
      if (author == 1U) {
        fn_db_puts(&ce, ",\"authtype\":\"api_key\",\"authid\":");
        fn_db_put_json_str(&ce, (const char *)auth_opt->uid.ptr, auth_opt->uid.len);
      } else if (author == 2U) {
        fn_db_puts(&ce, ",\"authtype\":\"unknown\",\"authid\":\"owner\"");
      } else {
        fn_db_puts(&ce, ",\"authtype\":\"unauthenticated\"");
      }
    }

    if (femu_fn_event_binary(def->generation, rt_strict(rt), def->fs_standalone, def->fs_protobuf_payload)) {
      /* Encode `google.events.cloud.firestore.v1.DocumentEventData` protobuf (tags 1, 2, 3) -> base64 */
      fn_dynbuf_t pb;
      fn_db_init(&pb, 512U);
      if (after_opt) {
        femu_slice_t vpb;
        if (!femu_fs_doc_to_pb(after_opt, NULL, &arena, &vpb)) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 1U, vpb.ptr, vpb.len);
      }
      if (before_opt) {
        femu_slice_t opb;
        if (!femu_fs_doc_to_pb(before_opt, NULL, &arena, &opb)) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 2U, opb.ptr, opb.len);
      }
      if (before_opt && after_opt) {
        fn_dynbuf_t mpb;
        fn_db_init(&mpb, 128U);
        for (size_t m = 0U; m < mask_cnt; m++) {
          rt_pb_append_bytes_field(&mpb, 1U, mask_paths[m].ptr, mask_paths[m].len);
        }
        if (mpb.oom) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 3U, (const uint8_t *)mpb.buf, mpb.len);
        fn_db_free(&mpb);
      }
      femu_slice_t b64 = femu_slice_from_cstr("");
      if (pb.oom ||
          femu_base64_std_encode(
              femu_slice_from_bytes((const uint8_t *)(pb.buf ? pb.buf : ""), pb.len), &arena, &b64) !=
              FEMU_CRYPTO_OK) {
        ce.oom = true;
      }
      fn_db_free(&pb);
      fn_db_puts(&ce, ",\"datacontenttype\":\"application/protobuf\",\"data\":");
      fn_db_put_json_str(&ce, (const char *)b64.ptr, b64.len);
    } else {
      fn_db_puts(&ce, ",\"datacontenttype\":\"application/json\",\"data\":{");
      bool first_d = true;
      if (after_opt && val_json.len > 0U) {
        fn_db_puts(&ce, "\"value\":");
        fn_db_append(&ce, (const char *)val_json.ptr, val_json.len);
        first_d = false;
      }
      if (before_opt && old_json.len > 0U) {
        if (!first_d) fn_db_puts(&ce, ",");
        fn_db_puts(&ce, "\"oldValue\":");
        fn_db_append(&ce, (const char *)old_json.ptr, old_json.len);
        first_d = false;
      }
      if (before_opt && after_opt) {
        if (!first_d) fn_db_puts(&ce, ",");
        fn_db_puts(&ce, "\"updateMask\":{\"fieldPaths\":[");
        for (size_t m = 0U; m < mask_cnt; m++) {
          if (m > 0U) fn_db_puts(&ce, ",");
          fn_db_put_json_str(&ce, (const char *)mask_paths[m].ptr, mask_paths[m].len);
        }
        fn_db_puts(&ce, "]}");
      }
      fn_db_puts(&ce, "}");
    }
    fn_db_puts(&ce, "}");

    bool ok = !ce.oom && !params_buf.oom &&
              femu_fn_outbox_stage_add(&rt->outbox,
                                       &rt->staged_tx,
                                       def,
                                       "firestore",
                                       ev_uuid,
                                       ce.buf,
                                       ce.len,
                                       params_buf.buf,
                                       params_buf.len,
                                       now_ms);
    fn_db_free(&ce);
    fn_db_free(&params_buf);
    if (ok) rt_causal_mark_staged(&rt->staged_tx, base_ev_type, commit_ns);
    if (!ok) {
      femu_arena_destroy(&arena);
      rt_cb_trigger_batch_abort(rt);
      return false;
    }
  }

  femu_arena_destroy(&arena);
  return true;
}

typedef struct {
  femu_fn_runtime_t *rt;
  femu_fn_outbox_tx_t tx;
  femu_slice_t instance;
  const femu_rtdb_path_t *base;
  const femu_rtdb_tree_t *before, *after;
  const femu_rtdb_json_t *auth;
  femu_rtdb_access_t access;
  femu_i128_t at;
  bool strict, oversized;
} rt_database_commit_t;

static void rt_database_value(fn_dynbuf_t *out, const femu_rtdb_json_t *value, bool plain) {
  if (plain && value->kind == FEMU_RTDB_JSON_OBJECT) {
    const femu_rtdb_json_t *leaf = femu_rtdb_json_member(value, ".value");
    if (leaf) {
      rt_database_value(out, leaf, false);
      return;
    }
    fn_db_puts(out, "{");
    bool comma = false;
    for (size_t i = 0; i < value->count; i++) {
      const femu_rtdb_member_t *m = value->members + i;
      if (femu_fn_rt_bytes_eq(m->key, m->key_len, RT_LIT(".priority"))) continue;
      if (comma) fn_db_puts(out, ",");
      comma = true;
      fn_db_put_json_str(out, (const char *)m->key, m->key_len);
      fn_db_puts(out, ":");
      rt_database_value(out, m->value, true);
    }
    fn_db_puts(out, "}");
    return;
  }
  femu_rtdb_text_t text = {0};
  if (!femu_rtdb_json_render(value, FEMU_RTDB_JSON_COMPACT, &text)) out->oom = true;
  else fn_db_append(out, (const char *)text.bytes, text.len);
  femu_rtdb_text_free(&text);
}

/* Merge the two sorted member lists. A missing new member is an explicit deletion. */
static void rt_database_delta(fn_dynbuf_t *out, const femu_rtdb_json_t *old, const femu_rtdb_json_t *next, bool strict) {
  if (old->kind != FEMU_RTDB_JSON_OBJECT || next->kind != FEMU_RTDB_JSON_OBJECT ||
      (strict && (femu_rtdb_json_member(old, ".value") || femu_rtdb_json_member(next, ".value")))) {
    rt_database_value(out, next, strict);
    return;
  }
  static const femu_rtdb_json_t absent = {.kind = FEMU_RTDB_JSON_NULL};
  fn_db_puts(out, "{");
  bool comma = false;
  size_t i = 0, j = 0;
  while (i < old->count || j < next->count) {
    const femu_rtdb_member_t *a = i < old->count ? old->members + i : NULL;
    const femu_rtdb_member_t *b = j < next->count ? next->members + j : NULL;
    int cmp = a && b ? femu_slice_cmp(femu_slice_from_bytes(a->key, a->key_len), femu_slice_from_bytes(b->key, b->key_len)) : 0;
    uint32_t side = femu_fn_rt_merge_side(a != NULL, b != NULL, cmp);
    const femu_rtdb_member_t *key = side != 2U ? a : b;
    const femu_rtdb_json_t *left = side != 2U ? a->value : &absent, *right = side != 1U ? b->value : &absent;
    if (side != 2U) i++;
    if (side != 1U) j++;
    if (strict && femu_fn_rt_bytes_eq(key->key, key->key_len, RT_LIT(".priority"))) continue;
    if (femu_rtdb_sse_equal(left, right, !strict)) continue;
    if (comma) fn_db_puts(out, ",");
    comma = true;
    fn_db_put_json_str(out, (const char *)key->key, key->key_len);
    fn_db_puts(out, ":");
    rt_database_delta(out, left, right, strict);
  }
  fn_db_puts(out, "}");
}

static bool rt_database_event(rt_database_commit_t *c, const femu_fn_def_t *def, const femu_rtdb_path_t *path,
                              const femu_rtdb_json_t *old, const femu_rtdb_json_t *next) {
  static const char *const k_changes[] = {"created", "updated", "deleted"};
  const char *kind = k_changes[femu_fn_rt_change_kind(old->kind != FEMU_RTDB_JSON_NULL, next->kind != FEMU_RTDB_JSON_NULL)];
  const char *wanted = strrchr(def->db_type, '.') + 1;
  if (!femu_fn_database_accepts(!femu_rtdb_sse_equal(old, next, true), !strcmp(wanted, "written"), !strcmp(wanted, kind))) return true;
  char seed[64], id[37], time[40];
  snprintf(seed, sizeof(seed), "default-%" PRIu64, c->rt->outbox.next_seq_id + c->tx.count);
  if (c->strict) {
    uint8_t bytes[20];
    femu_fn_database_id_bytes(seed, bytes);
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 128)) return false;
    femu_slice_t encoded;
    bool ok = femu_base64_std_encode(femu_slice_from_bytes(bytes, sizeof(bytes)), &arena, &encoded) == FEMU_CRYPTO_OK &&
              encoded.len == 28;
    if (ok) {
      memcpy(id, encoded.ptr, encoded.len);
      id[encoded.len] = 0;
    }
    femu_arena_destroy(&arena);
    if (!ok) return false;
    rt_format_rfc3339_ms_cut(c->at, time);
  } else {
    femu_fn_event_id_uuid(seed, id);
    rt_format_rfc3339_short_frac(c->at, 9U, time);
  }
  fn_dynbuf_t ev, source;
  fn_db_init(&ev, 512);
  fn_db_init(&source, 128);
  fn_db_printf(&source, "//firebasedatabase.googleapis.com/projects/%s/locations/us-central1/instances/",
               c->strict ? "_" : c->rt->srv->project_id);
  fn_db_append(&source, (const char *)c->instance.ptr, c->instance.len);
  fn_db_printf(&ev, "{\"specversion\":\"1.0\",\"id\":\"%s\",\"time\":\"%s\",\"type\":\"%s\",\"source\":", id, time, def->db_type);
  if (!source.oom) fn_db_put_json_str(&ev, source.buf, source.len);
  else ev.oom = true;
  fn_db_free(&source);
  fn_db_puts(&ev, ",\"location\":\"us-central1\",\"firebasedatabasehost\":\"firebaseio.com\",\"instance\":");
  fn_db_put_json_str(&ev, (const char *)c->instance.ptr, c->instance.len);
  fn_db_puts(&ev, ",\"ref\":");
  fn_db_put_json_str(&ev, (const char *)path->text, path->len);
  char subject[FEMU_RTDB_PATH_CAP_BYTES + 6] = "refs/";
  memcpy(subject + 5, path->text, path->len);
  fn_db_puts(&ev, ",\"subject\":");
  fn_db_put_json_str(&ev, subject, 5 + path->len);
  if (!c->strict) fn_db_puts(&ev, ",\"datacontenttype\":\"application/json\"");
  uint32_t author = femu_fn_rt_database_author(c->access == FEMU_RTDB_ACCESS_USER && c->auth, c->strict, def->generation,
                                               c->access == FEMU_RTDB_ACCESS_ANONYMOUS);
  if (author == 1U) {
    fn_db_puts(&ev, ",\"authtype\":\"app_user\"");
    const femu_rtdb_json_t *uid = femu_rtdb_json_member(c->auth, "uid");
    if (uid && uid->kind == FEMU_RTDB_JSON_STRING) {
      fn_db_puts(&ev, ",\"authid\":");
      rt_database_value(&ev, uid, false);
    }
    if (def->generation == 1) {
      fn_db_puts(&ev, ",\"auth\":");
      rt_database_value(&ev, c->auth, false);
    }
  } else if (author != 0U) {
    fn_db_printf(&ev, ",\"authtype\":\"%s\"", author == 2U ? "unauthenticated" : "admin");
  }
  fn_db_puts(&ev, ",\"data\":{\"@type\":\"type.googleapis.com/google.events.firebase.database.v1.ReferenceEventData\",\"data\":");
  size_t start = ev.len;
  rt_database_value(&ev, old, c->strict);
  size_t data_bytes = ev.len - start;
  fn_db_puts(&ev, ",\"delta\":");
  start = ev.len;
  rt_database_delta(&ev, old, next, c->strict);
  c->oversized = c->strict && !ev.oom && !femu_fn_database_fits(1048576U, data_bytes, ev.len - start);
  fn_db_puts(&ev, "}}");
  bool ok = !c->oversized && !ev.oom && femu_fn_outbox_stage_add(&c->rt->outbox, &c->tx, def, "database", id, ev.buf, ev.len,
                                                NULL, 0, femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(c->at)));
  if (ok) rt_causal_mark_staged(&c->tx, def->db_type, c->at);
  fn_db_free(&ev);
  return ok;
}

/* Follow the written prefix, then visit the union of old and new children once per concrete reference.
 * A PATCH uses the final trees, so several edits below one capture produce one SDK Change. */
static bool rt_database_walk(rt_database_commit_t *c, const femu_fn_def_t *def, const char *ref,
                             const femu_rtdb_path_t *path) {
  while (*ref == '/') ref++;
  if (!*ref) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 4096)) return false;
    const femu_rtdb_json_t *old, *next;
    bool ok = femu_rtdb_json_wire(c->before, path, &arena, &old) == FEMU_RTDB_OK &&
              femu_rtdb_json_wire(c->after, path, &arena, &next) == FEMU_RTDB_OK &&
              rt_database_event(c, def, path, old, next);
    femu_arena_destroy(&arena);
    return ok;
  }
  size_t n = strcspn(ref, "/");
  const char *rest = ref + n;
  if (*ref == '{') {
    const char *eq = memchr(ref, '=', n);
    ref = eq ? eq + 1 : "*";
    n = eq ? (size_t)(rest - 1 - ref) : 1;
  }
  femu_rtdb_path_t child;
  const uint8_t *key;
  size_t len;
  bool fixed = femu_rtdb_path_key(c->base, path->depth, &key, &len);
  if (fixed || !memchr(ref, '*', n)) {
    if (!fixed) {
      key = (const uint8_t *)ref;
      len = n;
    }
    return !fn_database_glob(ref, n, (const char *)key, len) ||
           femu_rtdb_path_child(path, key, len, &child) != FEMU_RTDB_OK || rt_database_walk(c, def, rest, &child);
  }
  uint8_t a[FEMU_RTDB_MAX_PATH_BYTES], b[FEMU_RTDB_MAX_PATH_BYTES], previous[FEMU_RTDB_MAX_PATH_BYTES];
  const uint8_t *cursor = NULL;
  size_t used = 0, na, nb;
  for (;;) {
    bool left = femu_rtdb_tree_next_child(c->before, path, cursor, used, a, sizeof(a), &na);
    bool right = femu_rtdb_tree_next_child(c->after, path, cursor, used, b, sizeof(b), &nb);
    if (!left && !right) return true;
    bool first = femu_fn_rt_merge_side(left, right, left && right ? femu_rtdb_name_compare(a, na, b, nb) : 0) != 2U;
    used = first ? na : nb;
    memcpy(previous, first ? a : b, used);
    cursor = previous;
    if (fn_database_glob(ref, n, (const char *)cursor, used) &&
        femu_rtdb_path_child(path, cursor, used, &child) == FEMU_RTDB_OK && !rt_database_walk(c, def, rest, &child)) return false;
  }
}

bool femu_fn_database_enabled(const femu_fn_runtime_t *rt) {
  if (!rt || !rt->outbox.background_triggers_enabled) return false;
  for (uint32_t i = 0; i < rt->registry.count; i++)
    if (rt->registry.defs[i].kind == FEMU_FN_TRIG_DATABASE) return true;
  return false;
}

uint16_t femu_fn_database_publish(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base,
                              const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after,
                              femu_rtdb_access_t access, const femu_rtdb_json_t *auth) {
  femu_fn_runtime_t *rt = ctx;
  if (!femu_fn_database_enabled(rt)) return 0;
  const size_t suffix = sizeof("-default-rtdb") - 1;
  if (femu_fn_rt_ends_after(ns.ptr, ns.len, RT_LIT("-default-rtdb")) &&
      !femu_slice_eq(femu_slice_from_bytes(ns.ptr, ns.len - suffix), femu_slice_from_cstr(rt->srv->project_id))) return 0;
  rt_database_commit_t c = {.rt = rt, .instance = ns, .base = base, .before = before, .after = after,
                            .access = access, .auth = auth, .strict = rt_strict(rt),
                            .at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns())};
  femu_fn_outbox_stage_begin(&c.tx);
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (!femu_fn_rt_database_served(def->kind, def->generation, strcmp(def->region, "us-central1") == 0) ||
        !fn_database_glob(def->db_instance, strlen(def->db_instance), (const char *)ns.ptr, ns.len)) continue;
    if (!rt_database_walk(&c, def, def->db_ref, &root)) {
      femu_fn_outbox_stage_abort(&c.tx);
      return c.oversized ? 400 : 503;
    }
  }
  rt_commit_trigger_batch(rt, &c.tx);
  return 0;
}

static bool rt_cb_st_stage_event(void *ctx,
                                 uint8_t st_event_kind,
                                 femu_slice_t bucket,
                                 femu_slice_t object_name,
                                 femu_slice_t object_json,
                                 femu_i128_t time_created_ns,
                                 bool has_time_deleted,
                                 femu_i128_t time_deleted_ns,
                                 femu_i128_t admitted_ns,
                                 bool gcs_upload) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled || object_json.len == 0U) return true;

  femu_fn_storage_event_t kind = (femu_fn_storage_event_t)st_event_kind;
  const char *ev_type =
      (kind == FEMU_FN_ST_FINALIZED)
          ? "google.cloud.storage.object.v1.finalized"
          : ((kind == FEMU_FN_ST_DELETED)
                 ? "google.cloud.storage.object.v1.deleted"
                 : ((kind == FEMU_FN_ST_METADATA_UPDATED)
                        ? "google.cloud.storage.object.v1.metadataUpdated"
                        : "google.cloud.storage.object.v1.archived"));

  femu_i128_t ce_inst =
      (femu_i128_t[]){time_created_ns, time_deleted_ns, admitted_ns}[femu_fn_rt_storage_instant(kind, has_time_deleted)];
  char ce_time[40];
  /* Firebase and GCS use the same precision for Storage notifications. */
  (void)gcs_upload;
  rt_format_rfc3339_short_frac(ce_inst, 6U, ce_time);
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_ensure_staged_tx(rt);

  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_STORAGE) continue;
    if (def->st_event != kind) continue;
    if (def->st_bucket[0] != '\0' &&
        !femu_fn_rt_bytes_eq((const uint8_t *)def->st_bucket, strlen(def->st_bucket), bucket.ptr, bucket.len)) {
      continue;
    }

    char seed[64];
    snprintf(seed, sizeof(seed), "default-%" PRIu64, ++rt->staged_st_seq);
    char ev_id[32];
    femu_fn_storage_event_id(seed, ev_id);

    fn_dynbuf_t ce;
    fn_db_init(&ce, femu_fn_rt_allocation_hint(object_json.len, 0U, 512U, SIZE_MAX));
    fn_db_printf(&ce, "{\"specversion\":\"1.0\",\"id\":\"%s\",\"source\":", ev_id);
    {
      fn_dynbuf_t src;
      fn_db_init(&src, femu_fn_rt_allocation_hint(bucket.len, 0U, 64U, SIZE_MAX));
      fn_db_puts(&src, "//storage.googleapis.com/projects/_/buckets/");
      fn_db_append(&src, (const char *)bucket.ptr, bucket.len);
      if (src.oom) ce.oom = true;
      fn_db_put_json_str(&ce, src.buf ? src.buf : "", src.len);
      fn_db_free(&src);
    }
    fn_db_puts(&ce, ",\"subject\":");
    {
      fn_dynbuf_t sub;
      fn_db_init(&sub, femu_fn_rt_allocation_hint(object_name.len, 0U, 16U, SIZE_MAX));
      fn_db_puts(&sub, "objects/");
      fn_db_append(&sub, (const char *)object_name.ptr, object_name.len);
      if (sub.oom) ce.oom = true;
      fn_db_put_json_str(&ce, sub.buf ? sub.buf : "", sub.len);
      fn_db_free(&sub);
    }
    char admitted_time[40];
    const char *time = ce_time;
    if (def->generation == 1U) {
      rt_format_rfc3339_ms_cut(admitted_ns, admitted_time);
      time = admitted_time;
    }
    fn_db_printf(&ce, ",\"type\":\"%s\",\"time\":\"%s\",\"bucket\":", ev_type, time);
    fn_db_put_json_str(&ce, (const char *)bucket.ptr, bucket.len);
    fn_db_puts(&ce, ",\"data\":");
    if (has_time_deleted && object_json.len >= 2U && object_json.ptr[object_json.len - 1U] == '}') {
      char td_str[40];
      rt_format_rfc3339_ms_cut(time_deleted_ns, td_str);
      fn_db_append(&ce, (const char *)object_json.ptr, object_json.len - 1U);
      fn_db_printf(&ce, ",\"timeDeleted\":\"%s\"}", td_str);
    } else {
      fn_db_append(&ce, (const char *)object_json.ptr, object_json.len);
    }
    fn_db_puts(&ce, "}");

    bool ok = !ce.oom &&
              femu_fn_outbox_stage_add(
                  &rt->outbox, &rt->staged_tx, def, "storage", ev_id, ce.buf, ce.len, NULL, 0U, now_ms);
    fn_db_free(&ce);
    if (ok) rt_causal_mark_staged(&rt->staged_tx, ev_type, admitted_ns);
    if (!ok) {
      rt_cb_trigger_batch_abort(rt);
      return false;
    }
  }
  return true;
}

static const char kAuthEventEnvelope[] =
    "{\"specversion\":\"1.0\",\"id\":\"%s\",\"source\":\"//firebaseauth.googleapis.com/projects/%s\","
    "\"type\":\"%s\",\"time\":\"%s\",\"datacontenttype\":\"application/json\",\"data\":";

/* Exclude the C terminator and four %s placeholders, then include the UUID and closing brace. */
enum { RT_AUTH_FIXED_BYTES = sizeof(kAuthEventEnvelope) - 1U - 4U * 2U + 36U + 1U };

static bool rt_auth_stage_delivery(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx,
                                   const femu_fn_def_t *def, femu_slice_t user, femu_i128_t at,
                                   const char *type, const char *time, uint64_t seq, uint64_t now_ms) {
  char seed[64], uuid[37];
  snprintf(seed, sizeof(seed), "default-auth-%" PRIu64, seq);
  femu_fn_event_id_uuid(seed, uuid);
  fn_dynbuf_t event;
  fn_db_init(&event, femu_fn_rt_allocation_hint(user.len, 0U, 256U, SIZE_MAX));
  fn_db_printf(&event, kAuthEventEnvelope, uuid, rt->srv->project_id, type, time);
  fn_db_append(&event, (const char *)user.ptr, user.len);
  fn_db_puts(&event, "}");
  bool ok = !event.oom && femu_fn_outbox_stage_add(&rt->outbox, tx, def, "auth", uuid,
                                                  event.buf, event.len, NULL, 0U, now_ms);
  fn_db_free(&event);
  if (ok) rt_causal_mark_staged(tx, type, at);
  return ok;
}

static bool rt_auth_stage_deliveries(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx,
                                    const femu_fn_def_t *const *targets, uint32_t count,
                                    femu_slice_t user, femu_fn_auth_event_t kind, femu_i128_t at,
                                    uint64_t *seq) {
  char time[40];
  rt_format_rfc3339_ms_cut(at, time);
  const char *type = rt_auth_event_type(kind);
  uint64_t bytes;
  if (!rt_auth_delivery_bytes(RT_AUTH_FIXED_BYTES, strlen(rt->srv->project_id), strlen(type), strlen(time),
                              user.len, count, FEMU_FN_MAX_ACTIVE_BYTES, &bytes) ||
      !femu_fn_outbox_can_enqueue(&rt->outbox, count, bytes)) return false;
  uint64_t now_ms = rt_now_virtual_ms(rt);
  for (uint32_t i = 0U; i < count; i++) {
    if (!rt_auth_stage_delivery(rt, tx, targets[i], user, at, type, time, ++*seq, now_ms)) return false;
  }
  return true;
}

static void rt_auth_admit_pending(femu_fn_runtime_t *rt) {
  while (femu_fn_rt_hold_drains(rt->auth_pending_head != NULL, rt->outbox.background_triggers_enabled)) {
    rt_auth_pending_t *head = rt->auth_pending_head;
    const femu_fn_def_t *targets[FEMU_FN_MAX_FUNCTIONS];
    uint32_t count = 0U;
    for (uint32_t i = 0U; i < head->count; i++) {
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, head->targets[i]);
      if (def != NULL) targets[count++] = def;
    }
    if (count != 0U) {
      femu_fn_outbox_tx_t tx;
      femu_fn_outbox_stage_begin(&tx);
      uint64_t seq = rt->next_auth_event_seq;
      femu_slice_t user = femu_slice_from_bytes((const uint8_t *)&head->targets[head->count], head->user_len);
      if (!rt_auth_stage_deliveries(rt, &tx, targets, count, user, head->kind, head->at, &seq)) {
        femu_fn_outbox_stage_abort(&tx);
        return;
      }
      rt_commit_trigger_batch(rt, &tx);
      rt->next_auth_event_seq = seq;
    }
    rt->auth_pending_head = head->next;
    if (rt->auth_pending_head == NULL) rt->auth_pending_tail = NULL;
    rt->auth_pending_count--;
    free(head);
  }
}

static bool rt_cb_auth_stage_event(void *ctx, uint8_t auth_event_kind,
                                   femu_slice_t user, femu_i128_t at) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled || user.len == 0U) return true;

  femu_fn_auth_event_t kind = (femu_fn_auth_event_t)auth_event_kind;
  const femu_fn_def_t *targets[FEMU_FN_MAX_FUNCTIONS];
  uint32_t count = 0U;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind == FEMU_FN_TRIG_AUTH && def->auth_event == kind) targets[count++] = def;
  }
  if (count == 0U) return true;

  if (rt->auth_pending_head == NULL) {
    rt_ensure_staged_tx(rt);
    if (rt_auth_stage_deliveries(rt, &rt->staged_tx, targets, count, user, kind, at, &rt->staged_auth_seq)) return true;
    rt_cb_trigger_batch_abort(rt);
  }
  char time[40];
  rt_format_rfc3339_ms_cut(at, time);
  uint64_t bytes;
  bool fits = rt_auth_delivery_bytes(RT_AUTH_FIXED_BYTES, strlen(rt->srv->project_id), strlen(rt_auth_event_type(kind)),
                                     strlen(time), user.len, count, FEMU_FN_MAX_ACTIVE_BYTES, &bytes);
  uint32_t hold = femu_fn_rt_hold_event(fits, rt->auth_pending_count, FEMU_FN_MAX_ACTIVE_RECORDS);
  if (hold == 1U) {
    rt->auth_drop_staged = "its deliveries can never fit the event queue";
    return true;
  }
  if (hold == 2U) {
    rt->auth_drop_staged = "the event queue is full and the held backlog is at its bound";
    return true; /* The user change is independent of an exhausted notification backlog. */
  }

  uint64_t allocation;
  bool room = femu_fn_rt_auth_storage(sizeof(rt_auth_pending_t), count, FEMU_FN_REC_NAME_CAP, user.len,
                                      SIZE_MAX, &allocation);
  rt_auth_pending_t *held = room ? malloc((size_t)allocation) : NULL;
  if (held == NULL) {
    rt->auth_drop_staged = "the held event could not be allocated";
    return true;
  }
  held->next = NULL;
  held->at = at;
  held->kind = kind;
  held->count = count;
  held->user_len = user.len;
  for (uint32_t i = 0U; i < count; i++) memcpy(held->targets[i], targets[i]->name, sizeof(held->targets[i]));
  memcpy(&held->targets[count], user.ptr, user.len);
  rt->auth_pending_staged = held;
  return true;
}

static bool rt_publish_schedule(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_fn_schedule_time_t schedule,
                                femu_ps_service_t *svc, const char *message_id, femu_fn_outbox_tx_t *tx,
                                femu_ps_error_t *err);

static bool rt_same_schedule_run(const femu_fn_event_record_t *rec, void *context) {
  return rec->seq_id == *(const uint64_t *)context;
}

static bool rt_enqueue_schedule_run(femu_fn_runtime_t *rt,
                                    const femu_fn_def_t *def,
                                    femu_fn_schedule_time_t schedule, femu_ps_error_t *refusal) {
  char rfc[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(schedule.at, false, rfc, NULL) != FEMU_CLOCK_OK) {
    strcpy(rfc, "1970-01-01T00:00:00Z");
  }
  uint64_t trial_seq = rt->next_sched_event_seq + 1ULL;
  char ev_id[64];
  snprintf(ev_id, sizeof(ev_id), "sched-%" PRIu64, trial_seq);

  fn_dynbuf_t ce;
  fn_db_init(&ce, 512U);
  fn_db_printf(&ce,
               "{\"specversion\":\"1.0\",\"id\":\"%s\","
               "\"source\":\"//cloudscheduler.googleapis.com/projects/%s/locations/%s/jobs/firebase-schedule-%s-%s\","
               "\"type\":\"google.cloud.scheduler.job.v1.executed\",\"time\":\"%s\","
               "\"datacontenttype\":\"application/json\",\"data\":{"
               "\"jobName\":\"projects/%s/locations/%s/jobs/firebase-schedule-%s-%s\","
               "\"scheduleTime\":\"%s\"",
               ev_id,
               rt->srv->project_id,
               def->region,
               def->name,
               def->region,
               rfc,
               rt->srv->project_id,
               def->region,
               def->name,
               def->region,
               rfc);
  femu_ps_service_t *svc = femu_ps_schedule_resources(rt_strict(rt), def->generation) == FEMU_PS_SCHEDULE_REGIONAL
                               ? femu_ps_port_service(rt->srv) : NULL;
  char message_id[1U + 20U + 1U]; /* Prefix, full uint64_t decimal width and terminator. */
  uint64_t suffix = femu_ps_schedule_next(rt->schedule_suffix);
  if (svc != NULL && !ce.oom) {
    snprintf(message_id, sizeof(message_id), "2%016" PRIu64, suffix);
    fn_db_printf(&ce, ",\"messageId\":\"%s\"", message_id);
  }
  fn_db_puts(&ce, "}}");
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  bool ok = !ce.oom && femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "schedule", ev_id, ce.buf, ce.len,
                                                 NULL, 0U, schedule.now_ms);
  fn_db_free(&ce);
  if (!ok) {
    femu_fn_outbox_stage_abort(&tx);
    return false;
  }
  femu_ps_error_t err = {0};
  bool published = svc == NULL || rt_publish_schedule(rt, def, schedule, svc, message_id, &tx, &err);
  if (!published) {
    /* Publication failed after job admission. Retain only the failed job, never its subscribers. */
    femu_fn_outbox_stage_truncate(&tx, 1U);
    if (err.code == FEMU_PS_OK)
      femu_ps_fail(&err, FEMU_PS_RESOURCE_EXHAUSTED, "Functions topic-trigger admission was exhausted");
  }
  uint32_t first = rt->outbox.active_count;
  femu_fn_outbox_stage_commit(&rt->outbox, &tx);
  for (uint32_t i = first; i < rt->outbox.active_count; ++i) {
    femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (i == first) {
      snprintf(record->causal_event_type, sizeof(record->causal_event_type), "%s",
               "google.cloud.scheduler.job.v1.executed");
      record->causal_at = schedule.at;
      record->schedule_retry_origin_ms = femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(schedule.at));
    }
    record->ui_event_id = rt_ui_next_event(rt);
    rt_causal_register(rt, record, i == first && schedule.manual);
  }
  rt->next_sched_event_seq = trial_seq;
  if (!published) {
    uint64_t seq = rt->outbox.active[first].seq_id;
    femu_fn_event_record_t *failed = femu_fn_outbox_lease_selected(
        &rt->outbox, schedule.now_ms, schedule.at, rt_task_now_ms(rt), rt_same_schedule_run, &seq);
    if (failed != NULL) {
      char reason[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + 96U];
      snprintf(reason, sizeof(reason), "%s: %s", femu_ps_code_name(err.code), femu_ps_error_message(&err));
      failed->retry.max_attempts = 1U;
      failed->schedule_retry_window_ms = 0U;
      (void)rt_complete_attempt_inner(rt, false, failed, false, reason, schedule.now_ms, 0U, false, false, NULL);
    }
    if (refusal != NULL) {
      *refusal = err;
      return false;
    }
  }
  femu_ps_error_reset(&err);
  return true;
}

static femu_scheduler_overlap_t rt_scheduler_overlap(const femu_fn_runtime_t *rt) {
  return (femu_scheduler_overlap_t)femu_fn_rt_overlap_mode(rt->srv->scheduler.overlap, rt_strict(rt));
}

static bool rt_schedule_handler_busy(const femu_fn_runtime_t *rt, const femu_fn_def_t *def, bool running_only) {
  if (running_only && rt->outbox.running_count == 0U && rt->late_event_count == 0U) return false;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (femu_fn_rt_counts_busy(running_only, record->state) && strcmp(record->function_name, def->name) == 0) {
      return true;
    }
  }
  uint32_t function_index = (uint32_t)(def - rt->registry.defs);
  for (uint32_t i = 0U; i < rt->late_event_count; i++) {
    if (rt->late_events[i].function_index == function_index) return true;
  }
  return false;
}

static bool rt_schedule_rejects_overlap(femu_fn_runtime_t *rt, const femu_fn_def_t *def,
                                        femu_scheduler_overlap_t overlap) {
  uint32_t refusal = femu_fn_rt_overlap_refusal(
      overlap, (overlap == FEMU_SCHED_OVERLAP_SKIP || overlap == FEMU_SCHED_OVERLAP_REJECT) &&
                   rt_schedule_handler_busy(rt, def, false));
  if (refusal == 2U) {
    rt->schedule_overlap_rejected++;
    rt->outbox.dead_lettered_events_total = femu_fn_rt_sat_inc(rt->outbox.dead_lettered_events_total);
  }
  return refusal != 0U;
}

static bool rt_schedule_latest(const femu_fn_schedule_t *schedule, int64_t from, int64_t to, int64_t *latest) {
  int64_t next;
  if (!femu_fn_schedule_next_after(schedule, from, &next) || next > to) return false;
  *latest = next;
  /* Testing whether the successor stays in the window is monotone in the lower bound. */
  int64_t mid;
  while (femu_fn_rt_bisect(from, to, &mid)) {
    bool found = femu_fn_schedule_next_after(schedule, mid, &next);
    femu_fn_rt_window_step(found, found ? next : 0, mid, &from, &to, latest);
  }
  return true;
}

static void rt_advance_due_schedules(femu_fn_runtime_t *rt,
                                     int64_t now_ms_i64,
                                     uint64_t now_ms,
                                     bool forward_progress,
                                     const char *completing) {
  if (!rt || !rt->hello_received) return;
  femu_scheduler_config_t settings = rt->srv->scheduler;
  femu_scheduler_overlap_t overlap = rt_scheduler_overlap(rt);
  uint32_t sweep = femu_fn_rt_sweep_kind(settings.catch_up, overlap, settings.max_catch_up_runs);
  bool ordered = sweep == 1U;
  bool tracked_backlog = sweep == 2U;
  if (femu_fn_rt_sweep_repeats(tracked_backlog, forward_progress, completing != NULL, rt->catch_up_clock_sampled, now_ms_i64,
                               rt->catch_up_clock_ms)) {
    return;
  }
  rt->catch_up_clock_sampled = forward_progress;
  rt->catch_up_clock_ms = now_ms_i64;
  bool measure;
  uint32_t cap = femu_fn_rt_sweep_budget(settings.max_catch_up_runs, FEMU_FN_MAX_CATCH_UP_RUNS,
                                         forward_progress, settings.catch_up, ordered, &measure);
  uint32_t limit = cap;
  if (measure) {
    uint32_t retained = 0U;
    for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
      if (!rt->outbox.active[i].task_dispatch) retained++;
    }
    /* Admission samples the room once for the entire sweep. Only an existing backlog
     * suppresses the one-occurrence sweep when the room is exhausted. */
    limit = femu_fn_schedule_chunk(cap, retained, rt->catch_up_backlog_pending);
    if (limit == 0U) return;
  }
  rt->catch_up_backlog_pending = false;
  bool retry_admission = false;
  femu_fn_schedule_head_t heads[FEMU_FN_MAX_FUNCTIONS];
  uint32_t count = 0U;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_SCHEDULE) continue;
    if (!femu_fn_rt_open_cursor(forward_progress, now_ms_i64, &def->has_last_scheduled, &def->last_scheduled_ms)) continue;
    bool in_flight = overlap == FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT &&
                     ((completing != NULL && strcmp(completing, def->name) == 0) ||
                      rt_schedule_handler_busy(rt, def, true));
    uint32_t step = femu_fn_rt_sweep_step(settings.catch_up, sweep, in_flight);
    if (step == 0U) {
      def->last_scheduled_ms = now_ms_i64;
      continue;
    }
    if (step == 1U) {
      int64_t latest;
      if (!rt_schedule_latest(&def->schedule, def->last_scheduled_ms, now_ms_i64, &latest) ||
          rt_schedule_rejects_overlap(rt, def, overlap) ||
          rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(latest, now_ms), NULL)) {
        def->last_scheduled_ms = now_ms_i64;
      } else {
        rt->catch_up_backlog_pending = true;
      }
      continue;
    }
    if (step == 2U) {
      int64_t at;
      if (femu_fn_schedule_next_after(&def->schedule, def->last_scheduled_ms, &at) && at <= now_ms_i64) {
        heads[count++] = (femu_fn_schedule_head_t){at, i, limit};
      } else {
        def->last_scheduled_ms = now_ms_i64;
      }
      continue;
    }
    int64_t last_ok_ms = def->last_scheduled_ms;
    bool more_due = false;
    int64_t next_ms;
    uint32_t remaining = limit;
    while (femu_fn_schedule_next_after(&def->schedule, last_ok_ms, &next_ms) && next_ms <= now_ms_i64) {
      if (remaining == 0U) {
        /* Strict default drops the remainder of a full batch. Explicit catch-up tracks
         * the range until completion asks for the next sweep. */
        more_due = tracked_backlog || overlap != FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT;
        break;
      }
      if (!in_flight && !rt_schedule_rejects_overlap(rt, def, overlap) &&
          !rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(next_ms, now_ms), NULL)) {
        more_due = true;
        retry_admission = true;
        break;
      }
      last_ok_ms = next_ms;
      remaining--;
    }
    def->last_scheduled_ms = more_due ? last_ok_ms : now_ms_i64;
    rt->catch_up_backlog_pending |= more_due;
  }
  /* Commit only the admitted prefix. A deferred or refused head leaves its own cursor and every
   * later cursor before the next occurrence, including ties across the sweep boundary. */
  while (count != 0U) {
    uint32_t first = femu_fn_schedule_pick(heads, count);
    if (first == count) break;
    femu_fn_schedule_head_t *head = &heads[first];
    femu_fn_def_t *def = &rt->registry.defs[head->job];
    if (!rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(head->at_ms, now_ms), NULL)) {
      retry_admission = true;
      break;
    }
    int64_t next = 0;
    bool found = femu_fn_schedule_next_after(&def->schedule, head->at_ms, &next);
    if (femu_fn_rt_commit_occurrence(head->at_ms, found, next, now_ms_i64, &head->remaining, &def->last_scheduled_ms)) {
      head->at_ms = next;
    } else {
      *head = heads[--count];
    }
  }
  rt->catch_up_backlog_pending |= count != 0U;
  /* A failed admission leaves the same instant eligible for another tick. */
  if (retry_admission) rt->catch_up_clock_sampled = false;
}

static bool rt_has_due_unscheduled_runs(const femu_fn_runtime_t *rt) {
  if (!rt || !rt->srv) {
    return false;
  }
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (!femu_fn_rt_cursor_passed(def->kind, def->has_last_scheduled, now_ms_i64, def->last_scheduled_ms)) continue;
    int64_t next_ms = 0;
    if (femu_fn_schedule_next_after(&def->schedule, def->last_scheduled_ms, &next_ms) &&
        next_ms <= now_ms_i64) {
      return true;
    }
  }
  return false;
}

/* --- Public Runtime Lifecycle, Tick, Clock Sync, & Control Plane Handlers --- */

bool femu_fn_runtime_is_quiescent(const femu_fn_runtime_t *rt, bool scope_all) {
  if (!rt) return true;
  if (rt->late_event_count != 0U || rt->auth_pending_count != 0U) return false;
  femu_fn_outbox_t ready = {.pending_count = rt->outbox.pending_count, .leased_count = rt->outbox.leased_count,
                            .running_count = rt->outbox.running_count, .retry_waiting_count = rt->outbox.retry_waiting_count};
  if (femu_fn_filter_future_tasks(scope_all, ready.pending_count | ready.retry_waiting_count)) {
    femu_i128_t instant = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
    femu_fn_exclude_future_tasks(&rt->outbox, &ready, instant, rt_task_now_ms(rt));
  }
  /* The scope is already applied. Every remaining retry blocks settlement. */
  if (!femu_fn_outbox_is_quiescent(&ready, true, rt->active_http_count + rt->active_blocking_count)) {
    return false;
  }
  return !rt_has_due_unscheduled_runs(rt);
}

typedef enum {
  RT_PUSH_IN_FLIGHT,
  RT_PUSH_READY,
  RT_PUSH_DEFERRED
} rt_await_push_state_t;
_Static_assert(RT_PUSH_IN_FLIGHT == 0 && RT_PUSH_READY == 1 && RT_PUSH_DEFERRED == 2, "push states of the runtime rules");

typedef struct {
  femu_slice_t name;
  int64_t at;
  uint32_t failures;
  rt_await_push_state_t state;
} rt_await_push_t;

typedef struct {
  size_t count, in_flight, ready, deferred;
  int64_t earliest;
  rt_await_push_t rows[FEMU_FN_AWAIT_LIMIT];
} rt_await_broker_t;

/* The registry is in name order. Keep the first 32 subscriptions with active deliveries first,
 * then ready subscriptions, then deferred retries. Compute totals even for omitted rows. */
static void rt_await_push_add(rt_await_broker_t *broker, rt_await_push_t row, size_t total) {
  size_t listed = femu_fn_await_listed(broker->count);
  broker->count = femu_fn_rt_push_total(row.state, row.at, broker->count, total,
                                         &broker->in_flight, &broker->ready, &broker->deferred, &broker->earliest);
  size_t pos = listed, shift;
  while (pos > 0U && row.state < broker->rows[pos - 1U].state) pos--;
  size_t next = femu_fn_rt_pending_insert(listed, pos, FEMU_FN_AWAIT_LIMIT, &shift);
  if (shift != 0U) memmove(&broker->rows[pos + 1U], &broker->rows[pos], shift * sizeof(broker->rows[0]));
  if (pos < next) broker->rows[pos] = row;
}

/* The reactor handles both products synchronously. No delivery transition can interleave these reads.
 * Before expiry we can stop at the first blocker. An expired request needs the full diagnostic counts. */
static bool rt_await_settled(femu_server_t *srv, const femu_conn_t *conn, const femu_await_project_t *projects,
                             bool expired, rt_await_broker_t *broker) {
  bool idle = conn->await_idle_named || femu_fn_runtime_is_quiescent(srv->fn_rt, conn->await_idle_scope_all);
  if (!conn->await_idle_include_broker || femu_fn_rt_wait_action(idle, expired, 0U) != 0U) return idle;
  *broker = (rt_await_broker_t){0};
  femu_ps_service_t *svc = femu_ps_port_service(srv);
  if (svc == NULL) return idle;
  femu_ps_pusher_t *pusher = femu_ps_port_pusher(srv);
  femu_i128_t instant = femu_vclock_sample(&srv->clock, rt_mono_ns());
  int64_t now = femu_fn_rt_clamp_instant(instant.hi, instant.lo);
  size_t total = femu_ps_registry_subscription_count(svc->reg);
  for (size_t i = 0U; i < total; i++) {
    femu_ps_sub_ref_t sub;
    femu_ps_registry_sub_ref_at(svc->reg, i, &sub);
    if (sub.config->push_endpoint.len == 0U) continue;
    femu_slice_t name = sub.config->name, project, id;
    if (!femu_ps_name_split(name, "subscriptions", &project, &id) ||
        !femu_fn_await_has_project(projects, conn->await_idle_project_count, conn->await_idle_named, project)) continue;
    bool in_flight = femu_ps_sub_outstanding_count(sub.state) != 0U;
    int64_t due = now;
    if (!in_flight && !femu_ps_sub_next_available_at(sub.state, sub.config, &due)) continue;
    int64_t resume;
    uint32_t failures = 0U;
    if (femu_ps_pusher_backoff(pusher, name, &resume, &failures) && resume > due) due = resume;
    bool blocked = femu_fn_await_push_blocks(conn->await_idle_scope_all, in_flight, due, now);
    if (!femu_fn_rt_push_continue(blocked, expired, &idle)) return false;
    rt_await_push_state_t state = (rt_await_push_state_t)femu_fn_rt_push_state(in_flight, due, now);
    rt_await_push_add(broker, (rt_await_push_t){name, due, failures, state}, total);
  }
  return idle;
}

static void rt_await_push_time(fn_dynbuf_t *out, int64_t nanos) {
  char at[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(femu_i128_from_i64(nanos), false, at, NULL) == FEMU_CLOCK_OK) {
    fn_db_put_json_str(out, at, strlen(at));
  } else {
    fn_db_puts(out, "null");
  }
}

static void rt_await_broker_json(fn_dynbuf_t *out, const rt_await_broker_t *broker) {
  const size_t listed = femu_fn_await_listed(broker->count);
  fn_db_printf(out, ",\"broker\":{\"inFlight\":%zu,\"ready\":%zu,\"deferred\":%zu,\"truncated\":%zu,\"nextEligibleRetryAt\":",
               broker->in_flight, broker->ready, broker->deferred, broker->count - listed);
  if (broker->deferred == 0U) fn_db_puts(out, "null");
  else rt_await_push_time(out, broker->earliest);
  fn_db_puts(out, ",\"subscriptions\":[");
  for (size_t i = 0U; i < listed; i++) {
    const rt_await_push_t *row = &broker->rows[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{\"subscription\":");
    fn_db_put_json_str(out, (const char *)row->name.ptr, row->name.len);
    const char *state = row->state == RT_PUSH_IN_FLIGHT ? "in_flight" : row->state == RT_PUSH_READY ? "ready" : "deferred";
    fn_db_printf(out, ",\"state\":\"%s\",\"consecutiveFailures\":%u,\"nextRetryAt\":", state, row->failures);
    if (row->state == RT_PUSH_DEFERRED) rt_await_push_time(out, row->at);
    else fn_db_puts(out, "null");
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_runtime_status(const femu_fn_runtime_t *rt, fn_dynbuf_t *out);
static void rt_runtime_status_fields(const femu_fn_runtime_t *rt, fn_dynbuf_t *out);
static void rt_await_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool all);

static void rt_reply_await_idle(femu_server_t *srv, femu_conn_t *conn, bool idle, const rt_await_broker_t *broker) {
  const femu_fn_runtime_t *rt = srv->fn_rt;
  bool tasks;
  uint32_t view = femu_fn_rt_wait_view(idle, conn->await_idle_compact, conn->await_idle_named, rt != NULL, &tasks);
  fn_dynbuf_t body;
  fn_db_init(&body, 384U);
  const char *scope = conn->await_idle_scope_all ? "all" : "runnable";
  if (idle) {
    fn_db_printf(&body, "{\"idle\":true,\"scope\":\"%s\"", scope);
    if (view == 1U) {
      fn_db_puts(&body, ",\"note\":\"no functions runtime is configured\"");
    } else if (view == 2U) {
      fn_db_puts(&body, ",\"status\":");
      rt_runtime_status(rt, &body);
    }
  } else {
    fn_db_printf(&body, "{\"error\":{\"code\":504,\"message\":\"DEADLINE_EXCEEDED : work is still outstanding\","
                        "\"status\":{\"scope\":\"%s\"", scope);
    if (view == 3U) rt_runtime_status_fields(rt, &body);
  }
  if (tasks) rt_await_tasks(rt, &body, conn->await_idle_scope_all);
  if (conn->await_idle_include_broker) rt_await_broker_json(&body, broker);
  fn_db_puts(&body, idle ? "}" : "}}}");
  if (body.oom) {
    femu_server_send_conn_json(srv, conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", conn->await_idle_keep_alive);
  } else {
    uint16_t status = idle ? 200U : 504U;
    femu_server_send_conn_json(srv, conn, status, k_reasons[femu_fn_rt_status_index(status)], body.buf, conn->await_idle_keep_alive);
  }
  fn_db_free(&body);
}

void femu_fn_await_poll(femu_server_t *srv) {
  if (srv->conn_high_water == 0U) return;
  uint64_t now_m = rt_mono_ms();
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t i = 0U; i < limit; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (!femu_fn_rt_conn_waits(c->active, c->paused_await_idle)) continue;
    rt_await_broker_t broker;
    bool expired = now_m >= c->await_idle_deadline_mono_ms;
    bool idle = rt_await_settled(srv, c, c->await_idle_projects, expired, &broker);
    if (femu_fn_rt_wait_action(idle, expired, 0U) != 0U) continue;
    free(c->await_idle_projects);
    c->await_idle_projects = NULL;
    c->paused_await_idle = false;
    rt_reply_await_idle(srv, c, idle, &broker);
    femu_server_resume_conn(srv, c);
  }
}

typedef struct {
  const femu_fn_runtime_t *rt;
  uint32_t allocated[FEMU_FN_MAX_FUNCTIONS];
  uint32_t allocated_total;
  uint32_t running_total;
  uint32_t preferred_queue;
  bool ordinary_running;
  bool ordinary_pass;
} rt_dispatch_capacity_t;

static bool rt_dispatch_eligible(const femu_fn_event_record_t *rec, void *context) {
  const rt_dispatch_capacity_t *capacity = context;
  const femu_fn_runtime_t *rt = capacity->rt;
  bool parallel = rt->srv->scheduler.overlap == FEMU_SCHED_OVERLAP_ALLOW && strcmp(rec->trigger_type, "schedule") == 0;
  uint32_t gate = femu_fn_rt_dispatch_gate(capacity->running_total, rt->srv->functions_max_running, rec->task_dispatch,
                                           rt->late_event_count, FEMU_FN_MAX_ACTIVE_RECORDS, parallel,
                                           capacity->ordinary_running);
  if (gate == 0U) return false;
  if (gate == 1U || gate == 2U) {
    /* Ordinary work competes only with late invocations of its owner. Parallel schedules also count live attempts. */
    const char *name = rec->function_name;
    const femu_fn_def_t *def = gate == 2U && !rt->late_event_count ? NULL : femu_fn_registry_find(&rt->registry, name);
    uint32_t occupied = 0U;
    if (def != NULL) {
      if (gate == 1U) {
        for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
          const femu_fn_event_record_t *active = &rt->outbox.active[i];
          occupied += active->state == FEMU_FN_EV_RUNNING && strcmp(active->function_name, name) == 0;
        }
      }
      uint32_t index = (uint32_t)(def - rt->registry.defs);
      for (uint32_t i = 0U; i < rt->late_event_count; i++) {
        occupied += rt->late_events[i].function_index == index;
      }
    }
    return femu_fn_rt_owner_room(gate == 1U, def != NULL, rt->late_event_count, occupied,
                                 def != NULL ? def->event_concurrency : 0U);
  }
  if (rec->task_queue_index >= rt->task_definition_count ||
      !femu_fn_task_rate_ready(&rt->task_rates[rec->task_queue_index], rt_strict(rt))) return false;
  return femu_fn_rt_task_slot(rec->attempt, capacity->allocated_total, rt->srv->functions_max_running,
                              capacity->allocated[rec->task_queue_index],
                              rt->task_definitions[rec->task_queue_index].task_queue.max_concurrent_dispatches);
}

static bool rt_dispatch_selected(const femu_fn_event_record_t *rec, void *context) {
  const rt_dispatch_capacity_t *capacity = context;
  return femu_fn_dispatch_turn(capacity->ordinary_pass, rec->task_dispatch, rec->attempt,
                               rec->task_queue_index, capacity->preferred_queue) &&
         rt_dispatch_eligible(rec, context);
}

static uint32_t rt_next_ready_task_queue(rt_dispatch_capacity_t *capacity, femu_i128_t instant) {
  const femu_fn_runtime_t *rt = capacity->rt;
  uint32_t best_distance = rt->task_definition_count;
  uint32_t best_queue = rt->task_definition_count;
  for (uint32_t i = 0U; i < rt->outbox.active_count && best_distance != 0U; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt) ||
        !rt_dispatch_eligible(rec, capacity) || femu_fn_event_waiting_for_schedule(rec, instant)) continue;
    const uint32_t index = rec->task_queue_index;
    const uint32_t distance = femu_fn_rt_turn_distance(index, rt->task_next_queue, rt->task_definition_count);
    if (distance < best_distance) {
      best_queue = index;
      best_distance = distance;
    }
  }
  return best_queue;
}

static void rt_expire_attempts(femu_fn_runtime_t *rt, uint64_t now_m_ms, uint64_t now_v_ms) {
  if (rt->outbox.running_count == 0U) return;
  uint32_t i = 0U;
  while (i < rt->outbox.active_count) {
    femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_attempt_expired(rec->state, rec->watchdog_mono_ms, now_m_ms)) {
      i++;
      continue;
    }
    uint64_t sequence = rec->seq_id;
    bool task = rec->task_dispatch;
    if (!task) {
      if (rt->late_event_count >= FEMU_FN_MAX_ACTIVE_RECORDS) {
        i++;
        continue;
      }
      rt_late_event_t *late = &rt->late_events[rt->late_event_count++];
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, rec->function_name);
      late->function_index = def ? (uint32_t)(def - rt->registry.defs) : UINT32_MAX;
      late->sequence = rec->seq_id;
      late->attempt = rec->attempt;
      rt_attempt_id(rec, late->invocation_id);
    }
    const char *failure = task ? "task dispatch deadline exceeded" : "background function execution timed out";
    bool settled = rt_complete_attempt(rt, rec, false, failure, now_v_ms,
        task && rt_strict(rt) ? 504U : 0U, false, true, NULL);
    if (!task && !settled) rt->late_event_count--;
    uint64_t current = i < rt->outbox.active_count ? rt->outbox.active[i].seq_id : 0U;
    i = femu_fn_rt_completion_cursor(i, rt->outbox.active_count, sequence, current);
  }
}

void femu_fn_runtime_tick(femu_fn_runtime_t *rt) {
  if (!rt) return;

  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  uint64_t now_v_ms = now_ms_i64 >= 0 ? (uint64_t)now_ms_i64 : 0ULL;
  uint64_t now_m_ms = rt_mono_ms();

  rt_auth_admit_pending(rt);

  /* 1. Fire due Cron/Groc schedules when following real time & promote due retries */
  rt_advance_due_schedules(rt, now_ms_i64, now_v_ms, true, NULL);
  (void)femu_fn_outbox_promote_due_retries_at(&rt->outbox, now_v_ms, rt_task_now_ms(rt));

  /* 2. Settle expired attempts without restarting the worker. */
  rt_expire_attempts(rt, now_m_ms, now_v_ms);
  rt_auth_admit_pending(rt);

  /* 3. Check active HTTP/Callable proxy deadlines */
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    femu_fn_http_proxy_t *px = &rt->proxies[i];
    uint32_t step = femu_fn_rt_proxy_tick(px->active, px->stream_policy != RT_STREAM_NONE,
                                          px->client_conn != NULL && px->client_conn->peer_eof, now_m_ms,
                                          px->deadline_mono_ms);
    if (step == 1U) {
      /* The caller of a stream went away: the runner's connection is dropped, which aborts the callable's
       * `response.signal` (reference `StreamCompletion::ClientGone`). */
      rt_drop_streamed_proxy(rt, px);
    } else if (step == 2U) {
      rt_timeout_http_proxy(rt, px, now_v_ms);
    }
  }

  if (rt->hello_received && rt->outbox.pending_count > 0U && rt->task_definition_count > 0U) {
    unsigned __int128 rate_now = rt_task_rate_now(rt);
    for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
      femu_fn_task_rate_refill(&rt->task_rates[i],
          rt->task_definitions[i].task_queue.max_dispatches_per_second, rt_strict(rt), rate_now);
    }
  }
  /* Allocate queue slots across retries and worker slots across active attempts. */
  while (rt->hello_received) {
    femu_i128_t schedule_clock = rt_task_schedule_clock(rt, now_inst);
    femu_fn_event_record_t *rec = NULL;
    femu_fault_t fault = {0};
    for (uint32_t i = 0; i < rt->outbox.active_count; i++) {
      femu_fn_event_record_t *held = &rt->outbox.active[i];
      if (!femu_fn_rt_fault_due(held->state, held->fault_due_ms, now_v_ms)) continue;
      rec = held;
      rec->fault_due_ms = 0;
      fault.http = rec->fault_status;
      fault.crash = rec->fault_crash;
      fault.dead_letter = rec->fault_dead_letter;
      fault.message = rec->fault_message;
      break;
    }
    if (!rec) {
      if (!rt->outbox.pending_count) break;
      rt_dispatch_capacity_t capacity = {
          .rt = rt,
          .running_total = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count,
                                                   rt->active_blocking_count, rt->late_event_count),
      };
      for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
        const femu_fn_event_record_t *active = &rt->outbox.active[i];
        uint32_t use = femu_fn_rt_capacity_use(active->task_dispatch, active->state, active->attempt,
                                               active->task_queue_index, rt->task_definition_count);
        if (use == 1U) capacity.ordinary_running = true;
        if (use == 2U) capacity.ordinary_pass = true;
        if (use != 3U) continue;
        capacity.allocated[active->task_queue_index]++;
        capacity.allocated_total++;
      }
      uint64_t task_now = rt_task_now_ms(rt);
      if (capacity.ordinary_pass) {
        rec = femu_fn_outbox_lease_selected(&rt->outbox, now_v_ms, schedule_clock, task_now, rt_dispatch_selected, &capacity);
      }
      if (!rec && rt->task_definition_count != 0U) {
        capacity.ordinary_pass = false;
        capacity.preferred_queue = rt_next_ready_task_queue(&capacity, schedule_clock);
        rec = femu_fn_outbox_lease_selected(&rt->outbox, now_v_ms, schedule_clock, task_now, rt_dispatch_selected, &capacity);
      }
      if (!rec) break;
      fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id,
                                "functions.invoke", rec->function_name, rec->causal_event_type);
      if (fault.delay) {
        rec->fault_due_ms = now_v_ms + fault.delay * 1000;
        rec->watchdog_mono_ms = UINT64_MAX;
        rec->fault_status = fault.http;
        rec->fault_dead_letter = fault.dead_letter;
        rec->fault_crash = fault.crash;
        snprintf(rec->fault_message, sizeof(rec->fault_message), "%s", fault.message ? fault.message : "");
        continue;
      }
    }
    if (fault.crash) {
      rt_recover_after_worker_death(rt, "fault plan: crashRunner");
      break;
    }
    if (fault.http) {
      if (fault.dead_letter) {
        rec->retry.max_attempts = rec->attempt;
        rec->schedule_retry_window_ms = 0;
      }
      (void)rt_complete_attempt(rt, rec, false, fault.message, now_v_ms, fault.http, false, fault.http == 504, NULL);
      continue;
    }
    char invocation[FEMU_FN_REC_ID_CAP];
    rt_attempt_id(rec, invocation);
    bool task = rec->task_dispatch;
    if (rec->causal_event_type[0] != '\0') {
      rt_causal_transition(rt, rec->ui_event_id, "running", rec->attempt, now_inst, false);
    }
    if (task) {
      rec->ui_event_id = rt_ui_next_event(rt);
      if (rec->attempt == 1U) {
        rt->task_next_queue = femu_fn_rt_ring_slot(rec->task_queue_index, 1U, rt->task_definition_count);
      }
      femu_fn_task_rate_take(&rt->task_rates[rec->task_queue_index], rt_strict(rt));
    }
    fn_dynbuf_t inv;
    fn_db_init(&inv, femu_fn_rt_allocation_hint(rec->event_json_len, rec->params_json_len, 256U, SIZE_MAX));
    fn_db_puts(&inv, "{\"type\":\"invoke\",\"invocationId\":");
    fn_db_put_json_str(&inv, invocation, strlen(invocation));
    /* Keep late-result correlation private. The public log identity follows the history event. */
    if (!task) fn_db_printf(&inv, ",\"logInvocationId\":\"%" PRIu64 "-%u\"", rec->ui_event_id, rec->attempt);
    fn_db_puts(&inv, ",\"function\":");
    fn_db_put_json_str(&inv, rec->function_name, strlen(rec->function_name));
    fn_db_puts(&inv, ",\"entryPoint\":");
    fn_db_put_json_str(&inv, rec->entry_point, strlen(rec->entry_point));
    fn_db_puts(&inv, ",\"trigger\":");
    fn_db_put_json_str(&inv, rec->trigger_type, strlen(rec->trigger_type));
    fn_db_printf(&inv, ",\"attempt\":%u", rec->attempt);
    if (task) {
      fn_db_printf(&inv, ",\"dispatchDeadlineSeconds\":\"%" PRIu64 "\",\"taskExecutionCount\":%u,\"taskStrict\":%s",
                   rec->task_deadline_seconds, rec->task_execution_count, rec->task_strict ? "true" : "false");
      if (rec->task_strict) {
        __int128 epoch = femu_i128_to_native(rt_task_schedule_clock(rt, now_inst)) / 1000000000;
        fn_db_printf(&inv, ",\"taskEpochSeconds\":%" PRIu64, epoch < 0 ? 0U : (uint64_t)epoch);
      }
      if (rec->task_previous_response != 0U) fn_db_printf(&inv, ",\"taskPreviousResponse\":%u", (unsigned)rec->task_previous_response);
    }
    fn_db_puts(&inv, ",\"event\":");
    bool event_ready = rt_append_delivery_event(&inv, rec, rt_strict(rt));
    if (rec->params_json && rec->params_json_len > 0U) {
      fn_db_puts(&inv, ",\"params\":");
      fn_db_append(&inv, rec->params_json, rec->params_json_len);
    }
    fn_db_puts(&inv, "}");

    if (event_ready && !inv.oom && rt_send_ipc_json(rt, inv.buf, inv.len)) {
      if (rec->task_strict) {
        rec->task_last_dispatch = schedule_clock;
        if (rec->task_dispatch_count++ == 0U) rec->task_first_dispatch = schedule_clock;
        rec->task_response_status = 0U;
        rec->task_last_used_retry_schedule = rec->task_has_retry_schedule;
        rec->task_last_schedule = rec->task_retry_schedule;
      }
      rec->watchdog_mono_ms = task ? femu_fn_task_watchdog_deadline_ms(now_m_ms, rec->task_deadline_seconds)
                                  : now_m_ms + (uint64_t)rec->timeout_ms;
    } else {
      (void)rt_complete_attempt(rt, rec, false, "IPC write failed", now_v_ms, 0U, false, false, NULL);
    }
    fn_db_free(&inv);
  }

  /* 5. Wake any `:awaitIdle` waiters whose quiescence predicate or deadline was reached */
  femu_fn_await_poll(rt->srv);
}

bool femu_fn_runtime_handle_io_event(femu_fn_runtime_t *rt, void *user_data, uint32_t events) {
  if (!rt || !user_data) return false;
  uint32_t pipe = femu_fn_rt_pipe_tag(user_data == RT_TAG_STDOUT(rt), user_data == RT_TAG_STDERR(rt),
                                      user_data == RT_TAG_STDIN(rt));
  if (pipe == 1U) {
    rt_on_stdout_readable(rt);
    femu_fn_runtime_tick(rt);
    return true;
  }
  if (pipe == 2U) {
    rt_on_stderr_readable(rt);
    return true;
  }
  if (pipe == 3U) {
    rt_flush_ipc_writes(rt);
    return true;
  }
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    if (user_data == &rt->proxies[i]) {
      rt_on_proxy_io(rt, &rt->proxies[i], events);
      femu_fn_await_poll(rt->srv);
      return true;
    }
  }
  return false;
}

void femu_fn_runtime_on_client_conn_closed(femu_fn_runtime_t *rt, femu_conn_t *c) {
  if (!rt || !c) return;
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    if (rt->proxies[i].active && rt->proxies[i].client_conn == c) {
      rt_proxy_close_slot(rt, &rt->proxies[i]);
    }
  }
}

bool femu_fn_runtime_on_clock_changed(femu_fn_runtime_t *rt, bool forward_progress) {
  if (!rt) return true;
  bool settled = !rt->is_python;
  femu_i128_t mono = rt_mono_ns();
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, mono);
  femu_u128_t now_el = femu_vclock_elapsed_nanos(&rt->srv->clock, mono);
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  uint64_t now_ms = femu_fn_clock_outbox_ms(now_ms_i64);

  /* Only service IPC until Python HTTP listeners have applied this revision. */
  if (rt->hello_received) {
    bool sent = rt_sync_worker_clock(rt, now_inst, now_el);
    if (rt->is_python) {
      snprintf(rt->python_clock_id, sizeof rt->python_clock_id, "clk-%" PRIu64, rt->python_clock_sequence);
      rt->python_clock_ack = false;
      uint64_t deadline = rt_mono_ms() + 5000U;
      while (femu_fn_rt_hello_wait(rt_is_stopping(rt), !rt->hello_received, !sent, rt_mono_ms() < deadline)) {
        if (rt->ipc_wlen) rt_flush_ipc_writes(rt);
        rt_on_stdout_readable(rt);
        if (rt->python_clock_ack || !rt->hello_received || rt->stdin_fd < 0) break;
        if (rt->stderr_fd >= 0) rt_on_stderr_readable(rt);
        struct pollfd fds[] = {{rt->stdout_fd, POLLIN, 0}, {rt->stdin_fd, rt->ipc_wlen ? POLLOUT : 0, 0}};
        (void)poll(fds, 2, 5);
      }
      bool recover;
      settled = femu_fn_rt_clock_settled(rt->python_clock_ack, rt->python_clock_ok, rt->hello_received, &recover);
      if (recover)
        rt_recover_after_worker_death(rt, "Python clock synchronization failed");
    }
  }

  /* 2. Promote any `RetryWaiting` events whose `next_due_ms <= now_ms` */
  (void)femu_fn_outbox_promote_due_retries_at(&rt->outbox, now_ms, rt_task_now_ms(rt));

  /* 3. Enqueue due `Schedule` catch-up runs (`MAX_CATCH_UP_RUNS = 1000`, preserving cursor on capacity failure) */
  rt->catch_up_clock_sampled = false;
  rt_advance_due_schedules(rt, now_ms_i64, now_ms, forward_progress, NULL);

  femu_fn_runtime_tick(rt);
  return settled;
}

static void rt_task_stats_clear(femu_fn_runtime_t *rt) {
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    femu_fn_task_stat_destroy(&rt->task_statistics[i].added);
    femu_fn_task_stat_destroy(&rt->task_statistics[i].completed);
    femu_fn_task_stat_destroy(&rt->task_statistics[i].failed);
  }
}

static void rt_task_tombstones_clear(femu_fn_runtime_t *rt);

bool femu_fn_runtime_reset_epoch_and_respawn(femu_fn_runtime_t *rt,
                                             bool session_reset,
                                             bool wait_for_hello) {
  if (!rt) return true;
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_abort_all_http_proxies(rt, false);
  rt_stop_worker(rt);
  femu_fn_outbox_bump_epoch_and_clear(&rt->outbox, session_reset, now_ms);
  rt_auth_pending_clear(rt);
  rt->auth_deferred_total = 0U;
  rt->auth_dropped_total = 0U;
  rt->causal_head = 0U;
  rt->causal_count = 0U;
  rt->causal_reset_gaps = femu_fn_rt_sat_inc(rt->causal_reset_gaps);
  /* The console retains lifetime counts across a session reset. Snapshot restore starts a new count. */
  if (!session_reset) {
    femu_ui_history_destroy(&rt->ui_history);
    femu_ui_history_destroy(&rt->ui_dead_letters);
    rt->outbox.succeeded_events_total = 0U;
    rt->outbox.dead_lettered_events_total = 0U;
  }
  rt_task_tombstones_clear(rt);
  rt_task_stats_clear(rt);
  rt_task_rates_reset(rt);

  /* Re-anchor schedule cursors to current virtual clock after `:restore` or `/reset` */
  rt->catch_up_clock_sampled = false;
  rt->catch_up_backlog_pending = false;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    if (femu_fn_rt_kind_is(rt->registry.defs[i].kind, FEMU_FN_TRIG_SCHEDULE)) {
      rt->registry.defs[i].has_last_scheduled = true;
      rt->registry.defs[i].last_scheduled_ms = (int64_t)now_ms;
    }
  }

  rt->startup_failed = false;
  rt->startup_err[0] = '\0';
  rt->restarts_in_window = 0U;
  char serr[256] = {0};
  if (!rt_spawn_worker(rt, serr, sizeof(serr))) {
    return false;
  }
  if (wait_for_hello) {
    return rt_wait_for_hello(rt, 15000ULL, serr, sizeof(serr));
  }
  return true;
}

/* The console's names of the trigger kinds; the last one is for a value that is none of them. */
static const char *const k_trigger_kinds[] = {
  [FEMU_FN_TRIG_HTTPS] = "https",       [FEMU_FN_TRIG_CALLABLE] = "callable",
  [FEMU_FN_TRIG_FIRESTORE] = "firestore", [FEMU_FN_TRIG_STORAGE] = "storage",
  [FEMU_FN_TRIG_AUTH] = "auth",         [FEMU_FN_TRIG_AUTH_BLOCKING] = "blockingAuth",
  [FEMU_FN_TRIG_PUBSUB] = "pubsub",     [FEMU_FN_TRIG_SCHEDULE] = "schedule",
  [FEMU_FN_TRIG_TASKS] = "tasks",       [FEMU_FN_TRIG_REMOTE_CONFIG] = "remoteConfig",
  [FEMU_FN_TRIG_ALERT] = "eventarc",    [FEMU_FN_TRIG_EVENTARC] = "eventarc",
  [FEMU_FN_TRIG_DATABASE] = "database", [FEMU_FN_TRIG_DATABASE + 1] = "unknown"};

static void rt_ui_string(fn_dynbuf_t *out, const char *key, const char *value) {
  fn_db_printf(out, ",\"%s\":", key);
  fn_db_put_json_str(out, value, strlen(value));
}

static void rt_ui_trigger(fn_dynbuf_t *out, const femu_fn_def_t *def) {
  bool callable = def->kind == FEMU_FN_TRIG_CALLABLE;
  bool http = femu_fn_rt_is_http(def->kind);
  uint64_t named = femu_fn_rt_clip((uint64_t)def->kind, FEMU_FN_TRIG_DATABASE + 1U);
  fn_db_printf(out, ",\"trigger\":{\"kind\":\"%s\"", http ? "http" : k_trigger_kinds[named]);
  switch (def->kind) {
    case FEMU_FN_TRIG_HTTPS:
    case FEMU_FN_TRIG_CALLABLE:
      fn_db_printf(out, ",\"callable\":%s", callable ? "true" : "false");
      break;
    case FEMU_FN_TRIG_TASKS:
      fn_db_printf(out, ",\"maxAttempts\":%u,\"maxConcurrentDispatches\":%u",
                   def->task_queue.max_attempts, def->task_queue.max_concurrent_dispatches);
      break;
    case FEMU_FN_TRIG_PUBSUB:
      rt_ui_string(out, "topic", def->pubsub_topic);
      break;
    case FEMU_FN_TRIG_DATABASE:
      rt_ui_string(out, "event", def->db_type);
      rt_ui_string(out, "instance", def->db_instance);
      rt_ui_string(out, "ref", def->db_ref);
      break;
    case FEMU_FN_TRIG_FIRESTORE: {
      static const char *const events[] = {
          "google.cloud.firestore.document.v1.created", "google.cloud.firestore.document.v1.updated",
          "google.cloud.firestore.document.v1.deleted", "google.cloud.firestore.document.v1.written"};
      rt_ui_string(out, "event", events[def->fs_event]);
      rt_ui_string(out, "database", def->fs_database);
      rt_ui_string(out, "document", def->fs_document_raw);
      fn_db_printf(out, ",\"withAuthContext\":%s", def->fs_with_auth_context ? "true" : "false");
      break;
    }
    case FEMU_FN_TRIG_STORAGE: {
      static const char *const events[] = {
          "google.cloud.storage.object.v1.finalized", "google.cloud.storage.object.v1.deleted",
          "google.cloud.storage.object.v1.metadataUpdated", "google.cloud.storage.object.v1.archived"};
      rt_ui_string(out, "event", events[def->st_event]);
      rt_ui_string(out, "bucket", def->st_bucket);
      break;
    }
    case FEMU_FN_TRIG_AUTH:
      rt_ui_string(out, "event", def->auth_event == FEMU_FN_AUTH_CREATE
                                      ? "providers/firebase.auth/eventTypes/user.create"
                                      : "providers/firebase.auth/eventTypes/user.delete");
      break;
    case FEMU_FN_TRIG_AUTH_BLOCKING: {
      static const char *const events[] = {"beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms"};
      rt_ui_string(out, "event", events[def->blocking_event]);
      fn_db_printf(out, ",\"tokenPolicy\":{\"accessToken\":%s,\"idToken\":%s,\"refreshToken\":%s}",
                   def->blocking_access_token ? "true" : "false", def->blocking_id_token ? "true" : "false",
                   def->blocking_refresh_token ? "true" : "false");
      break;
    }
    case FEMU_FN_TRIG_ALERT:
      rt_ui_string(out, "event", FEMU_FN_ALERT_EVENT);
      rt_ui_string(out, "channel", "google");
      fn_db_puts(out, ",\"filters\":{\"alerttype\":");
      fn_db_put_json_str(out, def->alert_type, strlen(def->alert_type));
      if (def->alert_has_app) rt_ui_string(out, "appid", def->alert_app);
      fn_db_puts(out, "}");
      break;
    case FEMU_FN_TRIG_EVENTARC:
      rt_ui_string(out, "event", def->eventarc_event_type);
      rt_ui_string(out, "channel", def->eventarc_channel);
      fn_db_puts(out, ",\"filters\":");
      fn_db_puts(out, (def->eventarc_filters_json && def->eventarc_filters_json[0]) ? def->eventarc_filters_json : "{}");
      break;
    case FEMU_FN_TRIG_REMOTE_CONFIG: break;
    case FEMU_FN_TRIG_SCHEDULE: {
      const char *zone = femu_fn_inventory_schedule_zone(def);
      rt_ui_string(out, "schedule", def->schedule_expr);
      if (zone) rt_ui_string(out, "timeZone", zone);
      else fn_db_puts(out, ",\"timeZone\":null");
      const femu_fn_schedule_retry_t *retry = &def->schedule_retry;
      fn_db_printf(out, ",\"retryConfig\":{\"retryCount\":%" PRIu32 ",\"maxRetrySeconds\":%" PRIu64
                        ",\"maxBackoffSeconds\":%" PRIu64 ",\"maxDoublings\":%" PRIu32
                        ",\"minBackoffSeconds\":%" PRIu64 "}",
                   retry->retry_count, retry->max_retry_seconds, retry->max_backoff_seconds,
                   retry->max_doublings, retry->min_backoff_seconds);
      break;
    }
  }
  fn_db_puts(out, "}");
}

static void rt_ui_task_schedule(fn_dynbuf_t *out, const femu_fn_event_record_t *record) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1024U)) {
    out->oom = true;
    return;
  }
  femu_json_val_t metadata;
  femu_slice_t json = femu_slice_from_bytes((const uint8_t *)record->event_json, record->event_json_len);
  if (femu_json_parse(json, &arena, &metadata) != FEMU_JSON_OK) {
    out->oom = true;
  } else {
    const femu_json_val_t *schedule = femu_json_object_get(&metadata, femu_slice_from_cstr("scheduleTime"));
    if (schedule != NULL && schedule->kind == FEMU_JSON_STRING) {
      fn_db_put_json_str(out, (const char *)schedule->u.str_val.ptr, schedule->u.str_val.len);
    } else {
      fn_db_puts(out, "null");
    }
  }
  femu_arena_destroy(&arena);
}

typedef struct {
  const femu_fn_event_record_t *task;
  uint32_t reason;
  bool excluded;
  unsigned __int128 deadline;
} rt_await_task_t;
_Static_assert(FEMU_FN_AWAIT_RETRY == 2 && FEMU_FN_AWAIT_SCHEDULE == 3, "deferred task reasons");

static void rt_await_nanos_string(fn_dynbuf_t *out, unsigned __int128 value) {
  char text[48];
  rt_format_u128_decimal((uint64_t)(value >> 64), (uint64_t)value, false, (uint8_t *)text);
  fn_db_put_json_str(out, text, strlen(text));
}

static void rt_await_task_insert(rt_await_task_t *rows, size_t count, rt_await_task_t row) {
  size_t listed = femu_fn_await_listed(count), pos = listed, shift;
  const femu_fn_event_record_t *task = row.task;
  while (pos > 0U) {
    const femu_fn_event_record_t *other = rows[pos - 1U].task;
    if (!femu_fn_await_before(strcmp(task->function_name, other->function_name), task->attempt != 0U,
                              task->seq_id, other->attempt != 0U, other->seq_id)) break;
    pos--;
  }
  size_t next = femu_fn_rt_pending_insert(listed, pos, FEMU_FN_AWAIT_LIMIT, &shift);
  if (shift != 0U) memmove(&rows[pos + 1U], &rows[pos], shift * sizeof(rows[0]));
  if (pos < next) rows[pos] = row;
}

/* The task clock determines backoff and throttling. The epoch clock determines schedule eligibility.
 * Retain only the first 32 rows, but compute counts and the next wakeup over every active record. */
static void rt_await_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool all) {
  static const char *const names[] = {"ready", "activeHttp", "retryBackoff", "scheduleTime", "concurrencyLimit", "rateLimit"};
  uint32_t occupied[FEMU_FN_MAX_FUNCTIONS] = {0};
  size_t reasons[FEMU_FN_AWAIT_RATE + 1U] = {0};
  rt_await_task_t rows[FEMU_FN_AWAIT_LIMIT];
  size_t count = 0U, future = 0U;
  unsigned __int128 next = 0U;
  unsigned __int128 now = rt_task_rate_now(rt);
  femu_i128_t epoch = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *task = &rt->outbox.active[i];
    if (femu_fn_rt_capacity_use(task->task_dispatch, task->state, task->attempt,
                                task->task_queue_index, rt->task_definition_count) == 3U)
      occupied[task->task_queue_index]++;
  }
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *task = &rt->outbox.active[i];
    if (!task->task_dispatch) continue;
    uint32_t index = task->task_queue_index;
    bool known = index < rt->task_definition_count;
    bool saturated = known && task->attempt == 0U &&
                     occupied[index] >= rt->task_definitions[index].task_queue.max_concurrent_dispatches;
    bool limited = known && !femu_fn_task_rate_ready(&rt->task_rates[index], rt_strict(rt));
    uint32_t reason = femu_fn_await_reason(task->state == FEMU_FN_EV_RUNNING, task->state == FEMU_FN_EV_RETRY_WAITING,
                                          femu_fn_event_waiting_for_schedule(task, epoch), saturated, limited);
    unsigned __int128 deadline = 0U, wait = 0U;
    if (reason == FEMU_FN_AWAIT_SCHEDULE) {
      femu_i128_t delta;
      if (femu_i128_checked_sub(task->task_schedule, epoch, &delta)) wait = (unsigned __int128)femu_i128_to_native(delta);
    } else {
      if (reason == FEMU_FN_AWAIT_RETRY) deadline = (unsigned __int128)task->next_due_ms * 1000000U;
      if (reason == FEMU_FN_AWAIT_RATE) {
        const femu_fn_task_rate_t *bucket = &rt->task_rates[index];
        uint64_t hi, lo;
        rt_await_refill((uint64_t)(bucket->last_nanos >> 64), (uint64_t)bucket->last_nanos,
                        (uint64_t)(bucket->period_nanos >> 64), (uint64_t)bucket->period_nanos,
                        (uint64_t)(bucket->budget_nanos >> 64), (uint64_t)bucket->budget_nanos,
                        rt_strict(rt), &hi, &lo);
        deadline = ((unsigned __int128)hi << 64) | lo;
      }
      if (deadline > now) wait = deadline - now;
    }
    bool excluded;
    future += femu_fn_rt_task_deferred(reason, deadline > now, all, &excluded);
    reasons[reason]++;
    if (wait != 0U && (next == 0U || wait < next)) next = wait;
    rt_await_task_insert(rows, count++, (rt_await_task_t){task, reason, excluded, deadline});
  }

  size_t listed = femu_fn_await_listed(count);
  fn_db_printf(out, ",\"tasks\":{\"clock\":\"%s\",\"runnable\":%zu,\"future\":%zu,\"excluded\":%zu,\"omitted\":%zu,"
                    "\"failedTotal\":%" PRIu64 ",\"nextEligibleMillis\":",
               rt->srv->functions_tasks_virtual ? "tasks" : "real", count - future, future,
               femu_fn_await_excluded(all, future), count - listed, rt->outbox.failed_tasks_total);
  if (next == 0U) fn_db_puts(out, "null");
  else rt_await_nanos_string(out, 1U + (next - 1U) / 1000000U);
  fn_db_puts(out, ",\"reasons\":{");
  bool first = true;
  for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
    if (reasons[i] == 0U) continue;
    fn_db_printf(out, "%s\"%s\":%zu", first ? "" : ",", names[i], reasons[i]);
    first = false;
  }
  fn_db_puts(out, "},\"waiting\":[");
  for (size_t i = 0U; i < listed; i++) {
    const rt_await_task_t *row = &rows[i];
    const femu_fn_event_record_t *task = row->task;
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_printf(out, "{\"excluded\":%s", row->excluded ? "true" : "false");
    rt_ui_string(out, "function", task->function_name);
    rt_ui_string(out, "queue", task->function_name);
    rt_ui_string(out, "reason", names[row->reason]);
    fn_db_puts(out, ",\"scheduleTime\":");
    if (task->attempt == 0U) rt_ui_task_schedule(out, task);
    else fn_db_puts(out, "null");
    fn_db_puts(out, ",\"waitMillis\":");
    if (row->deadline == 0U) fn_db_puts(out, "null");
    else rt_await_nanos_string(out, row->deadline > now ? (row->deadline - now) / 1000000U : 0U);
    fn_db_puts(out, ",\"elapsedDeadlineNanos\":");
    if (rt->srv->functions_tasks_virtual && row->deadline != 0U) rt_await_nanos_string(out, row->deadline);
    else fn_db_puts(out, "null");
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_ui_pending_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, const femu_fn_def_t *def) {
  const femu_fn_event_record_t *waiting[50];
  size_t listed = 0U;
  unsigned count = 0U;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt) ||
        strcmp(rec->function_name, def->name) != 0 || strcmp(rec->task_region, def->region) != 0) continue;
    count++;
    size_t pos = listed;
    while (pos > 0U && rec->seq_id < waiting[pos - 1U]->seq_id) pos--;
    size_t shift;
    listed = femu_fn_rt_pending_insert(listed, pos, sizeof(waiting) / sizeof(waiting[0]), &shift);
    if (pos == listed) continue;
    memmove(waiting + pos + 1U, waiting + pos, shift * sizeof(waiting[0]));
    waiting[pos] = rec;
  }
  fn_db_printf(out, ",\"pendingTaskCount\":%u,\"pendingTasks\":[", count);
  for (size_t i = 0U; i < listed; i++) {
    const femu_fn_event_record_t *rec = waiting[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{\"id\":");
    if (rec->task_emulator_key.ptr != NULL) {
      femu_slice_t name = femu_fn_task_key_name(rec->task_emulator_key);
      femu_slice_t id = femu_fn_task_leaf(name);
      fn_db_put_json_str(out, (const char *)id.ptr, id.len);
      fn_db_puts(out, ",\"name\":");
      fn_db_put_json_str(out, (const char *)name.ptr, name.len);
    } else {
      const char *id = rec->task_extended_id != NULL ? rec->task_extended_id : rec->event_id;
      fn_db_put_json_str(out, id, strlen(id));
      fn_dynbuf_t name;
      fn_db_init(&name, 256U);
      fn_db_printf(&name, "projects/%s/locations/%s/queues/%s/tasks/%s",
                   rt->srv->project_id, rec->task_region, rec->function_name, id);
      if (name.oom) out->oom = true;
      else rt_ui_string(out, "name", name.buf);
      fn_db_free(&name);
    }
    fn_db_puts(out, ",\"scheduleTime\":");
    rt_ui_task_schedule(out, rec);
    fn_db_printf(out, ",\"runNow\":%s}", rec->task_run_now ? "true" : "false");
  }
  fn_db_puts(out, "]");
}

static void rt_ui_status_function_names(const femu_fn_registry_t *registry, fn_dynbuf_t *out) {
  fn_db_puts(out, "[");
  for (uint32_t i = 0U; i < registry->count; i++) {
    if (i != 0U) fn_db_puts(out, ",");
    const char *name = registry->defs[i].name;
    fn_db_put_json_str(out, name, strlen(name));
  }
  fn_db_puts(out, "]");
}

static void rt_ui_causal_entry(fn_dynbuf_t *out, const rt_causal_entry_t *entry, uint64_t epoch) {
  fn_db_printf(out, "{\"eventId\":\"%" PRIu64 "\",\"epoch\":%" PRIu64, entry->id, epoch);
  bool scheduled = femu_fn_rt_bytes_eq((const uint8_t *)entry->source, strlen(entry->source), RT_LIT("schedule"));
  rt_ui_string(out, "source", scheduled ? "scheduler" : entry->source);
  rt_ui_string(out, "eventType", entry->type);
  rt_ui_string(out, "function", entry->function);
  fn_db_printf(out, ",\"parent\":null,\"terminal\":%s,\"phasesDropped\":%" PRIu64 ",\"phases\":[",
               entry->terminal ? "true" : "false", entry->phases_dropped);
  for (uint32_t i = 0U; i < entry->phase_count; i++) {
    const rt_causal_phase_t *phase = &entry->phases[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_printf(out, "{\"phase\":\"%s\",\"attempt\":%u,\"at\":", phase->name, phase->attempt);
    char at[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(phase->at, false, at, NULL) == FEMU_CLOCK_OK) {
      fn_db_put_json_str(out, at, strlen(at));
    } else {
      fn_db_puts(out, "null");
    }
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_ui_causality(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  const uint64_t epoch = rt->outbox.epoch - 1U;
  fn_db_printf(out, ",\"causality\":{\"epoch\":%" PRIu64 ",\"retained\":%u,\"retention\":%u,\"evicted\":%" PRIu64
                   ",\"resetGaps\":%" PRIu64 ",\"truncated\":%s,\"events\":[",
               epoch, rt->causal_count, RT_CAUSAL_RETENTION, rt->causal_evicted, rt->causal_reset_gaps,
               rt->causal_count > RT_CAUSAL_PROJECTION_LIMIT ? "true" : "false");
  uint32_t listed = 0U;
  for (unsigned terminal = 0U; terminal < 2U && listed < RT_CAUSAL_PROJECTION_LIMIT; terminal++) {
    for (uint32_t i = 0U; i < rt->causal_count && listed < RT_CAUSAL_PROJECTION_LIMIT; i++) {
      const rt_causal_entry_t *entry = &rt->causal[femu_fn_rt_ring_slot(rt->causal_head, i, RT_CAUSAL_RETENTION)];
      if (entry->terminal != (terminal != 0U)) continue;
      if (listed++ != 0U) fn_db_puts(out, ",");
      rt_ui_causal_entry(out, entry, epoch);
    }
  }
  fn_db_puts(out, "]}");
}

static void rt_runtime_status_fields(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  const femu_fn_outbox_t *box = &rt->outbox;
  femu_fn_activity_t activity = femu_fn_active_records(box);
  bool supervisor = rt->worker_pid > 0 && rt->hello_received;
  bool isolated = rt->registry.count > 0U &&
      femu_function_workers(rt->srv->services.profile.functions_isolation_function, rt->runner_argv != NULL);
  bool runner_alive = supervisor;
  if (isolated) {
    for (uint32_t i = 0U; i < rt->registry.count; i++)
      runner_alive = runner_alive && femu_function_alive(supervisor, rt->started[i], rt->alive[i]);
  }
  bool catch_up = rt->catch_up_backlog_pending || rt_has_due_unscheduled_runs(rt);
  unsigned running = rt_running_worker_count(box->running_count, rt->active_http_count, rt->active_blocking_count, 0U);
  uint64_t rejected = rt->schedule_overlap_rejected;

  fn_db_printf(out, ",\"pending\":%u,\"running\":%u,\"retryWaiting\":%u,\"succeeded\":%" PRIu64
                   ",\"deadLettered\":%" PRIu64 ",\"catchUpPending\":%s,\"tasksInFlight\":%u"
                   ",\"overlapRejected\":%" PRIu64
                   ",\"runnerAlive\":%s,\"epoch\":%" PRIu64,
               activity.pending, running, activity.retry_waiting, box->succeeded_events_total, box->dead_lettered_events_total,
               catch_up ? "true" : "false",
               activity.tasks_in_flight, rejected, runner_alive ? "true" : "false", box->epoch - 1U);
  fn_db_printf(out, ",\"authEventsPending\":%u", rt->auth_pending_count);
  rt_ui_causality(rt, out);
  rt_ui_string(out, "timeZoneDatabase", femu_tzdb_version);
  fn_db_puts(out, ",\"functions\":");
  rt_ui_status_function_names(&rt->registry, out);
  /* A worker restart does not change the deployed source revision. */
  fn_db_puts(out, ",\"codebases\":[");
  if (isolated) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      const char *name = rt->registry.defs[i].name;
      bool alive = femu_function_alive(supervisor, rt->started[i], rt->alive[i]);
      if (i != 0U) fn_db_puts(out, ",");
      fn_db_printf(out, "{\"codebase\":\"%s\",\"generation\":%" PRIu64 ",\"runnerAlive\":%s,\"started\":%s,\"function\":",
                   rt->sources[rt->owner[i]].name, rt->sources[rt->owner[i]].revision,
                   alive ? "true" : "false", rt->started[i] ? "true" : "false");
      fn_db_put_json_str(out, name, strlen(name));
      fn_db_puts(out, ",\"functions\":[");
      fn_db_put_json_str(out, name, strlen(name));
      fn_db_puts(out, "]}");
    }
  } else {
    for (size_t j = 0; j < rt->source_count; ++j) {
      if (j) fn_db_puts(out, ",");
      fn_db_printf(out, "{\"codebase\":\"%s\",\"generation\":%" PRIu64 ",\"runnerAlive\":%s,\"functions\":[",
                   rt->sources[j].name, rt->sources[j].revision, runner_alive ? "true" : "false");
      bool first = true;
      for (uint32_t i = 0; i < rt->registry.count; ++i) {
        if (rt->owner[i] != j) continue;
        if (!first) fn_db_puts(out, ",");
        first = false;
        const char *name = rt->registry.defs[i].name;
        fn_db_put_json_str(out, name, strlen(name));
      }
      fn_db_puts(out, "]}");
    }
  }
  fn_db_puts(out, "],\"ignored\":");
  fn_db_puts(out, rt->registry.ignored_json != NULL ? rt->registry.ignored_json : "[]");
}

static void rt_runtime_status(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  fn_db_printf(out, "{\"tasks\":{\"failedTotal\":%" PRIu64 "}", rt->outbox.failed_tasks_total);
  rt_runtime_status_fields(rt, out);
  fn_db_puts(out, "}");
}

static void rt_worker_log_text(fn_dynbuf_t *out, femu_slice_t value) {
  if (value.ptr == NULL) fn_db_puts(out, "null");
  else fn_db_put_json_str(out, (const char *)value.ptr, value.len);
}

static void rt_log_record(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool ui, size_t i) {
  const femu_worker_logs_t *logs = &rt->worker_logs;
  uint64_t first_cursor = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  const femu_worker_log_record_t *record = femu_worker_logs_at(logs, i);
  uint8_t owner = 0;
  for (uint32_t j = 0; j < rt->registry.count; ++j) {
    if (femu_slice_eq(record->function, femu_slice_from_cstr(rt->registry.defs[j].name))) {
      owner = rt->owner[j];
      break;
    }
  }
  fn_db_printf(out, "{\"codebase\":\"%s\"", rt->sources[owner].name);
  if (ui) {
    fn_db_printf(out, ",\"runner\":\"%" PRIu64 "\",\"cursor\":\"%" PRIu64 "\"", logs->runner, first_cursor + i);
  }
  fn_db_printf(out, ",\"truncated\":%s", record->truncated ? "true" : "false");
  if (ui) rt_ui_string(out, "project", rt->srv->project_id);
  fn_db_puts(out, ",\"line\":");
  rt_worker_log_text(out, record->display);
  fn_db_puts(out, ",\"invocationId\":");
  rt_worker_log_text(out, record->invocation);
  fn_db_puts(out, ",\"function\":");
  rt_worker_log_text(out, record->function);
  fn_db_puts(out, "}");
}

/* Only the UI includes cursor metadata and a synthetic line for an evicted prefix. */
static void rt_worker_logs_json(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool ui) {
  const femu_worker_logs_t *logs = &rt->worker_logs;
  uint64_t first_cursor = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  bool marker = ui && first_cursor != 0U;
  fn_db_puts(out, ui ? "\"logs\":[" : "\"lines\":[");
  if (marker) fn_db_puts(out, "\"[fireemu] earlier function logs were truncated\"");
  for (size_t i = 0U; i < logs->count; i++) {
    if (i != 0U || marker) fn_db_puts(out, ",");
    rt_worker_log_text(out, femu_worker_logs_at(logs, i)->display);
  }
  fn_db_puts(out, ui ? "],\"logRecords\":[" : "],\"logs\":[");
  for (size_t i = 0U; i < logs->count; i++) {
    if (i != 0U) fn_db_puts(out, ",");
    rt_log_record(rt, out, ui, i);
  }
  fn_db_puts(out, "]");
  if (!ui) return;
  fn_db_puts(out, ",\"logScopes\":[");
  if (logs->runner != 0U) {
    fn_db_printf(out, "{\"codebase\":\"default\",\"runner\":\"%" PRIu64 "\",\"nextCursor\":\"%" PRIu64
                      "\",\"truncated\":%s,\"replaced\":false}",
                 logs->runner, logs->next_cursor, first_cursor != 0U ? "true" : "false");
  }
  fn_db_puts(out, "]");
}

#define FEMU_EA_OUTBOX_MAX_RECORDS 3072U
#define FEMU_EA_OUTBOX_MAX_BYTES (48U * 1024U * 1024U)

char *femu_fn_runtime_resource_service(const femu_fn_runtime_t *rt) {
  fn_dynbuf_t out;
  fn_db_init(&out, 768U);
  femu_fn_activity_t activity = femu_fn_active_records(&rt->outbox);
  uint64_t bytes_outstanding = 0, eventarc_bytes = 0;
  size_t eventarc_records = 0;
  for (size_t i = 0; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (!record->task_dispatch) bytes_outstanding += rt_resource_bytes(record->eventarc_retained_bytes, record->event_json_len + record->params_json_len, record->retained_metadata_bytes);
    if (!strcmp(record->trigger_type, "eventarc")) {
      eventarc_records++;
      eventarc_bytes += record->eventarc_retained_bytes;
    }
  }
  /* Source writes close their staged reservations within the same reactor turn. */
  fn_db_printf(&out, "{\"service\":\"functions\",\"gauges\":[{\"id\":\"outbox.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%u,\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"outbox.bytes\",\"measure\":\"logical\",\"unit\":\"bytes\",\"current\":%" PRIu64
                     ",\"limit\":%" PRIu64 ",\"reclaimable\":0},{\"id\":\"eventarc.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%zu,\"limit\":%u,\"reclaimable\":0},{\"id\":\"eventarc.bytes\","
                     "\"measure\":\"logical\",\"unit\":\"bytes\",\"current\":%" PRIu64 ",\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"history.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%zu,\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"dead_letters.records\",\"measure\":\"logical\",\"unit\":\"count\","
                     "\"current\":%zu,\"limit\":%u,\"reclaimable\":0},{\"id\":\"invocations.running\","
                     "\"measure\":\"logical\",\"unit\":\"count\",\"current\":%u,\"limit\":%" PRIu64 ",\"reclaimable\":0},"
                     "{\"id\":\"tasks.in_flight\",\"measure\":\"logical\",\"unit\":\"count\",\"current\":%u,"
                     "\"limit\":null,\"reclaimable\":0}],"
                     "\"refusals\":[{\"reason\":\"schedule.overlap\",\"count\":%" PRIu64 "}",
               femu_fn_outbox_event_count(rt->outbox.active_count, activity.tasks_in_flight), FEMU_FN_MAX_ACTIVE_RECORDS,
               bytes_outstanding, (uint64_t)FEMU_FN_MAX_ACTIVE_BYTES, eventarc_records, FEMU_EA_OUTBOX_MAX_RECORDS,
               eventarc_bytes, FEMU_EA_OUTBOX_MAX_BYTES,
               rt->ui_history.count, FEMU_UI_HISTORY_LIMIT, rt->ui_dead_letters.count, FEMU_UI_DEAD_LETTER_LIMIT,
               rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count), rt->srv->functions_max_running,
               activity.tasks_in_flight, rt->schedule_overlap_rejected);
  if (rt->auth_deferred_total != 0U) {
    fn_db_printf(&out, ",{\"reason\":\"admission.auth_event_deferred\",\"count\":%" PRIu64 "}", rt->auth_deferred_total);
  }
  if (rt->auth_dropped_total != 0U) {
    fn_db_printf(&out, ",{\"reason\":\"admission.auth_event_dropped\",\"count\":%" PRIu64 "}", rt->auth_dropped_total);
  }
  size_t total = rt->outbox.active_count + rt->active_http_count + rt->active_blocking_count + rt->late_event_count + rt->auth_pending_count;
  fn_db_printf(&out, "],\"roots\":{\"total\":%zu,\"truncated\":%s,\"items\":[", total, total > 64 ? "true" : "false");
  for (size_t i = 0; i < total && i < 64; i++) {
    const char *kind = "invocation";
    char id[FEMU_FN_REC_ID_CAP] = {0};
    size_t bytes = 0;
    uint64_t index;
    uint32_t section = femu_fn_rt_root_section(i, rt->outbox.active_count, rt->late_event_count, rt->auth_pending_count,
                                               rt->active_http_count, &index);
    if (section == 0U) {
      const femu_fn_event_record_t *record = &rt->outbox.active[index];
      uint32_t form = femu_fn_rt_root_kind(record->state);
      if (form == 0U)
        snprintf(id, sizeof(id), "%" PRIu64 "-%u", record->seq_id, record->attempt);
      else {
        kind = form == 1U ? "event.retry" : "event.pending";
        snprintf(id, sizeof(id), "EventId(%" PRIu64 ")", record->seq_id);
        bytes = rt_resource_bytes(record->eventarc_retained_bytes, record->event_json_len + record->params_json_len, record->retained_metadata_bytes);
      }
    } else if (section == 1U) {
      snprintf(id, sizeof(id), "%" PRIu64 "-%u", rt->late_events[index].sequence, rt->late_events[index].attempt);
    } else if (section == 2U) {
      kind = "event.pending";
      snprintf(id, sizeof(id), "auth-%zu", (size_t)index);
    } else if (section == 4U) {
      snprintf(id, sizeof(id), "blocking-auth-%" PRIu64, rt->blocking_ids[index]);
    } else {
      for (size_t j = 0; j < FEMU_FN_MAX_HTTP_PROXIES; j++) {
        if (!rt->proxies[j].active) continue;
        if (!index) {
          snprintf(id, sizeof(id), "http-%" PRIu64, rt->proxies[j].history_event);
          break;
        }
        index--;
      }
    }
    fn_db_printf(&out, "%s{\"kind\":\"%s\",\"id\":", i ? "," : "", kind);
    fn_db_put_json_str(&out, id, strlen(id));
    fn_db_printf(&out, ",\"count\":1,\"bytes\":%zu,\"outstanding\":true}", bytes);
  }
  fn_db_puts(&out, "]}}");
  if (out.oom) fn_db_free(&out);
  return out.buf;
}

static void rt_invocation_fields(fn_dynbuf_t *out, const femu_ui_invocation_t *record) {
  fn_db_printf(out, "\"eventId\":\"%" PRIu64 "\",\"attempt\":%u", record->event_id, record->attempt);
  rt_ui_string(out, "function", record->function);
  rt_ui_string(out, "outcome", record->outcome);
  if (record->http_method[0] != '\0') rt_ui_string(out, "httpMethod", record->http_method);
  fn_db_puts(out, "}");
}

static void rt_history_array(fn_dynbuf_t *out, const femu_ui_history_t *history, size_t capacity) {
  fn_db_puts(out, "[");
  for (size_t i = 0U; i < history->count; i++) {
    const femu_ui_invocation_t *record = femu_ui_history_at(history, capacity, i);
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{");
    rt_invocation_fields(out, record);
  }
  fn_db_puts(out, "]");
}

static void rt_history_json(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  fn_db_puts(out, "\"history\":");
  rt_history_array(out, &rt->ui_history, FEMU_UI_HISTORY_LIMIT);
  fn_db_puts(out, ",\"deadLetters\":");
  rt_history_array(out, &rt->ui_dead_letters, FEMU_UI_DEAD_LETTER_LIMIT);
}

char *femu_fn_runtime_ui_inventory(const femu_fn_runtime_t *rt) {
  fn_dynbuf_t out;
  fn_db_init(&out, 1024U);
  fn_db_puts(&out, "{\"configured\":true,\"session\":\"default\"");
  rt_ui_string(&out, "project", rt->srv->project_id);
  rt_ui_string(&out, "source", rt->functions_source);
  char clock[FEMU_RFC3339_MAX_BYTES];
  femu_i128_t now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  if (femu_format_rfc3339(now, false, clock, NULL) == FEMU_CLOCK_OK) rt_ui_string(&out, "clock", clock);
  char fn_host_buf[64];
  const char *fn_host = femu_server_connect_host(rt->srv->bind_hosts.functions, fn_host_buf);
  fn_db_printf(&out, ",\"functionsAddr\":\"%s:%u\"", fn_host, (unsigned)rt->srv->bound_functions_port);
  fn_db_puts(&out, ",\"codebases\":[");
  for (size_t i = 0; i < rt->source_count; ++i) {
    if (i) fn_db_puts(&out, ",");
    fn_db_printf(&out, "{\"codebase\":\"%s\",\"declared\":", rt->sources[i].name);
    const char *runtime = rt->sources[i].runtime;
    if (*runtime) fn_db_put_json_str(&out, runtime, strlen(runtime));
    else fn_db_puts(&out, "null");
    rt_ui_string(&out, "language", rt->sources[i].python ? "python" : "node");
    fn_db_puts(&out, "}");
  }
  fn_db_puts(&out, "],\"functions\":[");
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (i != 0U) fn_db_puts(&out, ",");
    uint8_t owner = rt->owner[i];
    fn_db_printf(&out, "{\"codebase\":\"%s\",\"runtime\":{\"declared\":", rt->sources[owner].name);
    const char *runtime = rt->sources[owner].runtime;
    if (*runtime) fn_db_put_json_str(&out, runtime, strlen(runtime));
    else fn_db_puts(&out, "null");
    rt_ui_string(&out, "language", rt->sources[owner].python ? "python" : "node");
    fn_db_puts(&out, "}");
    rt_ui_string(&out, "name", def->name);
    rt_ui_string(&out, "entryPoint", def->entry_point);
    rt_ui_string(&out, "region", def->region);
    fn_db_printf(&out, ",\"timeoutSeconds\":%u,\"retry\":%s,\"concurrency\":%u,\"configuredConcurrency\":",
                 def->timeout_ms / 1000U, def->retry_enabled ? "true" : "false", def->event_concurrency);
    if (def->configured_concurrency != 0U) fn_db_printf(&out, "%u", def->configured_concurrency);
    else fn_db_puts(&out, "null");
    rt_ui_trigger(&out, def);
    if (femu_fn_rt_kind_is(def->kind, FEMU_FN_TRIG_TASKS)) rt_ui_pending_tasks(rt, &out, def);
    fn_db_puts(&out, "}");
  }
  fn_db_puts(&out, "],\"status\":");
  rt_runtime_status(rt, &out);
  fn_db_puts(&out, ",");
  rt_worker_logs_json(rt, &out, true);
  fn_db_puts(&out, ",");
  rt_history_json(rt, &out);
  fn_db_puts(&out, "}");
  if (out.oom) fn_db_free(&out);
  return out.buf;
}

static femu_product_verdict_t rt_tasks_reply(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                              uint16_t status, const char *reason, const char *type, femu_slice_t body) {
  (void)femu_product_reply(srv, conn, status, reason, type, NULL, 0U, body, req->keep_alive);
  return FEMU_PRODUCT_REPLIED;
}

typedef enum {
  RT_TASK_NAME_FREE,
  RT_TASK_NAME_ACTIVE,
  RT_TASK_NAME_RETAINED,
  RT_TASK_NAME_UNAVAILABLE,
} rt_task_name_state_t;
_Static_assert(RT_TASK_NAME_FREE == 0 && RT_TASK_NAME_ACTIVE == 1 && RT_TASK_NAME_RETAINED == 2 &&
                 RT_TASK_NAME_UNAVAILABLE == 3, "name states of the runtime rules");

static uint64_t rt_task_name_hold_ms(const femu_fn_runtime_t *rt) {
  return femu_fn_rt_name_hold(rt->srv->functions_task_name_hold_configured, rt->srv->functions_task_name_hold_ms,
                              rt_strict(rt), rt->srv->services.profile.production_exact);
}

static bool rt_task_record_named(const femu_fn_event_record_t *record, const femu_fn_def_t *queue, femu_slice_t lookup) {
  if (!record->task_dispatch) return false;
  uint32_t identity = femu_fn_rt_task_identity(strcmp(record->function_name, queue->name) == 0,
                                              strcmp(record->task_region, queue->region) == 0,
                                              record->task_emulator_key.ptr != NULL, record->task_extended_id != NULL);
  if (identity == 0U) return false;
  if (identity == 1U) return femu_slice_eq(femu_fn_task_key_view(record->task_emulator_key), lookup);
  const char *stored = identity == 2U ? record->task_extended_id : record->event_id;
  return femu_fn_rt_bytes_eq(lookup.ptr, lookup.len, (const uint8_t *)stored, strlen(stored));
}

static void rt_task_tombstones_clear(femu_fn_runtime_t *rt) {
  femu_btree_destroy(&rt->task_tombstone_index);
  femu_btree_init(&rt->task_tombstone_index);
  for (uint32_t i = 0U; i < rt->task_tombstone_count; i++) {
    uint32_t slot = femu_fn_rt_ring_slot(rt->task_tombstone_head, i, FEMU_TASK_COMPLETED_NAMES);
    free(rt->task_tombstones[slot].name);
  }
  free(rt->task_tombstones);
  rt->task_tombstones = NULL;
  rt->task_tombstone_head = 0U;
  rt->task_tombstone_count = 0U;
  rt->task_tombstone_bytes = 0U;
  rt->task_tombstone_failed = false;
}

static bool rt_task_tombstone_remove_oldest(femu_fn_runtime_t *rt) {
  rt_task_tombstone_t *entry = &rt->task_tombstones[rt->task_tombstone_head];
  femu_slice_t key = femu_slice_from_bytes((const uint8_t *)entry->name, entry->length);
  femu_slice_t value;
  uint64_t state[3] = {0};
  bool indexed = femu_btree_get(&rt->task_tombstone_index, key, &value);
  if (indexed) {
    if (value.len != sizeof(state)) return false;
    memcpy(state, value.ptr, sizeof(state));
  }
  bool erase;
  uint64_t remaining;
  if (!femu_fn_rt_retired_pop(rt->task_tombstone_count, rt->task_tombstone_bytes, entry->bytes,
                              indexed, entry->sequence, state[2], &erase, &remaining)) return false;
  if (erase) {
    bool removed = false;
    if (femu_btree_remove(&rt->task_tombstone_index, key, &removed) != FEMU_STORE_OK || !removed) return false;
  }
  rt->task_tombstone_bytes = (size_t)remaining;
  free(entry->name);
  rt->task_tombstone_head = femu_fn_rt_ring_slot(rt->task_tombstone_head, 1U, FEMU_TASK_COMPLETED_NAMES);
  rt->task_tombstone_count--;
  return true;
}

static bool rt_task_tombstone_expire(femu_fn_runtime_t *rt, uint64_t now, uint64_t hold) {
  while (rt->task_tombstone_count != 0U && hold != UINT64_MAX) {
    const rt_task_tombstone_t *entry = &rt->task_tombstones[rt->task_tombstone_head];
    if (!femu_fn_rt_name_expired(now, entry->finished_ms, hold)) break;
    if (!rt_task_tombstone_remove_oldest(rt)) return false;
  }
  return true;
}

static void rt_task_record_statistics(femu_fn_runtime_t *rt, const femu_fn_event_record_t *record) {
  uint32_t stat = femu_fn_rt_task_stat(record->attempt, record->state);
  if (stat == 0U) return;
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    const femu_fn_def_t *queue = &rt->task_definitions[i];
    if (strcmp(queue->name, record->function_name) != 0 || strcmp(queue->region, record->task_region) != 0) continue;
    femu_u128_t now = rt_task_stats_now(rt);
    (void)femu_fn_task_stat_record(&rt->task_statistics[i].completed, now, RT_TASK_STATS_COMPLETED_NS);
    if (stat == 2U) {
      (void)femu_fn_task_stat_record(&rt->task_statistics[i].failed, now, RT_TASK_STATS_ADDED_NS);
    }
    return;
  }
}

static void rt_task_record_retired_name(void *context, const femu_fn_event_record_t *record) {
  femu_fn_runtime_t *rt = context;
  rt_task_record_statistics(rt, record);
  uint64_t hold = rt_task_name_hold_ms(rt);
  uint32_t mode = femu_fn_rt_retire_mode(hold, rt_strict(rt));
  bool immediate_strict = mode == 1U;
  bool immediate_emulator = mode == 2U;
  if (immediate_strict) hold = RT_TASK_IMMEDIATE_LOOKUP_MS;
  char name[1024];
  femu_slice_t key = femu_fn_task_key_view(record->task_emulator_key);
  bool emulator = key.ptr != NULL;
  if (!emulator) {
    const char *id = record->task_extended_id != NULL ? record->task_extended_id : record->event_id;
    int length = snprintf(name, sizeof(name), "projects/%s/locations/%s/queues/%s/tasks/%s",
                          rt->srv->project_id, record->task_region, record->function_name, id);
    if (length <= 0 || !femu_fn_rt_printed(length, sizeof(name))) goto unavailable;
    key = femu_slice_from_bytes((const uint8_t *)name, (size_t)length);
  }
  uint64_t bytes;
  size_t queue_len = emulator ? 0U : strlen(record->function_name);
  if (!femu_fn_rt_retired_charge(emulator, key.len, queue_len, FEMU_TASK_COMPLETED_NAME_BYTES, &bytes) ||
      !rt_task_tombstone_expire(rt, record->task_finished_ms, immediate_emulator ? UINT64_MAX : hold)) goto unavailable;
  uint64_t state[3] = {record->task_finished_ms, record->task_name_released ? 1U : 0U, record->seq_id};
  femu_slice_t value = femu_slice_from_bytes((const uint8_t *)state, sizeof(state));
  femu_slice_t previous = {0};
  bool found = !immediate_strict && femu_btree_get(&rt->task_tombstone_index, key, &previous);
  uint32_t action = femu_fn_rt_retired_action(mode, found, previous.len, sizeof(state));
  if (action == 3U) goto unavailable;
  if (action == 1U) return;
  if (action == 2U) {
    memcpy(&state[2], previous.ptr + 2U * sizeof(uint64_t), sizeof(state[2]));
    if (femu_btree_upsert(&rt->task_tombstone_index, key, value, NULL) != FEMU_STORE_OK) goto unavailable;
    return;
  }
  if (rt->task_tombstones == NULL) {
    rt->task_tombstones = calloc(FEMU_TASK_COMPLETED_NAMES, sizeof(*rt->task_tombstones));
    if (rt->task_tombstones == NULL) goto unavailable;
  }
  char *stored = malloc(key.len);
  if (stored == NULL) goto unavailable;
  memcpy(stored, key.ptr, key.len);
  while (femu_fn_rt_name_evicts(rt->task_tombstone_count, FEMU_TASK_COMPLETED_NAMES, bytes, rt->task_tombstone_bytes,
                                FEMU_TASK_COMPLETED_NAME_BYTES)) {
    if (!rt_task_tombstone_remove_oldest(rt)) {
      free(stored);
      goto unavailable;
    }
  }
  bool changed = false;
  if (femu_btree_upsert(&rt->task_tombstone_index, key, value, &changed) != FEMU_STORE_OK || (!changed && !immediate_strict)) {
    free(stored);
    goto unavailable;
  }
  uint32_t slot = femu_fn_rt_ring_slot(rt->task_tombstone_head, rt->task_tombstone_count, FEMU_TASK_COMPLETED_NAMES);
  rt->task_tombstones[slot] = (rt_task_tombstone_t){stored, key.len, (size_t)bytes, record->task_finished_ms, record->seq_id};
  rt->task_tombstone_bytes += (size_t)bytes;
  rt->task_tombstone_count++;
  return;

unavailable:
  /* Publishing an unprotected name would let the next create bypass its retention window. */
  rt->task_tombstone_failed = true;
}

static rt_task_name_state_t rt_task_completed_name_state(femu_fn_runtime_t *rt, femu_slice_t key, uint64_t hold) {
  if (rt->task_tombstone_failed) return RT_TASK_NAME_UNAVAILABLE;
  uint64_t now = rt_task_now_ms(rt);
  if (!rt_task_tombstone_expire(rt, now, hold)) return RT_TASK_NAME_UNAVAILABLE;
  femu_slice_t timestamp;
  if (!femu_btree_get(&rt->task_tombstone_index, key, &timestamp) ||
      timestamp.len != 3U * sizeof(uint64_t)) return RT_TASK_NAME_FREE;
  uint64_t finished;
  memcpy(&finished, timestamp.ptr, sizeof(finished));
  return femu_fn_rt_name_expired(now, finished, hold) ? RT_TASK_NAME_FREE : RT_TASK_NAME_RETAINED;
}

static rt_task_name_state_t rt_task_name_state(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t lookup, femu_slice_t key) {
  const femu_fn_outbox_t *outbox = &rt->outbox;
  for (uint32_t i = 0U; i < outbox->active_count; i++) {
    if (rt_task_record_named(&outbox->active[i], queue, lookup)) return RT_TASK_NAME_ACTIVE;
  }
  uint64_t hold = rt_task_name_hold_ms(rt);
  if (hold == 0U) return RT_TASK_NAME_FREE;
  return rt_task_completed_name_state(rt, key, hold);
}

static const femu_json_val_t *rt_task_field(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static void rt_task_headers(fn_dynbuf_t *out, const femu_json_val_t *headers) {
  fn_db_puts(out, "{");
  bool first = true;
  if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < headers->u.object_val.count; i++) {
      const femu_json_member_t *h = &headers->u.object_val.members[i];
      if (!femu_fn_rt_kind_is(h->value->kind, FEMU_JSON_STRING)) continue;
      femu_slice_t value = h->value->u.str_val;
      if (!first) fn_db_puts(out, ",");
      first = false;
      fn_db_put_json_str(out, (const char *)h->key.ptr, h->key.len);
      fn_db_puts(out, ":");
      fn_db_put_json_str(out, (const char *)value.ptr, value.len);
    }
  }
  fn_db_puts(out, "}");
}

static const char *rt_task_json_failure(femu_slice_t input, femu_arena_t *arena) {
  static const char prefix[] = "the task's httpRequest body is not JSON";
  char detail[FEMU_SERDE_MESSAGE_SIZE];
  if (femu_serde_json_check(input, detail)) return prefix;
  size_t cap = sizeof(prefix) + 2U + sizeof(detail);
  char *text = femu_arena_alloc_aligned(arena, cap, 1U);
  if (!text) return prefix;
  (void)snprintf(text, cap, "%s: %s", prefix, detail);
  return text;
}

static void rt_task_strict_duration_text(char text[32], uint64_t seconds, uint32_t fraction) {
  uint32_t digits;
  uint32_t width = femu_fn_rt_frac_form(fraction, &digits);
  if (width == 0U) (void)snprintf(text, 32U, "%" PRIu64 "s", seconds);
  else (void)snprintf(text, 32U, "%" PRIu64 ".%0*" PRIu32 "s", seconds, (int)width, digits);
}

static void rt_task_strict_error(fn_dynbuf_t *out, uint16_t status, const char *message) {
  /* In the order of femu_fn_rt_status_index. A 200 or 504 is never written as an error here. */
  static const char *const codes[] = {"INTERNAL", "INTERNAL", "INVALID_ARGUMENT", "NOT_FOUND", "ALREADY_EXISTS",
                                      "RESOURCE_EXHAUSTED", "UNAVAILABLE", "INTERNAL"};
  const char *code = codes[femu_fn_rt_status_index(status)];
  fn_db_printf(out, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  fn_db_put_json_str(out, message, strlen(message));
  fn_db_puts(out, ",\n    \"status\": ");
  fn_db_put_json_str(out, code, strlen(code));
  fn_db_puts(out, "\n  }\n}\n");
}

/* The reference visits the sorted Value maps from the request down to httpRequest. */
static bool rt_task_unknown_field(femu_arena_t *arena, fn_dynbuf_t *out, const femu_json_val_t *object,
                                  const char *path, const char *const *names) {
  if (object == NULL || !femu_fn_rt_kind_is(object->kind, FEMU_JSON_OBJECT)) return false;
  for (size_t i = 0U; i < object->u.object_val.count; ++i) {
    femu_slice_t key = object->u.object_val.members[i].key;
    size_t j = 0U;
    while (names[j] != NULL && !femu_fn_rt_bytes_eq(key.ptr, key.len, (const uint8_t *)names[j], strlen(names[j]))) ++j;
    if (names[j] != NULL) continue;
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_UNKNOWN, femu_slice_from_cstr(path),
                                                   (femu_slice_t){0}, FEMU_GOOGLE_RAW, key);
    if (!message.ptr) {
      out->oom = true;
      return true;
    }
    fn_db_puts(out, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
    fn_db_put_json_str(out, (const char *)message.ptr, message.len);
    fn_db_puts(out, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n      {\n"
                    "        \"@type\": \"type.googleapis.com/google.rpc.BadRequest\",\n        \"fieldViolations\": [\n          {\n");
    if (path != NULL) fn_db_printf(out, "            \"field\": \"%s\",\n", path);
    fn_db_puts(out, "            \"description\": ");
    fn_db_put_json_str(out, (const char *)message.ptr, message.len);
    fn_db_puts(out, "\n          }\n        ]\n      }\n    ]\n  }\n}\n");
    return true;
  }
  return false;
}

static void rt_task_strict_time_failure(fn_dynbuf_t *out, bool timestamp, bool duration) {
  const char *fields[2] = {"task.schedule_time", "task.dispatch_deadline"};
  char messages[2][256];
  femu_google_format(messages[0], sizeof(messages[0]), FEMU_GOOGLE_INVALID, fields[0], "type.googleapis.com/google.protobuf.Timestamp",
                     FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Field 'scheduleTime', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."));
  femu_google_format(messages[1], sizeof(messages[1]), FEMU_GOOGLE_INVALID, fields[1], "type.googleapis.com/google.protobuf.Duration",
                     FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Field 'dispatchDeadline', Illegal duration format; duration must end with 's'"));
  uint32_t first;
  const uint32_t end = femu_fn_rt_violations(timestamp, duration, &first);
  char message[sizeof(messages)];
  (void)snprintf(message, sizeof(message), "%s%s%s", timestamp ? messages[0] : "",
                 timestamp && duration ? "\n" : "", duration ? messages[1] : "");
  fn_db_puts(out, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
  fn_db_put_json_str(out, message, strlen(message));
  fn_db_puts(out, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n      {\n"
                  "        \"@type\": \"type.googleapis.com/google.rpc.BadRequest\",\n        \"fieldViolations\": [\n");
  for (size_t i = first; i < end; i++) {
    fn_db_puts(out, i == first ? "          {\n" : ",\n          {\n");
    fn_db_puts(out, "            \"field\": ");
    fn_db_put_json_str(out, fields[i], strlen(fields[i]));
    fn_db_puts(out, ",\n            \"description\": ");
    fn_db_put_json_str(out, messages[i], strlen(messages[i]));
    fn_db_puts(out, "\n          }");
  }
  fn_db_puts(out, "\n        ]\n      }\n    ]\n  }\n}\n");
}

static void rt_task_strict_headers(fn_dynbuf_t *out, const femu_json_val_t *headers, femu_arena_t *arena) {
  fn_db_puts(out, "{\n      \"User-Agent\": \"Google-Cloud-Tasks\"");
  if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < headers->u.object_val.count; i++) {
      const femu_json_member_t *header = &headers->u.object_val.members[i];
      femu_slice_t name = header->key;
      if (femu_fn_rt_ascii_ieq(name.ptr, name.len, RT_LIT("user-agent")) ||
          (name.len >= 9U && femu_fn_rt_ascii_ieq(name.ptr, 9U, RT_LIT("x-google-"))) ||
          (name.len >= 12U && femu_fn_rt_ascii_ieq(name.ptr, 12U, RT_LIT("x-appengine-")))) continue;
      femu_slice_t value;
      if (femu_json_write(header->value, arena, &value) != FEMU_JSON_OK) {
        out->oom = true;
        return;
      }
      fn_db_puts(out, ",\n      ");
      fn_db_put_json_str(out, (const char *)name.ptr, name.len);
      fn_db_puts(out, ": ");
      fn_db_append(out, (const char *)value.ptr, value.len);
    }
  }
  fn_db_puts(out, "\n    }");
}

static void rt_task_timestamp_micros(femu_i128_t instant, char out[40]) {
  char full[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(instant, false, full, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00.000000Z");
    return;
  }
  char *end = strchr(full, 'Z');
  char *dot = strchr(full, '.');
  char fraction[7] = "000000";
  if (dot) {
    size_t length = (size_t)(end - dot - 1);
    for (size_t i = 0U; i < 6U; i++) fraction[i] = (char)femu_fn_rt_frac_digit((const uint8_t *)dot + 1, length, i);
  }
  (void)snprintf(out, 40U, "%.*s.%sZ", (int)((dot ? dot : end) - full), full, fraction);
}


static void rt_task_attempt_summary(fn_dynbuf_t *out, const femu_fn_event_record_t *record, femu_slice_t initial) {
  if (record->task_dispatch_count == 0U) return;
  char first[40], last[40], retry[40];
  rt_task_timestamp_micros(record->task_first_dispatch, first);
  rt_task_timestamp_micros(record->task_last_dispatch, last);
  if (record->task_last_used_retry_schedule) {
    rt_task_timestamp_micros(record->task_last_schedule, retry);
    initial = femu_slice_from_cstr(retry);
  }
  fn_db_printf(out, ",\n  \"dispatchCount\": %u,\n  \"firstAttempt\": {\"dispatchTime\": \"%s\"},"
                    "\n  \"lastAttempt\": {\"dispatchTime\": \"%s\", \"scheduleTime\": ",
      record->task_dispatch_count, first, last);
  fn_db_put_json_str(out, (const char *)initial.ptr, initial.len);
  if (record->task_response_status != 0U) {
    char response[40];
    rt_task_timestamp_micros(record->task_last_response, response);
    fn_db_printf(out, ", \"responseTime\": \"%s\", \"responseStatus\": "
                      "{\"code\": %u, \"message\": \"HTTP response status %u\"}",
        response, (unsigned)femu_fn_rt_rpc_code(record->task_response_status), (unsigned)record->task_response_status);
  }
  fn_db_puts(out, "}");
  if (record->task_response_count != 0U) fn_db_printf(out, ",\n  \"responseCount\": %u", record->task_response_count);
}

static void rt_task_strict_answer(fn_dynbuf_t *out, const char *name, femu_slice_t url, const femu_json_val_t *http,
                                  femu_slice_t encoded, femu_slice_t schedule, femu_slice_t creation, femu_slice_t deadline,
                                  bool full, const femu_fn_event_record_t *record, femu_arena_t *arena) {
  fn_db_puts(out, "{\n  \"name\": ");
  fn_db_put_json_str(out, name, strlen(name));
  fn_db_puts(out, ",\n  \"httpRequest\": {\n    \"url\": ");
  fn_db_put_json_str(out, (const char *)url.ptr, url.len);
  fn_db_puts(out, ",\n    \"httpMethod\": \"POST\",\n    \"headers\": ");
  rt_task_strict_headers(out, rt_task_field(http, "headers"), arena);
  if (full) {
    fn_db_puts(out, ",\n    \"body\": ");
    fn_db_put_json_str(out, (const char *)encoded.ptr, encoded.len);
  }
  static const char *const token_keys[] = {"oauthToken", "oidcToken"};
  for (size_t i = 0U; i < sizeof(token_keys) / sizeof(token_keys[0]); i++) {
    const femu_json_val_t *token = rt_task_field(http, token_keys[i]);
    if (femu_fn_rt_stored_oidc(record != NULL, token != NULL, i)) token = rt_task_field(http, "oidc");
    if (token != NULL) {
      femu_slice_t serialized;
      if (femu_json_write(token, arena, &serialized) != FEMU_JSON_OK) {
        out->oom = true;
        return;
      }
      fn_db_printf(out, ",\n    \"%s\": ", token_keys[i]);
      fn_db_append(out, (const char *)serialized.ptr, serialized.len);
    }
  }
  fn_db_puts(out, "\n  },\n  \"scheduleTime\": ");
  if (record && record->task_has_retry_schedule) {
    char retry[40];
    rt_task_timestamp_micros(record->task_retry_schedule, retry);
    fn_db_put_json_str(out, retry, strlen(retry));
  } else {
    fn_db_put_json_str(out, (const char *)schedule.ptr, schedule.len);
  }
  fn_db_puts(out, ",\n  \"createTime\": ");
  fn_db_put_json_str(out, (const char *)creation.ptr, creation.len);
  fn_db_puts(out, ",\n  \"dispatchDeadline\": ");
  fn_db_put_json_str(out, (const char *)deadline.ptr, deadline.len);
  if (record) rt_task_attempt_summary(out, record, schedule);
  fn_db_printf(out, ",\n  \"view\": \"%s\"\n}\n", full ? "FULL" : "BASIC");
}

static uint16_t rt_task_decode_request(const femu_json_val_t *encoded, bool strict, femu_arena_t *arena,
                                        femu_slice_t *dispatch_body, femu_slice_t *body_json, const char **error) {
  if (encoded == NULL || !femu_fn_rt_kind_is(encoded->kind, FEMU_JSON_STRING)) {
    *error = "the task's httpRequest must carry a base64 body";
    return 400U;
  }
  femu_slice_t decoded;
  femu_crypto_err_t decode = femu_base64_std_decode_task_body(encoded->u.str_val, arena, &decoded);
  if (decode == FEMU_CRYPTO_ERR_OOM) {
    *error = "out of memory";
    return 500U;
  }
  if (decode != FEMU_CRYPTO_OK) {
    *error = "the task's httpRequest body is not base64";
    return 400U;
  }
  femu_json_val_t body;
  femu_json_err_t json = femu_json_parse(decoded, arena, &body);
  uint32_t verdict = femu_fn_rt_body_verdict(strict, json == FEMU_JSON_OK, json == FEMU_JSON_ERR_OOM);
  if (verdict == 1U) {
    *error = rt_task_json_failure(decoded, arena);
    return 400U;
  }
  if (verdict == 2U || (!strict && femu_json_write(&body, arena, body_json) != FEMU_JSON_OK) ||
      femu_base64_std_encode(decoded, arena, dispatch_body) != FEMU_CRYPTO_OK) {
    *error = "out of memory";
    return 500U;
  }
  return 0U;
}

static uint16_t rt_task_enqueue(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, const femu_json_val_t *request,
                                femu_arena_t *arena, fn_dynbuf_t *answer, const char **error) {
  /* The reference reserves the count after queue lookup, including explicitly named or refused tasks. */
  uint64_t reservation = ++rt->next_task;
  bool strict = rt_strict(rt);
  femu_i128_t logical_now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  femu_i128_t instant = rt_task_schedule_clock(rt, logical_now);
  const femu_json_val_t *task = rt_task_field(request, "task");
  const femu_json_val_t *http = rt_task_field(task, "httpRequest");
  const femu_json_val_t *encoded = rt_task_field(http, "body");
  const femu_json_val_t *when = rt_task_field(task, "scheduleTime");
  const femu_json_val_t *deadline = rt_task_field(task, "dispatchDeadline");
  femu_slice_t schedule = when != NULL && when->kind == FEMU_JSON_STRING ? when->u.str_val : (femu_slice_t){0};
  femu_i128_t due = instant;
  int64_t secs = 0;
  uint32_t frac = 0U;
  if (strict) {
    static const char *const request_fields[] = {"task", "responseView", NULL};
    static const char *const task_fields[] = {"name", "appEngineHttpRequest", "httpRequest", "scheduleTime", "createTime",
                                              "dispatchDeadline", "dispatchCount", "responseCount", "firstAttempt", "lastAttempt", NULL};
    static const char *const http_fields[] = {"url", "httpMethod", "headers", "body", "oauthToken", "oidcToken", NULL};
    if (rt_task_unknown_field(arena, answer, request, NULL, request_fields) ||
        rt_task_unknown_field(arena, answer, task, "task", task_fields) ||
        rt_task_unknown_field(arena, answer, http, "task.http_request", http_fields)) {
      *error = "out of memory";
      return answer->oom ? 500U : 400U;
    }
    bool bad_time = schedule.ptr != NULL && femu_parse_rfc3339(schedule, &due, NULL) != FEMU_CLOCK_OK;
    bool bad_duration = deadline != NULL && deadline->kind == FEMU_JSON_STRING &&
                        !femu_fn_task_strict_duration(deadline->u.str_val, &secs, &frac);
    if (bad_time || bad_duration) {
      rt_task_strict_time_failure(answer, bad_time, bad_duration);
      return 400U;
    }
  }
  uint32_t shape = femu_fn_rt_task_shape(strict, task != NULL, http != NULL,
                                         rt_task_field(task, "appEngineHttpRequest") != NULL);
  if (shape == 1U) {
    *error = "Task.payload_type is not set.";
    return 400U;
  }
  if (shape == 2U) {
    *error = "the request body must carry a task";
    return 400U;
  }
  if (shape == 3U) {
    *error = "the task must carry an httpRequest";
    return 400U;
  }
  femu_slice_t dispatch_body, body_json;
  if (!strict) {
    uint16_t failure = rt_task_decode_request(encoded, false, arena, &dispatch_body, &body_json, error);
    if (failure != 0U) return failure;
  }

  char uri[512], prefix[512], name[1024], id[501], fn_host_buf[64];
  const char *fn_host = femu_server_connect_host(rt->srv->bind_hosts.functions, fn_host_buf);
  int uri_len = snprintf(uri, sizeof(uri), "http://%s:%u/%s/%s/%s", fn_host, (unsigned)rt->srv->bound_functions_port,
                         rt->srv->project_id, queue->region, queue->name);
  int prefix_len = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                            rt->srv->project_id, queue->region, queue->name);
  if (!femu_fn_rt_printed(uri_len, sizeof(uri)) || !femu_fn_rt_printed(prefix_len, sizeof(prefix))) {
    *error = "the task queue route is too long";
    return 400U;
  }
  const femu_json_val_t *url = rt_task_field(http, "url");
  if (url != NULL && url->kind == FEMU_JSON_STRING && url->u.str_val.len != 0U &&
      !femu_fn_rt_bytes_eq(url->u.str_val.ptr, url->u.str_val.len, (const uint8_t *)uri, strlen(uri))) {
    *error = "a task may only be dispatched to this emulator's own function URL";
    return 400U;
  }
  const femu_json_val_t *given_name = rt_task_field(task, "name");
  if (strict && given_name != NULL && given_name->kind == FEMU_JSON_STRING && given_name->u.str_val.len != 0U) {
    femu_slice_t full = given_name->u.str_val;
    size_t plen = (size_t)prefix_len;
    if (!femu_fn_rt_has_prefix(full.ptr, full.len, (const uint8_t *)prefix, plen) ||
        !femu_fn_rt_id_fits(full.ptr + plen, full.len - plen, sizeof(id)) ||
        femu_fn_rt_find_byte(full.ptr, plen, full.len, '/') != full.len) {
      *error = "the task name must address its own queue and a single task id";
      return 400U;
    }
    if (!femu_fn_task_strict_id_valid(femu_slice_from_bytes(full.ptr + plen, full.len - plen))) {
      *error = "Task ID can contain only letters ([A-Za-z]), numbers ([0-9]), hyphens (-), or underscores (_).";
      return 400U;
    }
    memcpy(id, full.ptr + plen, full.len - plen);
    id[full.len - plen] = '\0';
  } else {
    uint64_t generated = strict ? femu_fn_task_strict_id(femu_fn_rt_task_residue(instant.hi, instant.lo), reservation) : reservation;
    (void)snprintf(id, sizeof(id), "%" PRIu64, generated);
  }
  (void)snprintf(name, sizeof(name), "%s%s", prefix, id);
  const femu_json_val_t *headers = rt_task_field(http, "headers");
  int64_t signed_now = rt_i128_to_epoch_ms(logical_now);
  uint64_t now = signed_now < 0 ? 0U : (uint64_t)signed_now;
  char clock_text[FEMU_RFC3339_MAX_BYTES];
  bool parse_schedule;
  uint32_t source = femu_fn_rt_schedule_input(strict, rt->srv->functions_tasks_virtual, rt->srv->functions_date_virtual,
                                               rt->srv->task_clock_only_caller_times, schedule.ptr != NULL, &parse_schedule);
  if (source != 0U) {
    if (source == 1U) {
      if (femu_format_rfc3339(instant, false, clock_text, NULL) != FEMU_CLOCK_OK) {
        *error = "clock instant cannot be represented as scheduleTime";
        return 400U;
      }
      schedule = femu_slice_from_cstr(clock_text);
    } else {
      if (parse_schedule && femu_parse_rfc3339(schedule, &due, NULL) != FEMU_CLOCK_OK) {
        *error = "scheduleTime must be RFC 3339";
        return 400U;
      }
      if (source == 3U || source == 4U) {
        femu_i128_t other = source == 3U ? rt_task_wall_time() : logical_now;
        /* These RFC 3339 instants fit well within the range of signed 128-bit subtraction. */
        __int128 own_delta = femu_i128_to_native(due) - femu_i128_to_native(instant);
        femu_i128_t delta;
        (void)femu_i128_checked_sub(due, other, &delta);
        __int128 other_delta = femu_i128_to_native(delta);
        __int128 own_distance = own_delta < 0 ? -own_delta : own_delta;
        __int128 other_distance = other_delta < 0 ? -other_delta : other_delta;
        femu_i128_t rebased;
        if (other_distance < own_distance &&
            femu_i128_checked_add(instant, delta, &rebased) &&
            femu_format_rfc3339(rebased, false, clock_text, NULL) == FEMU_CLOCK_OK) {
          schedule = femu_slice_from_cstr(clock_text);
          due = rebased;
        }
      }
    }
  }
  char creation[FEMU_RFC3339_MAX_BYTES], deadline_text[32];
  uint64_t strict_deadline_seconds = 0U;
  if (strict) {
    int64_t fallback = (int64_t)rt->srv->functions_task_deadline_seconds;
    if (fallback == 0) fallback = rt->srv->services.profile.production_exact ? 600 : 60;
    if (!femu_fn_rt_task_deadline(secs, frac, fallback, &secs, &strict_deadline_seconds)) {
      *error = "Task.dispatchDeadline must be between [15s, 30m].";
      return 400U;
    }
    rt_task_strict_duration_text(deadline_text, (uint64_t)secs, frac);
    __int128 target = femu_i128_to_native(due);
    __int128 current = femu_i128_to_native(instant);
    if (target < current) due = instant;
    if (target - current > (__int128)2592000 * 1000000000) {
      *error = "Schedule time must be no more than 720h in the future.";
      return 400U;
    }
    int64_t micros = femu_fn_rt_floor_rem((int64_t)(femu_i128_to_native(due) % 1000), 1000);
    int64_t fraction_of_second = femu_fn_rt_floor_rem((int64_t)(current % 1000000000), 1000000000);
    femu_i128_t created;
    if (!femu_i128_checked_sub(due, femu_i128_from_i64(micros), &due) ||
        !femu_i128_checked_sub(instant, femu_i128_from_i64(fraction_of_second), &created) ||
        femu_format_rfc3339(due, true, clock_text, NULL) != FEMU_CLOCK_OK ||
        femu_format_rfc3339(created, true, creation, NULL) != FEMU_CLOCK_OK) {
      *error = "clock instant cannot be represented as scheduleTime";
      return 400U;
    }
    schedule = femu_slice_from_cstr(clock_text);
  }
  if (strict) {
    uint64_t task_size = encoded != NULL && encoded->kind == FEMU_JSON_STRING ? (encoded->u.str_val.len / 4U) * 3U : 0U;
    const femu_json_val_t *headers = rt_task_field(http, "headers");
    if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
      for (size_t i = 0U; i < headers->u.object_val.count; i++) {
        const femu_json_member_t *header = &headers->u.object_val.members[i];
        size_t value = header->value->kind == FEMU_JSON_STRING ? header->value->u.str_val.len : 0U;
        task_size = femu_fn_rt_payload_charge(task_size, header->key.len, value);
        if (task_size > 1048576U) break;
      }
    }
    if (task_size > 1048576U) {
      *error = "Task size too large";
      return 400U;
    }
  }
  if (strict) {
    uint16_t failure = rt_task_decode_request(encoded, true, arena, &dispatch_body, &body_json, error);
    if (failure != 0U) return failure;
  }
  femu_slice_t resource = femu_slice_from_cstr(name);
  femu_slice_t leaf = femu_slice_from_cstr(id);
  femu_mut_slice_t emulator_key = {0};
  if (!strict) {
    if (given_name != NULL && given_name->kind == FEMU_JSON_STRING) {
      resource = given_name->u.str_val;
      leaf = femu_fn_task_leaf(resource);
      /* Preserve ordinary event labels. Task identity and dispatch use the unabridged slices. */
      if (femu_fn_rt_id_fits(leaf.ptr, leaf.len, FEMU_FN_REC_ID_CAP)) {
        memcpy(id, leaf.ptr, leaf.len);
        id[leaf.len] = '\0';
      }
    }
    emulator_key = femu_fn_task_new_key(queue->name, "", resource);
    if (emulator_key.ptr == NULL) {
      *error = "the local task queue capacity is exhausted";
      return 429U;
    }
  }
  femu_slice_t key = strict ? resource : femu_fn_task_key_view(emulator_key);
  rt_task_name_state_t held = rt_task_name_state(rt, queue, strict ? leaf : key, key);
  uint32_t conflict = femu_fn_rt_name_conflict(held, strict);
  if (conflict != 0U) free(emulator_key.ptr);
  if (conflict == 1U) {
    *error = "temporarily unable to release expired task names";
    return 503U;
  }
  if (conflict != 0U) {
    *error = conflict == 2U ? "A task with the same name already exists" :
             conflict == 3U ? "Requested entity already exists" :
             "The task cannot be created because a task with this name existed too recently. For more information about task de-duplication see https://cloud.google.com/tasks/docs/reference/rest/v2/projects.locations.queues.tasks/create#body.request_body.FIELDS.task.";
    return 409U;
  }
  fn_dynbuf_t metadata;
  fn_db_init(&metadata, 256U);
  fn_db_puts(&metadata, "{\"id\":");
  fn_db_put_json_str(&metadata, (const char *)leaf.ptr, leaf.len);
  fn_db_puts(&metadata, ",\"region\":");
  fn_db_put_json_str(&metadata, queue->region, strlen(queue->region));
  fn_db_puts(&metadata, ",\"body\":");
  fn_db_put_json_str(&metadata, (const char *)dispatch_body.ptr, dispatch_body.len);
  fn_db_puts(&metadata, ",\"headers\":");
  rt_task_headers(&metadata, headers);
  fn_db_puts(&metadata, ",\"scheduleTime\":");
  if (schedule.ptr != NULL) {
    fn_db_put_json_str(&metadata, (const char *)schedule.ptr, schedule.len);
  } else {
    fn_db_puts(&metadata, "null");
  }
  if (strict) {
    fn_db_puts(&metadata, ",\"url\":");
    fn_db_put_json_str(&metadata, uri, strlen(uri));
    fn_db_puts(&metadata, ",\"createTime\":");
    fn_db_put_json_str(&metadata, creation, strlen(creation));
    fn_db_puts(&metadata, ",\"dispatchDeadline\":");
    fn_db_put_json_str(&metadata, deadline_text, strlen(deadline_text));
    const femu_json_val_t *oauth = rt_task_field(http, "oauthToken");
    if (oauth != NULL) {
      femu_slice_t raw_oauth;
      if (femu_json_write(oauth, arena, &raw_oauth) != FEMU_JSON_OK) metadata.oom = true;
      else {
        fn_db_puts(&metadata, ",\"oauthToken\":");
        fn_db_append(&metadata, (const char *)raw_oauth.ptr, raw_oauth.len);
      }
    }
    const femu_json_val_t *oidc = rt_task_field(http, "oidcToken");
    const femu_json_val_t *email = rt_task_field(oidc, "serviceAccountEmail");
    if (email != NULL && email->kind == FEMU_JSON_STRING) {
      const femu_json_val_t *audience = rt_task_field(oidc, "audience");
      femu_slice_t target = audience != NULL && audience->kind == FEMU_JSON_STRING && audience->u.str_val.len != 0U
                                ? audience->u.str_val : femu_slice_from_cstr(uri);
      fn_db_puts(&metadata, ",\"oidc\":{\"serviceAccountEmail\":");
      fn_db_put_json_str(&metadata, (const char *)email->u.str_val.ptr, email->u.str_val.len);
      fn_db_puts(&metadata, ",\"audience\":");
      fn_db_put_json_str(&metadata, (const char *)target.ptr, target.len);
      fn_db_puts(&metadata, "}");
    }
  }
  fn_db_puts(&metadata, "}");

  if (strict) {
    const femu_json_val_t *view = rt_task_field(request, "responseView");
    bool full = view != NULL && view->kind == FEMU_JSON_STRING && femu_fn_rt_bytes_eq(view->u.str_val.ptr, view->u.str_val.len, RT_LIT("FULL"));
    rt_task_strict_answer(answer, name, femu_slice_from_cstr(uri), http, encoded->u.str_val,
        femu_slice_from_cstr(clock_text), femu_slice_from_cstr(creation), femu_slice_from_cstr(deadline_text), full, NULL, arena);
  } else {
    fn_db_puts(answer, "{\"task\":{\"name\":");
    fn_db_put_json_str(answer, (const char *)resource.ptr, resource.len);
    fn_db_puts(answer, ",\"httpRequest\":{\"url\":");
    fn_db_put_json_str(answer, uri, strlen(uri));
    fn_db_puts(answer, ",\"body\":");
    fn_db_append(answer, (const char *)body_json.ptr, body_json.len);
    fn_db_puts(answer, ",\"headers\":");
    rt_task_headers(answer, headers);
    fn_db_puts(answer, "},\"scheduleTime\":");
    if (schedule.ptr != NULL) {
      fn_db_put_json_str(answer, (const char *)schedule.ptr, schedule.len);
    } else {
      fn_db_puts(answer, "null");
    }
    fn_db_puts(answer, "}}");
  }

  femu_fn_def_t delivery = *queue;
  uint64_t deadline_seconds = strict ? strict_deadline_seconds : femu_fn_task_emulator_deadline_seconds(
      deadline != NULL && deadline->kind == FEMU_JSON_STRING ? deadline->u.str_val : (femu_slice_t){0});
  uint64_t retry_budget = queue->task_queue.has_max_retry_ms ? queue->task_queue.max_retry_ms : 0U;
  uint32_t attempts;
  uint32_t max_attempts = femu_fn_rt_task_attempts(queue->task_queue.max_attempts, retry_budget, &attempts);
  delivery.retry_policy = (femu_fn_retry_policy_t){
      .max_attempts = max_attempts,
      .min_backoff_ms = queue->task_queue.min_backoff_ms,
      .max_backoff_ms = queue->task_queue.max_backoff_ms,
      .max_doublings = queue->task_queue.max_doublings,
  };
  uint64_t seq_id = 0U;
  size_t long_id_bytes = strlen(id) >= FEMU_FN_REC_ID_CAP ? strlen(id) + 1U : 0U;
  char *long_id = long_id_bytes != 0U ? strdup(id) : NULL;
  uint64_t extra, total;
  bool accepted = femu_fn_rt_task_storage(metadata.oom || answer->oom, long_id != NULL, metadata.len, long_id_bytes,
                                          emulator_key.len, &extra, &total) &&
      femu_fn_outbox_can_enqueue(&rt->outbox, 1U, total) &&
      femu_fn_outbox_enqueue(&rt->outbox, &delivery, "tasks", id, metadata.buf, metadata.len, NULL, 0U,
                             now, &seq_id) && seq_id != 0U;
  if (accepted) {
    femu_fn_event_record_t *record = &rt->outbox.active[rt->outbox.active_count - 1U];
    record->task_extended_id = long_id;
    record->task_emulator_key = emulator_key;
    rt->outbox.active_bytes += extra;
    record->task_dispatch = true;
    snprintf(record->task_region, sizeof(record->task_region), "%s", queue->region);
    size_t queue_index = (size_t)(queue - rt->task_definitions);
    record->task_queue_index = (uint32_t)queue_index;
    (void)femu_fn_task_stat_record(&rt->task_statistics[queue_index].added, rt_task_stats_now(rt), RT_TASK_STATS_ADDED_NS);
    record->task_strict = strict;
    record->task_production_gaps = strict && rt->srv->services.profile.functions_task_retry_backoff_production;
    record->task_deadline_seconds = deadline_seconds;
    record->task_attempt_limit = attempts;
    record->task_retry_budget_ms = retry_budget;
    if (source != 0U) {
      record->task_has_schedule = true;
      record->task_schedule = due;
    }
  }
  fn_db_free(&metadata);
  if (!accepted) {
    free(long_id);
    free(emulator_key.ptr);
    answer->len = 0U;
    if (answer->buf != NULL) answer->buf[0] = '\0';
    *error = "the local task queue capacity is exhausted";
    return 429U;
  }
  return 200U;
}

#define FEMU_EA_IPC_MAX_EVENT_BYTES (16U * 1024U * 1024U - 4096U)

static void rt_eventarc_quota_used(const femu_fn_runtime_t *rt, uint64_t *out_records, uint64_t *out_bytes) {
  uint64_t recs = 0U, bytes = 0U;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (strcmp(rec->trigger_type, "eventarc") == 0) {
      recs++;
      bytes += rec->eventarc_retained_bytes;
    }
  }
  *out_records = recs;
  *out_bytes = bytes;
}

bool femu_fn_ui_alert(femu_fn_runtime_t *rt, femu_slice_t type, femu_slice_t app, femu_slice_t event,
                      uint32_t *delivered) {
  *delivered = 0U;
  if (!rt->outbox.background_triggers_enabled) return true;
  uint64_t ea_records = 0U, ea_bytes = 0U;
  rt_eventarc_quota_used(rt, &ea_records, &ea_bytes);
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  size_t alert_et_len = strlen(FEMU_FN_ALERT_EVENT);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_ALERT || !femu_fn_rt_bytes_eq(type.ptr, type.len, (const uint8_t *)def->alert_type, strlen(def->alert_type)) ||
        (def->alert_has_app && (!app.ptr || !femu_fn_rt_bytes_eq(app.ptr, app.len, (const uint8_t *)def->alert_app, strlen(def->alert_app))))) continue;
    if (event.len > FEMU_EA_IPC_MAX_EVENT_BYTES) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    uint64_t rb;
    if (!femu_fn_rt_record_bytes(strlen(def->name), alert_et_len, sizeof("google") - 1U, event.len, 0U, &rb) ||
        !femu_fn_rt_eventarc_reserve(rb, FEMU_EA_OUTBOX_MAX_RECORDS, FEMU_EA_OUTBOX_MAX_BYTES, &ea_records, &ea_bytes)) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    if (!femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "eventarc", "ui-alert",
                                  (const char *)event.ptr, event.len, NULL, 0U, now)) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    tx.items[tx.count - 1U].eventarc_retained_bytes = (size_t)rb;
    rt_causal_mark_staged(&tx, FEMU_FN_ALERT_EVENT, at);
  }
  *delivered = tx.count;
  rt_commit_trigger_batch(rt, &tx);
  return true;
}

int femu_fn_eventarc_dispatch(femu_fn_runtime_t *rt, const femu_ea_registry_t *reg, const char *channel,
                              const femu_ea_published_event_t *evs, size_t count, uint32_t *delivered) {
  *delivered = 0U;
  if (!rt || !reg) return 3;
  if (!rt->outbox.background_triggers_enabled || count == 0U) return 0;

  uint64_t ea_records = 0U, ea_bytes = 0U;
  rt_eventarc_quota_used(rt, &ea_records, &ea_bytes);

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  for (size_t e = 0U; e < count; e++) {
    const femu_ea_published_event_t *ev = &evs[e];
    if (!ev->event_type || !femu_fn_rt_event_type_ok((const uint8_t *)ev->event_type, ev->event_type_len)) {
      fprintf(stderr,
              "[functions] eventarc: an event on %s with a type this emulator cannot deliver was not delivered\n",
              channel);
      continue;
    }
    const char **fns = NULL;
    size_t fcount = 0U;
    bool lim = false;
    if (!femu_ea_registry_match(reg, channel, ev->event_type, ev->event_type_len, ev->attrs, ev->attr_count,
                                FEMU_EA_OUTBOX_MAX_RECORDS, &fns, &fcount, &lim)) {
      femu_fn_outbox_stage_abort(&tx);
      return lim ? 1 : 3;
    }
    size_t raw_len = ev->raw_data ? strlen(ev->raw_data) : 0U;
    for (size_t f = 0U; f < fcount; f++) {
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, fns[f]);
      if (!def) continue;
      if (ev->event_json_len > FEMU_EA_IPC_MAX_EVENT_BYTES) {
        free(fns);
        femu_fn_outbox_stage_abort(&tx);
        return 2;
      }
      uint64_t rb;
      if (!femu_fn_rt_record_bytes(strlen(def->name), ev->event_type_len, strlen(channel), ev->event_json_len, raw_len, &rb) ||
          !femu_fn_rt_eventarc_reserve(rb, FEMU_EA_OUTBOX_MAX_RECORDS, FEMU_EA_OUTBOX_MAX_BYTES, &ea_records, &ea_bytes)) {
        free(fns);
        femu_fn_outbox_stage_abort(&tx);
        return 1;
      }
      if (!femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "eventarc", channel,
                                    ev->event_json, ev->event_json_len, NULL, 0U, now)) {
        free(fns);
        femu_fn_outbox_stage_abort(&tx);
        return 1;
      }
      tx.items[tx.count - 1U].eventarc_retained_bytes = (size_t)rb;
      rt_causal_mark_staged(&tx, ev->event_type, at);
    }
    free(fns);
  }
  *delivered = tx.count;
  rt_commit_trigger_batch(rt, &tx);
  return 0;
}

static bool ea_filters_match_def(const femu_fn_def_t *def, const femu_ea_parsed_trigger_t *parsed) {
  if (def->kind == FEMU_FN_TRIG_ALERT) {
    size_t expected = def->alert_has_app ? 2U : 1U;
    if (parsed->filter_count != expected) return false;
    bool has_type = false, has_app = !def->alert_has_app;
    size_t at_len = strlen(def->alert_type);
    size_t aa_len = strlen(def->alert_app);
    for (size_t i = 0U; i < parsed->filter_count; i++) {
      const uint8_t *key = (const uint8_t *)parsed->filters[i].key, *val = (const uint8_t *)parsed->filters[i].val;
      size_t key_len = parsed->filters[i].key_len, val_len = parsed->filters[i].val_len;
      if (femu_fn_rt_bytes_eq(key, key_len, RT_LIT("alerttype")) &&
          femu_fn_rt_bytes_eq(val, val_len, (const uint8_t *)def->alert_type, at_len)) {
        has_type = true;
      } else if (def->alert_has_app && femu_fn_rt_bytes_eq(key, key_len, RT_LIT("appid")) &&
                 femu_fn_rt_bytes_eq(val, val_len, (const uint8_t *)def->alert_app, aa_len)) {
        has_app = true;
      }
    }
    return has_type && has_app;
  }
  const char *fjson = (def->eventarc_filters_json && def->eventarc_filters_json[0]) ? def->eventarc_filters_json : "{}";
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 2048U)) return false;
  femu_json_val_t root;
  bool ok = false;
  if (femu_json_parse(femu_slice_from_cstr(fjson), &arena, &root) == FEMU_JSON_OK &&
      root.kind == FEMU_JSON_OBJECT && root.u.object_val.count == parsed->filter_count) {
    ok = true;
    for (size_t i = 0U; i < parsed->filter_count; i++) {
      femu_slice_t k = femu_slice_from_bytes((const uint8_t *)parsed->filters[i].key, parsed->filters[i].key_len);
      femu_slice_t ev = femu_slice_from_bytes((const uint8_t *)parsed->filters[i].val, parsed->filters[i].val_len);
      const femu_json_val_t *v = femu_json_object_get(&root, k);
      if (!v || v->kind != FEMU_JSON_STRING || !femu_slice_eq(v->u.str_val, ev)) {
        ok = false;
        break;
      }
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

const char *femu_fn_eventarc_resolve_fn(const femu_fn_runtime_t *rt, const char *project,
                                        const char *trigger_name, const femu_ea_parsed_trigger_t *parsed) {
  if (!rt || !project || !trigger_name || !parsed) return NULL;
  if (strcmp(project, rt->srv->project_id) != 0) return NULL;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_ALERT && def->kind != FEMU_FN_TRIG_EVENTARC) continue;
    const char *ev_type = def->kind == FEMU_FN_TRIG_ALERT ? FEMU_FN_ALERT_EVENT : def->eventarc_event_type;
    const char *ch = def->kind == FEMU_FN_TRIG_ALERT ? FEMU_EA_GOOGLE_CHANNEL : def->eventarc_channel;
    if (strcmp(ev_type, parsed->event_type) != 0) continue;
    char canon[sizeof("projects//") + sizeof(rt->srv->project_id) + sizeof(def->eventarc_channel)];
    uint32_t form = femu_fn_rt_channel_form(strcmp(ch, FEMU_EA_GOOGLE_CHANNEL) == 0, strncmp(ch, "projects/", 9U) == 0);
    if (form == 0U) {
      snprintf(canon, sizeof(canon), "%s", FEMU_EA_GOOGLE_CHANNEL);
    } else if (form == 1U) {
      snprintf(canon, sizeof(canon), "%s", ch);
    } else {
      snprintf(canon, sizeof(canon), "projects/%s/%s", rt->srv->project_id, ch);
    }
    if (strcmp(canon, parsed->match_channel) != 0) continue;
    if (!ea_filters_match_def(def, parsed)) continue;
    char key[sizeof(def->region) + sizeof(def->name) + sizeof("--0-") + sizeof(def->eventarc_channel)];
    if (form == 0U) {
      snprintf(key, sizeof(key), "%s-%s-0", def->region, def->name);
    } else {
      snprintf(key, sizeof(key), "%s-%s-0-%s", def->region, def->name, ch);
    }
    if (strcmp(trigger_name, key) == 0) return def->name;
  }
  return NULL;
}

const femu_fn_def_t *femu_fn_ui_lookup(const femu_fn_runtime_t *rt, femu_slice_t name) {
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->registry.defs[i].name, strlen(rt->registry.defs[i].name))) return &rt->registry.defs[i];
  }
  return NULL;
}

uint16_t femu_fn_ui_enqueue(femu_fn_runtime_t *rt, const femu_fn_def_t *def, const femu_json_val_t *request,
                            femu_arena_t *arena, char **body) {
  fn_dynbuf_t answer;
  fn_db_init(&answer, 0U);
  const char *error = "Tried to queue a task from a non-existent queue";
  uint16_t status = 404U;
  for (uint32_t i = 0; i < rt->task_definition_count; i++) {
    const femu_fn_def_t *queue = &rt->task_definitions[i];
    if (strcmp(queue->name, def->name) || strcmp(queue->region, def->region)) continue;
    status = rt_task_enqueue(rt, queue, request, arena, &answer, &error);
    break;
  }
  uint32_t plan = femu_fn_rt_enqueue_plan(status == 200U, answer.len != 0U, rt_strict(rt));
  if (plan % 4U == 1U) rt_task_strict_error(&answer, status, error);
  if (plan % 4U == 2U) fn_db_puts(&answer, error);
  /* The Tasks port renders production errors as pretty JSON. The console embeds the compact value in its message. */
  if (plan >= 4U && !answer.oom && answer.buf) {
    femu_json_val_t value;
    femu_slice_t compact;
    if (femu_json_parse(femu_slice_from_cstr(answer.buf), arena, &value) != FEMU_JSON_OK ||
        femu_json_write(&value, arena, &compact) != FEMU_JSON_OK) {
      answer.oom = true;
    } else {
      answer.len = 0;
      fn_db_append(&answer, (const char *)compact.ptr, compact.len);
    }
  }
  if (answer.oom) fn_db_free(&answer);
  *body = answer.buf;
  return status;
}

static void rt_event_start(fn_dynbuf_t *out, const char *event, const char *project) {
  fn_db_printf(out, "event: %s\ndata: {\"project\":", event);
  fn_db_put_json_str(out, project, strlen(project));
}

char *femu_fn_ui_events(const femu_fn_runtime_t *rt, femu_fn_ui_cursor_t *cursor, bool initial,
                        size_t *out_len, size_t *out_cap) {
  if (out_len != NULL) *out_len = 0U;
  if (out_cap != NULL) *out_cap = 0U;
  const femu_worker_logs_t *logs = &rt->worker_logs;
  const char *project = rt->srv->project_id;
  uint64_t generation = rt->outbox.epoch - 1U;
  const femu_ui_history_t *history = &rt->ui_history;
  uint64_t base = history->count ? femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, 0)->sequence - 1U
                                 : rt->ui_last_history;
  uint64_t first = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  bool alive = rt->worker_pid > 0 && rt->hello_received;
  bool replaced = cursor->runner != logs->runner;
  bool resync = femu_fn_rt_resync(initial, cursor->generation, generation, cursor->sequence, base);
  fn_dynbuf_t out;
  fn_db_init(&out, 0U);
  if (!initial) {
    if (replaced || alive != cursor->alive) {
      rt_event_start(&out, "status", project);
      fn_db_puts(&out, ",\"status\":");
      rt_runtime_status(rt, &out);
      fn_db_puts(&out, "}\n\n");
    }
    uint64_t next;
    bool truncated;
    if (femu_fn_rt_log_resume(replaced, cursor->log_cursor, first, &next, &truncated)) {
      rt_event_start(&out, "log-state", project);
      fn_db_printf(&out, ",\"logScopes\":[{\"codebase\":\"default\",\"runner\":\"%" PRIu64
                         "\",\"nextCursor\":\"%" PRIu64 "\",\"truncated\":%s,\"replaced\":%s}]}\n\n",
                   logs->runner, logs->next_cursor, truncated ? "true" : "false", replaced ? "true" : "false");
      rt_event_start(&out, "log", project);
      fn_db_puts(&out, ",\"line\":\"[fireemu] earlier function logs were truncated\",\"record\":null}\n\n");
    }
    for (; next < logs->next_cursor; next++) {
      size_t i = (size_t)(next - first);
      rt_event_start(&out, "log", project);
      fn_db_puts(&out, ",\"line\":");
      rt_worker_log_text(&out, femu_worker_logs_at(logs, i)->display);
      fn_db_puts(&out, ",\"record\":");
      rt_log_record(rt, &out, true, i);
      fn_db_puts(&out, "}\n\n");
    }
  }
  if (resync) {
    rt_event_start(&out, initial ? "snapshot" : "resync", project);
    if (initial) {
      fn_db_puts(&out, ",");
      rt_worker_logs_json(rt, &out, true);
    }
    fn_db_printf(&out, ",\"generation\":%" PRIu64 ",\"invocations\":[", generation);
  }
  size_t start = history->count;
  while (start && (resync || femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, start - 1U)->sequence > cursor->sequence))
    start--;
  for (size_t n = start; n < history->count; n++) {
    const femu_ui_invocation_t *record = femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, n);
    if (resync) fn_db_puts(&out, n == start ? "{" : ",{");
    else {
      rt_event_start(&out, "invocation", project);
      fn_db_puts(&out, ",");
    }
    fn_db_printf(&out, "\"sequence\":%" PRIu64 ",", record->sequence);
    rt_invocation_fields(&out, record);
    if (!resync) fn_db_puts(&out, "\n\n");
  }
  if (resync) fn_db_puts(&out, "]}\n\n");
  if (out.oom) {
    fn_db_free(&out);
  } else {
    *cursor = (femu_fn_ui_cursor_t){generation, rt->ui_last_history, logs->runner, logs->next_cursor, alive};
    if (out_len != NULL) *out_len = out.len;
    if (out_cap != NULL) *out_cap = out.cap;
  }
  return out.buf;
}

static void rt_task_stats(femu_fn_runtime_t *rt, fn_dynbuf_t *result) {
  fn_db_puts(result, "{");
  if (rt != NULL) {
    femu_u128_t now = rt_task_stats_now(rt);
    const femu_fn_outbox_t *box = &rt->outbox;
    bool first = true;
    for (uint32_t q = 0U; q < rt->task_definition_count; q++) {
      const femu_fn_def_t *def = &rt->task_definitions[q];
      unsigned pending = 0U;
      rt_task_statistics_t *statistics = &rt->task_statistics[q];
      uint64_t added = femu_fn_task_stat_count(&statistics->added, now, RT_TASK_STATS_ADDED_NS);
      uint64_t completed = femu_fn_task_stat_count(&statistics->completed, now, RT_TASK_STATS_COMPLETED_NS);
      uint64_t failed = femu_fn_task_stat_count(&statistics->failed, now, RT_TASK_STATS_ADDED_NS);
      for (uint32_t i = 0U; i < box->active_count; i++) {
        const femu_fn_event_record_t *rec = &box->active[i];
        if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt)) continue;
        if (strcmp(rec->function_name, def->name) == 0 && strcmp(rec->task_region, def->region) == 0) pending++;
      }
      char key[320];
      int size = snprintf(key, sizeof(key), "queue:%s-%s-%s", rt->srv->project_id, def->region, def->name);
      if (!femu_fn_rt_printed(size, sizeof(key))) continue;
      if (!first) fn_db_puts(result, ",");
      first = false;
      fn_db_put_json_str(result, key, (size_t)size);
      char failed_text[FEMU_JSON_F64_MAX_BYTES];
      char rate_text[FEMU_JSON_F64_MAX_BYTES];
      char added_text[FEMU_JSON_F64_MAX_BYTES];
      if (!femu_json_format_f64((double)failed / 5.0, failed_text)) continue;
      if (!femu_json_format_f64(def->task_queue.max_dispatches_per_second, rate_text)) continue;
      if (!femu_json_format_f64((double)added / 5.0, added_text)) continue;
      unsigned concurrent = def->task_queue.max_concurrent_dispatches;
      fn_db_printf(result,
                   ":{\"completedLastMin\":%" PRIu64 ",\"failedTasks\":%s,\"maxConcurrent\":%u,\"maxRate\":%s,"
                   "\"numberOfTasks\":%u,\"runningTasks\":%u,\"tasksAdded\":%s}",
                   completed, failed_text, concurrent, rate_text, pending, concurrent, added_text);
    }
  }
  fn_db_puts(result, "}");
}

static bool rt_task_delete(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t key, bool strict) {
  femu_fn_outbox_t *box = &rt->outbox;
  uint64_t now = rt_now_virtual_ms(rt), task_now = rt_task_now_ms(rt);
  for (uint32_t i = 0U; i < box->active_count; i++) {
    femu_fn_event_record_t *rec = &box->active[i];
    if (!rt_task_record_named(rec, queue, key)) continue;
    if (femu_fn_outbox_cancel_pending_task(box, rec->seq_id, now, task_now, !strict)) return true;
    bool released = femu_fn_rt_releases_name(strict, rec->task_name_released);
    if (released) rec->task_name_released = true;
    return released;
  }
  if (strict) return false;
  /* The emulator remembers whether DELETE acknowledged a name independently of retention. */
  femu_slice_t value;
  uint64_t state[3];
  if (!femu_btree_get(&rt->task_tombstone_index, key, &value) || value.len != sizeof(state)) return false;
  memcpy(state, value.ptr, sizeof(state));
  if (state[1] != 0U) return false;
  state[1] = 1U;
  bool changed = false;
  return femu_btree_upsert(&rt->task_tombstone_index, key,
                           femu_slice_from_bytes((const uint8_t *)state, sizeof(state)),
                           &changed) == FEMU_STORE_OK && changed;
}

static bool rt_task_response_view(femu_slice_t query, femu_arena_t *arena, bool *full) {
  *full = false;
  while (query.len > 0U) {
    size_t length = femu_fn_rt_find_byte(query.ptr, 0U, query.len, '&');
    size_t key_length = femu_fn_rt_find_byte(query.ptr, 0U, length, '=');
    if (key_length != length) {
      femu_slice_t key;
      if (!femu_svc_percent_decode_bytes(femu_slice_from_bytes(query.ptr, key_length), true, arena, &key)) return false;
      if (femu_fn_rt_bytes_eq(key.ptr, key.len, RT_LIT("responseView"))) {
        femu_slice_t value;
        if (!femu_svc_percent_decode_bytes(femu_slice_from_bytes(query.ptr + key_length + 1U, length - key_length - 1U), true, arena, &value)) return false;
        *full = femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("FULL"));
        return *full || femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("BASIC")) || femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("VIEW_UNSPECIFIED"));
      }
    }
    if (length == query.len) break;
    query = femu_slice_from_bytes(query.ptr + length + 1U, query.len - length - 1U);
  }
  return true;
}

static uint16_t rt_task_get(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t target,
    femu_slice_t query, femu_arena_t *arena, fn_dynbuf_t *answer, const char **error) {
  bool full;
  if (!rt_task_response_view(query, arena, &full)) {
    *error = "Invalid value for responseView.";
    return 400U;
  }
  *error = "Requested entity was not found.";
  char id[501];
  if (!queue || !femu_fn_rt_id_fits(target.ptr, target.len, sizeof(id))) return 404U;
  memcpy(id, target.ptr, target.len);
  id[target.len] = '\0';
  char name[1024];
  int count = snprintf(name, sizeof(name), "projects/%s/locations/%s/queues/%s/tasks/%s",
      rt->srv->project_id, queue->region, queue->name, id);
  if (count <= 0 || !femu_fn_rt_printed(count, sizeof(name))) return 404U;

  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (!rt_task_record_named(record, queue, femu_slice_from_cstr(id))) continue;
    femu_json_val_t task;
    if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)record->event_json, record->event_json_len),
        arena, &task) != FEMU_JSON_OK) break;
    const femu_json_val_t *url = rt_task_field(&task, "url");
    const femu_json_val_t *creation = rt_task_field(&task, "createTime");
    const femu_json_val_t *schedule = rt_task_field(&task, "scheduleTime");
    const femu_json_val_t *deadline = rt_task_field(&task, "dispatchDeadline");
    const femu_json_val_t *body = rt_task_field(&task, "body");
    if (!url || url->kind != FEMU_JSON_STRING || !creation || creation->kind != FEMU_JSON_STRING ||
        !schedule || schedule->kind != FEMU_JSON_STRING || !deadline || deadline->kind != FEMU_JSON_STRING ||
        !body || body->kind != FEMU_JSON_STRING) break;
    rt_task_strict_answer(answer, name, url->u.str_val, &task, body->u.str_val, schedule->u.str_val,
        creation->u.str_val, deadline->u.str_val, full, record, arena);
    return 200U;
  }
  rt_task_name_state_t held = rt_task_name_state(rt, queue, femu_slice_from_cstr(id), femu_slice_from_cstr(name));
  if (held == RT_TASK_NAME_FREE && rt_task_name_hold_ms(rt) == 0U) {
    held = rt_task_completed_name_state(rt, femu_slice_from_cstr(name), RT_TASK_IMMEDIATE_LOOKUP_MS);
  }
  uint32_t lookup = femu_fn_rt_name_lookup(held);
  if (lookup == 1U) {
    *error = "The task no longer exists, though a task with this name existed recently. "
             "The task either successfully completed or was deleted.";
  } else if (lookup == 2U) {
    *error = "Task status unavailable.";
    return 503U;
  }
  return 404U;
}

static void rt_task_unserved_method(fn_dynbuf_t *out, const femu_http1_req_t *req) {
  fn_db_puts(out, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                  "<title>Error</title>\n</head>\n<body>\n<pre>Cannot ");
  fn_db_append(out, (const char *)req->method.ptr, req->method.len);
  fn_db_puts(out, " ");
  for (size_t i = 0U; i < req->target.len; i++) {
    uint32_t entity = femu_fn_rt_html_entity(req->target.ptr[i], true);
    if (entity != 0U) fn_db_puts(out, k_html_entities[entity]);
    else fn_db_append(out, (const char *)req->target.ptr + i, 1U);
  }
  fn_db_puts(out, "</pre>\n</body>\n</html>\n");
}

static femu_product_verdict_t rt_tasks_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                               const femu_http1_req_t *req) {
  (void)ctx;
  const char *error = "Not Found";
  const char *reason = "Not Found";
  uint16_t status = 404U;
  bool json_error = false;
  bool html_error = false;
  bool strict = false;
  bool production_response = false;
  fn_dynbuf_t answer;
  fn_db_init(&answer, 0U);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    return rt_tasks_reply(srv, conn, req, 500U, "Internal Server Error", "text/plain",
                          femu_slice_from_cstr("out of memory"));
  }

  femu_slice_t stats = req->path_raw;
  stats.len = femu_fn_rt_trim_byte(stats.ptr, 0U, stats.len, '/');
  if (femu_fn_rt_bytes_eq(stats.ptr, stats.len, RT_LIT("/queueStats"))) {
    femu_arena_destroy(&arena);
    if (!femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("GET"))) {
      return rt_tasks_reply(srv, conn, req, 405U, "Method Not Allowed", "text/plain; charset=utf-8",
                            femu_slice_from_cstr("Method Not Allowed"));
    }
    rt_task_stats(srv->fn_rt, &answer);
    femu_product_verdict_t verdict = rt_tasks_reply(
        srv, conn, req, answer.oom ? 500U : 200U, answer.oom ? "Internal Server Error" : "OK", "application/json",
        answer.oom ? femu_slice_from_cstr("{}") : femu_slice_from_bytes((const uint8_t *)answer.buf, answer.len));
    fn_db_free(&answer);
    return verdict;
  }

  femu_rest_path_t path;
  uint32_t path_form = 0U;
  if (femu_fn_rt_find_byte(req->path_raw.ptr, 0U, req->path_raw.len, '%') == req->path_raw.len &&
      femu_rest_split_and_decode_path(req->path_raw, &arena, &path) == FEMU_WIRE_OK &&
      (path_form = femu_fn_rt_tasks_path(path.segment_count, path.custom_method.len != 0U)) != 0U &&
      femu_fn_rt_bytes_eq(path.segments[0].ptr, path.segments[0].len, RT_LIT("projects")) && femu_fn_rt_bytes_eq(path.segments[2].ptr, path.segments[2].len, RT_LIT("locations")) &&
      femu_fn_rt_bytes_eq(path.segments[4].ptr, path.segments[4].len, RT_LIT("queues")) &&
      (path_form == 1U || femu_fn_rt_bytes_eq(path.segments[6].ptr, path.segments[6].len, RT_LIT("tasks")))) {
    femu_fn_runtime_t *rt = srv->fn_rt;
    strict = rt != NULL && rt_strict(rt);
    bool enqueue = path_form == 2U;
    bool item = path_form == 3U;
    const femu_fn_def_t *queue = NULL;
    if (rt != NULL && path.custom_method.len == 0U && femu_fn_rt_bytes_eq(path.segments[1].ptr, path.segments[1].len, (const uint8_t *)srv->project_id, strlen(srv->project_id))) {
      for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
        const femu_fn_def_t *def = &rt->task_definitions[i];
        if (femu_fn_rt_bytes_eq(path.segments[3].ptr, path.segments[3].len, (const uint8_t *)def->region, strlen(def->region)) &&
            femu_fn_rt_bytes_eq(path.segments[5].ptr, path.segments[5].len, (const uint8_t *)def->name, strlen(def->name))) {
          queue = def;
          break;
        }
      }
    }
    femu_json_val_t parsed;
    uint32_t action = femu_fn_rt_tasks_action(item, strict, femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("GET")),
                                              femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("DELETE")), femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("POST")));
    uint32_t posted = femu_fn_rt_queue_action(enqueue, queue != NULL,
                                              rt != NULL && rt->hello_received && rt->worker_http_port != 0U);
    if (action == 1U) {
      status = rt_task_get(rt, queue, path.segments[7], req->query_raw, &arena, &answer, &error);
      production_response = true;
      reason = k_reasons[femu_fn_rt_status_index(status)];
    } else if (action == 2U) {
      production_response = strict;
      if (queue == NULL) {
        error = strict ? "Queue does not exist. If you just created the queue, wait at least a minute for the queue to initialize."
                       : "Tried to remove a task from a non-existent queue";
      } else {
        femu_slice_t target = path.segments[7];
        bool removed = false;
        if (strict) {
          if (femu_fn_rt_id_fits(target.ptr, target.len, 501U)) {
            removed = rt_task_delete(rt, queue, target, true);
          }
        } else {
          char prefix[512];
          int length = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                                rt->srv->project_id, queue->region, queue->name);
          if (length > 0 && femu_fn_rt_printed(length, sizeof(prefix))) {
            femu_mut_slice_t key = femu_fn_task_new_key(queue->name, prefix, target);
            if (key.ptr == NULL) {
              status = 503U;
              reason = "Service Unavailable";
              error = "out of memory";
            } else {
              removed = rt_task_delete(rt, queue, femu_fn_task_key_view(key), false);
              free(key.ptr);
            }
          }
        }
        if (removed) {
          fn_db_puts(&answer, strict ? "{}\n" : "{\"res\":\"OK\"}");
          status = 200U;
        } else if (status == 404U) {
          error = strict ? "Requested entity was not found." : "Tried to remove a task that doesn't exist";
        }
      }
    } else if (action == 3U) {
      rt_task_unserved_method(&answer, req);
      html_error = !answer.oom;
    } else if (action == 4U) {
      status = 405U;
      reason = error = "Method Not Allowed";
    } else if (enqueue && femu_json_parse(req->body, &arena, &parsed) != FEMU_JSON_OK) {
      status = 400U;
      reason = "Bad Request";
      error = "the request body is not JSON";
    } else if (posted == 1U) {
      error = strict ? "Queue does not exist. If you just created the queue, wait at least a minute for the queue to initialize."
                     : "Tried to queue a task from a non-existent queue";
      production_response = strict;
    } else if (posted == 2U) {
      fn_dynbuf_t message;
      fn_db_init(&message, 0U);
      fn_db_printf(&message, "no onTaskDispatched function named %.*s",
                   (int)path.segments[5].len, (const char *)path.segments[5].ptr);
      if (path.custom_method.len != 0U) {
        fn_db_printf(&message, ":%.*s", (int)path.custom_method.len, (const char *)path.custom_method.ptr);
      }
      fn_db_printf(&message, " in %.*s/%.*s", (int)path.segments[1].len, (const char *)path.segments[1].ptr,
                   (int)path.segments[3].len, (const char *)path.segments[3].ptr);
      if (!message.oom) {
        fn_db_puts(&answer, "{\"error\":");
        fn_db_put_json_str(&answer, message.buf, message.len);
        fn_db_puts(&answer, "}");
        json_error = !answer.oom;
      }
      fn_db_free(&message);
    } else if (posted == 3U) {
      fn_db_puts(&answer, "{\"taskQueueConfig\":{\"queue\":");
      fn_db_put_json_str(&answer, queue->name, strlen(queue->name));
      fn_db_puts(&answer, "}}");
      status = 200U;

    } else if (posted == 4U) {
      status = 503U;
      reason = "Service Unavailable";
      error = "the functions listener is not bound, so a task queue has no default URI";
    } else {
      status = rt_task_enqueue(rt, queue, &parsed, &arena, &answer, &error);
      production_response = strict;
      reason = k_reasons[femu_fn_rt_status_index(status)];
    }
  }
  if (production_response && status != 200U) {
    if (answer.len == 0U || answer.oom) {
      fn_db_free(&answer);
      fn_db_init(&answer, 0U);
      rt_task_strict_error(&answer, status, error);
    }
    json_error = !answer.oom;
  }
  bool success = status == 200U && !answer.oom;
  if (status == 200U && !success) {
    status = 500U;
    reason = "Internal Server Error";
    error = "out of memory";
  }
  static const char *const media[] = {"text/html; charset=utf-8", "application/json; charset=UTF-8",
                                      "application/json; charset=utf-8", "application/json",
                                      "text/plain; charset=utf-8"};
  const char *type = media[femu_fn_rt_tasks_media(html_error, production_response, success, json_error,
                                                  femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("DELETE")))];
  femu_product_verdict_t verdict = rt_tasks_reply(
      srv, conn, req, status, success ? "OK" : reason, type,
      success || json_error || html_error ? femu_slice_from_bytes((const uint8_t *)answer.buf, answer.len) : femu_slice_from_cstr(error));
  fn_db_free(&answer);
  femu_arena_destroy(&arena);
  return verdict;
}

const femu_product_ops_t femu_tasks_product_ops = {
    .name = "tasks",
    .max_body_bytes = 100U * 1024U,
    .strict_max_body_bytes = 4U * 1024U * 1024U,
    .on_request = rt_tasks_request,
};

static void rt_run_tasks_now(femu_fn_runtime_t *rt, uint32_t index, femu_conn_t *conn,
                             const femu_http1_req_t *req, const femu_json_val_t *body) {
  const femu_fn_def_t *queue = &rt->task_definitions[index];
  const femu_json_val_t *task = rt_task_field(body, "task");
  femu_slice_t id = {0};
  if (task != NULL && task->kind != FEMU_JSON_NULL) {
    if (task->kind != FEMU_JSON_STRING || task->u.str_val.len == 0U) {
      femu_server_send_conn_json(rt->srv, conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : task must be a non-empty string\"}}", req->keep_alive);
      return;
    }
    id = task->u.str_val;
  }
  /* Only strict tasks require a canonical name. An emulator selector can name a single alias. */
  if (id.ptr != NULL && rt_strict(rt)) {
    char prefix[512];
    int length = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                          rt->srv->project_id, queue->region, queue->name);
    if (length > 0 && femu_fn_rt_printed(length, sizeof(prefix)) && id.len > (size_t)length &&
        femu_fn_rt_has_prefix(id.ptr, id.len, (const uint8_t *)prefix, (size_t)length)) {
      id.ptr += length;
      id.len -= (size_t)length;
    }
  }

  fn_dynbuf_t response;
  fn_db_init(&response, 6U * sizeof(queue->name) + 64U);
  if (response.oom) {
    femu_server_send_conn_json(rt->srv, conn, 503U, "Service Unavailable",
        "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", req->keep_alive);
    return;
  }
  uint32_t released = femu_fn_outbox_run_tasks_now(&rt->outbox, index, id);
  if (released == 0U && id.ptr != NULL) {
    femu_server_send_conn_json(rt->srv, conn, 404U, "Not Found",
        "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no pending task with that id\"}}", req->keep_alive);
  } else {
    fn_db_printf(&response, "{\"released\":%u,\"function\":", released);
    fn_db_put_json_str(&response, queue->name, strlen(queue->name));
    fn_db_puts(&response, "}");
    if (released != 0U) femu_fn_runtime_tick(rt);
    femu_server_send_conn_json(rt->srv, conn, 200U, "OK", response.buf, req->keep_alive);
  }
  fn_db_free(&response);
}

/* The error text itself quotes the raw name. The enclosing JSON string then quotes that text. */
static void rt_run_name_refusal(femu_fn_runtime_t *rt, femu_conn_t *conn, bool ka, femu_slice_t name, bool known) {
  fn_dynbuf_t message, answer;
  fn_db_init(&message, 0U);
  fn_db_init(&answer, 0U);
  fn_db_puts(&message, known ? "INVALID_ARGUMENT : function " : "INVALID_ARGUMENT : unknown function ");
  fn_db_put_json_str(&message, (const char *)name.ptr, name.len);
  if (known) fn_db_puts(&message, " is not scheduled");
  fn_db_puts(&answer, "{\"error\":{\"code\":400,\"message\":");
  fn_db_put_json_str(&answer, message.buf, message.len);
  fn_db_puts(&answer, "}}");
  if (message.oom || answer.oom) {
    femu_server_send_conn_json(rt->srv, conn, 503U, "Service Unavailable",
        "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
  } else {
    femu_server_send_conn_json(rt->srv, conn, 400U, "Bad Request", answer.buf, ka);
  }
  fn_db_free(&answer);
  fn_db_free(&message);
}

/* Each generation shares one encoded payload across the entire publication. */
static bool rt_remote_event(const femu_json_val_t *data, const femu_json_val_t *context,
                            bool first, femu_arena_t *arena, femu_slice_t *out) {
  femu_json_member_t fields[7];
  size_t count = 2U;
  if (first) {
    fields[0] = (femu_json_member_t){femu_slice_from_cstr("context"), context};
    fields[1] = (femu_json_member_t){femu_slice_from_cstr("data"), data};
  } else {
    /* All six allowed context keys sort after "data". */
    bool object = context->kind == FEMU_JSON_OBJECT;
    count = femu_fn_remote_fields(object, object ? context->u.object_val.count : 0U);
    if (!count) return false;
    fields[0] = (femu_json_member_t){femu_slice_from_cstr("data"), data};
    for (size_t i = 1U; i < count; i++) fields[i] = context->u.object_val.members[i - 1U];
  }
  femu_json_val_t event = {.kind = FEMU_JSON_OBJECT, .u.object_val = {fields, count}};
  return femu_json_write(&event, arena, out) == FEMU_JSON_OK;
}

static bool rt_stage_remote(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t one, femu_slice_t two) {
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_REMOTE_CONFIG) continue;
    femu_slice_t event = def->generation == 1U ? one : two;
    const char *type = def->generation == 1U ? "google.firebase.remoteconfig.update"
                                             : "google.firebase.remoteconfig.remoteConfig.v1.updated";
    uint64_t metadata = femu_fn_remote_metadata((uint32_t)strlen(def->name), (uint32_t)strlen(type),
                                                (uint32_t)strlen(rt->srv->project_id));
    if (!femu_fn_outbox_stage_add(&rt->outbox, tx, def, "remoteConfig", NULL,
                                  (const char *)event.ptr, event.len, NULL, 0U, now) ||
        !femu_fn_outbox_can_admit(rt->outbox.active_count, tx->count, rt->outbox.active_bytes, tx->bytes + metadata)) {
      return false;
    }
    tx->bytes += metadata;
    tx->items[tx->count - 1U].retained_metadata_bytes = metadata;
    rt_causal_mark_staged(tx, type, at);
  }
  return true;
}

int femu_fn_runtime_remote_update(femu_fn_runtime_t *rt, femu_slice_t one, femu_slice_t two) {
  if (!rt->outbox.background_triggers_enabled) return 0;
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  if (!rt_stage_remote(rt, &tx, one, two)) {
    femu_fn_outbox_stage_abort(&tx);
    return 429;
  }
  rt_commit_trigger_batch(rt, &tx);
  return 0;
}

static void rt_remote_publish(femu_fn_runtime_t *rt, femu_conn_t *client, const femu_http1_req_t *req,
                              femu_arena_t *arena, const femu_json_val_t *body) {
  const femu_json_val_t *v1 = femu_fn_remote_get(body, "v1Context");
  const femu_json_val_t *v2 = femu_fn_remote_get(body, "v2Context");
  bool first = false, second = false;
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_REMOTE_CONFIG) continue;
    if (def->generation == 1U) first = true;
    else second = true;
  }
  if (!femu_fn_remote_valid(body, rt->srv->project_id) ||
      !femu_fn_remote_ready(first, second, v1 != NULL, v2 != NULL)) {
    femu_server_send_conn_json(rt->srv, client, 400U, "Bad Request",
        "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : Remote Config metadata or generation context is invalid\"}}",
        req->keep_alive);
    return;
  }

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  if (rt->outbox.background_triggers_enabled) {
    const femu_json_val_t *data = femu_fn_remote_get(body, "data");
    femu_slice_t one = {0}, two = {0};
    if ((first && !rt_remote_event(data, v1, true, arena, &one)) ||
        (second && !rt_remote_event(data, v2, false, arena, &two))) {
      femu_fn_outbox_stage_abort(&tx);
      femu_server_send_conn_json(rt->srv, client, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE : the functions runtime cannot admit events\"}}", req->keep_alive);
      return;
    }
    if (!rt_stage_remote(rt, &tx, one, two)) {
      femu_fn_outbox_stage_abort(&tx);
      femu_server_send_conn_json(rt->srv, client, 429U, "Too Many Requests",
          "{\"error\":{\"code\":429,\"message\":\"RESOURCE_EXHAUSTED : the functions event queue is at capacity\"}}", req->keep_alive);
      return;
    }
  }
  char response[48];
  snprintf(response, sizeof(response), "{\"deliveries\":%u}", tx.count);
  rt_commit_trigger_batch(rt, &tx);
  femu_fn_runtime_tick(rt);
  femu_server_send_conn_json(rt->srv, client, 200U, "OK", response, req->keep_alive);
}

/* Like functions_route, strip the literal suffix without splitting or unescaping the name. */
static void rt_manual_run(femu_fn_runtime_t *rt, femu_conn_t *client_conn,
                          const femu_http1_req_t *req, femu_slice_t tail, femu_arena_t *arena) {
  bool ka = req->keep_alive;
  femu_json_val_t body = {0};
  bool remote = femu_fn_rt_bytes_eq(tail.ptr, tail.len, RT_LIT("remoteConfig:publish"));
  if (req->body.len != 0U && (remote ? femu_json_parse_preserve_number_kinds(req->body, arena, &body)
                                    : femu_json_parse(req->body, arena, &body)) != FEMU_JSON_OK) {
    femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
        "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
    return;
  }
  if (remote) {
    rt_remote_publish(rt, client_conn, req, arena, &body);
    return;
  }
  femu_slice_t name = femu_slice_from_bytes(tail.ptr, femu_fn_task_run_name_size(tail.ptr, tail.len));
  if (name.len == 0U) {
    femu_server_send_conn_json(rt->srv, client_conn, 404U, "Not Found",
        "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
    return;
  }
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->task_definitions[i].name, strlen(rt->task_definitions[i].name))) {
      rt_run_tasks_now(rt, i, client_conn, req, &body);
      return;
    }
  }
  const femu_fn_def_t *def = NULL;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->registry.defs[i].name, strlen(rt->registry.defs[i].name))) {
      def = &rt->registry.defs[i];
      break;
    }
  }
  if (!def || def->kind != FEMU_FN_TRIG_SCHEDULE) {
    rt_run_name_refusal(rt, client_conn, ka, name, def != NULL);
    return;
  }
  const char *fname = def->name;
  femu_scheduler_overlap_t overlap = rt_scheduler_overlap(rt);
  if (rt_schedule_rejects_overlap(rt, def, overlap)) {
    fn_dynbuf_t answer;
    fn_db_init(&answer, 256U);
    char message[FEMU_FN_REC_NAME_CAP + 96U];
    (void)snprintf(message, sizeof(message),
                   "INVALID_ARGUMENT : a run of \"%s\" is already queued or running (scheduler.overlap = %s)",
                   fname, overlap == FEMU_SCHED_OVERLAP_SKIP ? "Skip" : "Reject");
    fn_db_puts(&answer, "{\"error\":{\"code\":400,\"message\":");
    fn_db_put_json_str(&answer, message, strlen(message));
    fn_db_puts(&answer, "}}");
    femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request", answer.buf, ka);
    fn_db_free(&answer);
    return;
  }
  femu_i128_t now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  femu_ps_error_t refusal = {0};
  if (!rt_enqueue_schedule_run(rt, def, femu_fn_clock_manual(now), &refusal)) {
    bool rejected = refusal.code != FEMU_PS_OK;
    char message[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + FEMU_FN_REC_NAME_CAP + 128U];
    if (rejected) {
      snprintf(message, sizeof(message), "INVALID_ARGUMENT : %s: %s",
               femu_ps_code_name(refusal.code), femu_ps_error_message(&refusal));
      femu_ps_error_reset(&refusal);
    } else {
      snprintf(message, sizeof(message),
               "RESOURCE_EXHAUSTED : the functions event queue is at capacity; the run of \"%s\" was not enqueued", fname);
    }
    fn_dynbuf_t answer;
    fn_db_init(&answer, 256U);
    fn_db_printf(&answer, "{\"error\":{\"code\":%u,\"message\":", rejected ? 400U : 429U);
    fn_db_put_json_str(&answer, message, strlen(message));
    fn_db_puts(&answer, "}}");
    femu_server_send_conn_json(rt->srv, client_conn, rejected ? 400U : 429U,
                               rejected ? "Bad Request" : "Too Many Requests", answer.buf, ka);
    fn_db_free(&answer);
    return;
  }
  femu_fn_runtime_tick(rt);
  fn_dynbuf_t response;
  fn_db_init(&response, 96U);
  fn_db_puts(&response, "{\"enqueued\":true,\"function\":");
  fn_db_put_json_str(&response, fname, strlen(fname));
  fn_db_puts(&response, "}");
  femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK",
                             response.buf ? response.buf : "{\"enqueued\":true}", ka);
  fn_db_free(&response);
  return;
}

static void rt_control_read(femu_fn_runtime_t *rt, femu_conn_t *conn, uint8_t view, bool keep_alive) {
  if (view == FEMU_FN_VIEW_MISSING) {
    femu_server_send_conn_json(rt->srv, conn, 404U, "Not Found",
                               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", keep_alive);
    return;
  }
  fn_dynbuf_t out;
  fn_db_init(&out, 1024U);
  if (view == FEMU_FN_VIEW_STATUS) {
    rt_runtime_status(rt, &out);
  } else {
    fn_db_puts(&out, "{");
    if (view == FEMU_FN_VIEW_LOGS) rt_worker_logs_json(rt, &out, false);
    else rt_history_json(rt, &out);
    fn_db_puts(&out, "}");
  }
  uint16_t status = out.oom ? 503U : 200U;
  const char *reason = k_reasons[femu_fn_rt_status_index(status)];
  const char *body = out.oom ? "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}" : out.buf;
  if (view == FEMU_FN_VIEW_STATUS) {
    femu_server_send_conn_json(rt->srv, conn, status, reason, body, keep_alive);
  } else {
    femu_server_send_conn_diagnostic_json(rt->srv, conn, status, reason, body, keep_alive);
  }
  fn_db_free(&out);
}

/* A default wait excludes the projects registered when it started, even if ownership later changes. */
static bool rt_await_projects(const femu_session_registry_t *registry, const char *named, femu_await_project_t *rows,
                              size_t *count) {
  uint32_t scope = femu_fn_rt_await_scope(named != NULL, registry != NULL);
  if (scope == 0U) return femu_fn_await_append(rows, FEMU_SESSIONS_MAX, count, femu_slice_from_cstr(named));
  if (scope == 1U) return true;
  for (size_t i = 0U; i < femu_sessions_count(registry); i++) {
    const char *project = femu_sessions_project_at(registry, i);
    if (strcmp(project, femu_sessions_default_project(registry)) == 0) continue;
    if (!femu_fn_await_append(rows, FEMU_SESSIONS_MAX, count, femu_slice_from_cstr(project))) return false;
  }
  return true;
}

static void rt_await_unknown(femu_server_t *srv, femu_conn_t *conn, femu_slice_t session, bool valid_name, bool ka) {
  fn_dynbuf_t message, body;
  fn_db_init(&message, 128U);
  fn_db_init(&body, 192U);
  fn_db_puts(&message, "NOT_FOUND : unknown session");
  if (valid_name) {
    fn_db_puts(&message, " ");
    fn_db_put_json_str(&message, (const char *)session.ptr, session.len);
  }
  fn_db_puts(&body, "{\"error\":{\"code\":404,\"message\":");
  if (!message.oom) fn_db_put_json_str(&body, message.buf, message.len);
  fn_db_puts(&body, "}}");
  if (message.oom || body.oom) {
    femu_server_send_conn_json(srv, conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
  } else {
    femu_server_send_conn_json(srv, conn, 404U, "Not Found", body.buf, ka);
  }
  fn_db_free(&message);
  fn_db_free(&body);
}

void femu_fn_await_idle(femu_server_t *srv, femu_conn_t *client_conn, const femu_http1_req_t *req, femu_slice_t session) {
  bool ka = req->keep_alive;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
    return;
  }
  uint64_t timeout_ms = 30000ULL;
  femu_fn_await_options_t options = {.all = true};
  femu_json_val_t jb;
  if (req->body.len > 0U && femu_json_parse(req->body, &arena, &jb) != FEMU_JSON_OK) {
    femu_arena_destroy(&arena);
    femu_server_send_conn_json(srv, client_conn, 400U, "Bad Request",
                               "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
    return;
  }
  bool named = !femu_slice_eq(session, femu_slice_from_cstr("default"));
  bool valid_name = session.len != 0U && femu_fn_rt_find_byte(session.ptr, 0U, session.len, '/') == session.len;
  const char *project = named && valid_name && srv->sessions != NULL ? femu_sessions_project(srv->sessions, session) : NULL;
  if (named && project == NULL) {
    femu_arena_destroy(&arena);
    rt_await_unknown(srv, client_conn, session, valid_name, ka);
    return;
  }
  if (req->body.len > 0U) {
    uint32_t err = femu_fn_await_decode(rt_task_field(&jb, "scope"), rt_task_field(&jb, "includeBroker"),
                                        rt_task_field(&jb, "compact"), &options);
    if (err != 0U) {
      const char *message = err == 1U
        ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : scope must be all or runnable\"}}"
        : err == 2U
        ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : includeBroker must be a boolean\"}}"
        : "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : compact must be a boolean\"}}";
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(srv, client_conn, 400U, "Bad Request", message, ka);
      return;
    }
    const femu_json_val_t *timeout = rt_task_field(&jb, "timeoutSeconds");
    if (timeout != NULL) {
      double seconds = 30.0;
      if (timeout->kind == FEMU_JSON_INT64) seconds = (double)timeout->u.int64_val;
      if (timeout->kind == FEMU_JSON_UINT64) seconds = (double)timeout->u.uint64_val;
      if (timeout->kind == FEMU_JSON_DOUBLE) seconds = timeout->u.double_val;
      timeout_ms = seconds <= 0.0 ? 0ULL : seconds >= 600.0 ? 600000ULL : (uint64_t)(seconds * 1000.0);
    }
  }
  femu_arena_destroy(&arena);

  femu_await_project_t projects[FEMU_SESSIONS_MAX];
  client_conn->await_idle_project_count = 0U;
  if (options.broker && !rt_await_projects(srv->sessions, project, projects, &client_conn->await_idle_project_count)) {
    femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
    return;
  }
  if (!named) femu_fn_runtime_tick(srv->fn_rt);
  client_conn->await_idle_named = named;
  client_conn->await_idle_scope_all = options.all;
  client_conn->await_idle_compact = options.compact;
  client_conn->await_idle_include_broker = options.broker;
  client_conn->await_idle_keep_alive = ka;
  rt_await_broker_t broker;
  bool idle = rt_await_settled(srv, client_conn, projects, timeout_ms == 0ULL, &broker);
  uint32_t action = femu_fn_rt_wait_action(idle, timeout_ms == 0ULL, client_conn->await_idle_project_count);
  if (action == 0U) {
    rt_reply_await_idle(srv, client_conn, idle, &broker);
    return;
  }
  /* Immediate replies never allocate a retained scope. Only suspended waits own a copy. */
  if (action == 2U) {
    uint64_t bytes;
    bool fits = femu_fn_rt_array_size(client_conn->await_idle_project_count, sizeof(projects[0]), SIZE_MAX, &bytes);
    client_conn->await_idle_projects = fits ? malloc((size_t)bytes) : NULL;
    if (client_conn->await_idle_projects == NULL) {
      femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                                 "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
      return;
    }
    memcpy(client_conn->await_idle_projects, projects, bytes);
  }
  client_conn->paused_await_idle = true;
  client_conn->await_idle_deadline_mono_ms = rt_mono_ms() + timeout_ms;
  femu_server_sync_conn_events(srv, client_conn);
}

static const char *rt_publish_message_error(const femu_json_val_t *message) {
  if (message->kind != FEMU_JSON_OBJECT) return "each message must be an object";
  const femu_json_val_t *data = femu_json_object_get(message, femu_slice_from_cstr("data"));
  if (data != NULL && data->kind != FEMU_JSON_NULL) {
    if (data->kind != FEMU_JSON_STRING) return "data must be a base64 string";
    femu_slice_t value = data->u.str_val;
    size_t body = femu_fn_rt_trim_byte(value.ptr, 0U, value.len, '=');
    if (!femu_fn_data_length(value.len, value.len - body)) return "data must be base64";
    if (!femu_fn_rt_base64_text(value.ptr, body)) return "data must be base64";
  }
  const femu_json_val_t *key = femu_json_object_get(message, femu_slice_from_cstr("orderingKey"));
  if (key != NULL && key->kind != FEMU_JSON_NULL &&
      !femu_fn_order_key(key->kind == FEMU_JSON_STRING, key->kind == FEMU_JSON_STRING ? key->u.str_val.len : 0U))
    return "orderingKey must be a string of at most 1024 bytes";
  const femu_json_val_t *attrs = femu_json_object_get(message, femu_slice_from_cstr("attributes"));
  if (attrs != NULL && attrs->kind != FEMU_JSON_NULL) {
    if (attrs->kind != FEMU_JSON_OBJECT) return "attributes must be an object of strings";
    for (size_t i = 0U; i < attrs->u.object_val.count; i++) {
      if (attrs->u.object_val.members[i].value->kind != FEMU_JSON_STRING)
        return "attributes must be an object of strings";
    }
  }
  return NULL;
}

static const char *rt_trigger_topic(femu_fn_runtime_t *rt, const femu_fn_def_t *def,
                                    char scheduled[FEMU_PS_MAX_ID_LEN + 1U], bool *topic_only) {
  *topic_only = false;
  uint32_t source = femu_fn_rt_topic_source(def->kind, femu_ps_schedule_resources(rt_strict(rt), def->generation));
  if (source == 1U) return def->pubsub_topic;
  if (source == 0U) return NULL;
  *topic_only = source == 2U;
  _Static_assert(sizeof("firebase-schedule--") + sizeof(def->name) + sizeof(def->region) <= FEMU_PS_MAX_ID_LEN + 1U,
                 "A scheduled topic must fit without truncation");
  snprintf(scheduled, FEMU_PS_MAX_ID_LEN + 1U, "firebase-schedule-%s%s%s", def->name,
           *topic_only ? "-" : "", *topic_only ? def->region : "");
  return scheduled;
}

static const char *rt_matching_topic(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_slice_t topic,
                                     char scheduled[FEMU_PS_MAX_ID_LEN + 1U]) {
  bool regional;
  const char *id = rt_trigger_topic(rt, def, scheduled, &regional);
  if (id == NULL || (def->kind == FEMU_FN_TRIG_SCHEDULE && !regional)) return NULL;
  return femu_slice_eq(topic, femu_slice_from_cstr(id)) ? id : NULL;
}

static bool rt_stage_topic(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t topic,
                           const char *msg_id, femu_slice_t data_str, femu_slice_t attrs_json,
                           const femu_slice_t *ordering, const char *pub_time, uint64_t now_ms, femu_i128_t now_ns,
                           bool include_schedules) {
  for (uint32_t fi = 0U; fi < rt->registry.count; fi++) {
    const femu_fn_def_t *def = &rt->registry.defs[fi];
    if (!include_schedules && def->kind == FEMU_FN_TRIG_SCHEDULE) continue;
    char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
    const char *topic_id = rt_matching_topic(rt, def, topic, scheduled);
    if (topic_id == NULL) continue;

    char sub_id[256];
    uint8_t naming = femu_fn_subscription_generation(rt_strict(rt), def->generation);
    femu_fn_pubsub_subscription_id(
        rt->srv->project_id, def->region, def->name, naming, topic_id, sub_id, sizeof(sub_id));

    fn_dynbuf_t ce;
    fn_db_init(&ce, femu_fn_rt_allocation_hint(data_str.len, attrs_json.len, 512U, SIZE_MAX));
    fn_db_printf(&ce,
                 "{\"specversion\":\"1.0\",\"id\":\"%s\","
                 "\"source\":\"//pubsub.googleapis.com/projects/%s/topics/%s\","
                 "\"type\":\"google.cloud.pubsub.topic.v1.messagePublished\","
                 "\"time\":\"%s\",\"data\":{\"message\":{\"messageId\":\"%s\",\"data\":",
                 msg_id,
                 rt->srv->project_id,
                 topic_id,
                 pub_time,
                 msg_id);
    fn_db_put_json_str(&ce, (const char *)data_str.ptr, data_str.len);
    fn_db_puts(&ce, ",\"attributes\":");
    fn_db_append(&ce, (const char *)attrs_json.ptr, attrs_json.len);
    fn_db_printf(&ce, ",\"publishTime\":\"%s\"", pub_time);
    if (ordering != NULL) {
      fn_db_puts(&ce, ",\"orderingKey\":");
      fn_db_put_json_str(&ce, (const char *)ordering->ptr, ordering->len);
    }
    fn_db_printf(&ce, "},\"subscription\":\"projects/%s/subscriptions/%s\"}}", rt->srv->project_id, sub_id);
    bool ok = !ce.oom &&
              femu_fn_outbox_stage_add(
                  &rt->outbox, tx, def, "pubsub", msg_id, ce.buf, ce.len, NULL, 0U, now_ms);
    fn_db_free(&ce);
    const char *type = "google.cloud.pubsub.topic.v1.messagePublished";
    uint64_t metadata = femu_ps_event_metadata((uint32_t)strlen(def->name), (uint32_t)strlen(type), (uint32_t)topic.len);
    if (!ok || !femu_fn_outbox_can_admit(rt->outbox.active_count, tx->count, rt->outbox.active_bytes, tx->bytes + metadata))
      return false;
    tx->bytes += metadata;
    tx->items[tx->count - 1U].retained_metadata_bytes = metadata;
    rt_causal_mark_staged(tx, type, now_ns);
  }
  return true;
}

static bool rt_publish_schedule(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_fn_schedule_time_t schedule,
                                femu_ps_service_t *svc, const char *message_id, femu_fn_outbox_tx_t *tx,
                                femu_ps_error_t *err) {
  char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
  bool regional;
  const char *id = rt_trigger_topic(rt, def, scheduled, &regional);
  if (!regional || id == NULL) return false;
  femu_slice_t topic = femu_slice_from_cstr(id);
  femu_ps_name_t name;
  char full[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//topics/")];
  if (!femu_ps_topic_name_new(femu_slice_from_cstr(rt->srv->project_id), topic, &name, err) ||
      !femu_ps_name_format(&name, "topics", full, sizeof(full))) return false;
  femu_ps_attr_t attr = {.key = femu_slice_from_cstr("scheduled"), .value = femu_slice_from_cstr("true")};
  femu_ps_message_t message = {.attrs = &attr, .attr_count = 1U};
  femu_slice_t chosen = femu_slice_from_cstr(message_id);
  int64_t at = femu_fn_rt_clamp_instant(schedule.at.hi, schedule.at.lo);
  femu_ps_prepared_t *batch = NULL;
  if (!femu_ps_prepare_publish(svc->reg, femu_slice_from_cstr(full), &message, 1U, &chosen, at, &batch, err))
    return false;
  char time[40];
  femu_i128_t delivered = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  rt_format_rfc3339_ms_cut(delivered, time);
  /* The job already owns a reservation. Only its ordinary subscribers need a second delivery. */
  bool ok = !rt->outbox.background_triggers_enabled ||
            rt_stage_topic(rt, tx, topic, message_id, femu_slice_from_cstr(""),
                           femu_slice_from_cstr("{\"scheduled\":\"true\"}"), NULL, time, schedule.now_ms, delivered, false);
  if (ok) ok = femu_ps_commit_prepared(svc->reg, batch, at, NULL, err);
  femu_ps_prepared_free(batch);
  return ok;
}

static bool rt_stage_public_message(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t topic,
                                    const femu_ps_stored_t *stored, const char *time, uint64_t ms, femu_i128_t ns) {
  char id[32];
  if (!femu_fn_rt_message_id(stored->message_id.ptr, stored->message_id.len, (uint8_t *)id, sizeof(id))) return false;
  const femu_ps_message_t *message = &stored->message;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  femu_slice_t encoded;
  fn_dynbuf_t attrs;
  fn_db_init(&attrs, 128U);
  fn_db_puts(&attrs, "{");
  for (size_t i = 0U; i < message->attr_count; i++) {
    const femu_ps_attr_t *attr = &message->attrs[i];
    if (i != 0U) fn_db_puts(&attrs, ",");
    fn_db_put_json_str(&attrs, (const char *)attr->key.ptr, attr->key.len);
    fn_db_puts(&attrs, ":");
    fn_db_put_json_str(&attrs, (const char *)attr->value.ptr, attr->value.len);
  }
  fn_db_puts(&attrs, "}");
  const femu_slice_t *key = message->ordering_key.len ? &message->ordering_key : NULL;
  bool ok = !attrs.oom && femu_base64_std_encode(message->data, &arena, &encoded) == FEMU_CRYPTO_OK &&
            rt_stage_topic(rt, tx, topic, id, encoded, femu_slice_from_bytes((const uint8_t *)attrs.buf, attrs.len),
                           key, time, ms, ns, true);
  fn_db_free(&attrs);
  femu_arena_destroy(&arena);
  return ok;
}

/* No broker state changes until every function has reserved space. Outbox commit cannot fail. */
static bool rt_publish_prepared(void *ctx, femu_ps_registry_t *reg, femu_slice_t name,
                                const femu_ps_prepared_t *batch, int64_t logical,
                                femu_ps_published_t *out, femu_ps_error_t *err) {
  femu_fn_runtime_t *rt = ctx;
  femu_slice_t project, topic;
  bool local = femu_ps_name_split(name, "topics", &project, &topic) &&
               femu_slice_eq(project, femu_slice_from_cstr(rt->srv->project_id));
  bool subscribed = false;
  if (local) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      const femu_fn_def_t *def = &rt->registry.defs[i];
      char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
      if (rt_matching_topic(rt, def, topic, scheduled) != NULL) {
        subscribed = true;
        break;
      }
    }
  }
  if (!femu_ps_stage_events(rt->outbox.background_triggers_enabled, local, subscribed))
    return femu_ps_commit_prepared(reg, batch, logical, out, err);

  femu_i128_t ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t ms = rt_now_virtual_ms(rt);
  char time[40];
  rt_format_rfc3339_ms_cut(ns, time);
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  size_t count;
  femu_ps_stored_t *const *records = femu_ps_prepared_messages(batch, &count);
  for (size_t i = 0U; i < count; i++) {
    if (!rt_stage_public_message(rt, &tx, topic, records[i], time, ms, ns)) {
      femu_fn_outbox_stage_abort(&tx);
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "Functions topic-trigger admission was exhausted");
    }
  }
  if (!femu_ps_commit_prepared(reg, batch, logical, out, err)) {
    femu_fn_outbox_stage_abort(&tx);
    return false;
  }
  rt_commit_trigger_batch(rt, &tx);
  return true;
}

bool femu_fn_runtime_handle_control_http1(femu_fn_runtime_t *rt,
                                          femu_conn_t *client_conn,
                                          const femu_http1_req_t *req) {
  if (!rt || !rt->srv || rt->shutting_down) return false;
  bool ka = req->keep_alive;
  femu_slice_t m = req->method;

  static const char functions[] = "/v1/sessions/default/functions";
  size_t offset, length;
  bool functions_path = femu_fn_rt_has_prefix(req->path_raw.ptr, req->path_raw.len, RT_LIT(functions));
  uint32_t route = femu_fn_rt_control_path(req->path_raw.ptr, req->path_raw.len, sizeof(functions) - 1U,
                                           functions_path, femu_fn_rt_bytes_eq(m.ptr, m.len, RT_LIT("GET")),
                                           femu_fn_rt_bytes_eq(m.ptr, m.len, RT_LIT("POST")), &offset, &length);
  if (route == 1U) {
    uint8_t view = femu_fn_control_view(req->path_raw.ptr + offset, length);
    rt_control_read(rt, client_conn, view, ka);
    return true;
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) return false;

  if (route == 2U) {
    femu_slice_t tail = femu_slice_from_bytes(req->path_raw.ptr + offset, length);
    rt_manual_run(rt, client_conn, req, tail, &arena);
    femu_arena_destroy(&arena);
    return true;
  }

  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  if (femu_rest_split_and_decode_path(req->path_raw, &arena, &rp) != FEMU_WIRE_OK) {
    femu_arena_destroy(&arena);
    return false;
  }

  /* 2. `POST /v1/sessions/{session}/clock:runDue` */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 4U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      rt->srv->sessions != NULL && femu_sessions_project(rt->srv->sessions, rp.segments[2]) != NULL &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("clock")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("runDue"))) {
    femu_json_val_t body = {0};
    bool valid = req->body.len == 0U || femu_json_parse_preserve_number_kinds(req->body, &arena, &body) == FEMU_JSON_OK;
    const femu_json_val_t *value = valid ? femu_json_object_get(&body, femu_slice_from_cstr("budget")) : NULL;
    int64_t budget = !value ? 1000 : value->kind == FEMU_JSON_INT64 ? value->u.int64_val : 0;
    femu_arena_destroy(&arena);
    if (!valid) {
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
      return true;
    }
    if (!femu_fn_timer_budget(budget)) {
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : budget must be 1..10000\"}}", ka);
      return true;
    }
    uint32_t refused = femu_fn_rt_drain_refusal(rt->is_python, rt->srv->functions_timers_virtual, rt->clock_report != NULL,
                                                rt->hello_received, rt->stdin_fd >= 0);
    if (refused == 1U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"virtual application timers are disabled\"}}", ka);
      return true;
    }
    if (refused == 2U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"application timer drain unavailable\"}}", ka);
      return true;
    }
    char command[144];
    snprintf(rt->clock_invocation, sizeof(rt->clock_invocation), "rundue-%" PRIu64, ++rt->clock_request);
    snprintf(command, sizeof(command), "{\"type\":\"clock:runDue\",\"invocationId\":\"%s\",\"budget\":%" PRId64 "}",
             rt->clock_invocation, budget);
    fn_dynbuf_t report;
    fn_db_init(&report, 0U);
    rt->clock_report = &report;
    rt->clock_failed = false;
    rt->waiting_clock_ran = true;
    if (rt_send_ipc_json(rt, command, strlen(command))) {
      uint64_t deadline = rt_mono_ms() + 5000ULL;
      while (!rt_is_stopping(rt) && rt->waiting_clock_ran && rt_mono_ms() < deadline) {
        if (rt->stdout_fd >= 0) rt_on_stdout_readable(rt);
        if (!rt->waiting_clock_ran || rt_is_stopping(rt)) break;
        femu_server_pump_reentrant_once(rt->srv, 5);
      }
    }
    rt->waiting_clock_ran = false;
    rt->clock_report = NULL;
    if (femu_fn_timer_success(report.oom, report.len == 0U, rt->clock_failed)) {
      femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", report.buf, ka);
    } else if (report.oom || report.len == 0U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"application timer drain failed\"}}", ka);
    } else {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable", report.buf, ka);
    }
    fn_db_free(&report);
    return true;
  }

  /* 3. Hub & Control background trigger toggles:
   *    `PUT /functions/disableBackgroundTriggers`, `PUT /functions/enableBackgroundTriggers`,
   *    `PUT /v1/sessions/default/functions/disableBackgroundTriggers`, `.../enableBackgroundTriggers` */
  bool is_hub_toggle =
      (rp.segment_count == 2U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("functions")) &&
       rp.custom_method.len == 0U);
  bool is_sess_toggle =
      (rp.segment_count == 5U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
       femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
       femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
       femu_slice_eq(rp.segments[3], femu_slice_from_cstr("functions")) &&
       rp.custom_method.len == 0U);
  if (femu_slice_eq(m, femu_slice_from_cstr("PUT")) && (is_hub_toggle || is_sess_toggle)) {
    femu_slice_t leaf = is_hub_toggle ? rp.segments[1] : rp.segments[4];
    if (femu_slice_eq(leaf, femu_slice_from_cstr("disableBackgroundTriggers")) ||
        femu_slice_eq(leaf, femu_slice_from_cstr("enableBackgroundTriggers"))) {
      bool enable = femu_slice_eq(leaf, femu_slice_from_cstr("enableBackgroundTriggers"));
      femu_arena_destroy(&arena);
      if (rt) {
        femu_fn_runtime_set_background_triggers(rt, enable);
      }
      femu_server_send_conn_json(
          rt->srv,
          client_conn,
          200U,
          "OK",
          enable ? "{\"enabled\":true,\"backgroundTriggersEnabled\":true}"
                 : "{\"enabled\":false,\"backgroundTriggersEnabled\":false}",
          ka);
      return true;
    }
  }

  if (!rt) {
    femu_arena_destroy(&arena);
    return false;
  }

  /* 8. `POST /v1/sessions/default/pubsub/topics/{topic}:publish` */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 6U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("pubsub")) &&
      femu_slice_eq(rp.segments[4], femu_slice_from_cstr("topics")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("publish"))) {
    femu_json_val_t jb;
    const femu_json_val_t *messages = NULL;
    if (femu_json_parse_preserve_number_kinds(req->body, &arena, &jb) == FEMU_JSON_OK)
      messages = femu_json_object_get(&jb, femu_slice_from_cstr("messages"));
    bool array = messages != NULL && messages->kind == FEMU_JSON_ARRAY;
    size_t msg_cnt = array ? messages->u.array_val.count : 0U;
    const femu_json_val_t *single_arr = array ? messages->u.array_val.items : NULL;
    const char *error = array ? NULL : "messages must be an array";
    for (size_t mi = 0U; mi < msg_cnt && error == NULL; mi++)
      error = rt_publish_message_error(&single_arr[mi]);
    femu_slice_t topic = rp.segments[5];
    if (error == NULL && !femu_fn_rt_text_within(true, topic.len, 255U)) error = "topic must be 1..=255 characters";
    if (error != NULL) {
      char reply[192];
      (void)snprintf(reply, sizeof(reply), "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : %s\"}}", error);
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request", reply, ka);
      return true;
    }
    if (msg_cnt == 0U) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", "{\"messageIds\":[]}", ka);
      return true;
    }

    /* Resolve every message before reserving IDs or staging any event. */
    uint64_t bytes;
    bool fits = femu_fn_rt_array_size(msg_cnt, sizeof(femu_slice_t), SIZE_MAX, &bytes);
    femu_slice_t *payloads = fits ? femu_arena_alloc(&arena, (size_t)bytes) : NULL;
    bool prepared = payloads != NULL;
    for (size_t mi = 0U; prepared && mi < msg_cnt; mi++) {
      const femu_json_val_t *data = femu_json_object_get(&single_arr[mi], femu_slice_from_cstr("data"));
      const femu_json_val_t *json = femu_json_object_get(&single_arr[mi], femu_slice_from_cstr("json"));
      if (femu_fn_use_json(data == NULL, data != NULL && data->kind == FEMU_JSON_NULL, json != NULL)) {
        femu_slice_t bytes;
        prepared = femu_json_write(json, &arena, &bytes) == FEMU_JSON_OK &&
                   femu_base64_std_encode(bytes, &arena, &payloads[mi]) == FEMU_CRYPTO_OK;
      } else {
        payloads[mi] = data != NULL && data->kind == FEMU_JSON_STRING ? data->u.str_val : femu_slice_from_cstr("");
      }
    }
    if (!prepared) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error",
                                 "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return true;
    }

    femu_i128_t now_ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
    char pub_time[40];
    rt_format_rfc3339_ms_cut(now_ns, pub_time);
    uint64_t now_ms = rt_now_virtual_ms(rt);

    fn_dynbuf_t resp_ids;
    fn_db_init(&resp_ids, 128U);
    fn_db_puts(&resp_ids, "{\"messageIds\":[");

    femu_fn_outbox_tx_t pub_tx;
    femu_fn_outbox_stage_begin(&pub_tx);
    uint64_t trial_seq = rt->pubsub_message_position;

    for (size_t mi = 0U; mi < msg_cnt; mi++) {
      const femu_json_val_t *mobj = &single_arr[mi];
      char msg_id[32];
      trial_seq = femu_fn_message_advance(trial_seq, rt->pubsub_message_step);
      femu_ps_message_id(femu_fn_message_counter(trial_seq), msg_id);
      if (mi > 0U) fn_db_puts(&resp_ids, ",");
      fn_db_put_json_str(&resp_ids, msg_id, strlen(msg_id));

      if (!rt->outbox.background_triggers_enabled) {
        continue;
      }

      const femu_json_val_t *jattrs = femu_json_object_get(mobj, femu_slice_from_cstr("attributes"));
      const femu_json_val_t *jord = femu_json_object_get(mobj, femu_slice_from_cstr("orderingKey"));
      femu_slice_t data_str = payloads[mi];
      femu_slice_t attrs_json = femu_slice_from_cstr("{}");
      if (jattrs && jattrs->kind == FEMU_JSON_OBJECT) {
        (void)femu_json_write(jattrs, &arena, &attrs_json);
      }

      const femu_slice_t *ordering = jord && jord->kind == FEMU_JSON_STRING ? &jord->u.str_val : NULL;
      if (!rt_stage_topic(rt, &pub_tx, topic, msg_id, data_str, attrs_json, ordering, pub_time, now_ms, now_ns, true)) {
        femu_fn_outbox_stage_abort(&pub_tx);
        fn_db_free(&resp_ids);
        femu_arena_destroy(&arena);
        femu_server_send_conn_json(
            rt->srv,
            client_conn,
            429U,
            "Too Many Requests",
            "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"EventOutbox capacity exhausted\"}}",
            ka);
        return true;
      }
    }
    fn_db_puts(&resp_ids, "]}");
    if (resp_ids.oom) {
      femu_fn_outbox_stage_abort(&pub_tx);
      fn_db_free(&resp_ids);
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
      return true;
    }
    rt_commit_trigger_batch(rt, &pub_tx);
    rt->pubsub_message_position = trial_seq;
    femu_arena_destroy(&arena);
    femu_fn_runtime_tick(rt);
    femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", resp_ids.buf, ka);
    fn_db_free(&resp_ids);
    return true;
  }

  /* 9. `POST /v1/sessions/default/appCheck:mintToken` (an RS256 App Check token for tests) */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 4U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("appCheck")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("mintToken"))) {
    femu_slice_t app_id = femu_slice_from_cstr("1:000000000000:web:fireemu");
    femu_slice_t proj_id = femu_slice_from_cstr(rt->srv->project_id);
    int64_t ttl_sec = 3600;
    int64_t iat_off_sec = 0;

    if (req->body.len > 0U) {
      femu_json_val_t jb;
      if (femu_json_parse(req->body, &arena, &jb) != FEMU_JSON_OK || jb.kind != FEMU_JSON_OBJECT) {
        femu_arena_destroy(&arena);
        femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                   "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return true;
      }
      const femu_json_val_t *japp = femu_json_object_get(&jb, femu_slice_from_cstr("appId"));
      if (japp) {
        bool text = japp->kind == FEMU_JSON_STRING;
        if (!femu_fn_rt_text_within(text, text ? japp->u.str_val.len : 0U, 128U)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        app_id = japp->u.str_val;
      }
      const femu_json_val_t *jproj = femu_json_object_get(&jb, femu_slice_from_cstr("projectId"));
      if (jproj) {
        bool text = jproj->kind == FEMU_JSON_STRING;
        if (!femu_fn_rt_text_within(text, text ? jproj->u.str_val.len : 0U, 63U)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        proj_id = jproj->u.str_val;
      }
      const femu_json_val_t *jttl = femu_json_object_get(&jb, femu_slice_from_cstr("ttlSeconds"));
      if (jttl) {
        bool whole = jttl->kind == FEMU_JSON_INT64;
        if (!femu_fn_rt_week_seconds(whole, whole ? jttl->u.int64_val : 0)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        ttl_sec = jttl->u.int64_val;
      }
      const femu_json_val_t *jiatoff = femu_json_object_get(&jb, femu_slice_from_cstr("iatOffsetSeconds"));
      if (jiatoff) {
        bool whole = jiatoff->kind == FEMU_JSON_INT64;
        if (!femu_fn_rt_week_seconds(whole, whole ? jiatoff->u.int64_val : 0)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        iat_off_sec = jiatoff->u.int64_val;
      }
    }

    femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
    int64_t now_ms_s = rt_i128_to_epoch_ms(now_inst);
    int64_t now_sec = femu_fn_rt_floor_seconds(now_ms_s);
    int64_t iat = now_sec + iat_off_sec;
    int64_t exp = iat + ttl_sec;

    /* Signed by the App Check module with this process's RS256 key, so the token verifies exactly like one the
     * debug-token exchange issued (the app is registered on first use, in a project of its own if needed). */
    femu_slice_t jwt_tok = femu_slice_from_bytes(NULL, 0U);
    if (!femu_appcheck_mint_test_token(rt->srv->services.appcheck, proj_id, app_id, iat, exp, &arena, &jwt_tok)) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                 "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"the App Check "
                                 "registry refused this app or project\"}}",
                                 ka);
      return true;
    }

    fn_dynbuf_t out;
    fn_db_init(&out, femu_fn_rt_allocation_hint(jwt_tok.len, app_id.len, 128U, SIZE_MAX));
    fn_db_puts(&out, "{\"token\":");
    fn_db_put_json_str(&out, (const char *)jwt_tok.ptr, jwt_tok.len);
    fn_db_puts(&out, ",\"appId\":");
    fn_db_put_json_str(&out, (const char *)app_id.ptr, app_id.len);
    fn_db_printf(&out, ",\"ttl\":\"%" PRId64 "s\",\"expireTimeMs\":%" PRId64 "}", ttl_sec, exp * 1000);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", out.buf ? out.buf : "{}", ka);
    fn_db_free(&out);
    return true;
  }

  femu_arena_destroy(&arena);
  return false;
}

static bool rt_locate_runner_script(const char *override_path, char *out_buf, size_t out_cap) {
  if (override_path && override_path[0] != '\0') {
    if (access(override_path, R_OK) == 0) {
      char *rp = realpath(override_path, NULL);
      if (rp) {
        snprintf(out_buf, out_cap, "%s", rp);
        free(rp);
        return true;
      }
    }
    return false;
  }
  femu_runner_location_t runner;
  femu_find_runner(&runner);
  if (!runner.source || !femu_fn_rt_printed((int64_t)strlen(runner.path), out_cap))
    return false;
  strcpy(out_buf, runner.path);
  return true;
}

static bool rt_read_configured_manifest(const char *path, fn_dynbuf_t *text, char *err, size_t err_cap) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) {
    snprintf(err, err_cap, "functions manifest %s: %s", path, strerror(errno));
    return false;
  }
  fn_db_init(text, 4096U);
  char chunk[4096];
  size_t size;
  while (!text->oom && (size = fread(chunk, 1U, sizeof(chunk), file)) != 0U) {
    if (!femu_fn_rt_items_fit(text->len, size, 1U, FEMU_FN_MAX_FRAME_BYTES)) {
      snprintf(err, err_cap, "functions manifest %s: file too large", path);
      fclose(file);
      return false;
    }
    fn_db_append(text, chunk, size);
  }
  bool ok = !text->oom && !ferror(file);
  if (!ok) snprintf(err, err_cap, "functions manifest %s: could not read content", path);
  fclose(file);
  return ok;
}

/* The broker remains private until startup succeeds. Server teardown discards any partial registry on failure. */
static bool rt_provision_pubsub(femu_fn_runtime_t *rt, char *err_buf, size_t err_cap) {
  femu_ps_service_t *svc = femu_ps_port_service(rt->srv);
  if (svc == NULL) return true;
  femu_slice_t project = femu_slice_from_cstr(rt->srv->project_id);
  femu_ps_error_t err = {0};
  for (uint32_t i = 0U; i < rt->registry.count; ++i) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
    bool topic_only;
    const char *topic_id = rt_trigger_topic(rt, def, scheduled, &topic_only);
    if (topic_id == NULL) continue;

    femu_ps_name_t topic_name;
    char topic[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//topics/")];
    if (!femu_ps_topic_name_new(project, femu_slice_from_cstr(topic_id), &topic_name, &err) ||
        !femu_ps_name_format(&topic_name, "topics", topic, sizeof(topic))) goto fail;
    femu_ps_topic_t target = {.name = femu_slice_from_cstr(topic)};
    bool exists = femu_ps_registry_topic_exists(svc->reg, target.name);
    if (topic_only) {
      if (!exists && !femu_ps_registry_create_topic(svc->reg, &target, &err)) goto fail;
      continue;
    }

    char id[FEMU_PS_MAX_ID_LEN + 1U];
    uint8_t naming = femu_fn_subscription_generation(rt_strict(rt), def->generation);
    femu_fn_pubsub_subscription_id(rt->srv->project_id, def->region, def->name, naming, topic_id, id, sizeof(id));
    femu_ps_name_t sub_name;
    char subscription[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//subscriptions/")];
    if (!femu_ps_subscription_name_new(project, femu_slice_from_cstr(id), &sub_name, &err) ||
        !femu_ps_name_format(&sub_name, "subscriptions", subscription, sizeof(subscription))) goto fail;
    femu_ps_subscription_config_t config = {.name = femu_slice_from_cstr(subscription), .topic = target.name,
                                             .ack_deadline_seconds = FEMU_PS_DEFAULT_ACK_DEADLINE_SECONDS};
    femu_slice_t existing = femu_ps_registry_reported_topic(svc->reg, config.name);
    uint8_t action = femu_ps_provision_action(exists, existing.len != 0U, femu_slice_eq(existing, target.name));
    if (action == FEMU_PS_PROVISION_CONFLICT) {
      femu_ps_fail(&err, FEMU_PS_FAILED_PRECONDITION, "subscription already targets a different topic");
      goto fail;
    }
    if (action == FEMU_PS_PROVISION_BOTH && !femu_ps_registry_create_topic(svc->reg, &target, &err)) goto fail;
    if (action != FEMU_PS_PROVISION_REUSE && !femu_ps_registry_create_subscription(svc->reg, &config, &err)) goto fail;
    if (!femu_ps_registry_mark_function_subscription(svc->reg, config.name, &err)) goto fail;
    continue;

  fail:
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "function %s cannot provision Pub/Sub topic %s: %s",
                                    def->name, topic_id, err.message ? err.message : "out of memory");
    femu_ps_error_reset(&err);
    return false;
  }
  return true;
}

femu_fn_runtime_t *femu_fn_runtime_create(femu_server_t *srv,
                                          const char *functions_dir,
                                          const struct femu_fn_codebase *codebases, size_t codebase_count,
                                          const char *runtime,
                                          const char *ignore,
                                          const char *runner_script_override,
                                          char *const *runner,
                                          const char *manifest_path,
                                          const uint64_t *message_seed,
                                          char *err_buf,
                                          size_t err_cap) {
  if (!srv || (codebase_count && !codebases) || !functions_dir || functions_dir[0] == '\0') return NULL;

  if (codebase_count > 1 && manifest_path) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "functions.manifest requires a single selected codebase");
    return NULL;
  }
  if (!femu_functions_runtime_supported(runtime)) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "unsupported runtime %s", runtime);
    return NULL;
  }
  char *abs_dir = realpath(functions_dir, NULL);
  if (!abs_dir) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "functions directory not found: %s", functions_dir);
    return NULL;
  }

  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)calloc(1U, sizeof(femu_fn_runtime_t));
  if (!rt) {
    free(abs_dir);
    return NULL;
  }
  uint64_t seed;
  if (message_seed != NULL) seed = *message_seed;
  else if (!femu_crypto_random_bytes((uint8_t *)&seed, sizeof(seed))) {
    free(abs_dir);
    free(rt);
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "cannot initialize Functions message IDs");
    return NULL;
  }
  uint64_t state = femu_fn_rt_message_mix(&seed);
  /* Reduce before adding two so the all-ones word cannot overflow. */
  rt->pubsub_message_step = femu_fn_rt_message_step(femu_fn_rt_message_mix(&state), FEMU_PS_MESSAGE_ID_SPAN);
  rt->pubsub_message_position = femu_fn_rt_message_mix(&state) % FEMU_PS_MESSAGE_ID_SPAN;
  rt->schedule_suffix = femu_fn_rt_message_mix(&state) % 10000000000000000ULL;
  rt->srv = srv;
  snprintf(rt->functions_dir, sizeof(rt->functions_dir), "%s", abs_dir);
  free(abs_dir);

  rt->worker_pid = -1;
  rt->worker_pgid = -1;
  rt->stdin_fd = -1;
  rt->stdout_fd = -1;
  rt->stderr_fd = -1;
  for (uint32_t i = 0U; i < FEMU_FN_MAX_HTTP_PROXIES; i++) {
    rt->proxies[i].fd = -1;
  }


  snprintf(rt->python_ignore, sizeof rt->python_ignore, "%s", ignore && *ignore ? ignore : "[]");
  rt->is_python = codebase_count <= 1 && !runner && !runner_script_override && femu_functions_python(rt->functions_dir, runtime);
  if (rt->is_python) {
    char detail[FEMU_FN_STARTUP_ERROR_CAP];
    if (!femu_python_preflight(functions_dir, runtime, &rt->python, detail, sizeof detail)) {
      if (err_buf && err_cap) snprintf(err_buf, err_cap, "the Functions codebase \"%s\": %s", codebase_count ? codebases->name : "default", detail);
      free(rt);
      return NULL;
    }
    if (!femu_find_python_runner(rt->runner_script, detail, sizeof detail)) {
      if (err_buf && err_cap) snprintf(err_buf, err_cap, "the Functions codebase \"%s\": %s", codebase_count ? codebases->name : "default", detail);
      free(rt);
      return NULL;
    }
  } else if ((runner == NULL || runner_script_override != NULL || codebase_count > 1) &&
      !rt_locate_runner_script(runner_script_override, rt->runner_script, sizeof(rt->runner_script))) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "femu_runner.mjs not found");
    free(rt);
    return NULL;
  }

  const char *script = strrchr(rt->runner_script, '/');
  rt->supervise_sources = femu_fn_rt_supervises(rt->is_python, codebase_count, runner != NULL,
                                                script && !strcmp(script + 1, "femu_runner.mjs"));
  if (femu_fn_rt_codebases_refused(codebase_count, FEMU_FN_CODEBASE_LIMIT, rt->supervise_sources)) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "multiple codebases require the bundled supervisor");
    free(rt);
    return NULL;
  }
  rt->source_count = codebase_count ? codebase_count : 1;
  for (size_t i = 0; i < rt->source_count; ++i) {
    const femu_fn_codebase_t *base = codebase_count ? &codebases[i] : NULL;
    const char *source = base ? base->source : functions_dir;
    const char *declared = base ? base->runtime : runtime;
    strcpy(rt->sources[i].name, base ? base->name : "default");
    snprintf(rt->sources[i].runtime, sizeof rt->sources[i].runtime, "%s", declared ? declared : "");
    if (!realpath(source, rt->sources[i].path) || !femu_functions_runtime_supported(declared)) {
      if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing source or unsupported runtime for codebase %s", rt->sources[i].name);
      free(rt);
      return NULL;
    }
    rt->sources[i].python = rt->is_python || (codebase_count > 1 && !runner && femu_functions_python(source, declared));
    if (rt->sources[i].python && !rt->is_python) {
      char detail[FEMU_FN_STARTUP_ERROR_CAP] = "Python virtual timers are unavailable";
      femu_python_env_t env;
      if (srv->functions_timers_virtual || !femu_python_preflight(source, declared, &env, detail, sizeof detail) ||
          !femu_find_python_runner(rt->python_script, detail, sizeof detail)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "the Functions codebase \"%s\": %s", rt->sources[i].name, detail);
        free(rt);
        return NULL;
      }
    }
    const char *patterns = base ? base->ignore : ignore;
    snprintf(rt->sources[i].ignore, sizeof rt->sources[i].ignore, "%s", patterns && *patterns ? patterns : "[]");
  }
  rt->functions_source = strdup(functions_dir);
  if (rt->functions_source == NULL) {
    free(rt);
    return NULL;
  }
  femu_fn_env_init(&rt->user_env);
  femu_fn_registry_init(&rt->registry);
  femu_fn_outbox_init(&rt->outbox);
  femu_btree_init(&rt->task_tombstone_index);
  rt->outbox.task_name_retired = rt_task_record_retired_name;
  rt->outbox.task_name_context = rt;

  if (runner != NULL && runner_script_override == NULL) {
    while (runner[rt->runner_argc] != NULL) rt->runner_argc++;
    bool inspect = rt->srv->services.profile.functions_inspector[0] != 0;
    if (inspect) rt->runner_argc++;
    rt->runner_argv = calloc(rt->runner_argc + 5U, sizeof(*rt->runner_argv));
    if (rt->runner_argv == NULL || rt->runner_argc == 0U) {
      femu_fn_runtime_destroy(rt);
      return NULL;
    }
    for (size_t i = 0U; i < rt->runner_argc; i++) {
      uint64_t from = femu_fn_rt_runner_arg(i, inspect);
      rt->runner_argv[i] = strdup(from == 0U ? rt->srv->services.profile.functions_inspector : runner[from - 1U]);
      if (rt->runner_argv[i] == NULL) {
        femu_fn_runtime_destroy(rt);
        return NULL;
      }
    }
    rt->runner_argv[rt->runner_argc] = "--source";
    rt->runner_argv[rt->runner_argc + 1U] = rt->functions_dir;
    rt->runner_argv[rt->runner_argc + 2U] = "--codebase";
    rt->runner_argv[rt->runner_argc + 3U] = rt->sources[0].name;
  }

  if (manifest_path != NULL && !rt_read_configured_manifest(manifest_path, &rt->configured_manifest, err_buf, err_cap)) {
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  if (!rt->is_python && !rt->supervise_sources && !femu_fn_dotenv_load_dir(rt->functions_dir, srv->project_id, &rt->user_env, err_buf, err_cap)) {
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  /* Create 0700 isolated credential sandbox so worker SDKs never leak host ADC / gcloud credentials! */
  snprintf(rt->sandbox_dir, sizeof(rt->sandbox_dir), "/tmp/fireemu-fn-sbx-XXXXXX");
#ifdef _WIN32
  if (!femu_win_temp(rt->sandbox_dir, sizeof(rt->sandbox_dir))) {
#else
  if (!mkdtemp(rt->sandbox_dir)) {
#endif
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "mkdtemp failed");
    rt->sandbox_dir[0] = '\0';
    femu_fn_runtime_destroy(rt);
    return NULL;
  }
  (void)chmod(rt->sandbox_dir, 0700);
  char gc_dir[320];
  char nocred_file[320];
  snprintf(gc_dir, sizeof(gc_dir), "%s/gcloud", rt->sandbox_dir);
  snprintf(nocred_file, sizeof(nocred_file), "%s/no-credentials.json", rt->sandbox_dir);
  (void)mkdir(gc_dir, 0700);
  FILE *nf = fopen(nocred_file, "wb");
  if (nf) {
    (void)fwrite("{}", 1U, 2U, nf);
    fclose(nf);
  }

  srv->fn_rt = rt;
  srv->admission_closed_for_startup = true;
  bool worker_ready = rt_spawn_worker(rt, err_buf, err_cap) && rt_wait_for_hello(rt, 15000ULL, err_buf, err_cap);
  if (!worker_ready || !rt_provision_pubsub(rt, err_buf, err_cap)) {
    srv->admission_closed_for_startup = false;
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  /* Register two-phase cross-service trigger & Blocking Auth callbacks on `srv->services` */
  femu_ps_service_t *broker = femu_ps_port_service(srv);
  if (broker) {
    broker->bridge_ctx = rt;
    broker->publish_prepared = rt_publish_prepared;
  }
  srv->services.trigger_ctx = rt;
  srv->services.on_fs_stage_mutated = rt_cb_fs_stage_mutated;
  srv->services.on_st_stage_event = rt_cb_st_stage_event;
  srv->services.on_auth_blocking = rt_cb_auth_blocking;
  srv->services.on_auth_blocking_policy = rt_cb_auth_blocking_policy;
  srv->services.on_auth_stage_event = rt_cb_auth_stage_event;
  srv->services.on_trigger_batch_commit = rt_cb_trigger_batch_commit;
  srv->services.on_trigger_batch_abort = rt_cb_trigger_batch_abort;
  srv->admission_closed_for_startup = false;
  return rt;
}

void femu_fn_runtime_set_background_triggers(femu_fn_runtime_t *rt, bool enabled) {
  rt->outbox.background_triggers_enabled = enabled;
  if (!enabled) rt_auth_pending_clear(rt);
}

void femu_fn_runtime_destroy(femu_fn_runtime_t *rt) {
  if (!rt) return;
  rt->shutting_down = true;
  femu_ps_service_t *broker = rt->srv ? femu_ps_port_service(rt->srv) : NULL;
  if (broker && broker->bridge_ctx == rt) {
    broker->bridge_ctx = NULL;
    broker->publish_prepared = NULL;
  }
  rt_cb_trigger_batch_abort(rt);
  rt_abort_all_http_proxies(rt, false);
  if (rt->srv) {
    for (size_t i = 0U; i < rt->srv->max_conns; i++) {
      if (femu_fn_rt_conn_waits(rt->srv->conns[i].active, rt->srv->conns[i].paused_await_idle)) {
        free(rt->srv->conns[i].await_idle_projects);
        rt->srv->conns[i].await_idle_projects = NULL;
        rt->srv->conns[i].paused_await_idle = false;
      }
    }
  }
  rt_stop_worker(rt);
  if (rt->srv) {
    if (rt->srv->fn_rt == rt) {
      rt->srv->fn_rt = NULL;
    }
    rt->srv->services.trigger_ctx = NULL;
    rt->srv->services.on_fs_stage_mutated = NULL;
    rt->srv->services.on_st_stage_event = NULL;
    rt->srv->services.on_auth_blocking = NULL;
    rt->srv->services.on_auth_blocking_policy = NULL;
    rt->srv->services.on_auth_stage_event = NULL;
    rt->srv->services.on_trigger_batch_commit = NULL;
    rt->srv->services.on_trigger_batch_abort = NULL;
  }
  if (rt->runner_argv != NULL) {
    for (size_t i = 0U; i < rt->runner_argc; i++) free(rt->runner_argv[i]);
    free(rt->runner_argv);
  }
  free(rt->functions_source);
  fn_db_free(&rt->configured_manifest);
  femu_worker_logs_destroy(&rt->worker_logs);
  femu_ui_history_destroy(&rt->ui_history);
  femu_ui_history_destroy(&rt->ui_dead_letters);
  free(rt->ipc_wbuf);
  free(rt->frame_body_buf);
  femu_fn_registry_destroy(&rt->registry);
  rt_task_stats_clear(rt);
  free(rt->task_statistics);
  free(rt->task_definitions);
  rt_task_tombstones_clear(rt);
  rt_auth_pending_clear(rt);
  femu_fn_outbox_destroy(&rt->outbox);
  free(rt->pending_manifest);
  free(rt->python_manifest);
  femu_fn_env_destroy(&rt->user_env);
  if (rt->sandbox_dir[0] != '\0') {
    char gc_dir[320];
    char nocred_file[320];
    snprintf(gc_dir, sizeof(gc_dir), "%s/gcloud", rt->sandbox_dir);
    snprintf(nocred_file, sizeof(nocred_file), "%s/no-credentials.json", rt->sandbox_dir);
    (void)unlink(nocred_file);
    (void)rmdir(gc_dir);
    (void)rmdir(rt->sandbox_dir);
  }
  free(rt);
}

#endif /* !C2PULSE */
