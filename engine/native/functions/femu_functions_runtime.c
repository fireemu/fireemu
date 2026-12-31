#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "femu_spawn.h"
#include "femu_functions_pal.h"
#include "femu_auth_blocking.h"
#include "femu_key_index.h"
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
#include "femu_fn_task_timeout.h"
#include "femu_functions_task_route.h"
#include "femu_functions_runtime.h"
#include "femu_capacity.h"
#include "femu_firebase_json.h"
#include "femu_fn_database.h"
#include "femu_rtdb_sse_value.h"
#include "femu_rtdb_key.h"
#include "femu_functions_worker_logs.h"
#include "femu_logging_emulator.h"
#include "femu_functions_ui_history.h"
#include "femu_functions_activity.h"
#include "femu_functions_event_trace.h"
#include "femu_fn_node_start.h"
#include "femu_fn_runtime_rules.h"
#include "femu_fn_profile.h"
#include "femu_diagnostic_policy.h"
#include "femu_diagnostic.h"
#include "femu_fn_runtime_policy.h"
#include "femu_fn_runtime_task_policy.h"
#include "femu_fn_runtime_decimal.h"
#include "femu_fn_runtime_delivery.h"
#include "femu_fn_auth_event.h"
#include "femu_fn_startup_text.h"
#include "femu_fn_task_batch.h"
#include "femu_fn_task_url.h"
#include "femu_fn_runtime_worker_policy.h"
#include "femu_fn_runtime_schedule.h"
#include "femu_svc_decimal.h"
#include "femu_decimal_scan.h"

#include "femu_fn_worker_endpoints.h"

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
#define RT_MAX_LATE_EVENTS 4096U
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
#include <dirent.h>
#include <sys/types.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>

#include "femu_appcheck.h"
#include "femu_authcfg_ac_endpoints.h"
#include "femu_config_port_source.h"
#include "femu_auth_keys.h"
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
  bool has_secrets;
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

/* The finished batch operations a repeated `requestId` or a read gets back, bounded in number and in bytes. */
enum { RT_TASK_OPERATIONS = 64, RT_TASK_OPERATION_ID = 36 };
#define RT_TASK_OPERATION_BYTES (64U * 1024U * 1024U)

typedef struct {
  char *text;      /* The queue's resource name, the operation's id and its JSON. */
  size_t location; /* The queue's name up to its location. */
  size_t queue;
  size_t length;
} rt_task_operation_t;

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
  char name[FEMU_FN_REC_NAME_CAP];
  char region[64];
  femu_fn_ordering_t ordering;
  uint64_t sequence;
  uint32_t attempt;
  bool task;
  bool has_secrets;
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

typedef struct {
  char name[FEMU_FN_REC_NAME_CAP];
  char region[64];
} rt_auth_target_t;

typedef struct rt_auth_pending {
  struct rt_auth_pending *next;
  femu_i128_t at;
  femu_fn_auth_event_t kind;
  uint32_t count;
  size_t user_len;
  size_t v2_len; /* The 2nd gen part follows the 1st gen user record, empty without a 2nd gen target. */
  rt_auth_target_t targets[];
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
    uint8_t rejection[1024];
    size_t rejection_len;
    bool has_rejection;
    bool has_local_secrets;
    femu_fn_env_t dotenv_keys;
    uint32_t dotenv_timeout_ms;
    uint64_t revision;
  } sources[FEMU_FN_CODEBASE_LIMIT];
  uint8_t owner[FEMU_FN_MAX_FUNCTIONS];
  uint8_t pending_owner[FEMU_FN_MAX_FUNCTIONS];
  uint32_t pending_timeout_ms[FEMU_FN_MAX_FUNCTIONS];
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
  bool node_unchecked; /* resolved_node has not passed every check, and is to when its worker sends no hello */
  char *functions_source;
  char **runner_argv;
  size_t runner_argc;
  fn_dynbuf_t configured_manifest;
  char sandbox_dir[256];
  char runner_secret[65];

  femu_fn_env_t user_env;
  femu_fn_env_t worker_secrets;
  femu_fn_registry_t registry;
  femu_fn_outbox_t outbox;
  femu_fn_def_t *task_definitions;
  rt_task_statistics_t *task_statistics;
  femu_fn_task_rate_t task_rates[FEMU_FN_MAX_FUNCTIONS];
  uint32_t task_definition_count;
  uint32_t task_next_queue;
  uint64_t next_task;
  uint64_t next_task_batch;
  rt_task_operation_t task_operations[RT_TASK_OPERATIONS];
  uint32_t task_operation_head;
  uint32_t task_operation_count;
  uint64_t task_operation_bytes;
  femu_cow_btree_t task_tombstone_index;
  rt_task_tombstone_t *task_tombstones;
  uint32_t task_tombstone_head;
  uint32_t task_tombstone_count;
  size_t task_tombstone_bytes;
  bool task_tombstone_failed;
  bool warned_concurrency;
  bool warned_event_reserve;
  bool warned_event_secret;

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
  bool worker_paused[FEMU_FN_MAX_FUNCTIONS];
  bool alive[FEMU_FN_MAX_FUNCTIONS];
  uint64_t worker_gen[FEMU_FN_MAX_FUNCTIONS];
  pid_t worker_pgids[FEMU_FN_MAX_FUNCTIONS];
  /* Detached groups come from worker:pid frames. The wire range is 2 through INT32_MAX even on hosts with a wider pid_t. */
  int32_t detached_pgids[FEMU_FN_MAX_FUNCTIONS * 2U];
  size_t detached_pgid_count;
  uint64_t warned_missing_blocking[4];
  uint64_t next_blocking_req_id;
  uint64_t blocking_ids[64];
  bool shutting_down;
  uint32_t startup_timeout_ms;
  bool startup_progress;
  bool startup_failed;
  char startup_err[FEMU_FN_STARTUP_ERROR_CAP];
  /* The first error the worker logged over its frames before `hello`. */
  char startup_log[FEMU_FN_STARTUP_ERROR_CAP / 2U];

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
  bool cors_note_shown;
  char stderr_line[4096], stderr_tail[8192];
  size_t stderr_tail_len;
  size_t stderr_len;

  /* An ordinary handler that timed out may still owe a reply and occupy a worker slot. */
  rt_late_event_t late_events[RT_MAX_LATE_EVENTS];
  uint32_t late_event_count;

  /* Pending `clock:runDue` IPC reply */
  bool waiting_clock_ran;
  uint64_t clock_request;
  char clock_invocation[48];
  fn_dynbuf_t *clock_report; /* Borrowed for the duration of a synchronous drain. */
  bool clock_failed;

  /* Restart storm limiter (`<= 5` auto-restarts in `30s`) */
  bool recovering, restart_paused, draining_exit;
  uint64_t paused_fingerprint;
  uint64_t next_source_check_ms;
  uint64_t restart_window_start_ms;
  uint32_t restarts_in_window;

  /* Event sequence counters for deterministic IDs */
  uint64_t next_fs_event_seq;
  uint64_t next_st_event_seq;
  uint64_t next_auth_event_seq;
  uint64_t pubsub_message_position;
  uint64_t pubsub_message_step;
  uint64_t next_sched_event_seq;
  uint64_t next_blocking_event_seq;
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
  uint64_t event_seed;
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
  uint32_t active_secret_calls;
  uint32_t active_http_count;
  uint32_t active_blocking_count;
  uint64_t trigger_generation;
  uint64_t registry_generation;
  uint32_t event_next;
  bool prefer_task_next;
  femu_fn_http_proxy_t **proxies;
  size_t proxy_count, proxy_capacity;
};

const femu_fn_registry_t *femu_fn_runtime_registry(const femu_fn_runtime_t *rt) {
  return &rt->registry;
}

const femu_fn_outbox_t *femu_fn_runtime_outbox(const femu_fn_runtime_t *rt, const femu_fn_env_t **redactions) {
  if (redactions) *redactions = rt->is_python || rt->supervise_sources ? &rt->worker_secrets : &rt->user_env;
  return &rt->outbox;
}

const char *femu_fn_runtime_startup_error(const femu_fn_runtime_t *rt) {
  return rt->startup_failed ? rt->startup_err : NULL;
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
  rt->active_secret_calls -= px->has_secrets;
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
  static const char message[] = "malformed response from the functions runner (functions runner exited unexpectedly or closed the connection)";
  rt_send_http_text(rt, c, 502U, "Bad Gateway", "text/plain; charset=utf-8", message, sizeof(message) - 1U, keep_alive);
}

static void rt_abort_all_http_proxies(femu_fn_runtime_t *rt, bool worker_died) {
  bool closing_down = rt->shutting_down || (rt->srv && rt->srv->stop_requested);
  for (uint32_t i = 0U; i < rt->proxy_count; i++) {
    femu_fn_http_proxy_t *px = rt->proxies[i];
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
  return (rt->hello_received || rt->recovering) ? &rt->worker_logs : &rt->starting_worker_logs;
}

static void rt_adopt_worker_logs(femu_fn_runtime_t *rt) {
  /* Automatic restarts continue the same bounded stream. Explicit resets start a new one. */
  if (rt->recovering) {
    rt->recovering = false;
    return;
  }
  femu_worker_logs_start(&rt->worker_logs);
  uint64_t identity = rt->worker_logs.runner;
  rt->worker_logs = rt->starting_worker_logs;
  rt->worker_logs.runner = identity;
  rt->starting_worker_logs = (femu_worker_logs_t){0};
}

static void rt_on_stderr_readable(femu_fn_runtime_t *rt);
static void rt_publish_stderr(femu_fn_runtime_t *rt, const char *bytes, size_t n);

static void rt_stop_worker(femu_fn_runtime_t *rt) {
  memset(rt->worker_paused, 0, sizeof(rt->worker_paused));
  femu_worker_logs_destroy(&rt->starting_worker_logs);
  rt->startup_log[0] = '\0';
  if (rt->stdin_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stdin_fd);
    femu_fd_close_safe(&rt->stdin_fd);
  }
  if (rt->stdout_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stdout_fd);
    femu_fd_close_safe(&rt->stdout_fd);
  }
  rt->ipc_wpos = 0U;
  rt->ipc_wlen = 0U;
  rt->frame_expected_len = 0U;
  rt->frame_digits = 0U;
  rt->frame_reading_body = false;
  rt->frame_body_off = 0U;
  free(rt->pending_manifest);
  rt->pending_manifest = NULL;
  rt->hello_received = false;
  rt->planned_current_worker = false;
  rt->worker_http_port = 0U;
  while (rt->late_event_count) free(rt->late_events[--rt->late_event_count].ordering.bytes);
  rt->waiting_clock_ran = false;

  char ending[96] = "Functions runner stopped";
  if (femu_fn_rt_pid_live(rt->worker_pid)) {
    pid_t pid = rt->worker_pid;
    pid_t pgid = femu_fn_rt_worker_group(rt->worker_pid, rt->worker_pgid);
    int status = 0;
    pid_t r;
    do { r = waitpid(pid, &status, WNOHANG); } while (r < 0 && errno == EINTR);
    if (r == 0) {
      (void)kill(-pgid, SIGTERM);
      uint64_t deadline = rt_mono_ms() + 250ULL;
      while (rt_mono_ms() < deadline) {
        r = waitpid(pid, &status, WNOHANG);
        if (r < 0 && errno == EINTR) { r = 0; continue; }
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
    if (r == pid && WIFEXITED(status))
      snprintf(ending, sizeof ending, "Functions runner exited with status %d", WEXITSTATUS(status));
    if (r == pid && WIFSIGNALED(status))
      snprintf(ending, sizeof ending, "Functions runner terminated by signal %d", WTERMSIG(status));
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
  if (rt->draining_exit) {
    rt_on_stderr_readable(rt);
    if (rt->stderr_tail_len) {
      (void)fwrite(rt->stderr_tail, 1U, rt->stderr_tail_len, stderr);
      if (rt->stderr_tail[rt->stderr_tail_len - 1U] != '\n') (void)fputc('\n', stderr);
    }
    if (rt->stderr_fd >= 0) rt_publish_stderr(rt, NULL, 0);
    if (rt->stderr_len > 0U) {
      femu_fn_outbox_append_log(&rt->outbox, rt_now_virtual_ms(rt), "STDERR", "", "", rt->stderr_line, rt->stderr_len);
      rt->stderr_len = 0U;
    }
    fprintf(stderr, "error: %s\n", ending);
    femu_fn_outbox_append_log(&rt->outbox, rt_now_virtual_ms(rt), "ERROR", "", "", ending, strlen(ending));
    rt_publish_stderr(rt, ending, strlen(ending));
    rt_publish_stderr(rt, "\n", 1U);
    rt->draining_exit = false;
  }
  if (rt->stderr_fd >= 0) {
    femu_event_loop_del(&rt->srv->loop, rt->stderr_fd);
    femu_fd_close_safe(&rt->stderr_fd);
  }
  rt->stderr_len = 0U;
  rt->stderr_tail_len = 0U;
  rt->detached_pgid_count = 0U;
  rt->worker_pid = -1;
  rt->worker_pgid = -1;
}

static bool rt_daemon_route(const char *key, size_t key_len) {
  if (femu_fn_rt_has_prefix((const uint8_t *)key, key_len, RT_LIT("CLOUDSDK_")) ||
      femu_fn_rt_has_prefix((const uint8_t *)key, key_len, RT_LIT("FIREEMU_"))) return true;
  static const char *const k_daemon_routes[] = {
      "GOOGLE_APPLICATION_CREDENTIALS", "FUNCTIONS_EMULATOR", "FIREBASE_DEBUG_MODE", "FIREBASE_DEBUG_FEATURES",
      "FIREBASE_LOGGING_EMULATOR_HOST", "CLOUD_TASKS_EMULATOR_HOST",
  };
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
    /* The hello of the worker says more about a Node than two runs of it before, and costs nothing. */
    resolved = rt->node_unchecked = femu_first_worker_node(executable);
    if (resolved) strcpy(rt->resolved_node, executable);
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
  if (femu_spawn_pipe(p_in) != 0 || femu_spawn_pipe(p_out) != 0 || femu_spawn_pipe(p_err) != 0) {
    if (p_in[0] >= 0) { close(p_in[0]); close(p_in[1]); }
    if (p_out[0] >= 0) { close(p_out[0]); close(p_out[1]); }
    if (p_err[0] >= 0) { close(p_err[0]); close(p_err[1]); }
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "pipe() failed");
    return false;
  }

  /* Reserve one slot per possible source entry, including the terminating null. */
#ifdef _WIN32
  char **parent = _environ;
#else
  extern char **environ;
  char **parent = environ;
#endif
  size_t parent_count = 0U;
  while (parent && parent[parent_count]) parent_count++;
  size_t max_envs = 80U + rt->user_env.count + parent_count;
  char **envp = (char **)calloc(max_envs + 1U, sizeof(char *));
  if (!envp) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "worker environment allocation failed");
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    close(p_err[0]); close(p_err[1]);
    return false;
  }
  size_t ecnt = 0U;
  pid_t pid = -1;
  int spawn_error = 0;

  static const char *const k_host_allow[] = {
      "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
      "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "FUNCTIONS_DISCOVERY_TIMEOUT",
  };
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
  const uint16_t firestore_port = rt->srv->worker_bound_firestore_port ?
      rt->srv->worker_bound_firestore_port : rt->srv->bound_firestore_port;
  const uint16_t storage_port = femu_fn_worker_storage_port(
      rt->srv->services.storage_disabled, rt->srv->bound_storage_port, rt->srv->bound_firestore_port);

  femu_i128_t mono = rt_mono_ns();
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, mono);
  femu_u128_t now_el = femu_vclock_elapsed_nanos(&rt->srv->clock, mono);
  char inst_dec[48];
  char el_dec[48];
  rt_format_i128_decimal(now_inst.hi, now_inst.lo, (uint8_t *)inst_dec);
  rt_format_u128_decimal(now_el.hi, now_el.lo, false, (uint8_t *)el_dec);

  /* Includes the Python supervisor and App Check routes. */
  char fixed_vars[64][512];
  size_t n_fixed = 0U;
  snprintf(fixed_vars[n_fixed++], 512U, "FUNCTIONS_EMULATOR=true");
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_RUNNER=1");
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_RUNNER_SECRET=%s", rt->runner_secret);
  /* The profile the runner serves HTTP under (reference runner `FIREEMU_HTTP_PROFILE`): the strict profile leaves the
   * SDK's `enableCors` off and answers a body the parser refuses with production's page. */
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS=%d",
           rt_strict(rt) && rt->srv->services.profile.functions_allow_localhost_origins);
  snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_HTTP_PROFILE=%s", rt_strict(rt) ? "strict" : "emulator");
  /* Match functions.rs runner_debug_features for the SDK runner. The proxy strips
   * caller context headers and forwards only credentials verified by the daemon. */
  const char *script_name = strrchr(rt->runner_script, '/');
  if (!custom && !rt->is_python && script_name && !strcmp(script_name + 1, "index.mjs")) {
    bool trusted = femu_appcheck_is_served(rt->srv->services.appcheck);
    if (trusted || !rt_strict(rt)) {
      snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_DEBUG_MODE=true");
      snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_DEBUG_FEATURES=%s",
               !trusted ? "{\"enableCors\":true}" :
               rt_strict(rt) ? "{\"skipTokenVerification\":true}" :
                               "{\"skipTokenVerification\":true,\"enableCors\":true}");
    }
  }
  snprintf(fixed_vars[n_fixed++], 512U, "GCLOUD_PROJECT=%s", rt->srv->project_id);
  snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_CLOUD_PROJECT=%s", rt->srv->project_id);
  const char *project = rt->srv->project_id;
  const char *suffix = femu_storage_default_suffix(rt->srv->services.storage_settings);
  char host_buf[64];
  const uint16_t database_port = rt->srv->bound_product_port[FEMU_PRODUCT_DATABASE];
  const char *database_host = femu_fn_env_get(&rt->user_env, "FIREBASE_DATABASE_EMULATOR_HOST");
  char listener[80];
  if (database_port != 0U) {
    snprintf(listener, sizeof listener, "%s:%u", femu_server_connect_host(rt->srv->bind_hosts.database, host_buf),
             (unsigned)database_port);
    database_host = listener;
  } else if (!database_host || !*database_host) {
    /* Supervisors receive each source's dotenv later, at worker launch. */
    database_host = "127.0.0.1:1";
  }
  snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_DATABASE_EMULATOR_HOST=%s", database_host);
  /* Python's Admin SDK derives the namespace from a production-style URL when redirected. */
  char database_urls[2][384];
  snprintf(database_urls[0], sizeof database_urls[0], "http://%s/?ns=%s-default-rtdb", database_host, project);
  snprintf(database_urls[1], sizeof database_urls[1], "https://%s-default-rtdb.firebaseio.com", project);
  snprintf(fixed_vars[n_fixed++], 512U,
           "FIREBASE_CONFIG={\"projectId\":\"%s\",\"storageBucket\":\"%s.%s\",\"databaseURL\":\"%s\"}",
           project, project, suffix, database_urls[rt->is_python && database_port != 0U]);
  if (firestore_port != 0U) {
    const char *h = rt->srv->worker_bound_firestore_port ? "127.0.0.1" : femu_server_connect_host(rt->srv->bind_hosts.firestore, host_buf);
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
  /* A test world always names its own port: the one in the user's dotenv files, if any, is the parent's. */
  if (femu_fn_worker_names_pubsub(rt->srv->bound_product_port[FEMU_PRODUCT_PUBSUB])) {
    snprintf(fixed_vars[n_fixed++], 512U, "PUBSUB_EMULATOR_HOST=%s:%u",
             femu_server_connect_host(rt->srv->bind_hosts.pubsub, host_buf),
             (unsigned)rt->srv->bound_product_port[FEMU_PRODUCT_PUBSUB]);
  }
  snprintf(fixed_vars[n_fixed++], 512U, "CLOUDSDK_CONFIG=%s/gcloud", rt->sandbox_dir);
  snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_APPLICATION_CREDENTIALS=%s/no-credentials.json", rt->sandbox_dir);
  snprintf(fixed_vars[n_fixed++], 512U, "METADATA_SERVER_DETECTION=none");
  snprintf(fixed_vars[n_fixed++], 512U, "GOOGLE_CLOUD_QUOTA_PROJECT=%s", rt->srv->project_id);
  snprintf(fixed_vars[n_fixed++], 512U, "K_REVISION=1");
  snprintf(fixed_vars[n_fixed++], 512U, "PORT=80");
  if (rt->is_python) {
    if (rt->srv->blocking_kid[0])
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_AUTH_BLOCKING_JWKS=%s", rt->srv->blocking_jwks);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_SANDBOX=%s", rt->sandbox_dir);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_WATCH=1");
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_PYTHON_ISOLATE=%d", isolated);
  }
  snprintf(fixed_vars[n_fixed++], 512U,
           "FIREEMU_CLOCK_JSON={\"date\":\"%s\",\"timers\":\"%s\",\"instantNanos\":\"%s\",\"elapsedNanos\":\"%s\",\"following\":%s}",
           rt->srv->functions_date_virtual ? "virtual" : "real", rt->srv->functions_timers_virtual ? "virtual" : "real",
           inst_dec, el_dec, rt->srv->clock.following ? "true" : "false");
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
  snprintf(fixed_vars[n_fixed], 512U, "FIREEMU_AUTH_JWKS_URL=http://%s:%u/v1/jwks",
           femu_server_connect_host(rt->srv->bind_hosts.auth, host_buf), (unsigned)rt->srv->bound_http_port);
  n_fixed += femu_auth_jwks_extent(rt->srv->services.profile.id_token_signing_session_rsa, 1U);
  if (femu_appcheck_is_served(rt->srv->services.appcheck)) {
    /* The daemon owns the question and the answer; the runner only asks (reference `functions.rs`, and
     * `tools/runner-node/femu_admin_app_check.mjs`). Without App Check there are no tokens of this daemon to verify. */
    const char *host = femu_server_connect_host(rt->srv->bind_hosts.auth, host_buf);
    snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_JWKS_URL=http://%s:%u/v1/jwks", host, rt->srv->bound_http_port);
    if (rt->is_python) {
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_EMULATOR_HOST=%s:%u", host, rt->srv->bound_http_port);
    } else {
      snprintf(fixed_vars[n_fixed++], 512U, "FIREEMU_APP_CHECK_ADMIN=1");
    }
  }

  if (*rt->srv->logging_addr)
    snprintf(fixed_vars[n_fixed++], 512U, "FIREBASE_LOGGING_EMULATOR_HOST=%s", rt->srv->logging_addr);
  for (size_t i = 0U; i < n_fixed; i++) {
    char *entry = strdup(fixed_vars[i]);
    if (!entry) goto release_env;
    envp[ecnt++] = entry;
  }

  /* Build JSON object of `.secret.local` entries for `FIREEMU_LOCAL_SECRETS_JSON` */
  fn_dynbuf_t sec_json;
  fn_db_init(&sec_json, 128U);
  fn_db_puts(&sec_json, "{");
  bool first_sec = true;
  bool has_timezone = false;
  /* These routes belong to this daemon, whether or not App Check is served: a value from the user's dotenv files
   * never reaches the runner (reference `functions.rs` `is_app_check_route`). */
  for (size_t i = 0U; !rt->is_python && i < rt->user_env.count; i++) {
    const femu_fn_env_entry_t *e = &rt->user_env.entries[i];
    size_t len = strlen(e->key);
    if (rt_daemon_route(e->key, len) || !strcmp(e->key, "FUNCTIONS_DISCOVERY_TIMEOUT")) continue;
    bool fixed = false;
    for (size_t j = 0; j < n_fixed; ++j) {
      if (!strncmp(fixed_vars[j], e->key, len) && fixed_vars[j][len] == '=') {
        fixed = true;
        break;
      }
    }
    if (fixed) continue;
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
        has_timezone |= !strcmp(e->key, "TZ");
        envp[ecnt++] = kv;
      }
    }
  }
  fn_db_puts(&sec_json, "}");
  rt->sources[0].has_local_secrets = false;
  if (!first_sec && !sec_json.oom) {
    size_t slen = strlen("FIREEMU_LOCAL_SECRETS_JSON=") + sec_json.len + 1U;
    char *skv = (char *)malloc(slen);
    if (skv) {
      snprintf(skv, slen, "FIREEMU_LOCAL_SECRETS_JSON=%s", sec_json.buf);
      envp[ecnt++] = skv;
      rt->sources[0].has_local_secrets = true;
    }
  }
  fn_db_free(&sec_json);
  /* Only fill missing keys. Both execve and the secret overlay must see daemon values first. */
  for (size_t i = 0; i < parent_count; ++i) {
    const char *entry = parent[i];
    const char *eq = strchr(entry, '=');
    if (!eq || eq == entry) continue;
    size_t len = (size_t)(eq - entry);
    bool timezone = len == 2U && !memcmp(entry, "TZ", 2U);
    if (rt_strict(rt) || timezone) {
      bool allowed = false;
      for (size_t j = 0; j < sizeof(k_host_allow) / sizeof(k_host_allow[0]); ++j)
        if (femu_fn_rt_bytes_eq((const uint8_t *)entry, len, (const uint8_t *)k_host_allow[j], strlen(k_host_allow[j])))
          allowed = true;
      const char *name = rt->srv->services.profile.functions_passthrough_env;
      while (!allowed && *name) {
        size_t width = strcspn(name, ",");
        if (width == len && !memcmp(name, entry, len) && femu_utf8_validate((const uint8_t *)(eq + 1), strlen(eq + 1)))
          allowed = true;
        name += width;
        if (*name) ++name;
      }
      /* Secrets travel separately to the runner. The host-only discovery setting cannot be a secret. */
      for (size_t j = 0; allowed && j < rt->user_env.count; ++j) {
        const femu_fn_env_entry_t *item = &rt->user_env.entries[j];
        if (item->is_secret && strcmp(item->key, "FUNCTIONS_DISCOVERY_TIMEOUT") && strlen(item->key) == len && !memcmp(item->key, entry, len)) allowed = false;
      }
      if (!femu_fn_worker_allow_host(allowed, rt->is_python, timezone)) continue;
    } else {
      if (!femu_fn_env_validate_user_key(false, entry, len, NULL, 0U) ||
          !femu_utf8_validate((const uint8_t *)(eq + 1), strlen(eq + 1))) continue;
      const size_t suffix_len = sizeof("_EMULATOR_HOST") - 1U;
      if (len >= suffix_len && !memcmp(eq - suffix_len, "_EMULATOR_HOST", suffix_len)) continue;
    }
    if (rt_daemon_route(entry, len)) continue;
    bool present = false;
    for (size_t j = 0; j < ecnt; ++j)
      if (!strncmp(envp[j], entry, len + 1U)) { present = true; break; }
    if (present) continue;
    char *copy = strdup(entry);
    if (!copy) goto release_env;
    has_timezone |= timezone;
    envp[ecnt++] = copy;
  }
  if (!has_timezone && !(envp[ecnt++] = strdup("TZ=UTC"))) goto release_env;
  envp[ecnt] = NULL;

  const char *timeout = getenv("FUNCTIONS_DISCOVERY_TIMEOUT");
  if (!timeout) timeout = "";
  uint32_t discovery_ms = femu_fn_rt_discovery_ms((const uint8_t *)timeout, strlen(timeout));
  rt->startup_timeout_ms = femu_fn_rt_outer_startup_ms(discovery_ms, rt->is_python || rt->supervise_sources);
  pid = femu_spawn(executable, argv_exec, envp, rt->functions_dir, p_in[0], p_out[1], p_err[1]);
  spawn_error = errno;
release_env:
  for (size_t i = 0U; i < ecnt; i++) free(envp[i]);
  free(envp);
  if (pid < 0) {
    if (err_buf && err_cap > 0U) {
      if (spawn_error) snprintf(err_buf, err_cap, "worker spawn failed (os error %d)", spawn_error);
      else snprintf(err_buf, err_cap, "worker environment or spawn failed");
    }
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    close(p_err[0]); close(p_err[1]);
    return false;
  }

  close(p_in[0]);
  close(p_out[1]);
  close(p_err[1]);

  if (!femu_set_nonblocking_cloexec(p_in[1]) ||
      !femu_set_nonblocking_cloexec(p_out[0]) ||
      !femu_set_nonblocking_cloexec(p_err[0])) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "worker pipe configuration failed (os error %d)", errno);
    close(p_in[1]);
    close(p_out[0]);
    close(p_err[0]);
    (void)kill(-pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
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
    const femu_fn_def_t *b = femu_fn_registry_find(discovered, a->name, a->region);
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
    if (!femu_slice_eq(femu_slice_from_cstr(d->name), want_fn)) continue;
    /* The configured region chooses among the regions one export is deployed to; omitting region picks the first. */
    if (!found) {
      found = d;
      match_count = 1U;
    } else if (want_region.len > 0U && femu_slice_eq(femu_slice_from_cstr(d->region), want_region)) {
      found = d;
      match_count = 1U;
    } else if (want_region.len == 0U &&
               (strcmp(found->entry_point, d->entry_point) != 0 || found->kind != d->kind ||
                found->blocking_event != d->blocking_event)) {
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
  for (uint8_t event = FEMU_FN_BLOCK_BEFORE_CREATE; event <= FEMU_FN_BLOCK_BEFORE_SIGN_IN; ++event) {
    bool present = event == FEMU_FN_BLOCK_BEFORE_CREATE ? p->auth_blocking_before_create_present
                                                        : p->auth_blocking_before_sign_in_present;
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 4096U)) {
      if (err && err_cap) snprintf(err, err_cap, "auth.blockingFunctions: out of memory");
      return false;
    }
    femu_auth_blocking_config_t api;
    bool ok = femu_auth_blocking_config(&rt->srv->services, event, &arena, &api);
    bool overridden = ok && api.name.len != 0U;
    femu_arena_destroy(&arena);
    if (!ok) {
      if (err && err_cap) snprintf(err, err_cap, "auth.blockingFunctions: failed to read Admin API configuration");
      return false;
    }
    if (femu_auth_validate_profile_handler(present, overridden) &&
        !rt_resolve_blocking_def(reg, p, (femu_fn_blocking_event_t)event, &ignored, err, err_cap))
      return false;
  }
  return true;
}

/* The daemon enforces invocation timeouts. Do not inject a duplicate host key into runner envp. */
#define RT_TIMEOUT_KEY "FUNCTIONS_EMULATOR_TIMEOUT_SECONDS"

static bool rt_load_worker_manifest(femu_fn_runtime_t *rt,
                                    femu_fn_registry_t *next,
                                    const femu_json_val_t *frame, femu_slice_t discovery,
                                    char *err,
                                    size_t err_cap) {
  char default_bucket[sizeof(rt->srv->project_id) + sizeof(".firebasestorage.app")];
  snprintf(default_bucket, sizeof(default_bucket), "%s.%s", rt->srv->project_id,
           femu_storage_default_suffix(rt->srv->services.storage_settings));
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
    if (!ok && discovered.failed_name[0]) memcpy(next->failed_name, discovered.failed_name, sizeof next->failed_name);
    femu_fn_registry_destroy(&discovered);
  }
  if (!ok && next->failed_name[0]) {
    const femu_json_val_t *owners = femu_json_object_get(frame, femu_slice_from_cstr("owners"));
    const femu_json_val_t *id = femu_json_object_get(owners, femu_slice_from_cstr(next->failed_name));
    bool integer = id && id->kind == FEMU_JSON_INT64;
    char reason[FEMU_FN_STARTUP_ERROR_CAP];
    snprintf(reason, sizeof reason, "%s", err);
    size_t cap = err_cap > 0U ? err_cap - 1U : 0U;
    int prefix = femu_fn_rt_owner_index(integer, integer ? id->u.int64_val : 0, rt->source_count)
                     ? snprintf(err, err_cap, "the Functions codebase \"%s\": function \"%s\": ",
                                rt->sources[id->u.int64_val].name, next->failed_name)
                     : snprintf(err, err_cap, "function \"%s\": ", next->failed_name);
    if (prefix > 0 && (size_t)prefix < cap) {
      size_t rem = cap - (size_t)prefix;
      size_t rlen = strlen(reason);
      if (rlen > rem) rlen = rem;
      memcpy(err + prefix, reason, rlen);
      err[(size_t)prefix + rlen] = '\0';
    }
  }
  /* Resolve before Tasks snapshots the definitions. Publish ownership only after validation. */
  if (ok) {
    femu_slice_t timeout = femu_slice_from_cstr(getenv(RT_TIMEOUT_KEY));
    size_t timeout_start, timeout_end;
    uint32_t host_ms = femu_fn_rt_emulator_timeout_ms(timeout.ptr, timeout.len, &timeout_start, &timeout_end);
    const femu_json_val_t *owners = femu_json_object_get(frame, femu_slice_from_cstr("owners"));
    memset(rt->pending_owner, 0, sizeof rt->pending_owner);
    for (uint32_t i = 0U; i < next->count; i++) {
      femu_fn_def_t *def = &next->defs[i];
      char key[sizeof def->region + sizeof def->name];
      snprintf(key, sizeof key, "%s/%s", def->region, def->name);
      const femu_json_val_t *id = femu_json_object_get(owners, femu_slice_from_cstr(key));
      if (!id) id = femu_json_object_get(owners, femu_slice_from_cstr(def->name));
      bool is_int = id != NULL && id->kind == FEMU_JSON_INT64;
      if (femu_fn_rt_owner_index(is_int, is_int ? id->u.int64_val : 0, rt->source_count)) {
        rt->pending_owner[i] = (uint8_t)id->u.int64_val;
      }
      /* Match the runner's empty localSecrets fast path before Tasks copies the definition. */
      def->has_secrets = def->has_secrets && rt->sources[rt->pending_owner[i]].has_local_secrets;
      uint32_t local_ms = rt->sources[rt->pending_owner[i]].dotenv_timeout_ms;
      def->timeout_ms = femu_fn_timeout_override_ms(def->base_timeout_ms, femu_fn_timeout_override_ms(local_ms, host_ms));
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
  /* HTTP-only codebases need no callable SDK instrumentation. */
  uint32_t first = 0U;
  while (first < reg->count && reg->defs[first].kind != FEMU_FN_TRIG_CALLABLE) ++first;
  if (first == reg->count) return false;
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
    free(rt->late_events[i].ordering.bytes);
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
                                     uint64_t now_ms, bool forward_progress, const char *completing,
                                     const char *completing_region);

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
  for (uint32_t i = 0; i < tx->count; i++) {
    const femu_fn_event_record_t source = tx->items[i];
    femu_fault_t fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id, "functions.deliver",
                                          source.function_name, source.causal_event_type);
    if (!fault.copies) continue;
    const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, source.function_name, source.region);
    for (unsigned j = 0; j < fault.copies; j++) {
      uint8_t *bytes = NULL;
      if (source.ordering.len) {
        bytes = malloc(source.ordering.len);
        if (!bytes) break;
        memcpy(bytes, source.ordering.bytes, source.ordering.len);
      }
      uint32_t before = tx->count;
      bool added = femu_fn_outbox_stage_add(&rt->outbox, tx, def, source.trigger_type, source.event_id,
                                            source.event_json, source.event_json_len, source.params_json,
                                            source.params_json_len, source.created_ms);
      if (!femu_fn_rt_copy_staged(added, before, tx->count)) {
        free(bytes);
        break;
      }
      rt_causal_mark_staged(tx, source.causal_event_type, source.causal_at);
      femu_fn_event_record_t copy = tx->items[before];
      copy.ordering = (femu_fn_ordering_t){source.ordering.len, bytes};
      copy.eventarc_retained_bytes = source.eventarc_retained_bytes;
      /* Commit assigns sequence numbers in staging order. Skip injected copies on the next iteration. */
      i++;
      if (before > i) memmove(&tx->items[i + 1U], &tx->items[i], (before - i) * sizeof(copy));
      tx->items[i] = copy;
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
  char completing[FEMU_FN_REC_NAME_CAP] = "", completing_region[sizeof(rec->region)] = "";
  if (!rec->task_dispatch && rt->srv->scheduler.max_catch_up_runs != 0U) {
    memcpy(completing, rec->function_name, sizeof(completing));
    memcpy(completing_region, rec->region, sizeof(completing_region));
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
  char clean_msg[256] = "";
  if (!ok) {
    const char *raw_msg = (history_error && history_error[0] != '\0') ? history_error :
                          (failure && failure[0] != '\0') ? failure : "invocation failed";
    size_t j = 0U;
    for (size_t i = 0U; raw_msg[i] != '\0' && j + 1U < sizeof(clean_msg); i++) {
      unsigned char ch = (unsigned char)raw_msg[i];
      clean_msg[j++] = (ch < 0x20U || ch == 0x7FU) ? ' ' : (char)ch;
    }
    clean_msg[j] = '\0';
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
  if (!ok && terminal && invocation.function[0] != '\0') {
    fprintf(stderr, "error: function %s failed: %s\n", invocation.function, clean_msg);
  }
  if ((plan & 8U) != 0U) {
    uint64_t delay = femu_fn_rt_delay_until(rec->next_due_ms, task_now);
    femu_i128_t offset = femu_i128_from_sec_nanos((int64_t)(delay / 1000U), (uint32_t)(delay % 1000U) * 1000000U);
    rec->task_has_retry_schedule = femu_i128_checked_add(epoch_now, offset, &rec->task_retry_schedule);
  }
  if ((plan & 16U) != 0U) rt_auth_admit_pending(rt);
  if ((plan & 32U) != 0U) {
    int64_t instant = rt_i128_to_epoch_ms(femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
    rt_advance_due_schedules(rt, instant, now_ms, true, completing, completing_region);
  }
  return settled;
}

static bool rt_complete_attempt(femu_fn_runtime_t *rt, femu_fn_event_record_t *rec, bool ok,
    const char *failure, uint64_t now_ms, uint16_t status, bool has_response, bool history_timeout, const char *history_error) {
  if (rec->task_dispatch && (history_timeout || ((ok || has_response) &&
      femu_fn_rt_attempt_expired(rec->state, rec->watchdog_mono_ms, rt_mono_ms())))) {
    ok = false;
    status = rec->task_strict ? 504U : 0U;
    has_response = false;
    history_timeout = true;
    failure = rec->task_deadline_seconds > rec->timeout_ms / 1000U
        ? "task function execution timed out" : "task dispatch deadline exceeded";
    history_error = NULL;
  }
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
                                           const femu_fn_def_t *def) {
  fn_db_puts(plan, ",\"secrets\":[");
  if (cfg_funcs && cfg_funcs->kind == FEMU_JSON_ARRAY) {
    femu_slice_t want = femu_slice_from_cstr(def->name);
    for (size_t i = 0U; i < cfg_funcs->u.array_val.count; i++) {
      const femu_json_val_t *item = &cfg_funcs->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *jn = femu_json_object_get(item, femu_slice_from_cstr("name"));
      if (!jn || jn->kind != FEMU_JSON_STRING || !femu_slice_eq(jn->u.str_val, want)) continue;
      const femu_json_val_t *region = femu_json_object_get(item, femu_slice_from_cstr("region"));
      femu_slice_t actual = region && region->kind == FEMU_JSON_STRING ? region->u.str_val : femu_slice_from_cstr("us-central1");
      if (!femu_slice_eq(actual, femu_slice_from_cstr(def->region))) continue;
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
    fn_db_puts(&plan, ",\"region\":");
    fn_db_put_json_str(&plan, def->region, strlen(def->region));
    fn_db_puts(&plan, ",\"entryPoint\":");
    const char *ep = (has_cfg_manifest && def->entry_point[0]) ? def->entry_point : def->name;
    fn_db_put_json_str(&plan, ep, strlen(ep));
    fn_db_puts(&plan, ",\"signature\":");
    const char *sig = rt_fn_signature_type(femu_fn_rt_signature((uint32_t)def->kind, def->generation));
    fn_db_put_json_str(&plan, sig, strlen(sig));
    fn_db_puts(&plan, def->kind == FEMU_FN_TRIG_AUTH_BLOCKING ? ",\"blockingAuth\":true" : ",\"blockingAuth\":false");
    if (has_cfg_manifest && !rt_plan_put_configured_secrets(&plan, cfg_funcs, def)) {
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

static void rt_append_environment(femu_fn_runtime_t *rt, fn_dynbuf_t *frame, const femu_fn_env_t *env, size_t source) {
  femu_slice_t timeout = femu_slice_from_cstr(femu_fn_env_get(env, RT_TIMEOUT_KEY));
  size_t timeout_start, timeout_end;
  rt->sources[source].dotenv_timeout_ms = femu_fn_rt_emulator_timeout_ms(timeout.ptr, timeout.len, &timeout_start, &timeout_end);
  femu_fn_env_t *keys = &rt->sources[source].dotenv_keys;
  femu_fn_env_destroy(keys);
  rt->sources[source].has_local_secrets = false;
  for (int secret = 0; secret <= 1; ++secret) {
    fn_db_puts(frame, secret ? ",\"secrets\":{" : ",\"variables\":{");
    bool first = true;
    for (size_t i = 0; i < env->count; ++i) {
      const femu_fn_env_entry_t *e = &env->entries[i];
      size_t key_len = strlen(e->key);
      if (e->is_secret != secret || !strcmp(e->key, "FUNCTIONS_DISCOVERY_TIMEOUT") || rt_daemon_route(e->key, key_len) ||
          femu_fn_rt_bytes_eq((const uint8_t *)e->key, key_len, RT_LIT("PYTHONPATH")) ||
          femu_fn_rt_bytes_eq((const uint8_t *)e->key, key_len, RT_LIT("VIRTUAL_ENV"))) continue;
      if (secret) rt->sources[source].has_local_secrets = true;
      /* Discovery runs after this environment is released. Retain only ordinary key names. */
      if (!secret && !rt->ever_discovered) (void)femu_fn_env_set(keys, e->key, key_len, "", 0U, false);
      /* Keep previous values too while a log from an earlier worker may still be present. */
      if (secret && *e->value && !femu_fn_env_get(&rt->worker_secrets, e->value) &&
          !femu_fn_env_set(&rt->worker_secrets, e->value, strlen(e->value), e->value, strlen(e->value), true)) {
        frame->oom = true;
        return;
      }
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
      rt_append_environment(rt, &plan, &env, i);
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

/* Return the largest per-source worker count when preparing the isolation plan. */
static uint32_t rt_source_owners(femu_fn_runtime_t *rt, const femu_json_val_t *frame,
                                 const femu_fn_registry_t *registry, bool planning, femu_arena_t *arena) {
  uint32_t counts[FEMU_FN_CODEBASE_LIMIT] = {0}, largest = 0;
  memcpy(rt->owner, rt->pending_owner, sizeof rt->owner);
  const femu_json_val_t *owners = femu_json_object_get(frame, femu_slice_from_cstr("owners"));

  for (uint32_t i = 0; i < registry->count; ++i) {
    const femu_fn_def_t *def = &registry->defs[i];
    if (!planning) continue;
    /* All regions of an export in this source share a worker. */
    bool counted = false;
    for (uint32_t j = 0; j < i; ++j)
      if (rt->owner[j] == rt->owner[i] && !strcmp(registry->defs[j].name, def->name)) counted = true;
    if (counted) continue;
    uint32_t count = ++counts[rt->owner[i]];
    if (count > largest) largest = count;
  }
  if (rt->ever_discovered || rt->planned_current_worker) return largest;
  const femu_json_val_t *manifest = femu_json_object_get(frame, femu_slice_from_cstr("manifest"));
  femu_json_val_t configured;
  if (rt->configured_manifest.buf) {
    femu_slice_t text = femu_slice_from_bytes((const uint8_t *)rt->configured_manifest.buf, rt->configured_manifest.len);
    if (femu_json_parse(text, arena, &configured) != FEMU_JSON_OK) return largest;
    manifest = &configured;
  }
  const femu_json_val_t *functions = femu_json_object_get(manifest, femu_slice_from_cstr("functions"));
  if (!functions || functions->kind != FEMU_JSON_ARRAY) return largest;
  femu_fn_env_t warned = {0};
  for (size_t i = 0; i < functions->u.array_val.count; ++i) {
    const femu_json_val_t *fn = &functions->u.array_val.items[i];
    const femu_json_val_t *name = femu_json_object_get(fn, femu_slice_from_cstr("name"));
    if (!name || name->kind != FEMU_JSON_STRING) continue;
    const femu_json_val_t *options = femu_json_object_get(fn, femu_slice_from_cstr("platformOptions"));
    const femu_json_val_t *secrets = femu_json_object_get(options, femu_slice_from_cstr("secrets"));
    if (!secrets) secrets = femu_json_object_get(fn, femu_slice_from_cstr("secrets"));
    if (!secrets || secrets->kind != FEMU_JSON_ARRAY) continue;
    const femu_json_val_t *id = femu_json_object_get(owners, name->u.str_val);
    size_t source = 0U;
    if (owners) {
      if (!id || id->kind != FEMU_JSON_INT64 || !femu_fn_rt_owner_index(true, id->u.int64_val, rt->source_count)) continue;
      source = (size_t)id->u.int64_val;
    }
    const femu_fn_env_t *env = rt->supervise_sources || rt->is_python ? &rt->sources[source].dotenv_keys : &rt->user_env;
    for (size_t j = 0; j < secrets->u.array_val.count; ++j) {
      const femu_json_val_t *key = &secrets->u.array_val.items[j];
      if (key->kind != FEMU_JSON_STRING) continue;
      for (size_t k = 0; k < env->count; ++k) {
        const femu_fn_env_entry_t *entry = &env->entries[k];
        bool matches = femu_slice_eq(key->u.str_val, femu_slice_from_cstr(entry->key));
        if (!femu_fn_rt_secret_hint(entry->is_secret, matches, matches && femu_fn_env_get(&warned, entry->key))) continue;
        if (femu_fn_env_set(&warned, entry->key, strlen(entry->key), "", 0U, false))
          femu_diagnostic_line("warning: functions: declared secret %s is in .env but missing from .secret.local. Move it to .secret.local.", entry->key);
      }
    }
  }
  femu_fn_env_destroy(&warned);
  return largest;
}

static void rt_reload_rejection(femu_fn_runtime_t *rt, size_t index, femu_slice_t message) {
  size_t len = (size_t)femu_fn_rt_clip(message.len, sizeof rt->sources[index].rejection);
  while (len > 0U && len < message.len && (message.ptr[len] & 0xC0U) == 0x80U) --len;
  bool same = rt->sources[index].has_rejection && femu_fn_rt_bytes_eq(rt->sources[index].rejection, rt->sources[index].rejection_len, message.ptr, len);
  uint32_t notice = femu_reload_notice(same, rt->hello_received);
  if (!notice) return;
  if (len > 0U) memcpy(rt->sources[index].rejection, message.ptr, len);
  rt->sources[index].rejection_len = len;
  rt->sources[index].has_rejection = true;
  fn_dynbuf_t quoted;
  fn_db_init(&quoted, 256U);
  fn_db_put_json_str(&quoted, (const char *)message.ptr, len);
  fprintf(stderr, "warning: functions[%s]: %s reload rejected: %s%s (%s)\n", rt->sources[index].name,
          rt->is_python || rt->sources[index].python ? "Python" : "Node", quoted.oom ? "discovery failed" : quoted.buf,
          femu_slice_eq(message, femu_slice_from_cstr("trigger manifest changed")) ? "; restart fireemu to apply trigger changes" : "",
          notice == 2U ? "previous generation continues serving" : "no previous generation available");
  fn_db_free(&quoted);
}

static void rt_startup_note(femu_fn_runtime_t *rt, const char *text, size_t len) {
  size_t used = strlen(rt->startup_err);
  size_t copy = femu_fn_rt_startup_err_copy_len(used, sizeof(rt->startup_err), len);
  if (copy == 0U) return;
  if (used > 0U) rt->startup_err[used++] = '\n';
  memcpy(rt->startup_err + used, text, copy);
  rt->startup_err[used + copy] = '\0';
}

/* The supervisor inherits only daemon-owned variables. Rebuild dotenv for each immutable generation. */
static void rt_python_refresh(femu_fn_runtime_t *rt, const femu_json_val_t *request) {
  const femu_json_val_t *failure = femu_json_object_get(request, femu_slice_from_cstr("failure"));
  if (failure && failure->kind == FEMU_JSON_STRING) {
    if (!rt->hello_received) rt_startup_note(rt, (const char *)failure->u.str_val.ptr, failure->u.str_val.len);
    if (rt->is_python) {
      rt_reload_rejection(rt, 0U, failure->u.str_val);
    } else if (rt->supervise_sources) {
      const femu_json_val_t *id = femu_json_object_get(request, femu_slice_from_cstr("index"));
      bool given = id && id->kind == FEMU_JSON_INT64;
      if (femu_fn_rt_owner_index(given, given ? id->u.int64_val : 0, rt->source_count))
        rt_reload_rejection(rt, (size_t)id->u.int64_val, failure->u.str_val);
    }
    return;
  }
  if (!rt->is_python) return;
  const femu_json_val_t *name = femu_json_object_get(request, femu_slice_from_cstr("snapshot"));
  char path[512];
  if (!name || name->kind != FEMU_JSON_STRING ||
      !femu_fn_rt_snapshot_name_ok(name->u.str_val.ptr, name->u.str_val.len)) return;
  snprintf(path, sizeof path, "%s/%.*s", rt->sandbox_dir, (int)name->u.str_val.len, (const char *)name->u.str_val.ptr);
  femu_fn_env_t env;
  char error[512] = {0};
  fn_dynbuf_t frame;
  fn_db_init(&frame, 512U);
  fn_db_printf(&frame, "{\"type\":\"python:environment\",\"diagnostics\":true,\"ignore\":%s", rt->python_ignore);
  if (femu_fn_dotenv_load_dir(path, rt->srv->project_id, &env, error, sizeof error)) {
    rt_append_environment(rt, &frame, &env, 0U);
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
  for (uint32_t i = 0; i < registry->count; ++i) rt->pending_timeout_ms[i] = registry->defs[i].timeout_ms;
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
  rt->sources[0].has_rejection = false;
  uint64_t old = rt->python_generation++;
  rt->sources[0].revision = old;
  rt->trigger_generation = old;
  free(rt->python_manifest);
  rt->python_manifest = rt->pending_manifest;
  rt->pending_manifest = NULL;
  rt->python_local_jwks = rt->pending_local_jwks;
  rt->worker_http_port = rt->pending_http_port;
  memcpy(rt->python_ports, rt->pending_ports, sizeof rt->python_ports);
  /* Python reload preserves the manifest and live definition addresses. */
  for (uint32_t i = 0; i < rt->registry.count; ++i) rt->registry.defs[i].timeout_ms = rt->pending_timeout_ms[i];
  if (!rt->hello_received) rt_adopt_worker_logs(rt);
  rt->hello_received = true;
  rt_python_drain(rt, old);
}

static void rt_apply_source_timeouts(femu_fn_runtime_t *rt, size_t index) {
  femu_slice_t timeout = femu_slice_from_cstr(getenv(RT_TIMEOUT_KEY));
  size_t timeout_start, timeout_end;
  uint32_t host_ms = femu_fn_rt_emulator_timeout_ms(timeout.ptr, timeout.len, &timeout_start, &timeout_end);
  uint32_t override_ms = femu_fn_timeout_override_ms(rt->sources[index].dotenv_timeout_ms, host_ms);
  for (uint32_t j = 0; j < rt->registry.count; ++j) {
    if (rt->owner[j] != index) continue;
    femu_fn_def_t *def = &rt->registry.defs[j];
    def->timeout_ms = femu_fn_timeout_override_ms(def->base_timeout_ms, override_ms);
  }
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
    rt->startup_progress = true;
    rt_source_plan(rt);
    femu_arena_destroy(&arena);
    return;
  }
  if (rt->supervise_sources && rt->hello_received && femu_slice_eq(mtype, femu_slice_from_cstr("sources:published"))) {
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("index"));
    bool given = id && id->kind == FEMU_JSON_INT64;
    if (femu_fn_rt_owner_index(given, given ? id->u.int64_val : 0, rt->source_count)) {
      size_t index = (size_t)id->u.int64_val;
      rt_apply_source_timeouts(rt, index);
      rt->sources[index].has_rejection = false;
      ++rt->sources[index].revision;
      ++rt->trigger_generation;
      fprintf(stderr, "note: functions[%s]: reloaded generation %" PRIu64 "\n", rt->sources[index].name, rt->sources[index].revision);
    }
    femu_arena_destroy(&arena);
    return;
  }
  if (femu_slice_eq(mtype, femu_slice_from_cstr("python:refresh")) ||
      (rt->supervise_sources && femu_slice_eq(mtype, femu_slice_from_cstr("sources:rejected")))) {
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
  rt->startup_progress |= planning || (rt->is_python && femu_slice_eq(mtype, femu_slice_from_cstr("python:starting")));
  if (planning || femu_slice_eq(mtype, femu_slice_from_cstr("hello"))) {
    const femu_json_val_t *jport = femu_json_object_get(&root, femu_slice_from_cstr("httpPort"));
    const femu_json_val_t *jman = femu_json_object_get(&root, femu_slice_from_cstr("manifest"));
    /* Node omits httpPort when the codebase has no HTTP server. */
    const femu_json_val_t zero_port = {.kind = FEMU_JSON_INT64, .u.int64_val = 0};
    if (!rt->is_python && !jport && jman && jman->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *functions = femu_json_object_get(jman, femu_slice_from_cstr("functions"));
      if (functions && functions->kind == FEMU_JSON_ARRAY) jport = &zero_port;
    }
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
            rt_load_worker_manifest(rt, &next_reg, &root, man_json, merr, sizeof(merr)) &&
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
          /* The plan and the worker it starts report the same functions, so only the first of them warns. */
          for (uint32_t i = 0U; inspect && i < next_reg.count; i++) {
            const char *name = next_reg.defs[i].name;
            if (next_reg.defs[i].kind == FEMU_FN_TRIG_DATABASE && !rt->srv->bound_product_port[FEMU_PRODUCT_DATABASE])
              fprintf(stderr, "warning: functions[%s]: function ignored because the database emulator is not running\n", name);
            if (next_reg.defs[i].kind != FEMU_FN_TRIG_TASKS || femu_fn_task_queue_id((const uint8_t *)name, strlen(name)) ||
                femu_fn_registry_find(&next_reg, name, NULL) != &next_reg.defs[i]) continue;
            fprintf(stderr, "warning: functions: task queue function \"%s\" cannot be used as a Cloud Tasks queue ID, so a deploy "
                            "fails. Rename it to use only letters, numbers and hyphens (in Python, use camelCase)\n", name);
          }
          uint32_t largest = rt_source_owners(rt, &root, &next_reg, planning, &arena);
          if (planning) {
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
                const femu_fn_def_t *prev = femu_fn_registry_find(&rt->registry, next_reg.defs[ni].name,
                                                                   next_reg.defs[ni].region);
                if (prev && prev->kind == FEMU_FN_TRIG_SCHEDULE && prev->has_last_scheduled) {
                  bool same = strcmp(next_reg.defs[ni].schedule_expr, prev->schedule_expr) == 0;
                  next_reg.defs[ni].has_last_scheduled = true;
                  next_reg.defs[ni].last_scheduled_ms = femu_fn_reload_time(
                      same, prev->last_scheduled_ms, next_reg.defs[ni].last_scheduled_ms);
                  next_reg.defs[ni].schedule.interval_phase_secs = femu_fn_reload_time(
                      same,
                      prev->schedule.interval_phase_secs, next_reg.defs[ni].schedule.interval_phase_secs);
                }
              }
            }
          }
          femu_fn_registry_destroy(&rt->registry);
          rt->registry = next_reg;
          rt->registry_generation++;
          rt->event_next = 0U;
          rt->prefer_task_next = false;
          femu_eventarc_sync_manifest(rt->srv, &rt->registry);
          memset(rt->worker_paused, 0, sizeof(rt->worker_paused));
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
            rt_reload_rejection(rt, 0U, femu_slice_from_cstr(merr[0] ? merr : "trigger manifest changed"));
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
      rt->startup_progress |= alive->u.bool_val;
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
    rt->startup_progress |= alive && alive->kind == FEMU_JSON_BOOL && alive->u.bool_val;
    uint32_t report = femu_fn_rt_worker_report(rt->hello_received, isolated, name && name->kind == FEMU_JSON_STRING,
                                               alive && alive->kind == FEMU_JSON_BOOL, rt->is_python);
    if (report != 0U) {
      for (uint32_t i = 0U; i < rt->registry.count; i++) {
        if (!femu_slice_eq(name->u.str_val, femu_slice_from_cstr(rt->registry.defs[i].name))) continue;
        const femu_json_val_t *owner = femu_json_object_get(&root, femu_slice_from_cstr("owner"));
        if (owner && owner->kind == FEMU_JSON_INT64 && owner->u.int64_val != rt->owner[i]) continue;
        const femu_json_val_t *paused = femu_json_object_get(&root, femu_slice_from_cstr("restartPaused"));
        rt->worker_paused[i] = paused && paused->kind == FEMU_JSON_BOOL && paused->u.bool_val;
        const femu_json_val_t *started = femu_json_object_get(&root, femu_slice_from_cstr("started"));
        rt->started[i] = !started || started->kind != FEMU_JSON_BOOL || started->u.bool_val;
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
        /* One worker serves every region of the export, so the report is about each of its definitions. */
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
    if (!rt->hello_received && !rt->startup_log[0] && !strcasecmp(sev, "error"))
      snprintf(rt->startup_log, sizeof rt->startup_log, "%.*s", (int)femu_fn_rt_clip(mlen, sizeof rt->startup_log - 1U), mptr);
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
      if (rt->srv->services.functions_console_active && user && user->kind == FEMU_JSON_BOOL && user->u.bool_val && mptr)
        fprintf(stderr, "[functions] %.*s\n", (int)mlen, mptr);
      femu_log_publish(rt->srv->services.logging, &(femu_log_input_t){
          severity, femu_slice_from_bytes((const uint8_t *)mptr, mlen), rt_log_ms(rt),
          "functions", *fn_name ? fn_name : NULL, user && user->kind == FEMU_JSON_BOOL && user->u.bool_val, fields});
    }
  } else if (rt->waiting_clock_ran &&
             (femu_slice_eq(mtype, femu_slice_from_cstr("clock:ran")) ||
              femu_slice_eq(mtype, femu_slice_from_cstr("result"))) &&
             femu_json_object_get(&root, femu_slice_from_cstr("invocationId")) != NULL &&
             femu_json_object_get(&root, femu_slice_from_cstr("invocationId"))->kind == FEMU_JSON_STRING &&
             femu_slice_eq(femu_json_object_get(&root, femu_slice_from_cstr("invocationId"))->u.str_val,
                           femu_slice_from_cstr(rt->clock_invocation))) {
    const femu_json_val_t *timers = femu_json_object_get(&root, femu_slice_from_cstr("timers"));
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

/* A worker on an unchecked Node that has sent no hello. Checks the Nodes in order, once. Returns false when this one is
 * usable. Otherwise the worker is gone, and the usable Node runs a new one, or the startup has failed for want of one. */
static bool rt_replace_node(femu_fn_runtime_t *rt) {
  if (!rt->node_unchecked || rt->hello_received) return false;
  rt->node_unchecked = false;
  femu_node_location_t node;
  bool found = femu_find_worker_node(&node);
  uint32_t verdict = femu_fn_rt_node_verdict(found, found && strcmp(node.path, rt->resolved_node) == 0);
  if (verdict == 0U) return false;
  rt_stop_worker(rt);
  strcpy(rt->resolved_node, verdict == 1U ? node.path : "");
  rt->startup_err[0] = '\0';
  if (verdict == 2U) snprintf(rt->startup_err, sizeof rt->startup_err, "node executable not found in PATH");
  if (verdict == 2U || !rt_spawn_worker(rt, rt->startup_err, sizeof rt->startup_err)) rt->startup_failed = true;
  else rt->startup_progress = true;
  return true;
}

static uint64_t rt_source_fingerprint(const femu_fn_runtime_t *rt);

static void rt_recover_after_worker_death(femu_fn_runtime_t *rt, const char *reason) {
  if (rt_replace_node(rt)) return;
  uint64_t now_v_ms = rt_now_virtual_ms(rt);
  rt_abort_all_http_proxies(rt, true);
  uint64_t task_now_ms = rt_task_now_ms(rt);
  uint32_t i = rt->outbox.active_head;
  while (i < rt->outbox.active_count) {
    femu_fn_event_record_t *record = &rt->outbox.active[i];
    uint32_t action = femu_fn_rt_interrupted(record->state, record->task_dispatch);
    if (action == 0U) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
      continue;
    }
    uint64_t sequence = record->seq_id;
    if (action == 2U) {
      (void)femu_fn_outbox_complete_at(&rt->outbox, sequence, false, reason, now_v_ms, task_now_ms, 0U);
    } else {
      (void)rt_complete_attempt(rt, record, false, reason, now_v_ms, 0U, false, false, NULL);
    }
    uint64_t current = i < rt->outbox.active_count ? rt->outbox.active[i].seq_id : 0U;
    /* Completion can also admit new work, so reacquire the successor after a removal. */
    if (current == sequence) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
    } else {
      i = rt->outbox.active_head;
      while (i < rt->outbox.active_count && rt->outbox.active[i].seq_id <= sequence)
        i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
    }
  }
  rt->recovering = true;
  rt->draining_exit = true;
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
  char serr[256] = {0};
  rt->startup_failed = false;
  rt->startup_err[0] = 0;
  if (restart && rt_spawn_worker(rt, serr, sizeof serr)) return;
  rt->restart_paused = true;
  rt->paused_fingerprint = rt_source_fingerprint(rt);
  rt->next_source_check_ms = rt_mono_ms() + 500U;
  const char *notice = restart ? "Functions runner spawn failed; retrying after cooldown or source edit"
                               : "Functions runner exceeded 5 crashes within 30s; restarting after cooldown or source edit";
  fprintf(stderr, "warning: %s%s%s\n", notice, serr[0] ? ": " : "", serr);
  femu_fn_outbox_append_log(&rt->outbox, now_v_ms, "ERROR", "", "", notice, strlen(notice));
}

/* Add one line to the startup error, as far as it fits. */
/* Say how the worker ended before `hello`, then what to do about it, what it logged and its stderr. */
static void rt_startup_exit(femu_fn_runtime_t *rt) {
  /* The pipe closes a moment before the process can be reaped. rt_stop_worker tolerates a reaped worker. */
  int status = 0;
  pid_t reaped = 0;
  if (femu_fn_rt_pid_live(rt->worker_pid)) {
    uint64_t deadline = rt_mono_ms() + 200ULL;
    while ((reaped = waitpid(rt->worker_pid, &status, WNOHANG)) == 0 && rt_mono_ms() < deadline) {
      struct timespec pause = {0, 1000000L};
      nanosleep(&pause, NULL);
    }
  }
  char printed[FEMU_FN_STARTUP_ERROR_CAP], ending[96] = "worker exited before sending hello";
  if (reaped > 0 && WIFEXITED(status)) snprintf(ending, sizeof ending, "worker exited with status %d before sending hello", WEXITSTATUS(status));
  if (reaped > 0 && WIFSIGNALED(status)) snprintf(ending, sizeof ending, "worker was ended by signal %d before sending hello", WTERMSIG(status));
  memcpy(printed, rt->startup_err, sizeof printed);
  rt->startup_err[0] = '\0';
  rt_startup_note(rt, ending, strlen(ending));
  if (!rt->is_python && (femu_fn_uninstalled_package((const uint8_t *)rt->startup_log, strlen(rt->startup_log)) ||
                         femu_fn_uninstalled_package((const uint8_t *)printed, strlen(printed)))) {
    char hint[PATH_MAX + 32];
    const char *source = !rt->supervise_sources ? rt->functions_dir :
                         rt->source_count == 1U ? rt->sources[0].path : "the Functions source directory";
    int length = snprintf(hint, sizeof hint, "hint: run npm install in %s", source);
    rt_startup_note(rt, hint, femu_fn_rt_printed_len(length, sizeof hint));
    const char skip[] = "hint: skip Functions with --only firestore,auth";
    rt_startup_note(rt, skip, sizeof skip - 1U);
  }
  rt_startup_note(rt, rt->startup_log, strlen(rt->startup_log));
  rt_startup_note(rt, printed, strlen(printed));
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
      if (rt_replace_node(rt)) return;
      if (!rt->hello_received && !rt->recovering) {
        if (rt->stderr_fd >= 0) rt_on_stderr_readable(rt);
        rt->startup_failed = true;
        rt_startup_exit(rt);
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
  for (unsigned iter = 0; iter < (rt->draining_exit ? 256U : 8U) && rt->stderr_fd >= 0; iter++) {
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
        if (!rt->hello_received) rt_startup_note(rt, rt->stderr_line, rt->stderr_len);
        femu_fn_outbox_append_log(
            &rt->outbox, rt_now_virtual_ms(rt), "STDERR", "", "", rt->stderr_line, rt->stderr_len);
        rt->stderr_len = 0U;
      }
      femu_event_loop_del(&rt->srv->loop, rt->stderr_fd);
      femu_fd_close_safe(&rt->stderr_fd);
      return;
    }
    size_t keep = femu_fn_rt_tail_keep(rt->stderr_tail_len, (size_t)r, sizeof rt->stderr_tail);
    if (keep < rt->stderr_tail_len) memmove(rt->stderr_tail, rt->stderr_tail + (rt->stderr_tail_len - keep), keep);
    memcpy(rt->stderr_tail + keep, buf, (size_t)r);
    rt->stderr_tail_len = keep + (size_t)r;
    rt_publish_stderr(rt, buf, (size_t)r);
    for (ssize_t i = 0; i < r; i++) {
      char c = buf[i];
      uint32_t kept = femu_fn_rt_stderr_byte((uint8_t)c, rt->stderr_len, sizeof(rt->stderr_line));
      if (kept == 0U) {
        if (rt->stderr_len > 0U) {
          if (!rt->hello_received) rt_startup_note(rt, rt->stderr_line, rt->stderr_len);
          static const char prefix[] = "note: strict profile did not grant CORS to loopback origin ";
          if (!rt->cors_note_shown && rt_strict(rt) && !rt->srv->services.profile.functions_allow_localhost_origins &&
              rt->stderr_len >= sizeof prefix - 1U && !memcmp(rt->stderr_line, prefix, sizeof prefix - 1U)) {
            rt->cors_note_shown = true;
            if (!rt->draining_exit) fprintf(stderr, "%.*s\n", (int)rt->stderr_len, rt->stderr_line);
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

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* Tests can let a real worker respond, then resume the waiter at its deadline. */
void (*femu_fn_test_wait_deadline)(int fd, uint64_t *deadline);
#endif

static bool rt_wait_for_hello(femu_fn_runtime_t *rt, uint64_t timeout_ms, bool allow_extend, char *err_buf, size_t err_cap) {
  /* A reset can pump an HTTP request from the very worker whose hello we await. */
  bool was_waiting = rt->waiting_recovery;
  rt->waiting_recovery = true;
  rt->startup_progress = false;
  uint64_t started = rt_mono_ms();
  uint64_t deadline = started + timeout_ms;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_fn_test_wait_deadline) femu_fn_test_wait_deadline(rt->stdout_fd, &deadline);
#endif
  while (!rt_is_stopping(rt) && !rt->hello_received && !rt->startup_failed && !rt->restart_paused) {
    /* A sibling can hold the reactor past the deadline with our hello already in the pipe. */
    rt_on_stdout_readable(rt);
    rt_on_stderr_readable(rt);
    if (allow_extend && rt->startup_progress) {
      rt->startup_progress = false;
      deadline = started + femu_fn_rt_startup_ms(timeout_ms, rt_mono_ms() - started);
    }
    if (rt->restart_paused || !femu_fn_rt_hello_wait(rt_is_stopping(rt), rt->hello_received, rt->startup_failed, rt_mono_ms() < deadline)) break;
    /* Admission is closed during startup, so a waiting client keeps its listener readable and the event
     * loop would return at once. Sleep on the worker's pipes instead, then let the server notice a stop
     * request without blocking. */
    struct pollfd worker_fds[2];
    nfds_t worker_fd_count = 0U;
    if (rt->stdout_fd >= 0) worker_fds[worker_fd_count++] = (struct pollfd){.fd = rt->stdout_fd, .events = POLLIN};
    if (rt->stderr_fd >= 0) worker_fds[worker_fd_count++] = (struct pollfd){.fd = rt->stderr_fd, .events = POLLIN};
    (void)poll(worker_fds, worker_fd_count, 10);
    /* As long as a check waits for the version of a Node that hangs. */
    if (rt->node_unchecked && rt_mono_ms() - started >= 2000U) (void)rt_replace_node(rt);
    femu_server_pump_reentrant_once(rt->srv, 0);
  }
  rt->waiting_recovery = was_waiting;
  if (!rt->hello_received) {
    if (err_buf && err_cap > 0U) {
      uint32_t cause = femu_fn_rt_hello_failure(rt_is_stopping(rt), rt->startup_err[0] != '\0');
      if (cause == 0U || cause == 1U)
        snprintf(err_buf, err_cap, "%s", cause == 0U ? "server stop requested while waiting for Node worker hello" : rt->startup_err);
      else if (allow_extend)
        snprintf(err_buf, err_cap, "timed out waiting for Functions worker hello (stage timeout %llums, elapsed %llums) "
                 "(set FUNCTIONS_DISCOVERY_TIMEOUT in seconds to increase)",
                 (unsigned long long)timeout_ms, (unsigned long long)(rt_mono_ms() - started));
      else
        snprintf(err_buf, err_cap, "timed out waiting for Functions worker recovery after %llums",
                 (unsigned long long)(rt_mono_ms() - started));
    }
    return false;
  }
  return true;
}


#include "femu_fn_rt_proxy_blocking.inc"
#include "femu_fn_rt_triggers_control.inc"

#endif /* !C2PULSE */
