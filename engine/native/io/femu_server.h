#ifndef FEMU_SERVER_H
#define FEMU_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_scheduler_config.h"
#include "femu_cow_btree.h"
#include "femu_bind_hosts.h"
#include "femu_event_loop.h"
#include "femu_host_guard.h"
#include "femu_services.h"
#include "femu_wire.h"

#ifndef FEMU_SERVER_MAX_CONNS
#define FEMU_SERVER_MAX_CONNS 32U
#endif

/* How many ranges of skipped client stream ids a connection remembers (RFC 9113 5.1.1) */
#define FEMU_H2_CLIENT_SID_GAPS 8U

#ifndef FEMU_H2_MAX_CONCURRENT_STREAMS
#define FEMU_H2_MAX_CONCURRENT_STREAMS 8U
#endif

#ifndef FEMU_SERVER_MAX_H2_DATA_BYTES
#define FEMU_SERVER_MAX_H2_DATA_BYTES (32U * 1024U * 1024U)
#endif

/* The bounds a configuration may raise the connection pool and the HTTP/2 concurrency to. */
#define FEMU_SERVER_MAX_CONNS_LIMIT 16384U
#define FEMU_CLI_MAX_CONNS 1024U
#define FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT 4096U

/* Product ports: a later product (Realtime Database, Pub/Sub) listens on its own port and owns what its
 * connections carry (see `femu_product_port.h`). Reference `config.rs` 2131-2134: the default addresses. */
#ifndef FEMU_SERVER_MAX_PRODUCT_PORTS
#define FEMU_SERVER_MAX_PRODUCT_PORTS 6U
#endif
/* Event tags below this one name listeners; a product port's tag is 16 plus its index. */
#define FEMU_SERVER_LISTEN_TAGS (16U + FEMU_SERVER_MAX_PRODUCT_PORTS)
#define FEMU_PRODUCT_PORT_DATABASE_DEFAULT 9000U
#define FEMU_PRODUCT_PORT_PUBSUB_DEFAULT 8085U

struct femu_product_ops;
struct femu_product_conn;
struct femu_grpc_stream_route;

typedef struct {
  bool enabled;
  uint16_t port;                      /* `0` = OS-assigned */
  const struct femu_product_ops *ops; /* what the port serves (`femu_product_port.h`) */
  /* The `ready.json` `environment` variable that carries the port's `host:port` (`NULL` = none). Only
   * `[A-Z0-9_]` names are written. */
  const char *ready_env;
  /* The product's own settings, handed to its `create` as `srv->product_settings[i]` (`NULL` = its defaults). The
   * caller keeps them alive while the server runs. */
  const void *settings;
  /* When true (e.g. default UI port 4000), a busy listen port disables this product instead of failing startup. */
  bool best_effort;
  /* Names the emulator whose default port was not asked for (`NULL` = asked for): a busy one moves up to the next free
   * port that no service is configured on, with a warning. */
  const char *relocatable;
} femu_server_product_port_t;

#define FEMU_SERVER_DEFAULT_HTTP_PORT 9099U
#define FEMU_SERVER_DEFAULT_FIRESTORE_PORT 8080U
#define FEMU_SERVER_DEFAULT_FUNCTIONS_PORT 5001U
#define FEMU_SERVER_DEFAULT_FUNCTIONS_CONCURRENCY 80U

typedef struct {
  femu_bind_hosts_t hosts;
  uint16_t logging_port;
  bool logging_enabled, logging_pinned;
  const char *logging_host;
  uint16_t http_port;        /* Control HTTP/1.1 port (`0` = OS-assigned ephemeral) */
  uint16_t firestore_port;   /* Multiplexed HTTP/1.1 REST + `h2c` gRPC port (`0` = OS-assigned) */
  const char *project_id;    /* Default `"demo-fireemu"`, `1..=63` `[a-z0-9-]` */
  bool defer_ready;          /* Keep ready.json back until femu_server_publish_ready (the CLI's banner comes first) */
  const char *ready_file;    /* Optional atomic `ready.json` path */
  const char *control_token_override; /* Optional 64-hex token override (`--control-token`) */
  bool owner_stdin;          /* Shut down cleanly when `STDIN_FILENO` reaches EOF */
  bool has_clock_start;     /* Distinguishes an explicit Unix epoch from an unset realtime start. */
  bool pinned_clock;         /* `true` = start frozen at `clock_start`; `false` = follow monotonic */
  femu_i128_t clock_start;
  bool has_firestore_create_time;
  femu_i128_t firestore_create_time;
  bool require_control_auth; /* Require `Authorization: Bearer <controlToken>` on Control routes */
  const char *hosting_config;
  const struct femu_hosting_config *hosting_sites;
  uint16_t hosting_port;
  bool hosting_port_explicit;
  uint16_t functions_port;   /* Dedicated Cloud Functions HTTP/Callable port (`0` = ephemeral) */
  bool functions_selected; /* Includes selection without a codebase. */
  bool has_functions_seed;
  uint64_t functions_seed;
  bool functions_tasks_virtual;
  femu_scheduler_config_t scheduler;
  uint32_t functions_max_outbox_records;
  uint8_t functions_event_mode; /* 0 default, 1 production, 2 serial, 3 configured, 4 scaled */
  uint64_t functions_max_running;
  bool functions_date_virtual;
  bool functions_timers_virtual;
  bool functions_date_configured;
  uint32_t functions_task_deadline_seconds;
  uint32_t events_max_attempts;
  uint64_t functions_task_name_hold_ms;
  bool functions_task_name_hold_configured;
  bool task_clock_only_caller_times;
  const char *functions_manifest; /* Optional canonical manifest path. */
  const char *functions_dir; /* Optional Functions codebase directory (`NULL` = Functions disabled) */
  const struct femu_fn_codebase *codebases;
  size_t codebase_count;
  const char *functions_runtime;
  const char *functions_ignore;
  char *const *functions_runner; /* Optional NULL-terminated command, copied at startup. */
  const char *functions_runner_script; /* Optional override path to `femu_runner.mjs` */
  bool extended_appcheck_clock; /* Standalone App Check can display instants beyond year 9999. */
  bool auth_disabled; /* Keep the control listener on an available port without advertising Auth. */
  bool firestore_disabled; /* Never reserve a data port for an excluded Firestore service. */
  bool storage_disabled; /* An explicit --only selection excluded Storage on both listeners. */
  const femu_storage_targets_t *storage_targets; /* Optional immutable releases borrowed for the server lifetime. */
  bool storage_port_enabled; /* Open the dedicated Cloud Storage port (`--storage-port`) */
  uint16_t storage_port;     /* Its port (`0` = ephemeral) */
  const char *appcheck_config_json; /* Optional configuration document carrying `appCheck`. */
  const unsigned *appcheck_targets; /* Daemon's selected App Check targets; NULL keeps embedded defaults. */
  const femu_profile_t *profile;    /* The compatibility profile (`NULL` = the emulator profile); copied */
  femu_slice_t firestore_rules;     /* Security Rules loaded before the server is ready (empty = none) */
  bool rules_disabled;              /* `rules.executionMode == "disabled"` */
  femu_slice_t storage_rules;       /* Storage's own ruleset loaded likewise (empty = none) */
  const struct femu_storage_settings *storage_settings; /* The configuration's `storage` settings, borrowed (`NULL` = defaults) */
  /* Connections the shared ports (control, data, Functions, Storage) hold at once (`0` = FEMU_SERVER_MAX_CONNS, at
   * most FEMU_SERVER_MAX_CONNS_LIMIT). Each product port has a quota of its own on top: what its `femu_product_ops_t`
   * says, else this count (`0` = FEMU_PRODUCT_DEFAULT_MAX_CONNS). */
  size_t max_conns;
  size_t max_active_tx;
  /* Maximum concurrent cloned test worlds (`0` = FEMU_WORLDS_DEFAULT_MAX = 32, max FEMU_WORLDS_HARD_MAX = 1024). */
  uint32_t max_worlds;
  uint32_t world_threads;
  bool world_threads_auto;
  /* Concurrent HTTP/2 streams per connection of the shared ports (`0` = FEMU_H2_MAX_CONCURRENT_STREAMS). */
  uint32_t h2_max_concurrent_streams;
  femu_server_product_port_t product_ports[FEMU_SERVER_MAX_PRODUCT_PORTS];
  /* `projects.requireDemoPrefix` set to false: `POST /v1/sessions` takes a project without the `demo-` prefix.
   * The default (false) keeps the reference's default of requiring it. */
  bool sessions_allow_non_demo_projects;
} femu_server_config_t;

typedef struct {
  bool active;
  uint32_t sid;
  bool headers_done;
  bool trailers_mode;
  bool end_stream_seen;
  bool data_overflow;
  bool data_oom;
  bool has_content_length;
  uint64_t expected_content_length;
  uint64_t total_data_seen;
  int64_t peer_window;
  int64_t local_window;
  uint32_t consumed_pending;

  char method[16];
  size_t method_len;
  char path[256];
  size_t path_len;
  char content_type[128];
  size_t content_type_len;
  /* gRPC's default metadata size (8 KiB): an RS256 session token with its `fireemu_session_epoch` claim is longer
   * than 1 KiB, and production takes it (conformance R18 `auth-fs-cross/foreign-project`). */
  char auth_hdr_inline[128];
  char *auth_hdr_heap;
  size_t auth_hdr_len;
  femu_grpc_appcheck_context_t appcheck;

  uint8_t *hdr_buf;
  size_t hdr_len;
  size_t hdr_cap;

  uint8_t grpc_encoding_kind;
  uint8_t *data_buf;
  size_t data_len;
  size_t data_cap;
  size_t accounted_data_bytes;

  /* Chunked / flow-controlled gRPC response `HEADERS` + `DATA` + `TRAILERS` (unary, server-stream, & bidi) */
  bool is_rest;
  bool assertion_firestore;
  uint64_t assertion_generation;
  bool rest_resp_end_stream_on_headers;
  uint8_t *rest_hdr_blob;
  size_t rest_hdr_blob_len;
  femu_http1_req_t *rest_req;
  uint8_t *rest_resp_hdr;
  size_t rest_resp_hdr_len;

  bool is_bidi;
  bool bidi_is_listen;
  bool listen_refresh_due;
  bool bidi_abort_due;
  bool listen_expire_due;
  bool bidi_close_after_data;
  uint32_t bidi_close_status;
  /* A product route's status messages echo resource names and documentation links (Pub/Sub's run past 200 bytes). */
  char *bidi_close_msg;
  femu_grpc_listen_stream_t *listen_state;
  struct femu_listen_backlog *listen_backlog;
  bool assertion_write_handshaken;
  femu_grpc_write_stream_t *write_state;
  uint64_t write_token_deadline_ms;
  bool write_responded;
  bool write_check_after_input;
  /* A stream a product's route serves (`femu_grpc_stream_route_t`), with the state its `on_open` made. */
  const struct femu_grpc_stream_route *route;
  void *route_state;
  bool route_half_closed; /* `on_half_close` ran */

  bool resp_waiting_window;
  bool resp_headers_sent;
  uint8_t fs_limit_warnings[FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS];
  uint8_t fs_limit_warning_count;
  femu_grpc_producer_t *response_producer;
  uint8_t *resp_wire;
  size_t resp_wire_len;
  size_t resp_wire_cap;
  size_t resp_wire_pos;
  size_t resp_frame_rem;
  size_t accounted_resp_bytes;

  /* A unary call, or the head message of a `Write` stream, held while its write waits for another
   * transaction's locks (see `femu_conn_t`). */
  bool paused_tx_lock;
  uint64_t pending_rest_tx;
  uint64_t tx_wait_owner;
  uint64_t tx_wait_deadline_ms;
  femu_i128_t tx_wait_virtual_start; /* the virtual clock when the wait began (the strict profile counts it too) */
} femu_h2_stream_t;

typedef struct {
  bool active;
  uint64_t last_activity_ms;
  int fd;
  bool remote_peer;
  bool is_control;
  size_t hosting_slot;
  int hosting_fd; /* Owned while hosting_remaining is nonzero. */
  size_t hosting_offset, hosting_remaining;
  bool worker_firestore;
  bool assertion_firestore;
  bool is_functions_port;
  bool is_storage_port;
  bool paused_fn_proxy;
  bool paused_await_idle;
  bool paused_reentrant;
  bool close_deferred;
  bool deferred_control; /* The outer event loop owns the unconsumed control request. */
  /* The HTTP/1.1 request at the head of `rbuf` writes documents another transaction holds locks on:
   * it is not consumed, and is dispatched again after a release or a poll until its wait ends at
   * `tx_wait_deadline_ms` (monotonic). `tx_wait_owner` names its wait record in the services. */
  bool paused_tx_lock;
  uint64_t pending_rest_tx;
  uint64_t tx_wait_owner;
  uint64_t tx_wait_deadline_ms;
  femu_i128_t tx_wait_virtual_start; /* the virtual clock when the wait began (the strict profile counts it too) */
  bool in_event_loop;
  /* A paused broker wait keeps the projects selected at admission. */
  struct femu_await_project *await_idle_projects;
  size_t await_idle_project_count;
  bool await_idle_named;
  bool await_idle_scope_all;
  bool await_idle_compact;
  bool await_idle_include_broker;
  bool await_idle_keep_alive;
  uint64_t await_idle_deadline_mono_ms;
  bool peer_eof;
  uint64_t pending_world; /* Roll back this generation if its creation reply cannot be written. */
  bool sent_100_continue;
  /* Set while the control port answers a request of its own routes (control API, App Check): every reply to it,
   * a deferred one included, carries the reference's `with_cors` headers for `cors_origin` (`*` when empty). */
  bool cors_reply;
  size_t cors_origin_len;
  uint8_t cors_origin[256];
  femu_conn_proto_t proto;
  bool h2_preface_done;
  bool h2_client_settings_seen;
  bool h2_closing;
  uint32_t h2_last_client_sid;
  /* The latest ranges of client stream ids skipped when a higher one was opened (a ring) */
  struct {
    uint32_t lo;
    uint32_t hi;
  } h2_sid_gaps[FEMU_H2_CLIENT_SID_GAPS];
  uint8_t h2_sid_gap_next;
  uint8_t h2_sid_gap_count;
  uint32_t h2_continuation_sid; /* Non-zero while awaiting `CONTINUATION` on this stream */
  bool h2_discard_continuation;
  uint32_t h2_discard_rst_err;
  uint8_t *h2_discard_hdr_buf;
  size_t h2_discard_hdr_len;
  size_t h2_discard_hdr_cap;
  uint32_t h2_peer_max_frame_size;
  int64_t h2_peer_conn_window;
  int64_t h2_peer_init_stream_window;
  int64_t h2_local_conn_window;
  uint32_t h2_conn_consumed_pending;
  femu_hpack_table_t *h2_hpack;
  /* The stream slots, allocated at the first stream (`h2_stream_slots` of them; `h2_stream_cap` is the limit the
   * connection advertises). */
  femu_h2_stream_t *h2_streams;
  femu_h2_stream_t *h2_active_rest_stream; /* Transiently set during synchronous h2c REST dispatch */
  size_t h2_stream_slots;
  uint32_t h2_stream_cap;
  uint32_t h2_flush_cursor;
  bool h2_batching;
  /* `1 +` the index of the product port that accepted the connection (`0` = a shared port), the generation that
   * tells a reused slot from the connection a stale reference named, and the product port's per-connection state. */
  uint8_t product_port;
  uint64_t gen;
  struct femu_product_conn *product;

  size_t storage_body_reservation;
  size_t storage_response_cap;
  /* One response over the queue limit is being sent. Later pipelined requests wait until it is out. */
  bool large_output;
  bool is_websocket;
  bool http1_is_head;
  /* Whether the client has sent anything yet. `rbuf` does not tell: a large one is freed once its request is consumed. */
  bool received_input;
  uint8_t *rbuf;
  size_t roff;
  size_t rlen;
  size_t rcap;
  /* The origin-form an HTTP/1.1 request at the head of `rbuf + roff` needs built (`femu_http1_origin_t`), allocated
   * at the first such request and freed with the connection, so a parsed request and its copies stay valid as rbuf
   * does. */
  femu_http1_origin_t http1_origin;
  /* Where the chunked body at the head of `rbuf + roff` was last left incomplete (`femu_http1_chunk_resume_t`);
   * cleared with every request consumed. */
  femu_http1_chunk_resume_t http1_chunk_resume;

  uint8_t *wbuf;
  size_t wpos;
  size_t wlen;
  size_t wcap;
  bool close_after_write;
  bool close_draining;
  uint64_t close_drain_bytes;
  uint64_t close_drain_deadline_ms;
  /* Firestore's WebChannel (`femu_fs_webchannel_server.c`): a back channel's response is held until the hub
   * completes it; a form body over the bound is read and discarded (`wc_discard_remaining` bytes more) before its
   * refusal is answered. */
  bool paused_webchannel;
  bool wc_resume_pending; /* A completed back channel left buffered HTTP input for a later reactor boundary. */
  uint64_t wc_resume_serial; /* Distinguishes separate resumes of the same live connection. */
  uint64_t wc_discard_remaining;
  uint64_t wc_discard_deadline_ms;
  /* These slices borrow rbuf, which the socket reader does not change while it discards the body. */
  femu_slice_t wc_discard_query;
  femu_slice_t wc_discard_origin;
  bool wc_discard_listen;
  bool wc_discard_key_start;
  bool wc_discard_ambiguous;
  bool wc_discard_rest;
  bool wc_discard_responded;
  uint64_t wc_discard_after;
  /* Remote Config `:streamFetchInvalidations` long-lived chunked response stream. */
  bool rc_stream_active;
  bool rc_stream_first;
  uint64_t rc_stream_sent;
  uint64_t rc_stream_gen;
  uint32_t registered_ev_mask;
  bool peer_ip_cached;
  char peer_ip_text[64];
} femu_conn_t;

typedef struct femu_server {
  /* Test worlds (`femu_world_clone.h`). `worlds` is made by the first clone and belongs to the root daemon;
   * `world_parent` is set in a world and names its root; `world_config` is what a world of this server starts from, and
   * owns only `world_appcheck_json`. `turn_depth` counts this server's own reactor turns on the stack. */
  struct femu_world_set *worlds;
  struct femu_server *world_parent;
  struct femu_shard *world_shard;
  uint64_t missed_wakeups; /* Aggregated after joining each pool. */
  femu_server_config_t world_config;
  char *world_appcheck_json;
  unsigned world_appcheck_targets;
  uint32_t turn_depth;
  femu_event_loop_t loop;
  bool fault_clock_changed;
  int control_listen_fd;
  int worker_firestore_listen_fd;
  int assert_firestore_listen_fd;
  int firestore_listen_fd;
  int functions_listen_fd;
  int logging_listen_fd; /* Until the log takes it over at the end of the start. */
  int storage_listen_fd;
  /* The IPv6 companions of the listeners on `localhost`, by the listener's event tag; -1 for none. Hosting sites and the
   * log hold their own. */
  int companion_listen_fd[FEMU_SERVER_LISTEN_TAGS];
  int owner_stdin_fd;
  bool auth_disabled;
  uint16_t bound_logging_port;
  char logging_addr[64];
  uint16_t bound_http_port;
  uint16_t worker_bound_firestore_port;
  uint16_t assert_bound_firestore_port;
  uint16_t bound_firestore_port;
  const char *firestore_index_file; /* Default database path borrowed from the CLI until server teardown, or NULL. */
  struct femu_hosting *hosting;
  uint16_t bound_hosting_port;
  uint16_t bound_functions_port;
  uint16_t bound_storage_port; /* `0` while the Storage port is not open */
  femu_bind_hosts_t bind_hosts; /* Configured listener bind hosts (empty = localhost, reported as 127.0.0.1). */
  size_t storage_buffered_body_bytes;
  bool require_control_auth;
  bool non_loopback_control_auth;
  femu_host_policy_t host_policy;
#ifdef C2PULSE
  bool stop_requested;
#else
  _Atomic bool stop_requested;
#endif
  int stop_signal;
  /* Set while the Functions worker is loading: the data and Functions listeners accept nothing, so no Auth
   * or Firestore request is served before Blocking Auth hooks and triggers are registered. Connections wait
   * in the kernel backlog and are accepted once startup has finished. */
  bool admission_closed_for_startup;
  bool nested_pump; /* Saved and restored across nested worker waits. */
  bool fatal_error;
  char project_id[64];
  bool browser_token_warned;
  uint64_t started_ms; /* Monotonic, for the uptime of the diagnostic bundle (femu_diag_bundle.h). */
  char control_token[65];
  char assertion_token[65];
  uint64_t assertion_generation;
  /* The per-run Storage capability (reference `daemon.rs` `storage_admin_capability`): 32 hex digits drawn from the
   * operating system at startup, installed in App Check, wiped at shutdown. It is written to exactly one place, the
   * ready file's `STORAGE_EMULATOR_HOST` (for a test world, which has no ready file, the same variable in the answer to its
   * creation), and only while `storage_capability_published`. Never log it or answer it anywhere else. */
  char storage_capability[33];
  bool storage_capability_published;

  femu_ready_file_t ready_file, hub_locator;
  char *ready_pending;       /* The deferred descriptor. It holds the control token: wiped when published or destroyed. */
  size_t ready_pending_len;
  const char *functions_source;
  bool clock_start_pinned;
  uint64_t ttl_sweep_interval_seconds;
  bool ttl_sweep_initialized;
  femu_i128_t next_ttl_sweep_ns;
  femu_i128_t last_ttl_clock_ns;
  femu_vclock_t clock;
  femu_vclock_checkpoint_t baseline_clock;
  bool snap_clock_valid[FEMU_BTREE_MAX_SNAPSHOTS];
  char snap_clock_name[FEMU_BTREE_MAX_SNAPSHOTS][FEMU_BTREE_MAX_SNAP_NAME_LEN];
  uint8_t snap_clock_name_len[FEMU_BTREE_MAX_SNAPSHOTS];
  femu_vclock_checkpoint_t snap_clocks[FEMU_BTREE_MAX_SNAPSHOTS];

  femu_timer_queue_t timers;
  uint64_t fired_timers_total;
  femu_cow_btree_t store;
  femu_services_t services;
  femu_slice_t unary_details; /* Borrowed from the product until the synchronous unary answer. */
  femu_arena_t scratch_arena;
  femu_arena_t product_reply_arena;
  bool product_reply_arena_busy;
  /* Only active slots own an fd. Never inspect unused capacity beyond this prefix. */
  size_t conn_high_water;
  size_t active_h2_listen_count;
  size_t inflight_h2_data_bytes;
  uint64_t listen_backlog_bytes;

  /* The connection pool (heap): the shared ports' `shared_max_conns` and each product port's quota. */
  femu_conn_t *conns;
  size_t max_conns;
  size_t shared_max_conns;
  size_t product_max_conns[FEMU_SERVER_MAX_PRODUCT_PORTS]; /* `0` while that product port is not enabled */
  /* Connections each product port refused at its quota since the last note about it, and when that note was written
   * (milliseconds of the monotonic clock). */
  uint64_t product_refused[FEMU_SERVER_MAX_PRODUCT_PORTS];
  uint64_t product_noted_ms[FEMU_SERVER_MAX_PRODUCT_PORTS];
  bool product_noted[FEMU_SERVER_MAX_PRODUCT_PORTS];
  uint64_t next_conn_gen;
  uint32_t h2_max_streams;
  int product_listen_fd[FEMU_SERVER_MAX_PRODUCT_PORTS];
  uint16_t bound_product_port[FEMU_SERVER_MAX_PRODUCT_PORTS]; /* `0` while that product port is not open */
  const struct femu_product_ops *product_ops[FEMU_SERVER_MAX_PRODUCT_PORTS];
  void *product_ctx[FEMU_SERVER_MAX_PRODUCT_PORTS];
  size_t product_retained_initial_bytes[FEMU_SERVER_MAX_PRODUCT_PORTS];
  /* Each product port's `settings` (`femu_server_product_port_t`), readable from its `create`. */
  const void *product_settings[FEMU_SERVER_MAX_PRODUCT_PORTS];
  struct femu_rc_store *remote_config[2], *remote_initial[2];
  struct femu_fault_plan *fault_snapshots[FEMU_BTREE_MAX_SNAPSHOTS];
  struct femu_rc_store *rc_snapshots[FEMU_BTREE_MAX_SNAPSHOTS][2];
  struct femu_ps_scope_snapshot *ps_snapshots[FEMU_BTREE_MAX_SNAPSHOTS];
  struct femu_rtdb_snapshot *rtdb_snapshots[FEMU_BTREE_MAX_SNAPSHOTS];
  uint64_t remote_generation;
  femu_rsa2048_key_t blocking_key;
  char blocking_kid[17];
  char blocking_jwks[480];
  struct femu_fn_runtime *fn_rt;
  uint64_t refused_function_count; /* Startup diagnostic retained after the runtime is torn down. */
  bool bind_failure_reported;      /* Retained likewise: standard error already says which address could not be bound. */
  bool functions_tasks_virtual;
  femu_scheduler_config_t scheduler;
  uint32_t functions_max_outbox_records;
  uint8_t functions_event_mode; /* 0 default, 1 production, 2 serial, 3 configured, 4 scaled */
  uint64_t functions_max_running;
  bool functions_date_virtual;
  bool functions_clock_note_pending; /* The next advance explains that Date.now() in the functions stays real. */
  bool functions_timers_virtual;
  bool functions_date_configured;
  uint32_t functions_task_deadline_seconds;
  uint32_t events_max_attempts;
  uint64_t functions_task_name_hold_ms;
  bool functions_task_name_hold_configured;
  bool task_clock_only_caller_times;
  /* The control API's session registry (`femu_control_sessions.h`), made on first use. */
  struct femu_session_registry *sessions;
  bool sessions_allow_non_demo_projects;
  /* Firestore's WebChannel sessions (`femu_fs_webchannel.h`), made on first use. */
  void *webchannel;

  /* How long a write held by another transaction's locks waits before it is answered ABORTED, on
   * the wall clock (reference `local.rs` DEFAULT_CONTENTION_WAIT, the emulator profile's 15 s), and under the
   * strict profile on the virtual clock too (STRICT_CONTENTION_WAIT, 20 s). */
  uint32_t tx_contention_wait_ms;
  uint64_t next_write_token_deadline_ms;
  uint64_t next_tx_wait_owner;
} femu_server_t;

#define FEMU_SERVER_TX_CONTENTION_WAIT_MS 15000U
#define FEMU_SERVER_TX_CONTENTION_WAIT_STRICT_MS 20000U

/* Resolves an explicit or frozen startup clock, or samples realtime for an unpinned default. */
femu_i128_t femu_server_config_clock_start(const femu_server_config_t *cfg);

const char *femu_server_connect_host(const char *bind_host, char buf[64]);
const char *femu_server_connect_addr(const char *bind_host, char buf[64]);

bool femu_server_init(femu_server_t *srv, const femu_server_config_t *cfg);
/* The CLI's validated artifact file is restored before any listener opens. */
bool femu_server_init_with_auth_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings);
/* Restore product state before publishing discovery files or entering the reactor. */
bool femu_server_init_with_suite_import(femu_server_t *srv, const femu_server_config_t *cfg,
                                       femu_slice_t auth_accounts, const femu_auth_artifact_project_t *auth_settings,
                                       bool (*restore)(femu_server_t *, void *), void *context);
/* Publishes the ready.json that `defer_ready` kept back. Returns 0, or the errno of the failure. */
int femu_server_publish_ready(femu_server_t *srv, const char *path);
void femu_server_destroy(femu_server_t *srv);

/* Says on standard error which address could not be bound and why (`error` is an errno). `service` is NULL where the
 * reference does not name it. */
void femu_server_report_bind(femu_server_t *srv, const char *host, uint16_t port, const char *service, int error);
/* Binds `port`, or the next free one above it that is not in `avoid`, and warns when it moved. */
int femu_server_listen_upward(femu_server_t *srv, const char *emulator, const char *host, uint16_t port, uint16_t *avoid,
                              size_t avoid_count, uint16_t *bound);

/* Run one non-blocking reactor turn (`timeout_ms`: `0` = non-blocking, `>0` = bounded wait).
 * Returns `false` when shutdown has been requested (e.g., `--owner-stdin` EOF) or fatal error. */
bool femu_server_step(femu_server_t *srv, int timeout_ms);
/* The Realtime Database port's context (NULL: the port is off). */
void *femu_server_rtdb_ctx(const femu_server_t *srv);

/* Run reactor loop until `srv->stop_requested` becomes true */
int femu_server_run(femu_server_t *srv);

/* --- For test worlds (`femu_world_clone.c`) --- */

/* What a world of `parent` starts from: `parent->world_config`, without Functions and the products that only serve them
 * unless `functions`. */
femu_server_config_t femu_server_world_config(const femu_server_t *parent, bool functions);
/* Makes `child` (any memory) a copy of the running `parent` behind listeners of its own on free ports of 127.0.0.1, with
 * a Functions port when `functions`. It touches no signal handler, standard input, ready file, Hub, UI, log or function
 * of the process. `false`: nothing is left behind, neither memory nor a descriptor; `*rules_ready` says whether the
 * rules had been copied by then. */
bool femu_server_init_world(femu_server_t *child, femu_server_t *parent, bool functions, bool *rules_ready);
/* Starts the Functions of a world made with `functions` and waits for its worker. `false`: the reason is in `err`, and
 * `femu_server_destroy` frees the rest of the world. */
bool femu_server_start_world_functions(femu_server_t *world, char *err, size_t err_cap);
/* The two halves of a reactor turn: what is due before waiting, with the wait it allows, and the wait with everything it
 * brings. `false`: the server stops. */
bool femu_server_stop_signalled(const femu_server_t *srv);
bool femu_server_turn_begin(femu_server_t *srv, int *timeout_ms);
bool femu_server_turn_end(femu_server_t *srv, int timeout_ms);
/* Closes the server's listeners and connections and keeps its state. */
void femu_server_close_endpoints(femu_server_t *srv);

/* Internal server helpers shared with `femu_functions_runtime.c` */
bool femu_server_send_conn_raw(femu_server_t *srv,
                               femu_conn_t *c,
                               const uint8_t *raw_bytes,
                               size_t len,
                               bool close_after);
void femu_server_send_conn_json(femu_server_t *srv,
                                femu_conn_t *c,
                                uint16_t status,
                                const char *reason,
                                const char *json_cstr,
                                bool keep_alive);
/* Diagnostic JSON is never cached, including a reply on a persistent connection. */
void femu_server_send_conn_diagnostic_json(femu_server_t *srv,
                                           femu_conn_t *c,
                                           uint16_t status,
                                           const char *reason,
                                           const char *json_cstr,
                                           bool keep_alive);
void femu_server_send_conn_json_cors(femu_server_t *srv,
                                     femu_conn_t *c,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t origin_opt,
                                     const char *json_cstr,
                                     bool keep_alive);
void femu_server_notify_rc_streams(femu_server_t *srv);
void femu_server_sync_conn_events(femu_server_t *srv, femu_conn_t *c);
void femu_server_resume_conn(femu_server_t *srv, femu_conn_t *c);
void femu_server_drain_ready(femu_server_t *srv);
void femu_server_pump_reentrant_once(femu_server_t *srv, int timeout_ms);

/* Helpers for the product ports (`femu_product_port.c`): send or queue bytes (false once the connection
 * was closed for exceeding its write buffer), flush, close, and run the HTTP/2 framing on a product connection. */
size_t femu_server_conn_write_limit(const femu_conn_t *c);
bool femu_server_queue_response(femu_server_t *srv, femu_conn_t *c, femu_slice_t head, femu_slice_t body);
bool femu_server_queue_conn(femu_server_t *srv, femu_conn_t *c, const uint8_t *bytes, size_t len);
void femu_server_flush_conn(femu_server_t *srv, femu_conn_t *c);
void femu_server_close_conn(femu_server_t *srv, femu_conn_t *c);

/* Parse the HTTP/1.1 request at the head of `c->rbuf + c->roff` with the server's Host policy, building an origin-form in the
 * connection's own bytes (`c->http1_origin`). Every listener takes a chunked body (RFC 9112 section 7.1). FEMU_WIRE_ERR_OOM means those bytes could not be allocated. */
femu_wire_err_t femu_server_parse_http1(femu_server_t *srv, femu_conn_t *c, size_t max_body_bytes, femu_http1_req_t *req);
void femu_server_process_h2c(femu_server_t *srv, femu_conn_t *c);

/* --- gRPC stream routes (bidirectional and server streams of a product) ---
 * A product port lists its stream methods in `femu_product_ops_t.grpc_streams`; a stream whose `:path` names one
 * of them, on a connection of that port, is served by the route (a path of another port never reaches it, and a
 * product connection never reaches Firestore's `Listen`/`Write`). The callbacks run on the reactor thread. The
 * stream answers through the reference below, now or later; a stale reference (the stream or its connection
 * ended) is refused. `on_end` runs exactly once per opened stream (after `on_open` returned true): when the stream
 * ended with the status the product chose (`cancelled` false), or when the client reset it, the connection closed,
 * or the server stopped (`cancelled` true). It must free the state and must not call back into these functions
 * for that stream. */

typedef struct {
  uint32_t conn_index;
  uint64_t conn_gen;
  uint32_t sid;
} femu_grpc_stream_ref_t;

typedef struct femu_grpc_stream_route {
  const char *path; /* the exact `:path`, e.g. `/google.pubsub.v1.Subscriber/StreamingPull` */
  /* `false` refuses the stream with `*status` and `*message` before any message is read. */
  bool (*on_open)(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t auth_hdr, void **state,
                  uint32_t *status, const char **message);
  void (*on_message)(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state, femu_slice_t pb_msg);
  /* The client half-closed; `NULL` ends the stream OK. */
  void (*on_half_close)(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state);
  /* `femu_server_grpc_stream_notify` woke the route; `NULL` = nothing to do. */
  void (*on_notify)(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state);
  void (*on_end)(femu_server_t *srv, void *state, bool cancelled);
} femu_grpc_stream_route_t;

/* Sends one message (gRPC-framed here, flow-controlled by HTTP/2). `false`: the stream is gone, possibly closed by this
 * very send, in which case `on_end` has already run and the route state must not be used again. */
bool femu_server_grpc_stream_send(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t pb_msg);
/* Ends the stream with trailers carrying `status` and `message` once what was sent has drained. */
bool femu_server_grpc_stream_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, uint32_t status, const char *message);
/* Bytes sent and not yet written to the socket (the product's back-pressure signal); 0 for a stale reference. */
size_t femu_server_grpc_stream_pending_bytes(const femu_server_t *srv, femu_grpc_stream_ref_t ref);
/* Calls `on_notify` for every open stream of `route`. */
void femu_server_grpc_stream_notify(femu_server_t *srv, const femu_grpc_stream_route_t *route);

/* Advance the shared daemon clock and settle its timers on the event loop. */
bool femu_server_fault_delay(femu_server_t *srv, int64_t seconds, femu_i128_t *before, femu_i128_t *after);
femu_clock_err_t femu_server_advance_clock(femu_server_t *srv, femu_i128_t delta, char rfc[FEMU_RFC3339_MAX_BYTES]);

/* --- Extra Routes ---
 * Tables the server consults before its own routes, so a product's new routes live in that product's file and
 * the server's dispatch does not change. An entry returns `false`, leaving the reply untouched, for a request it
 * does not serve; otherwise it fills the reply and returns `true`. An HTTP/1 entry runs after the server's
 * admission checks (Host, Origin, the control token where the port requires it); `control_token_ok` says whether
 * the request carried the control token. To add an entry, declare it here and list it in its table in
 * `femu_server.c`, one line per file. */

#define FEMU_SERVER_ROUTE_MAX_HEADERS 16U

typedef struct {
  uint16_t status;
  const char *reason;
  const char *content_type;
  femu_http_header_t headers[FEMU_SERVER_ROUTE_MAX_HEADERS];
  size_t header_count;
  femu_slice_t body;
  femu_conn_t *client; /* Request connection, when dispatched through the HTTP server. */
  char clock_body[FEMU_RFC3339_MAX_BYTES + 80U]; /* Dispatch-frame storage for reentrant clock notifications. */
  bool notify_listeners; /* the request changed documents: wake this connection's listen streams */
} femu_server_route_reply_t;

/* Handle one move after session lookup. Keep the reply owned by this dispatch during nested notifications. */
void femu_server_clock_command(femu_server_t *srv, const femu_http1_req_t *req, femu_slice_t op,
                               femu_server_route_reply_t *reply);

typedef bool (*femu_server_http1_route_fn_t)(femu_server_t *srv,
                                             const femu_http1_req_t *req,
                                             bool control_token_ok,
                                             femu_i128_t now,
                                             femu_server_route_reply_t *reply);

/* A unary gRPC method on the data port. The outputs are those of `femu_services_dispatch_grpc_framed`: a status
 * with its message, or `FEMU_GRPC_OK` with the framed answer (`malloc`ed; the server frees it). */
typedef bool (*femu_server_grpc_unary_route_fn_t)(femu_server_t *srv,
                                                  femu_slice_t path,
                                                  femu_slice_t auth_hdr,
                                                  femu_slice_t pb_msg,
                                                  femu_i128_t now,
                                                  uint32_t *out_status,
                                                  const char **out_message,
                                                  uint8_t **out_framed,
                                                  size_t *out_framed_len,
                                                  bool *out_mutated);

typedef enum {
  FEMU_SERVER_TABLE_CONTROL_HTTP1 = 0, /* the control port (`http_port`) */
  FEMU_SERVER_TABLE_DATA_HTTP1 = 1,    /* the data port's HTTP/1 requests (`firestore_port`) */
} femu_server_table_t;

/* The tables as the server walks them, in order (`NULL` past the end or for an unknown table). */
size_t femu_server_http1_route_count(femu_server_table_t table);
femu_server_http1_route_fn_t femu_server_http1_route_at(femu_server_table_t table, size_t index);
size_t femu_server_grpc_unary_route_count(void);
femu_server_grpc_unary_route_fn_t femu_server_grpc_unary_route_at(size_t index);

/* Entries (each defined in the file it names). */
/* femu_firestore_admin.c */
bool femu_fs_admin_data_route(femu_server_t *srv,
                              const femu_http1_req_t *req,
                              bool control_token_ok,
                              femu_i128_t now,
                              femu_server_route_reply_t *reply);
/* femu_fs_admin_grpc.c: `google.firestore.admin.v1.FirestoreAdmin` and `google.longrunning.Operations` */
bool femu_fs_admin_grpc_route(femu_server_t *srv,
                              femu_slice_t path,
                              femu_slice_t auth_hdr,
                              femu_slice_t pb_msg,
                              femu_i128_t now,
                              uint32_t *out_status,
                              const char **out_message,
                              uint8_t **out_framed,
                              size_t *out_framed_len,
                              bool *out_mutated);
/* femu_fs_webchannel_server.c: Firestore's WebChannel transport on the data port's HTTP/1 (`.../Listen/channel`,
 * `.../Write/channel`). `serve` answers or holds a request of a channel path (false for any other path); `is_head`
 * tells a buffered request line of a channel path. `max_body` is the profile's form bound. `start_discard`
 * receives an oversized request head and returns true if the reader needs more body bytes. `discarded` answers
 * after the body or the maximum drain has been read. `poll_timeout` bounds the wait by the nearest drain deadline.
 * `tick` runs every reactor turn; `conn_closed` before a connection's state is cleared; `destroy` at shutdown. */
bool femu_fs_webchannel_serve(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool assertion);
bool femu_fs_webchannel_is_head(const uint8_t *buf, size_t len);
size_t femu_fs_webchannel_max_body(femu_server_t *srv);
bool femu_fs_webchannel_start_discard(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req);
bool femu_fs_http_start_discard(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool commit);
void femu_fs_webchannel_discarded(femu_server_t *srv, femu_conn_t *c);
int femu_fs_webchannel_poll_timeout(femu_server_t *srv, int timeout_ms);
/* Resume at most one batch from a previous reactor boundary; true makes the following poll nonblocking. */
bool femu_fs_webchannel_resume_pending(femu_server_t *srv);
void femu_fs_webchannel_tick(femu_server_t *srv);
size_t femu_fs_webchannel_listeners(void *webchannel);
void femu_fs_webchannel_notify(femu_server_t *srv, femu_i128_t now);
void femu_fs_webchannel_abort(femu_server_t *srv, const femu_slice_t *project, const femu_slice_t *database,
                              bool assertion_only);
void femu_fs_webchannel_conn_closed(femu_server_t *srv, femu_conn_t *c);
void femu_fs_webchannel_destroy(femu_server_t *srv);
/* femu_rules_report.c */
bool femu_rules_report_control_route(femu_server_t *srv,
                                     const femu_http1_req_t *req,
                                     bool control_token_ok,
                                     femu_i128_t now,
                                     femu_server_route_reply_t *reply);
bool femu_rules_report_data_route(femu_server_t *srv,
                                  const femu_http1_req_t *req,
                                  bool control_token_ok,
                                  femu_i128_t now,
                                  femu_server_route_reply_t *reply);

#endif
