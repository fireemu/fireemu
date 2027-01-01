#ifndef FEMU_SERVICES_H
#define FEMU_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_triage_rules.h"
#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_storage_targets.h"
#include "femu_svc_limits.h"
#include "femu_svc_status.h"
#include "femu_clock.h"
#include "femu_ref.h"
#include "femu_cow_btree.h"
#include "femu_crypto.h"
#include "femu_diag_log.h"
#include "femu_json.h"
#include "femu_order_key.h"
#include "femu_profile.h"
#include "femu_slice.h"
#include "femu_wire.h"

/* Format a Rust Debug string for a diagnostic. The caller frees the result. Returns NULL on allocation failure. */
char *femu_services_debug_string(femu_slice_t text);

typedef bool (*femu_csprng_fn_t)(uint8_t *out, size_t len);
typedef struct femu_fs_doc femu_fs_doc_t;
typedef struct femu_storage_blob femu_storage_blob_t;

/* Optional cross-service Cloud Functions two-phase trigger & Blocking Auth callbacks */
typedef bool (*femu_svc_fs_stage_mutated_fn_t)(void *ctx,
                                               femu_slice_t doc_name,
                                               const femu_fs_doc_t *before_opt,
                                               const femu_fs_doc_t *after_opt,
                                               const femu_cel_auth_t *auth_opt,
                                               bool is_admin_bypass,
                                               femu_i128_t commit_ns);
typedef bool (*femu_svc_st_stage_event_fn_t)(void *ctx,
                                             uint8_t st_event_kind,
                                             femu_slice_t bucket,
                                             femu_slice_t object_name,
                                             femu_slice_t object_json,
                                             femu_i128_t time_created_ns,
                                             bool has_time_deleted,
                                             femu_i128_t time_deleted_ns,
                                             femu_i128_t admitted_ns,
                                             bool gcs_upload);
/* Blocking Auth counts HTTP headers and transfer framing toward the wire limit. */
#define FEMU_AUTH_BLOCKING_RESPONSE_LIMIT (64U * 1024U)
/* Admission failed before the hook was called. This callback result is not a wire status. */
#define FEMU_SVC_AUTH_BLOCKING_CAPACITY UINT16_MAX
typedef bool (*femu_svc_auth_blocking_fn_t)(void *ctx,
                                            uint8_t blocking_kind,
                                            femu_slice_t user_record_json,
                                            femu_slice_t event_context_json,
                                            uint16_t *out_http_status,
                                            char *out_err_status,
                                            size_t err_status_cap,
                                            char *out_err_msg,
                                            size_t err_msg_cap,
                                            char *out_overrides_json,
                                            size_t overrides_cap);
/* Bitmask of inbound credential tokens allowed for `blocking_kind` (`1=idToken, 2=accessToken, 4=refreshToken`). */
typedef uint8_t (*femu_svc_auth_blocking_policy_fn_t)(void *ctx, uint8_t blocking_kind, const char **region, const char **name);
typedef bool (*femu_svc_auth_stage_event_fn_t)(void *ctx,
                                               uint8_t auth_event_kind,
                                               femu_slice_t user_record_json,
                                               femu_i128_t now_ns,
                                               bool from_custom_token);
typedef void (*femu_svc_trigger_batch_fn_t)(void *ctx);

typedef struct {
  const femu_slice_t *field_paths;
  size_t count;
} femu_fs_mask_t;

struct femu_fs_doc {
  femu_slice_t name;       /* Full `projects/{p}/databases/{db}/documents/{col}/{id}` */
  femu_value_t fields_map; /* `FEMU_VAL_MAP` */
  femu_timestamp_t create_time;
  femu_timestamp_t update_time;
  bool omit_timestamps;
  const struct pipeline_binding *pipeline_vars;
};

/* --- StructuredQuery AST (REST JSON & Protobuf shared representation) --- */

typedef enum {
  FEMU_QOP_LESS_THAN = 1,
  FEMU_QOP_LESS_THAN_OR_EQUAL = 2,
  FEMU_QOP_GREATER_THAN = 3,
  FEMU_QOP_GREATER_THAN_OR_EQUAL = 4,
  FEMU_QOP_EQUAL = 5,
  FEMU_QOP_NOT_EQUAL = 6,
  FEMU_QOP_ARRAY_CONTAINS = 7,
  FEMU_QOP_IN = 8,
  FEMU_QOP_ARRAY_CONTAINS_ANY = 9,
  FEMU_QOP_NOT_IN = 10
} femu_query_fop_t;

typedef enum {
  FEMU_UOP_IS_NAN = 2,
  FEMU_UOP_IS_NULL = 3,
  FEMU_UOP_IS_NOT_NAN = 4,
  FEMU_UOP_IS_NOT_NULL = 5
} femu_query_uop_t;

typedef enum {
  FEMU_FILTER_FIELD = 0,
  FEMU_FILTER_UNARY,
  FEMU_FILTER_AND,
  FEMU_FILTER_OR
} femu_filter_kind_t;

typedef struct femu_query_filter femu_query_filter_t;

struct femu_query_filter {
  femu_filter_kind_t kind;
  femu_slice_t field_path;
  femu_query_fop_t fop;
  femu_query_uop_t uop;
  femu_value_t value;
  const femu_query_filter_t *subfilters;
  size_t sub_count;
};

typedef struct {
  femu_slice_t field_path;
  bool descending;
} femu_query_order_t;

typedef struct {
  bool present;
  bool before; /* `startAt.before = true` => inclusive; `endAt.before = false` => inclusive */
  const femu_value_t *values;
  size_t value_count;
} femu_query_cursor_t;

typedef enum {
  FEMU_DIST_UNSPECIFIED = 0,
  FEMU_DIST_EUCLIDEAN = 1,
  FEMU_DIST_COSINE = 2,
  FEMU_DIST_DOT_PRODUCT = 3
} femu_distance_measure_t;

typedef struct {
  bool present;
  femu_slice_t vector_field;
  const double *query_dims;
  size_t query_dim_count;
  femu_distance_measure_t measure;
  uint32_t limit;                     /* `1..=1000` */
  femu_slice_t distance_result_field; /* Optional output field name */
  bool has_distance_threshold;
  double distance_threshold;
} femu_find_nearest_t;

typedef struct {
  femu_slice_t parent_doc;    /* Empty for root, or relative doc path e.g. `"users/u1"` */
  femu_slice_t collection_id; /* e.g. `"users"` or `"posts"` */
  bool all_descendants;       /* Collection-group query when `true` */
  const femu_query_filter_t *where;
  const femu_query_order_t *order_by;
  size_t order_count;
  bool fields_after_key; /* An aggregation's own: its fields follow `__name__` in `order_by` and only select documents */
  femu_query_cursor_t start_at;
  femu_query_cursor_t end_at;
  uint32_t offset;
  bool has_limit;
  uint32_t limit;
  femu_fs_mask_t select_mask;
  bool select_present;        /* A projection was given; with no paths it drops every field */
  femu_find_nearest_t find_nearest;
} femu_structured_query_t;

typedef enum {
  FEMU_AGG_COUNT = 1,
  FEMU_AGG_SUM = 2,
  FEMU_AGG_AVG = 3
} femu_agg_op_t;

typedef struct {
  femu_agg_op_t op;
  femu_slice_t alias;
  bool has_up_to;          /* For `FEMU_AGG_COUNT` */
  int64_t up_to;
  femu_slice_t field_path; /* For `FEMU_AGG_SUM` / `FEMU_AGG_AVG` */
} femu_aggregation_t;

/* --- MVCC Snapshot-Isolated Transactions & Retained Read History --- */

#define FEMU_MAX_ACTIVE_TX       4096U
#define FEMU_TX_HISTORY_SLOTS    16U
#define FEMU_TX_TOKEN_BYTES      32U
#define FEMU_TX_LIFETIME_SECS    270LL
#define FEMU_TX_IDLE_SECS        60LL

typedef enum {
  FEMU_TX_SLOT_FREE = 0,
  FEMU_TX_SLOT_ACTIVE_RW,
  FEMU_TX_SLOT_ACTIVE_RO,
  FEMU_TX_SLOT_ROLLED_BACK,
  FEMU_TX_SLOT_TERMINATED
} femu_tx_slot_state_t;

typedef struct femu_tx_query_rec femu_tx_query_rec_t;

/* One document a waiting commit would write, kept so another transaction's commit can tell whether
 * the two wait on each other: its name and the stored bytes it would leave (none for a delete). */
typedef struct {
  char *name;
  size_t name_len;
  uint8_t *after;
  size_t after_len;
  bool has_after;
  bool has_transform;
} femu_tx_wait_write_t;

typedef struct {
  size_t active_rw_pos;
  femu_tx_slot_state_t state;
  uint64_t tx_id;
  uint64_t db_hash64;
  uint64_t project_hash64;
  char database[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  uint64_t incarnation;
  femu_i128_t created_ns;
  femu_i128_t last_used_ns;
  bool snapshot_pinned;
  bool optimistic; /* Effective mode at BeginTransaction. */
  bool optimistic_batch_read;
  bool read_performed;
  femu_i128_t pinned_read_ns;
  femu_cow_btree_t pinned_tree;
  char **read_keys;
  size_t *read_key_lens;
  size_t read_key_count;
  size_t read_key_cap;
  femu_tx_query_rec_t *queries;
  size_t query_count;
  size_t query_cap;
  bool has_tx_arena;
  femu_arena_t tx_arena;
  struct fs_write_op *pipeline_writes;
  size_t pipeline_count;
  /* Ended to break a lock cycle: its requests answer ABORTED with cross-transaction contention. */
  bool deadlock_victim;
  /* Terminated because its write commit was refused while read-only (strict): reads and commits on it then answer
   * INVALID_ARGUMENT, and a rollback OK (reference `store.rs` `TransactionState::CommitRefused`). */
  bool commit_refused;
  bool read_only; /* Kept when the transaction ends: a retry must not name a read-only one. */
  bool expired; /* An idle timeout still permits rollback until the total deadline. */
  /* While a commit of this transaction waits for another's locks: the request that waits (a
   * server-chosen owner id, never `0`) and the writes it would make. */
  uint64_t wait_owner;
  femu_tx_wait_write_t *wait_writes;
  size_t wait_write_count;
} femu_tx_entry_t;

typedef struct {
  bool valid;
  femu_i128_t commit_ns;
  femu_btree_node_t *root;
  size_t entry_count;
  uint64_t commit_version;
  uint64_t retired_bytes;
} femu_tx_history_entry_t;

/* Opaque per-stream state for bidirectional gRPC `Listen` and `Write` */
typedef struct femu_grpc_listen_stream femu_grpc_listen_stream_t;
typedef struct femu_grpc_write_stream femu_grpc_write_stream_t;

/* --- Storage Resumable Upload Session State (`/v0` `X-Goog-Upload-*` & GCS `Content-Range`) --- */

#define FEMU_MAX_STORAGE_UPLOADS              4096U
#define FEMU_FS_MAX_NOTED_DATABASES           32U
#define FEMU_STORAGE_MAX_NOTED_BUCKETS        32U  /* Undeclared buckets noted once each, then one suppression line */
#define FEMU_STORAGE_NOTED_BUCKET_CAP         224U /* A bucket name (at most 222 bytes) and its NUL */
/* The object limit when `storage.maxObjectBytes` is not set (`FEMU_STORAGE_CONFIG_DEFAULT_OBJECT_BYTES`). */
#define FEMU_MAX_STORAGE_OBJ_BYTES            (256ULL * 1024ULL * 1024ULL)
_Static_assert(FEMU_MAX_STORAGE_OBJ_BYTES == 268435456ULL, "femu_svc_object_limit spells the default out");
/* The largest upload body the shared port's own dispatcher answers (a larger one goes to the Storage handler), and the
 * answer size every connection's output queue has room for. Not a limit on objects. */
#define FEMU_STORAGE_SHARED_BODY_BYTES        (16ULL * 1024ULL * 1024ULL)
/* Every upload, resumable or not, and `--import` honor the same limit. */
static inline uint64_t femu_storage_object_limit(const femu_profile_t *profile) {
  return femu_svc_object_limit(profile->storage_max_object_bytes);
}
#define FEMU_MAX_STORAGE_META_JSON_BYTES      (64ULL * 1024ULL)
/* Bytes all resumable sessions may hold at once; memory is taken as chunks arrive. */
#define FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES  (1024ULL * 1024ULL * 1024ULL)

typedef enum {
  FEMU_ST_UPLOAD_FREE = 0,
  FEMU_ST_UPLOAD_ACTIVE = 1,
  FEMU_ST_UPLOAD_FINAL = 2,
  FEMU_ST_UPLOAD_CANCELLED = 3,
  FEMU_ST_UPLOAD_DENIED = 4,
  FEMU_ST_UPLOAD_INVALIDATED = 5
} femu_st_upload_state_t;

typedef struct {
  femu_st_upload_state_t state;
  bool is_gcs;
  char upload_id[64];
  size_t upload_id_len;
  char bucket[224];
  size_t bucket_len;
  char obj_name[1025];
  size_t obj_name_len;
  char content_type[256];
  size_t content_type_len;
  char dl_token[128];
  size_t dl_token_len;
  char *meta_json;
  size_t meta_json_len;
  bool starter_admin_bypass;
  char *starter_auth_hdr;
  size_t starter_auth_hdr_len;
  bool has_declared_total;
  uint64_t declared_total;
  bool has_gm, has_mm, has_gnm, has_mnm;
  uint64_t gm, mm, gnm, mnm;
  uint8_t *buf;
  femu_storage_blob_t *spill;
  size_t received;
  size_t cap;
  char *final_resp_json;
  size_t final_resp_json_len;
  /* Strict: the checksums the upload is held to when it completes (declared at the start or on the finalizing
   * request); a mismatch ends the session. */
  bool has_expected_md5, has_expected_crc32c;
  uint8_t expected_md5[16];
  uint8_t expected_crc32c[4];
  /* App Check (`femu_appcheck_storage_admission_t`): the app an `enforced` start was admitted for and the project's
   * epoch then; a later request on the session must present the same, unless it is privileged. */
  bool ac_bound;
  char ac_app_id[257];
  char ac_epoch[33];
  /* Memory checksums catch up on demand. Spilled payloads maintain a streaming digest. */
  uint32_t run_md5[4];
  uint8_t run_md5_tail[64];
  size_t run_md5_len;
  uint32_t run_crc32c;
  size_t run_crc_len;
  size_t rejected_chunk_bytes; /* JSON API repeats the original error on status probes. */
  /* Strict, JSON API: the `Origin` of the request that started the session (empty: none); the 499 of a cancelled
   * session is answered for it. */
  char origin[256];
  size_t origin_len;
  uint64_t final_generation;
  bool xml_has_gen_match, xml_has_meta_match;
  uint64_t xml_gen_match, xml_meta_match;
  femu_i128_t created_at_ns; /* virtual time of the start: the session expires seven days later */
} femu_storage_upload_t;

#define FEMU_FS_MAX_DECLARED_DATABASES 100U
#define FEMU_FS_DATABASE_ID_MAX 64U
/* The named databases that can hold a ruleset of their own (declared ones and ones loaded at run time). */
#define FEMU_FS_MAX_DATABASE_RULESETS 4096U

/* A named database's own Security Rules (reference adapter-grpc `rules.rs`: `database_rules`, the ones `firebase.json`
 * declares, and `runtime_database_rules`, the ones loaded at run time). `(default)` keeps `active_rules`. */
typedef struct {
  uint64_t generation;
  uint8_t project_len;
  char project[63];
  uint8_t database_len;
  char database[FEMU_FS_DATABASE_ID_MAX];
  bool declared;                 /* From the configuration: kept when the database is deleted */
  femu_cel_ruleset_t *rules; /* NULL: the database has no ruleset (requests are judged as without one) */
  char *source;
  size_t source_len;
} femu_fs_database_ruleset_t;

typedef struct femu_fs_timeline femu_fs_timeline_t;

#define FEMU_FS_LIMIT_WARN_NOT_IN 1U
#define FEMU_FS_LIMIT_WARN_ARRAY_COMBO 2U
#define FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS 3U
#define FEMU_FS_LIMIT_WARN_COMPONENTS 4U
#define FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS 64U

/* --- Unified Stateful Services Container (CoW document roots and namespace histories) --- */

typedef struct {
  femu_i128_t window_start;
  char project[128];
  char peer_ip[64];
  uint64_t committed;
  uint64_t reserved;
  uint64_t observed_over_limit;
} femu_auth_quota_bucket_t;

typedef struct femu_auth_quota_res {
  struct femu_auth_quota_res *outer;
  bool active;
  bool tracked;
  bool committed;
  bool would_exceed;
  uint8_t mode;
  uint64_t token;
  uint64_t limit;
  uint64_t generation;
  femu_i128_t window_start;
  char project[128];
  char peer_ip[64];
} femu_auth_quota_res_t;

typedef struct femu_missing_report {
  struct femu_missing_report *next;
  char project[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  char database[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  size_t override_offset; /* Start of the group mode in a field override, zero for a composite index. */
  uint64_t dropped; /* Nonzero for an overflow counter, which has no fragment. */
  char *fragment;
  const char *message; /* Stored after the fragment in the same allocation. */
} femu_missing_report_t;

/* End users' requests refused only because no Security Rules are loaded. `fireemu exec` sums them up when it ends. */
typedef struct {
  uint64_t firestore, storage, database;
} femu_unruled_denials_t;

/* The root outlives its worlds. Standalone services use their own counters. */
#define FEMU_DIVERGENCES(s) ((s)->strict_divergences.daemon ? (s)->strict_divergences.daemon : &(s)->strict_divergences)
#define FEMU_TRIAGE_COUNT_IF(s, field, condition) FEMU_TRIAGE_NOTE(condition, &(s)->strict_divergences, field, 0U, NULL)


typedef struct {
  uint64_t rejected_missing_indexes;
  femu_strict_divergences_t strict_divergences;
  femu_unruled_denials_t unruled_denials;
  femu_diag_log_t denials; /* The recent Security Rules denials, for the diagnostic bundle. */
  femu_missing_report_t *missing_reports;
  uint8_t observed_limit_warnings[FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS];
  uint8_t observed_limit_warning_count;
  femu_cow_btree_t *firestore_store; /* Borrows `srv->store` (or standalone tree) */
  struct femu_log_bus *logging;
  bool functions_console_active; /* Forward function console output when the CLI is verbose. */
  bool auth_log_action_codes_active; /* True when `auth.logActionCodes` is enabled and `--log-verbosity` is not quiet. */
  bool rules_denial_log_active;      /* True when `rules.denialLog` is `"summary"` and `--log-verbosity` is not quiet. */
  bool auth_clock_realtime;          /* Following wall time without a configured start or clock edits. */
  bool auth_clock_frozen;            /* True when daemon clock is frozen (totpCodes.clockRunning = false). */
  char auth_peer_ip[64];             /* Peer IP for the currently dispatched HTTP request (SignupQuota key). */
  bool worker_firestore;
  bool assertion_firestore;
  bool current_remote_peer;          /* True when the currently dispatched HTTP request came from a non-loopback peer. */
  femu_auth_quota_bucket_t *auth_quota_buckets;
  size_t auth_quota_bucket_count;
  size_t auth_quota_bucket_cap;
  uint64_t auth_quota_next_token;
  femu_auth_quota_res_t *auth_quota_res;
  femu_i128_t (*auth_now_fn)(void *ctx);
  void *auth_now_ctx;
  femu_cow_btree_t auth_store;       /* Users indexed by `"uid/..."`, `"email/..."`, `"phone/..."`, `"idp/..."`, `"oob/..."`, `"vcode/..."` */
  bool auth_named_project_active;    /* True while `auth_project_enter` has swapped in a non-default project store. */
  femu_slice_t auth_active_project;  /* Active project ID during an Auth request (default or named). */
  femu_cow_btree_t storage_store;    /* Objects indexed by `"obj/{bucket}/{name}"` */
  uint64_t next_uid_seq;
  uint64_t next_oob_seq;
  uint64_t next_token_version;
  uint64_t next_storage_gen;
  uint64_t next_upload_seq;
  uint64_t db_incarnation;
  uint64_t stream_epoch;
  femu_grpc_listen_stream_t *listeners;
  uint64_t mutation_seq;
  uint64_t ui_change_seq;
  char ui_change_path[6145];
  const char *ui_change_kind;
  uint64_t next_tx_id;
  uint64_t *rest_handoff; /* Only set during synchronous REST or gRPC dispatch. */
  const femu_rest_path_t *pre_parsed_rp;
  femu_wire_err_t pre_parsed_rp_err;
  femu_slice_t pre_parsed_rp_raw;
  uint64_t next_write_stream_seq;
  uint64_t history_versions, history_bytes;
  femu_fs_timeline_t *fs_timelines;
  /* Borrowed until the next historical lookup on this service. */
  femu_cow_btree_t history_read_view;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  size_t history_scan_steps;
#endif
  /* The instant the databases came to exist: the earliest request time this service has seen.
   * A `read_time` before it reads the initial state while it is retained (`femu_fs_read_window`). */
  bool has_fs_created_ns;
  femu_i128_t fs_created_ns;
  bool has_grpc_fs_created_ns;
  bool fs_created_configured; /* `grpc_fs_created_ns` is `firestore.databaseCreateTime`, not the start of the process */
  femu_i128_t grpc_fs_created_ns;
  femu_i128_t auth_seed_clock_ns;
  femu_tx_entry_t *txs;
  size_t tx_capacity;
  uint64_t *active_rw; /* Dense slot indices survive relocation of txs. */
  size_t active_rw_count;
  size_t tx_hints[256]; /* Only a candidate, always validate state and full ID. */
  size_t max_active_tx;
  /* Lock contention handshake with the server, for the request being dispatched: the server sets
   * `tx_wait_owner` (`0` = the request cannot wait, so no wait record is kept) and clears
   * `tx_wait_contended`; a write refused because of another transaction's locks sets it, and the
   * server may then hold the request and dispatch it again instead of sending the refusal. */
  uint64_t tx_wait_owner;
  bool tx_wait_contended;
  uint64_t rolled_back_ids[256];
  size_t rolled_back_head;
  femu_storage_upload_t *uploads;
  size_t upload_capacity;
  /* No upload that can expire is older than this, so a request scans the table only when one may be due. */
  femu_i128_t uploads_oldest_ns;
  size_t retained_upload_bytes;
  uint64_t retained_upload_spill_bytes;
  bool snap_valid[FEMU_BTREE_MAX_SNAPSHOTS];
  uint8_t snap_name_len[FEMU_BTREE_MAX_SNAPSHOTS];
  char snap_name[FEMU_BTREE_MAX_SNAPSHOTS][FEMU_BTREE_MAX_SNAP_NAME_LEN];
  uint64_t snap_uid_seq[FEMU_BTREE_MAX_SNAPSHOTS];
  uint64_t snap_oob_seq[FEMU_BTREE_MAX_SNAPSHOTS];
  uint64_t snap_storage_gen[FEMU_BTREE_MAX_SNAPSHOTS];
  struct femu_rules_snapshot *snap_rules[FEMU_BTREE_MAX_SNAPSHOTS];
  femu_fs_timeline_t *snap_fs_timelines[FEMU_BTREE_MAX_SNAPSHOTS];
  struct femu_fs_admin *snap_fs_admin[FEMU_BTREE_MAX_SNAPSHOTS]; /* the Admin catalog but for the named sessions' projects */
  struct femu_fs_text_catalog *snap_fs_text[FEMU_BTREE_MAX_SNAPSHOTS]; /* text indexes, likewise */
  uint8_t jwt_secret_buf[32];
  uint8_t wc_resume_key[32];
  femu_slice_t jwt_secret;           /* Per-session 32-byte CSPRNG HS256 signing secret */
  /* The key of the stored password digests, derived from the first `jwt_secret`. A test world inherits it, so accounts
   * of its parent sign in with their passwords, while its `jwt_secret` is drawn anew: a Firebase CLI account export
   * discloses this key as the hash's salt, and it must not be one that signs a token anywhere. */
  uint8_t password_secret_buf[32];
  femu_slice_t password_secret;
  /* Only daemon dispatch consults session fault plans. A lock retry belongs to the original operation. */
  struct femu_server *fault_server;
  bool fault_retry;
  bool fault_drop;
  /* The emulator's project: the audience an ID token must name to be taken by Firestore, Storage and callables
   * (reference `unsigned_mock`). Empty until the server sets it; then no ID token is taken. */
  femu_slice_t project_id;
  femu_cel_ruleset_t *active_rules;  /* Optional loaded Firestore + Storage Security Rules */
  bool rules_disabled;               /* `rules.executionMode == "disabled"` */
  uint64_t rules_generation, rules_interval, rules_trace_order;
  char *active_rules_source;
  size_t active_rules_source_len;
  /* The named databases' own rulesets (`femu_services_firestore_ruleset` chooses among them and `active_rules`). */
  size_t fs_db_ruleset_count;
  femu_fs_database_ruleset_t *fs_db_rulesets;
  size_t fs_db_ruleset_cap;
  bool storage_disabled; /* The CLI selection excludes Storage on the shared listener too. */
  /* A successful global replacement detaches the borrowed target bindings, including on unload. */
  const femu_storage_targets_t *storage_targets;
  /* A test world's own compiled target rulesets, which `storage_targets` borrows; NULL when the CLI owns them. */
  femu_storage_targets_t *storage_targets_owned;
  femu_cel_ruleset_t *storage_rules;
  char *storage_rules_source;
  size_t storage_rules_source_len;

  /* Optional Cloud Functions two-phase trigger & Blocking Auth observers */
  void *trigger_ctx;
  femu_svc_fs_stage_mutated_fn_t on_fs_stage_mutated;
  femu_svc_st_stage_event_fn_t on_st_stage_event;
  femu_svc_auth_blocking_fn_t on_auth_blocking;
  femu_svc_auth_blocking_policy_fn_t on_auth_blocking_policy;
  femu_svc_auth_stage_event_fn_t on_auth_stage_event;
  femu_svc_trigger_batch_fn_t on_trigger_batch_commit;
  femu_svc_trigger_batch_fn_t on_trigger_batch_abort;

  /* App Check (`femu_appcheck.h`), owned by the server; `NULL` admits everything. */
  struct femu_appcheck *appcheck;

  /* The compatibility profile with its derived switches (`femu_profile.h`): the emulator profile unless the
   * server was given another. Every product reads its switches here. */
  femu_profile_t profile;
  /* Immutable startup definitions borrowed for the lifetime of the server. */
  uint64_t fs_sample_requests;
  uint64_t fs_expression_requests;
  uint64_t fs_sample_seed;
  bool fs_sample_seed_set;
  const femu_json_val_t *fs_text_indexes;
  struct femu_fs_text_catalog *fs_text_catalog;
  /* Only the single-threaded server event loop may check and consume this one-time notice. */
  bool fs_lexical_note_pending;
  bool fs_edition_note_pending; /* The next pipeline refused by the Standard edition explains firestore.edition. */
  bool auth_privacy_note_pending; /* The next createAuthUri hidden by improvedEmailPrivacy explains FirebaseUI/setting. */
  bool fs_cross_project_noted;

  /* Storage's note under strict `undeclaredBuckets: "warn"` (reference `daemon.rs` note_undeclared_bucket): where a
   * note line goes (standard error when `NULL`), and the buckets already noted, each once (`NoticeLimit`: a count one
   * past the table says the suppression line was written). */
  void (*on_storage_note)(void *ctx, femu_slice_t line);
  /* The project a bucket belongs to (reference `StorageState::project_of_bucket`: the server's session registry,
   * `femu_sessions_project_of_bucket`). Cloud Storage judges a token against that project. NULL: every bucket is
   * `project_id`'s. */
  const char *(*storage_bucket_project)(const void *ctx, femu_slice_t bucket);
  const void *storage_bucket_project_ctx;
  void *storage_note_ctx;
  size_t storage_noted_count;
  char storage_noted[FEMU_STORAGE_MAX_NOTED_BUCKETS][FEMU_STORAGE_NOTED_BUCKET_CAP];

  /* The named Firestore databases that exist without a request having created them (reference `local.rs`
   * `declared_databases`): the configuration's, or ones a create path brought into being. `(default)` always
   * exists; under the strict profile every other database answers NOT_FOUND until it is declared here. */
  femu_cow_btree_t fs_noted_databases;
  bool fs_notes_suppressed;
  size_t fs_declared_db_count;
  uint8_t fs_declared_db_len[FEMU_FS_MAX_DECLARED_DATABASES];
  size_t fs_declared_db_capacity;
  char (*fs_declared_db)[FEMU_FS_DATABASE_ID_MAX];

  /* Production's text for the error the request being dispatched is answered with, under the strict profile
   * (NUL-terminated, static or in the request's arena), with the error it explains; NULL: the profile's generic
   * text. Set just before an error is returned and read by the reply. */
  const char *fs_err_detail;
  femu_svc_err_t fs_err_detail_code;

  /* The `storage` settings of the configuration (`femu_storage_config.h`: declared, public and default buckets, bucket
   * CORS, signed-URL keys), borrowed from its owner for the server's lifetime; `NULL` keeps every default. */
  const struct femu_storage_settings *storage_settings;

  /* Auth's session signing key (`auth.idTokenSigning: session-rsa`, reference `RsaSigner`): drawn on the first
   * Auth request that needs it and never written anywhere; `auth_session_kid` names it in each token header. */
  bool auth_session_key_ready;
  femu_rsa2048_key_t auth_session_key;
  char auth_session_kid[41];

  /* The Firestore Admin catalog (`femu_firestore_admin.h`): created on first use, freed by `femu_services_destroy`. */
  struct femu_fs_admin *fs_admin;

  /* The nonce-bearing OIDC credentials strict sign-ins used (`femu_auth_oidc.c`): created on first use, freed by
   * `femu_services_destroy`; the daemon's project forgets its own at a reset and a restore. */
  struct femu_oidc_used *oidc_used;
  /* The SAML requests awaiting their answers (`femu_auth_saml_verify.c`): created on first use, freed by
   * `femu_services_destroy`, never shared with another service. */
  struct femu_saml_requests *saml_requests;
  struct auth_oidc_request *oidc_request; /* The stack of Auth requests currently dispatched by this service. */
  uint64_t oidc_daemon_generation;

  /* The `host:port` a test world's action links name (`GET .../oobCodes`), NUL-terminated: a link made before the
   * clone names the parent's port. Empty on an ordinary server, whose links are answered as they were made. */
  char auth_link_host[64];
} femu_services_t;

typedef struct {
  femu_slice_t region, name;
  bool forward_present, id_token, access_token, refresh_token;
} femu_auth_blocking_config_t;

bool femu_auth_blocking_config(const femu_services_t *svc, uint8_t event, femu_arena_t *arena,
                               femu_auth_blocking_config_t *out);

typedef struct femu_fs_text_catalog {
  femu_ref_t refs;
  femu_arena_t arena;
  femu_json_val_t catalog;
  struct femu_text_build *builds; /* One per entry (`femu_text_catalog.h`) */
  uint64_t generation;            /* The last build generation given out */
  uint64_t file_loads;            /* How many times an index file was read into the catalog */
} femu_fs_text_catalog_t;

femu_fs_text_catalog_t *femu_fs_text_catalog_retain(femu_fs_text_catalog_t *cat);
void femu_fs_text_catalog_release(femu_fs_text_catalog_t *cat);

/* Makes `child`, freshly initialized over the empty tree `store`, a copy of `parent` for a test world
 * (`femu_world_clone.h`). Every tree is shared copy-on-write and no node is copied; rulesets are compiled again, so
 * their coverage counters and traces stay apart; `child` keeps its own signing secret and gets only the parent's
 * password key. Transactions, listeners, uploads, snapshots, quota counts, pending SAML and OIDC exchanges and trigger
 * observers are not inherited. The caller sets every pointer back to a server. `false`: out of memory or a ruleset
 * could not be compiled again, and `child` must be destroyed rather than served. */
bool femu_services_fork(femu_services_t *child, const femu_services_t *parent, femu_slice_t project_id);

/* The Auth tenant a request is running in. Test worlds share the reactor thread: the server that gives another world a
 * turn, possibly while one of its own requests waits, suspends the context before the turn and resumes it after. */
typedef struct {
  uint64_t current[24];
  void *scope;
} femu_auth_tenant_context_t;
void femu_auth_tenant_suspend(femu_auth_tenant_context_t *saved);
void femu_auth_tenant_resume(const femu_auth_tenant_context_t *saved);

size_t femu_services_active_listeners(const femu_services_t *svc, femu_slice_t project);

/* Seeds an unpublished named Auth store with the current default project's sign-in switches. */
/* Copy the ordinary project configuration into a staged default reset. */
bool femu_auth_copy_project_config(const femu_services_t *svc, const femu_cow_btree_t *source, femu_cow_btree_t *staged);
bool femu_auth_restore_authorized_domains_seed(const femu_services_t *svc, femu_cow_btree_t *staged);
bool femu_auth_parse_mfa_seed(const femu_json_val_t *value, femu_profile_t *profile, char *err, size_t err_cap);
bool femu_auth_parse_authorized_domains_seed(const femu_json_val_t *value,
                                             bool strict,
                                             femu_arena_t *out_arena,
                                             femu_arena_t *scratch,
                                             const femu_slice_t **out_domains,
                                             size_t *out_count,
                                             femu_slice_t *out_err);
bool femu_auth_parse_tenant_seeds(const femu_json_val_t *value,
                                  const femu_profile_t *profile,
                                  femu_arena_t *out_arena,
                                  femu_arena_t *scratch,
                                  const femu_auth_tenant_seed_t **out_seeds,
                                  size_t *out_count,
                                  char *err,
                                  size_t err_cap);
bool femu_auth_seed_tenants(const femu_services_t *svc,
                            femu_slice_t project,
                            femu_cow_btree_t *store,
                            femu_i128_t now,
                            femu_arena_t *arena);
bool femu_auth_parse_provider_seeds(const femu_json_val_t *value,
                                    bool strict,
                                    femu_arena_t *out_arena,
                                    femu_arena_t *scratch,
                                    femu_profile_t *profile,
                                    char *err,
                                    size_t err_cap);
bool femu_auth_seed_providers(const femu_services_t *svc,
                              femu_cow_btree_t *store,
                              femu_arena_t *arena);
bool femu_auth_seed_session_config_for(const femu_services_t *svc, femu_slice_t project, femu_cow_btree_t *store);
bool femu_auth_seed_session_config(const femu_services_t *svc, femu_cow_btree_t *store);

/* Declares a named Firestore database (a lowercase id of at most 63 bytes): it exists from now on under either
 * profile. `false`: an invalid id, or the table is full. */
bool femu_services_declare_database(femu_services_t *svc, femu_slice_t database_id);

bool femu_services_config_field_path(femu_slice_t path, femu_arena_t *arena, femu_slice_t *out, char *reason, size_t cap);

/* The shared property path diagnostic for an invalid Admin field, or NULL on allocation failure. */
const char *femu_fs_admin_field_error(femu_arena_t *arena, femu_slice_t path);

/* The Firestore identifier error, or NULL on success. A formatted error borrows diagnostic. */
const char *femu_fs_identifier_problem(femu_slice_t collection, char diagnostic[128]);

bool femu_services_valid_project_database(femu_slice_t project, femu_slice_t database);

/* The canonical dotted form of a field path the data plane accepts (`FieldPath::parse`, then `canonical`); `false` for
 * a path it refuses. The result lives in `arena`. */
bool femu_services_canonical_field_path(femu_slice_t field_path, femu_arena_t *arena, femu_slice_t *out);

/* The storage-size formula (reference `size.rs`): a document name's charge (`document_name_size`, a reference
 * value's too) and a value's (`field_value_size`). */
uint64_t femu_fs_document_name_size(femu_slice_t name);
uint64_t femu_fs_field_value_size(const femu_value_t *value);
/* Managed bulk-delete bridge between Firestore Admin and the Firestore data plane. */
femu_svc_err_t femu_fs_managed_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                              bool check_mode, femu_arena_t *arena, femu_slice_t *out_msg);
femu_svc_err_t femu_fs_managed_stage_delete(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                            const femu_slice_t *keys, const femu_slice_t *vals, size_t count,
                                            femu_i128_t now, femu_arena_t *arena, femu_cow_btree_t *out_staged,
                                            uint64_t *out_bytes, femu_i128_t *out_commit_ns,
                                            femu_slice_t *out_err_msg);
void femu_fs_managed_commit_delete(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                   femu_cow_btree_t *staged, femu_i128_t commit_ns);
void femu_fs_managed_abort_delete(femu_services_t *svc, femu_cow_btree_t *staged);
bool femu_fs_managed_decode_doc(femu_slice_t key, femu_slice_t val, femu_arena_t *arena, femu_value_t *out_fields_map);
femu_svc_err_t femu_fs_managed_stage_import(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                            const femu_slice_t *src_projs, const femu_slice_t *src_dbs,
                                            const femu_slice_t *rel_paths, const femu_value_t *fields_maps,
                                            size_t count, femu_i128_t now, femu_arena_t *arena,
                                            femu_cow_btree_t *out_staged, femu_i128_t *out_commit_ns,
                                            femu_slice_t *out_err_msg);

/* Managed Firestore export/import bridge into Cloud Storage emulator. */
bool femu_storage_managed_bucket_exists(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                        femu_arena_t *arena);
bool femu_storage_managed_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena);
bool femu_storage_restore_object(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                 femu_slice_t name, femu_slice_t body, const femu_json_val_t *metadata,
                                 femu_i128_t now, femu_arena_t *arena);
bool femu_storage_managed_get(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket, femu_slice_t object_name,
                              uint64_t max_bytes, femu_arena_t *arena, femu_slice_t *out_bytes, bool *out_found,
                              bool *out_too_large);

bool femu_services_init_with_csprng(femu_services_t *svc,
                                    femu_cow_btree_t *firestore_store,
                                    femu_csprng_fn_t rng_fn);
bool femu_services_init(femu_services_t *svc, femu_cow_btree_t *firestore_store);
size_t femu_services_clear_missing(femu_services_t *svc, const char *project);
void femu_services_destroy(femu_services_t *svc);

/* Keeps a Security Rules denial for the diagnostic bundle, whatever `rules.denialLog` prints. */
void femu_rules_note_denial(femu_services_t *svc, const char *service, femu_cel_method_t method, femu_slice_t path,
                            femu_slice_t location, const femu_cel_auth_t *auth, const char *reason);
typedef enum {
  FEMU_AUTH_MINT_OK = 0,
  FEMU_AUTH_MINT_USER_NOT_FOUND = 1,
  FEMU_AUTH_MINT_USER_DISABLED = 2,
  FEMU_AUTH_MINT_OOM = 3,
} femu_auth_mint_err_t;

/* Auth Emulator IdP login widget pages (`GET /emulator/auth/handler` and `GET /emulator/auth/iframe`). */
bool femu_auth_widget_handle(const femu_services_t *svc,
                             femu_slice_t method,
                             femu_slice_t path_raw,
                             femu_slice_t query_raw,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body);

/* Privileged Emulator UI helper: mints an ID token for an existing Auth user in `store` (`api.rs:250`). */
femu_auth_mint_err_t femu_auth_mint_id_token(femu_services_t *svc,
                                             const femu_cow_btree_t *store,
                                             femu_slice_t project_id,
                                             femu_slice_t local_id,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_id_tok);

void femu_services_auth_quota_drop_project(femu_services_t *svc, femu_slice_t project);

/* Trusted daemon lifecycle entry points for the ordinary Auth export subset. Errors never include account values. */
typedef struct femu_auth_artifact_project femu_auth_artifact_project_t;
bool femu_auth_artifact_restore_project(femu_services_t *svc, femu_arena_t *arena,
                                        const femu_auth_artifact_project_t *settings);
const char *femu_auth_artifact_check_accounts(femu_slice_t document, femu_arena_t *arena);
const char *femu_auth_artifact_import_accounts(femu_services_t *svc, femu_slice_t document, femu_arena_t *arena);
/* Auth state the accounts artifact has no place for. */
typedef struct {
  bool tenants;
  size_t oidc, saml, default_idps;
} femu_auth_artifact_omissions_t;
const char *femu_auth_artifact_export_accounts(const femu_services_t *svc, femu_arena_t *arena, femu_slice_t *out, femu_auth_artifact_omissions_t *omitted);

/* Coordinate Auth and Storage snapshots. Named sessions require filtering the default Storage view. */
femu_store_err_t femu_services_checkpoint(femu_services_t *svc, femu_slice_t name);
typedef struct {
  femu_i128_t current, restored;
  femu_cow_btree_t *staged;
} femu_restore_clock_t;
femu_store_err_t femu_services_restore(femu_services_t *svc, femu_slice_t name, const femu_restore_clock_t *clock);
femu_store_err_t femu_services_delete_checkpoint(femu_services_t *svc, femu_slice_t name);
bool femu_services_reset_all(femu_services_t *svc); /* A preparation failure leaves the old state live. */
void femu_services_bump_incarnation(femu_services_t *svc);
void femu_services_replace_project(femu_services_t *svc, femu_slice_t project);

/* Firestore clock/history ownership for the session checkpoint and named-project lifecycle. */
/* Oldest first, borrowing at most FEMU_TX_HISTORY_SLOTS views until the next commit. */
const femu_fs_timeline_t *femu_fs_timeline_resources(const femu_fs_timeline_t *item, femu_slice_t *project,
                                                      femu_slice_t *database, const femu_cow_btree_t **views, size_t *count);
bool femu_fs_timeline_capture(const femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t **out);
bool femu_fs_timeline_clone_list(const femu_fs_timeline_t *list, femu_fs_timeline_t **out);
void femu_fs_timeline_list_destroy(femu_fs_timeline_t *list);
femu_i128_t femu_fs_micros_instant(femu_i128_t at);
void femu_fs_timeline_rewind(femu_services_t *svc, femu_i128_t now);
void femu_fs_timeline_replace(femu_services_t *svc, const femu_slice_t *project, femu_fs_timeline_t *list, bool advance);
void femu_fs_timeline_reset_database(femu_services_t *svc, femu_slice_t project, femu_slice_t database, bool keep_commit);


/* Forgets the wait record of the request `owner` (it was answered, timed out, or its client went
 * away). */
void femu_services_cancel_rest_tx(femu_services_t *svc, uint64_t id);
void femu_services_tx_wait_cancel(femu_services_t *svc, uint64_t owner);
/* How many transactions have a commit recorded as waiting for another's locks. */
size_t femu_services_tx_wait_count(const femu_services_t *svc);

/* Hot-reload Security Rules (`rules_version = '1' | '2'`, `cloud.firestore` & `firebase.storage`) */
femu_cel_err_t femu_services_set_rules(femu_services_t *svc,
                                       femu_slice_t rules_source,
                                       uint32_t *out_line,
                                       uint32_t *out_col);

/* The Firestore ruleset that decides a client request to `database` (reference adapter-grpc `rules.rs`
 * `rules_for_database`): the one `firebase.json` declared for it, `active_rules` for `(default)`, the one loaded at
 * run time for it, else, for a database with none of its own, `active_rules` under the emulator profile and none under
 * the strict profile (production governs a database only by its own release). NULL: the database has no ruleset. */
const femu_cel_ruleset_t *femu_services_firestore_ruleset(const femu_services_t *svc, femu_slice_t project, femu_slice_t database);

/* Declares the ruleset `firebase.json` gives the named database `database` (reference `daemon.rs` 2441): an empty
 * source declares it without rules. A declared ruleset is kept when the database is deleted. `(default)` is
 * `femu_services_set_rules`'s. */
femu_cel_err_t femu_services_declare_database_rules(femu_services_t *svc,
                                                    femu_slice_t database,
                                                    femu_slice_t rules_source,
                                                    uint32_t *out_line,
                                                    uint32_t *out_col);

/* Replaces the ruleset of `database` (reference `rules.rs` `replace_database_source`, the route
 * `PUT /emulator/v1/projects/{p}/databases/{d}:securityRules`): `(default)`'s, a declared database's, or the first
 * one a database without rules gets. A source that does not compile, a database id production would not create, or a
 * full table (FEMU_CEL_ERR_OOM) leaves what was in force. */
femu_cel_err_t femu_services_set_database_rules(femu_services_t *svc,
                                                femu_slice_t database,
                                                femu_slice_t rules_source,
                                                uint32_t *out_line,
                                                uint32_t *out_col);

/* Drops the ruleset loaded at run time for `database`, as deleting the database does (reference `rules.rs`
 * `forget_database_rules`); `(default)` and declared databases are not touched. */
void femu_services_forget_database_rules(femu_services_t *svc, femu_slice_t project, femu_slice_t database);

/* Replaces Storage's own ruleset; an empty source unloads it. A source that does not compile leaves
 * the loaded ruleset in force. */
femu_cel_err_t femu_services_set_storage_rules(femu_services_t *svc,
                                               femu_slice_t rules_source,
                                               uint32_t *out_line,
                                               uint32_t *out_col);

/* The project that owns `bucket`: the session registry's answer, or this service's project when there is none. */
static inline femu_slice_t femu_services_bucket_project(const femu_services_t *svc, femu_slice_t bucket) {
  const char *owner = svc->storage_bucket_project ? svc->storage_bucket_project(svc->storage_bucket_project_ctx, bucket) : NULL;
  return owner ? femu_slice_from_cstr(owner) : svc->project_id;
}

/* Target mode has no fallback, including to Firestore's active rules. */
static inline const femu_cel_ruleset_t *femu_services_storage_ruleset(const femu_services_t *svc, femu_slice_t bucket) {
  uint32_t policy = femu_svc_storage_policy(svc->storage_targets != NULL, svc->storage_rules != NULL);
  if (policy == 2U) return femu_storage_target_rules(svc->storage_targets, bucket);
  if (policy == 1U) return svc->storage_rules;
  return femu_services_firestore_ruleset(svc, femu_services_bucket_project(svc, bucket), femu_slice_from_cstr("(default)"));
}

/* Control-plane `GET` / `PUT` / `DELETE /v1/storage/rules` (the caller has checked the control token). */
bool femu_storage_handle_rules_route(femu_services_t *svc,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body);

/* Serves one request of the dedicated Storage port. Every path is answered (unknown ones with 501);
 * the response headers are in `arena`, however many there are. The caller applies the control-token check
 * to `PUT /internal/setRules` first. */
bool femu_storage_request_needs_storage_handler(const femu_services_t *svc, const femu_http1_req_t *req,
                                                femu_arena_t *arena);

bool femu_storage_serve_http1(femu_services_t *svc,
                              const femu_http1_req_t *req,
                              femu_slice_t default_project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              const femu_http_header_t **out_headers,
                              size_t *out_header_count,
                              femu_slice_t *out_body,
                              bool dedicated_storage_port);

/* Privileged HTTP `PUT /v1/rules` & `PUT /emulator/v1/projects/{project}:securityRules` body loader
 * (caller enforces control-plane token / browser privileged-route guard first). */
bool femu_services_handle_put_rules(femu_services_t *svc,
                                    femu_slice_t body,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body);

/* The same body loaded as `database`'s ruleset (`PUT /emulator/v1/projects/{p}/databases/{d}:securityRules`,
 * reference `rest/mod.rs` 1025-1041 and `rules.rs` `replace_database_source`). */
bool femu_services_handle_put_database_rules(femu_services_t *svc, femu_slice_t project,
                                             femu_slice_t database,
                                             femu_slice_t body,
                                             femu_arena_t *arena,
                                             uint16_t *out_status,
                                             const char **out_reason,
                                             const char **out_content_type,
                                             femu_slice_t *out_body);

/* --- Firestore JSON & Protobuf Value / Document Codecs --- */

bool femu_fs_stored_equal(const femu_value_t *a, const femu_value_t *b);
bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val);
bool femu_fs_value_to_json(const femu_value_t *fv, femu_arena_t *arena, femu_slice_t *out_json);
bool femu_fs_doc_to_json(const femu_fs_doc_t *doc,
                         const femu_fs_mask_t *mask,
                         femu_arena_t *arena,
                         femu_slice_t *out_json);
/* Standalone protobuf conformance only. This does not validate Firestore writes. */
bool femu_fs_roundtrip_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_slice_t *out);
bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb);
bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map);

/* --- Programmatic Firestore CRUD & StructuredQuery API --- */

femu_svc_err_t femu_fs_get_doc(femu_services_t *svc,
                               femu_slice_t doc_name,
                               const femu_cel_auth_t *auth,
                               bool bypass_rules,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_create_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena);

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count);

femu_svc_err_t femu_fs_run_aggregation_query(femu_services_t *svc,
                                             femu_slice_t project_id,
                                             femu_slice_t database_id,
                                             const femu_structured_query_t *query,
                                             const femu_aggregation_t *aggs,
                                             size_t agg_count,
                                             const femu_cow_btree_t *read_tree_override,
                                             const femu_cel_auth_t *auth,
                                             bool bypass_rules,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_map_entry_t **out_agg_entries,
                                             size_t *out_agg_count);

/* --- PartitionQuery's sampler and query shape (reference adapter-grpc `partition.rs`) --- */

/* Whether the sampler picks the document at `relative_path` (`collection/document/...`) as a partition point. */
bool femu_fs_partition_is_sample(femu_slice_t relative_path);

/* The cursors for `count` over `names` (document resource names, in key order): the `count` samples first in the
 * sampler's priority order, as indexes into `names` in key order (`partition.rs` partition_cursors). Names that do
 * not parse are skipped. */
femu_svc_err_t femu_fs_partition_cursors(const femu_slice_t *names,
                                         size_t name_count,
                                         size_t count,
                                         femu_arena_t *arena,
                                         size_t **out_idx,
                                         size_t *out_n);

/* What the reference answers for a parsed query's shape (`partition.rs` check_query, then the order and filter check
 * of `local.rs`): a refusal (its text), or NULL with `*out_split` saying whether the query is split at all.
 * `production_refusals` (the strict profile) adds the refusal of a projection. */
const char *femu_fs_partition_check_query(const femu_structured_query_t *sq,
                                          bool production_refusals,
                                          bool *out_split);

/* --- Auth & Storage Programmatic Helpers + HTTP/1.1 & gRPC Dispatchers --- */

/* Verify `Authorization: Bearer <jwt_or_owner>` header into `femu_cel_auth_t` (`*out_is_admin_bypass = true` for `"Bearer owner"`) */
bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass);

/* `femu_auth_extract_bearer` for the Storage routes of the Firestore listener: a token it refuses can still name an
 * account of another project while `auth.allowCrossProjectIdTokens` is set. */
bool femu_auth_extract_storage_bearer(femu_services_t *svc,
                                      femu_slice_t auth_header,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      bool *out_is_admin_bypass);

/* `femu_auth_extract_bearer` against the project a request names (empty: the emulator's own). */
bool femu_auth_extract_bearer_for_project(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass);

/* The same credential check, with a distinct result for allocation or store preparation failure. */
femu_svc_err_t femu_auth_extract_bearer_for_project_status(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass);

/* Whether a decoded path is an Admin route of Identity Toolkit (the owner credential's: a page needs the control token). */
bool femu_auth_is_admin_route(const femu_rest_path_t *rp);

/* An ID token presented to a callable, verified as the reference's callable verifier does (strict, against the
 * account): `true` with the subject and the claims when it is a token of an enabled account of `project` that is
 * neither expired nor revoked. */
bool femu_auth_verify_callable_token(const femu_services_t *svc,
                                     femu_slice_t project,
                                     femu_slice_t token,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_uid,
                                     femu_json_val_t *out_claims);

/* Returns `true` if `req` matched an Auth, Storage, Rules, or Firestore v1 REST route and wrote response out */
bool femu_services_dispatch_http1(femu_services_t *svc,
                                  const femu_http1_req_t *req,
                                  femu_slice_t default_project_id,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_http_header_t *out_extra_hdrs,
                                  size_t *out_extra_hdr_count,
                                  femu_slice_t *out_body);

/* Returns `true` if `grpc_path` matched a `google.firestore.v1.Firestore/<Method>` unary RPC */
/* Returns the additional trailers described by a service-owned gRPC refusal message. */
size_t femu_services_grpc_error_headers(const char *path, uint32_t status, const char *message, femu_http_header_t headers[2]);

bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp);

/* Dispatch unary OR server-streaming (`BatchGetDocuments`, `RunQuery`, `RunAggregationQuery`) RPC,
 * producing 0, 1, or N 5-byte-framed gRPC messages in `*out_framed_heap` (caller `free()`s). */
bool femu_services_dispatch_grpc_framed(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated);

/* ExecutePipeline returns a snapshot-backed producer to the transport. Each pull transfers
 * one heap-owned framed message, or NULL and zero bytes at EOF. Free producers before destroying
 * the service. Dropping an unpolled producer rolls back its unannounced new transaction. */
typedef struct femu_grpc_producer femu_grpc_producer_t;
bool femu_grpc_producer_next(femu_grpc_producer_t *producer, uint8_t **frame, size_t *len, size_t *capacity);
bool femu_grpc_producer_done(const femu_grpc_producer_t *producer);
void femu_grpc_producer_free(femu_grpc_producer_t *producer);
bool femu_services_dispatch_grpc_streaming(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated,
                                        femu_grpc_producer_t **out_producer);
/* The transport owns the opening metadata until the RPC ends. A known operation is admitted
 * once after decoding its target, including when a held request is dispatched again. */
typedef struct {
  const char *operation;
  uint8_t *value;
  size_t value_len;
  size_t value_count;
  bool decided;
  const char *denial_reason; /* Static public reason from the admission decision. */
} femu_grpc_appcheck_context_t;

femu_slice_t femu_firestore_grpc_appcheck_project(const char *operation, femu_slice_t message);
bool femu_services_grpc_admit_appcheck(femu_services_t *svc, femu_grpc_appcheck_context_t *context,
                                      femu_slice_t auth_header, femu_slice_t project, femu_i128_t now,
                                      femu_arena_t *arena, uint32_t *status, const char **message);
bool femu_services_stream_matches_database(const femu_grpc_listen_stream_t *ls, const femu_grpc_write_stream_t *ws,
                                           femu_slice_t project, femu_slice_t database);
void femu_services_grpc_stream_bind_appcheck(femu_grpc_listen_stream_t *listen, femu_grpc_write_stream_t *write,
                                           femu_grpc_appcheck_context_t *context);

/* Bidirectional gRPC `Listen` & `Write` stream lifecycle and step handlers */
bool femu_services_grpc_classify_bidi(femu_slice_t grpc_path,
                                      bool *out_is_listen,
                                      bool *out_is_write);

femu_grpc_write_stream_t *femu_services_write_stream_create(const femu_services_t *svc);
void femu_services_write_stream_destroy(femu_grpc_write_stream_t *ws);
typedef enum {
  FEMU_WRITE_TERMINAL_ORDINARY,
  FEMU_WRITE_TERMINAL_FIRST_TOKEN,
  FEMU_WRITE_TERMINAL_EMPTY_OPERATION
} femu_write_terminal_t;

femu_write_terminal_t femu_services_write_terminal(const femu_grpc_write_stream_t *ws);

bool femu_services_write_stream_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated);

femu_grpc_listen_stream_t *femu_services_listen_stream_create_scoped(femu_services_t *svc, bool web, bool assertion, bool worker);
femu_grpc_listen_stream_t *femu_services_listen_stream_create(femu_services_t *svc);
femu_grpc_listen_stream_t *femu_services_wc_listen_stream_create(femu_services_t *svc);
void femu_services_listen_stream_open(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t default_project,
                                      femu_i128_t opened_at,
                                      femu_arena_t *arena);
bool femu_services_listen_stream_is_end_user(const femu_grpc_listen_stream_t *ls);
bool femu_services_listen_stream_deadline_reached(const femu_services_t *svc,
                                                  const femu_grpc_listen_stream_t *ls,
                                                  femu_i128_t now);
void femu_services_listen_stream_destroy(femu_grpc_listen_stream_t *ls);
bool femu_services_listen_stream_step(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len);
/* A sink borrows complete frames only during an oversized refresh. */
typedef struct {
  void *ctx;
  bool (*append)(void *, const uint8_t *, size_t);
} femu_listen_sink_t;

bool femu_services_listen_stream_step_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink);

bool femu_services_listen_stream_sync_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink);
bool femu_services_listen_stream_sync(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len);

/* Proto3 JSON adapters for document and query Listen targets. The project borrows from the request arena. */
uint32_t femu_services_wc_listen_request(femu_slice_t json, femu_arena_t *arena, femu_slice_t *out, femu_slice_t *project,
                                          const char **request_error);
bool femu_services_listen_id_refused(const femu_grpc_listen_stream_t *ls);
bool femu_services_wc_listen_response(femu_slice_t pb, bool strict, femu_arena_t *arena, femu_slice_t *out);

#endif
