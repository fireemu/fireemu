#ifndef FEMU_FUNCTIONS_H
#define FEMU_FUNCTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_clock.h"
#include "femu_functions_pal.h"
#include "femu_fn_core_rules.h"
#include "FemuFunctionsSpec.h"

#define FEMU_FN_ALERT_EVENT "google.firebase.firebasealerts.alerts.v1.published"

/* --- Milestone 7: Firebase Cloud Functions Domain Core, Schedule, Dotenv, & EventOutbox --- */

#ifndef FEMU_FN_MAX_ACTIVE_RECORDS
#define FEMU_FN_MAX_ACTIVE_RECORDS 65536U
#endif
#ifndef FEMU_FN_MAX_ACTIVE_BYTES
#define FEMU_FN_MAX_ACTIVE_BYTES 268435456ULL
#endif
#ifndef FEMU_FN_MAX_HISTORY_RECORDS
#define FEMU_FN_MAX_HISTORY_RECORDS 1000U
#endif
#ifndef FEMU_FN_MAX_DEAD_LETTERS
#define FEMU_FN_MAX_DEAD_LETTERS 500U
#endif
#ifndef FEMU_FN_MAX_LOG_RECORDS
#define FEMU_FN_MAX_LOG_RECORDS 1000U
#endif
#ifndef FEMU_FN_MAX_LOG_MSG_BYTES
#define FEMU_FN_MAX_LOG_MSG_BYTES 65536U
#endif
#define FEMU_FN_MAX_LOG_BYTES (8ULL * 1024ULL * 1024ULL)
#define FEMU_FN_MAX_FRAME_BYTES (16U * 1024U * 1024U)
#define FEMU_FN_MAX_FRAME_DIGITS 8U
#define FEMU_FN_MAX_CATCH_UP_RUNS 1000U
#ifndef FEMU_FN_LOOP_WARN_THRESHOLD
#define FEMU_FN_LOOP_WARN_THRESHOLD 100U
#endif
#define FEMU_FN_LOOP_WARN_WINDOW_MS 5000ULL

#define FEMU_FN_MAX_PATTERN_CAPTURES 32U
#define FEMU_FN_MAX_FUNCTIONS 1024U

/* Event actions matching `FemuFunctionsSpec_fn_event_step` (`0..=7`): */
typedef enum {
  FEMU_FN_ACT_LEASE = 0,
  FEMU_FN_ACT_START = 1,
  FEMU_FN_ACT_COMPLETE_OK = 2,
  FEMU_FN_ACT_SCHEDULE_RETRY = 3,
  FEMU_FN_ACT_DEAD_LETTER = 4,
  FEMU_FN_ACT_PROMOTE_DUE = 5,
  FEMU_FN_ACT_CANCEL = 6,
  FEMU_FN_ACT_EPOCH_RESET = 7
} femu_fn_event_action_t;

/* 1. Firestore Document Trigger PathPattern: the types are in femu_fn_core_rules.h. */
typedef struct {
  char name[128];
  const char *value_ptr; /* zero-copy slice into matched `doc_path` (never truncated) */
  size_t value_len;
} femu_fn_capture_pair_t;

typedef struct {
  uint32_t count;
  femu_fn_capture_pair_t items[FEMU_FN_MAX_PATTERN_CAPTURES];
} femu_fn_captures_t;

bool femu_fn_pattern_parse(const char *raw,
                           size_t raw_len,
                           femu_fn_pattern_t *out,
                           char *err_buf,
                           size_t err_cap);
bool femu_fn_pattern_is_document(const femu_fn_pattern_t *pat);
bool femu_fn_pattern_match(const femu_fn_pattern_t *pat,
                           const char *doc_path,
                           size_t doc_path_len,
                           femu_fn_captures_t *out_caps);

/* 2. Dotenv & User Environment Loader (`fireemu-core-functions/src/env.rs`) */
typedef struct {
  char *key;
  char *value;
  bool is_secret;
} femu_fn_env_entry_t;

typedef struct {
  size_t count;
  size_t cap;
  femu_fn_env_entry_t *entries;
} femu_fn_env_t;

void femu_fn_env_init(femu_fn_env_t *env);
void femu_fn_env_destroy(femu_fn_env_t *env);
bool femu_fn_env_validate_user_key(bool passthrough, const char *key,
                                   size_t key_len,
                                   char *err_buf,
                                   size_t err_cap);
bool femu_fn_env_set(femu_fn_env_t *env,
                     const char *key,
                     size_t key_len,
                     const char *val,
                     size_t val_len,
                     bool is_secret);
const char *femu_fn_env_get(const femu_fn_env_t *env, const char *key);
bool femu_fn_dotenv_parse(const char *content,
                          size_t content_len,
                          bool validate_keys,
                          bool is_secret,
                          femu_fn_env_t *io_env,
                          char *err_buf,
                          size_t err_cap);
bool femu_fn_dotenv_load_dir(const char *functions_dir,
                             const char *project_id,
                             femu_fn_env_t *out_env,
                             char *err_buf,
                             size_t err_cap);

/* 3. 5-Field Unix Cron + App Engine Groc Schedule (`fireemu-core-functions/src/cron.rs`) */
typedef enum {
  FEMU_FN_SCHED_CRON = 0,
  FEMU_FN_SCHED_INTERVAL = 1,
  FEMU_FN_SCHED_GROC_MONTH_DAYS = 2,
  FEMU_FN_SCHED_GROC_ORDINAL_WEEKDAY = 3
} femu_fn_schedule_kind_t;

typedef enum {
  FEMU_FN_TZ_RULE_FIXED = 0,
  FEMU_FN_TZ_RULE_TZIF = 1
} femu_fn_tz_rule_t;

typedef struct femu_fn_tzif_zone femu_fn_tzif_zone_t;
/* Whether `buf[0..total)` is a TZif file the scheduler could use. Nothing is kept: the scheduler's zones
 * come only from the bundled database. This entry point exists for tests of the parser. */
bool femu_fn_tzif_bytes_usable(const char *name, const uint8_t *buf, size_t total);

typedef struct {
  femu_fn_schedule_kind_t kind;
  femu_fn_tz_rule_t tz_rule;
  int32_t tz_offset_sec;     /* fixed offset in seconds east of UTC when `tz_rule == FIXED` */
  int32_t tz_dst_offset_sec; /* reserved / secondary offset */
  const femu_fn_tzif_zone_t *tz_zone; /* interned RFC 8536 IANA TZif v2/v3 + POSIX rule */
  char tz_name[64];
  /* 5-field Cron bitmasks: */
  uint64_t cron_minutes; /* bits 0..59 */
  uint32_t cron_hours;   /* bits 0..23 */
  uint32_t cron_dom;     /* bits 1..31 */
  uint16_t cron_months;  /* bits 1..12 */
  uint8_t cron_dow;      /* bits 0..6 (0=Sunday..6=Saturday) */
  bool impossible_day;
  bool dom_restricted;
  bool dow_restricted;
  /* Groc `every N minutes|hours`: */
  uint64_t interval_ms;
  int64_t interval_phase_secs;
  uint32_t window_start, window_end; /* Inclusive local minutes since midnight. */
  bool windowed;
  bool synchronized; /* `synchronized` keyword -> top-of-day anchor */
  /* Groc `1,15 of jan,jul HH:MM` & `1st,3rd friday of month|quarter HH:MM`: */
  uint32_t groc_dom_mask;     /* bits 1..31 */
  uint8_t groc_ordinals_mask; /* bits 1..5 (bit 5 = fifth, bit 6 = `last`) */
  uint8_t groc_dow_mask;      /* bits 0..6 */
  uint16_t groc_months_mask;  /* bits 1..12 */
  uint8_t groc_hour;
  uint8_t groc_minute;
} femu_fn_schedule_t;

bool femu_fn_tz_fixed_offset_seconds(const char *tz, int32_t *out_offset_sec);
bool femu_fn_schedule_parse(bool strict, const char *expr,
                            const char *tz_opt,
                            femu_fn_schedule_t *out,
                            char *err_buf,
                            size_t err_cap);
bool femu_fn_schedule_next_after(const femu_fn_schedule_t *sched,
                                 int64_t after_epoch_ms,
                                 int64_t *out_next_ms);
bool femu_fn_schedule_runs_between(const femu_fn_schedule_t *sched,
                                   int64_t from_exclusive_ms,
                                   int64_t to_inclusive_ms,
                                   uint32_t max_runs,
                                   int64_t *out_runs_ms,
                                   uint32_t *out_count,
                                   bool *out_truncated);

/* 4. RetryPolicy (`fireemu-core-events/src/retry.rs`) */
/* femu_fn_retry_policy_t is in femu_fn_core_rules.h, where the proofs see it. */

femu_fn_retry_policy_t femu_fn_retry_policy_disabled(void);
femu_fn_retry_policy_t femu_fn_retry_policy_enabled_default(void);
uint64_t femu_fn_retry_backoff_for_failure(const femu_fn_retry_policy_t *pol, uint32_t failed_attempt);

/* 5. Function Manifest & Trigger Registry */
typedef enum {
  FEMU_FN_TRIG_HTTPS = 0,
  FEMU_FN_TRIG_CALLABLE = 1,
  FEMU_FN_TRIG_FIRESTORE = 2,
  FEMU_FN_TRIG_STORAGE = 3,
  FEMU_FN_TRIG_AUTH = 4,
  FEMU_FN_TRIG_AUTH_BLOCKING = 5,
  FEMU_FN_TRIG_PUBSUB = 6,
  FEMU_FN_TRIG_SCHEDULE = 7,
  FEMU_FN_TRIG_TASKS = 8,
  FEMU_FN_TRIG_REMOTE_CONFIG = 9,
  FEMU_FN_TRIG_ALERT = 10,
  FEMU_FN_TRIG_EVENTARC = 11,
  FEMU_FN_TRIG_DATABASE = 12
} femu_fn_trigger_kind_t;

typedef enum {
  FEMU_FN_FS_CREATED = 0,
  FEMU_FN_FS_UPDATED = 1,
  FEMU_FN_FS_DELETED = 2,
  FEMU_FN_FS_WRITTEN = 3
} femu_fn_fs_event_t;

typedef enum {
  FEMU_FN_ST_FINALIZED = 0,
  FEMU_FN_ST_DELETED = 1,
  FEMU_FN_ST_METADATA_UPDATED = 2,
  FEMU_FN_ST_ARCHIVED = 3
} femu_fn_storage_event_t;

typedef enum {
  FEMU_FN_AUTH_CREATE = 0,
  FEMU_FN_AUTH_DELETE = 1
} femu_fn_auth_event_t;

typedef enum {
  FEMU_FN_BLOCK_BEFORE_CREATE = 0,
  FEMU_FN_BLOCK_BEFORE_SIGN_IN = 1,
  FEMU_FN_BLOCK_BEFORE_SEND_EMAIL = 2,
  FEMU_FN_BLOCK_BEFORE_SEND_SMS = 3
} femu_fn_blocking_event_t;

typedef struct {
  uint32_t max_attempts;
  uint64_t max_retry_ms;
  bool has_max_retry_ms;
  uint64_t max_backoff_ms;
  uint32_t max_doublings;
  uint64_t min_backoff_ms;
  uint32_t max_concurrent_dispatches;
  double max_dispatches_per_second;
} femu_fn_task_queue_options_t;

typedef struct {
  uint32_t retry_count;
  uint32_t max_doublings;
  uint64_t max_retry_seconds;
  uint64_t max_backoff_seconds;
  uint64_t min_backoff_seconds;
} femu_fn_schedule_retry_t;

typedef struct {
  char name[128];        /* flattened export id (`group-fn`) */
  char entry_point[128]; /* dotted export path (`group.fn`) */
  char region[64];       /* default `us-central1` */
  uint8_t generation;    /* 1 or 2 */
  uint32_t base_timeout_ms; /* Manifest timeout before environment overrides. */
  uint32_t timeout_ms;
  bool has_secrets;
  uint32_t event_concurrency;
  uint32_t max_instances; /* Zero selects the generation default in scaled mode. */
  uint32_t configured_concurrency; /* Zero if the worker reports the managed default. */
  bool retry_enabled;
  femu_fn_retry_policy_t retry_policy;
  femu_fn_trigger_kind_t kind;

  /* Callable options. `app_check_undetermined`: the runner could not read the options the code declared; both
   * flags are then set, so the callable is never served as one that needs no App Check (fail closed). */
  bool enforce_app_check;
  bool consume_app_check_token;
  bool app_check_undetermined;
  bool invoker_restricted;

  char db_ref[770];
  char db_instance[256];
  char db_type[64];

  /* Firestore trigger options */
  femu_fn_fs_event_t fs_event;
  bool fs_with_auth_context;
  bool fs_protobuf_payload;
  bool fs_standalone;
  char fs_database[64];
  char fs_namespace[64];
  char fs_document_raw[256];
  femu_fn_pattern_t fs_pattern;

  /* Storage trigger options */
  femu_fn_storage_event_t st_event;
  char st_bucket[128];

  /* Auth / Blocking Auth trigger options */
  femu_fn_auth_event_t auth_event;
  bool auth_v2;          /* A 2nd gen `onUserCreated` or `onUserDeleted`: it takes the v2 CloudEvent. */
  char auth_tenant[129]; /* The `tenantid` filter, empty without one. */
  femu_fn_blocking_event_t blocking_event;
  bool blocking_id_token;
  bool blocking_access_token;
  bool blocking_refresh_token;

  /* Pub/Sub trigger options */
  char pubsub_topic[128];
  char alert_type[129], alert_app[256];
  bool alert_has_app;
  char eventarc_event_type[257];
  char eventarc_channel[513];
  char *eventarc_filters_json; /* Owned by femu_fn_registry_t, freed in femu_fn_registry_destroy */

  femu_fn_task_queue_options_t task_queue;

  /* Schedule trigger options */
  char schedule_expr[128];
  char schedule_tz[64];
  bool has_schedule_tz;
  femu_fn_schedule_t schedule;
  femu_fn_schedule_retry_t schedule_retry;
  bool has_last_scheduled;
  int64_t last_scheduled_ms;
} femu_fn_def_t;

/* Strict Gen1 jobs inherit the deployment zone only when the manifest omits it or sets it to null. */
static inline bool femu_fn_schedule_default_pacific(bool strict, uint8_t generation, bool unset, bool configured)
  _ensures(return == (strict && generation == 1 && unset && !configured))
{
  return strict && generation == 1U && unset && !configured;
}

/* The console includes deployment defaults but omits the scheduler's internal UTC fallback. */
static inline const char *femu_fn_inventory_schedule_zone(const femu_fn_def_t *def) {
  return def->has_schedule_tz ? def->schedule_tz : NULL;
}

typedef struct {
  uint32_t count;
  uint32_t cap;
  femu_fn_def_t *defs;
  char failed_name[sizeof(((femu_fn_def_t *)0)->name)]; /* Valid after a failed manifest load. */
  char *ignored_json; /* Owned worker diagnostics, published with this registry. */
} femu_fn_registry_t;

void femu_fn_registry_init(femu_fn_registry_t *reg);
void femu_fn_registry_destroy(femu_fn_registry_t *reg);
bool femu_fn_registry_load_manifest_json(femu_fn_registry_t *reg,
                                         const char *manifest_json,
                                         size_t manifest_len,
                                         const char *default_bucket,
                                         int64_t anchor_now_ms,
                                         char *err_buf,
                                         size_t err_cap);
bool femu_fn_registry_load_worker(femu_fn_registry_t *reg,
                                  bool configured_manifest, bool production_defaults, bool strict,
                                  const char *default_zone,
                                  const char *manifest_json,
                                  size_t manifest_len,
                                  const char *default_bucket,
                                  int64_t anchor_now_ms,
                                  char *err_buf,
                                  size_t err_cap);
/* A canonical manifest file uses `concurrency`; the worker protocol reports separate values. */
bool femu_fn_registry_load_configured_manifest_json(femu_fn_registry_t *reg,
                                                   const char *manifest_json,
                                                   size_t manifest_len,
                                                   const char *default_bucket,
                                                   int64_t anchor_now_ms,
                                                   char *err_buf,
                                                   size_t err_cap);
/* An export deployed to several regions has one definition per region, alike but for the region. A null `region` finds
 * the first of them. */
const femu_fn_def_t *femu_fn_registry_find(const femu_fn_registry_t *reg, const char *name, const char *region);
const femu_fn_def_t *femu_fn_registry_find_http(const femu_fn_registry_t *reg,
                                                const char *region,
                                                const char *name);
const femu_fn_def_t *femu_fn_registry_find_blocking(const femu_fn_registry_t *reg,
                                                    femu_fn_blocking_event_t ev);

/* Initial heap capacities of the active queue and of a staging transaction (both grow by doubling).
 * Overridable so bounded model checking can exercise the growth path with tiny arrays. */
#ifndef FEMU_FN_ACTIVE_INIT_CAP
#define FEMU_FN_ACTIVE_INIT_CAP 32U
#endif
#ifndef FEMU_FN_TX_INIT_CAP
#define FEMU_FN_TX_INIT_CAP 8U
#endif

#ifndef FEMU_FN_REC_ID_CAP
#define FEMU_FN_REC_ID_CAP 64U
#endif
#ifndef FEMU_FN_REC_NAME_CAP
#define FEMU_FN_REC_NAME_CAP 128U
#endif
#ifndef FEMU_FN_REC_TRIG_CAP
#define FEMU_FN_REC_TRIG_CAP 32U
#endif
#ifndef FEMU_FN_REC_ERR_CAP
#define FEMU_FN_REC_ERR_CAP 256U
#endif

typedef struct {
  uint32_t len;
  uint8_t *bytes; /* Owned by the active record or late attempt. */
} femu_fn_ordering_t;

/* 6. EventOutbox, Retained History Ring, Dead-Letter Ring, & Worker Log Ring */
typedef struct {
  uint64_t seq_id;
  femu_fn_ordering_t ordering;
  uint64_t owner_generation;
  uint32_t event_owner;
  bool running_has_secrets; /* Pinned at lease time across manifest changes. */
  bool key_ready;
  uint64_t ui_event_id; /* Background event registration or the current task delivery. */
  uint64_t epoch;
  char invocation_id[FEMU_FN_REC_ID_CAP];
  char event_id[FEMU_FN_REC_ID_CAP];
  char function_name[FEMU_FN_REC_NAME_CAP];
  char region[64]; /* With the name, the definition this delivery belongs to. */
  char entry_point[FEMU_FN_REC_NAME_CAP];
  char trigger_type[FEMU_FN_REC_TRIG_CAP]; /* "database", "firestore", "storage", "auth", "pubsub", "schedule" */
  uint8_t generation;
  uint32_t timeout_ms;
  femu_fn_retry_policy_t retry;
  uint64_t schedule_retry_window_ms;
  uint64_t schedule_retry_origin_ms;
  femu_fn_event_state_t state;
  uint32_t attempt;
  uint64_t created_ms;
  uint64_t next_due_ms;
  char causal_event_type[257]; /* Owned CloudEvent type supplied by the producer (empty if none). */
  femu_i128_t causal_at;
  size_t eventarc_retained_bytes; /* Exact Rust-parity byte charge while active in the outbox. */
  bool task_dispatch;
  uint32_t task_queue_index;
  uint64_t watchdog_mono_ms;
  /* A delayed attempt keeps its original decision across plan replacement. */
  uint64_t fault_due_ms;
  uint16_t fault_status;
  bool fault_dead_letter, fault_crash;
  char fault_message[256];
  bool task_strict;
  bool task_production_gaps;
  bool task_name_released;
  bool task_has_schedule;
  bool task_run_now;
  uint16_t task_previous_response;
  uint32_t task_execution_count;
  uint32_t task_dispatch_count;
  uint32_t task_response_count;
  uint16_t task_response_status;
  bool task_has_retry_schedule;
  bool task_last_used_retry_schedule;
  femu_i128_t task_retry_schedule;
  femu_i128_t task_last_schedule;
  femu_i128_t task_first_dispatch;
  femu_i128_t task_last_dispatch;
  femu_i128_t task_last_response;
  uint64_t task_deadline_seconds;
  uint64_t task_finished_ms;
  char *task_extended_id;
  femu_mut_slice_t task_emulator_key; /* Owned by the active record through the retirement callback. */
  uint64_t task_retry_budget_ms;
  uint64_t task_retry_expiry_ms;
  uint32_t task_attempt_limit;
  femu_i128_t task_schedule;
  uint64_t started_ms;
  uint64_t finished_ms;
  char *event_json;
  size_t event_json_len;
  char *params_json; /* Firestore path captures `{"docId":"..."}` */
  size_t params_json_len;
  uint64_t retained_metadata_bytes; /* Charged until the delivery leaves the active queue. */
  char last_error[FEMU_FN_REC_ERR_CAP];
  uint32_t fifo_prev, fifo_next;
} femu_fn_event_record_t;

typedef struct {
  uint64_t seq;
  uint64_t timestamp_ms;
  char severity[16];
  char function_name[FEMU_FN_REC_NAME_CAP];
  char invocation_id[FEMU_FN_REC_ID_CAP];
  char *message;
  size_t message_len;
} femu_fn_log_entry_t;

typedef struct {
  uint64_t epoch;
  uint64_t next_seq_id;
  bool background_triggers_enabled;

  uint32_t max_records;
  uint64_t refusals[2];
  /* Active slots are dense. Circular indices preserve admission order across swaps and reallocations. */
  uint32_t active_head;
  uint32_t active_count;
  uint32_t active_cap;
  uint64_t active_bytes;
  uint32_t pending_count;
  uint32_t leased_count;
  uint32_t running_count;
  uint32_t retry_waiting_count;
  uint64_t succeeded_events_total;
  uint64_t dead_lettered_events_total;
  uint64_t failed_tasks_total;
  femu_fn_event_record_t *active;

  /* Retained terminal history ring (`1000` records, heap-allocated on demand) */
  uint32_t history_head;
  uint32_t history_count;
  femu_fn_event_record_t *history;

  /* Retained dead-letter ring (`500` records, heap-allocated on demand) */
  uint32_t dead_head;
  uint32_t dead_count;
  femu_fn_event_record_t *dead_letters;

  /* Worker log ring (`1000` entries, `<= 8 MiB`, heap-allocated on demand) */
  uint64_t next_log_seq;
  uint32_t log_head;
  uint32_t log_count;
  uint64_t log_bytes;
  femu_fn_log_entry_t *logs;

  /* Optional consumer for terminal Tasks names, independent of retained Functions history. */
  void (*task_name_retired)(void *context, const femu_fn_event_record_t *record);
  void *task_name_context;

  /* Sliding-window background trigger rate loop detector (`>= 100` in `5000 ms`) */
  uint64_t recent_enqueue_ms[FEMU_FN_LOOP_WARN_THRESHOLD];
  uint32_t recent_head;
  uint32_t recent_count;
  uint32_t loop_warnings_emitted;
} femu_fn_outbox_t;

#define FEMU_FN_FIFO_NEXT(box, slot) \
  ((box)->active[slot].fifo_next == (box)->active_head ? UINT32_MAX : (box)->active[slot].fifo_next)

uint64_t femu_fn_task_emulator_deadline_seconds(femu_slice_t text);

#ifndef FEMU_TASK_STAT_BUCKETS
#define FEMU_TASK_STAT_BUCKETS 512U
#endif
typedef struct {
  femu_u128_t instant;
  uint64_t count;
} femu_fn_task_stat_bucket_t;

typedef struct {
  femu_fn_task_stat_bucket_t *buckets;
  uint32_t head;
  uint32_t count;
  femu_u128_t sum;
} femu_fn_task_stat_window_t;

bool femu_fn_task_stat_record(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns);
uint64_t femu_fn_task_stat_count(femu_fn_task_stat_window_t *window, femu_u128_t now, uint64_t interval_ns);
void femu_fn_task_stat_destroy(femu_fn_task_stat_window_t *window);

bool femu_fn_task_strict_id_valid(femu_slice_t id);
uint64_t femu_fn_task_strict_id(uint64_t instant_residue, uint64_t counter);
bool femu_fn_task_strict_duration(femu_slice_t text, int64_t *out_seconds, uint32_t *out_nanos);

void femu_fn_outbox_init(femu_fn_outbox_t *ob);
void femu_fn_outbox_destroy(femu_fn_outbox_t *ob);

bool femu_fn_outbox_can_enqueue(const femu_fn_outbox_t *ob,
                                uint32_t add_records,
                                uint64_t add_bytes);

/* Two-phase atomic Outbox staging transaction:
 * Reserves capacity and pre-allocates all payloads
 * BEFORE committing the source store mutation; `femu_fn_outbox_stage_commit` is infallible. */
typedef struct {
  bool worker_write;
  femu_fn_event_record_t *items;
  uint32_t count;
  uint32_t cap;
  uint64_t bytes;
} femu_fn_outbox_tx_t;

void femu_fn_outbox_stage_begin(femu_fn_outbox_tx_t *tx);
bool femu_fn_outbox_stage_add(femu_fn_outbox_t *ob,
                              femu_fn_outbox_tx_t *tx,
                              const femu_fn_def_t *def,
                              const char *trigger_type,
                              const char *event_id,
                              const char *event_json,
                              size_t event_json_len,
                              const char *params_json,
                              size_t params_json_len,
                              uint64_t now_ms);
void femu_fn_outbox_stage_commit(femu_fn_outbox_t *ob, femu_fn_outbox_tx_t *tx);
void femu_fn_outbox_stage_truncate(femu_fn_outbox_tx_t *tx, uint32_t keep);
void femu_fn_outbox_stage_abort(femu_fn_outbox_tx_t *tx);

bool femu_fn_outbox_enqueue(femu_fn_outbox_t *ob,
                            const femu_fn_def_t *def,
                            const char *trigger_type,
                            const char *event_id,
                            const char *event_json,
                            size_t event_json_len,
                            const char *params_json,
                            size_t params_json_len,
                            uint64_t now_ms,
                            uint64_t *out_seq_id);
bool femu_fn_event_waiting_for_schedule(const femu_fn_event_record_t *rec, femu_i128_t instant);
/* Lease next ready `Pending` event (transitions `Pending -> Leased -> Running`, incrementing `attempt`). */
const femu_fn_event_record_t *femu_fn_outbox_lease_and_start_next(femu_fn_outbox_t *ob,
                                                                    uint64_t now_ms,
                                                                    femu_i128_t instant);
typedef struct {
  unsigned __int128 last_nanos;
  unsigned __int128 period_nanos;
  unsigned __int128 budget_nanos;
  double tokens;
} femu_fn_task_rate_t;

void femu_fn_task_rate_init(femu_fn_task_rate_t *bucket, double rate, bool strict, unsigned __int128 now);
void femu_fn_task_rate_refill(femu_fn_task_rate_t *bucket, double rate, bool strict, unsigned __int128 now);
bool femu_fn_task_rate_ready(const femu_fn_task_rate_t *bucket, bool strict);
void femu_fn_task_rate_take(femu_fn_task_rate_t *bucket, bool strict);

typedef bool (*femu_fn_dispatch_eligible_t)(const femu_fn_event_record_t *record, void *context);
femu_fn_event_record_t *femu_fn_outbox_lease_selected(femu_fn_outbox_t *ob,
    uint64_t now_ms, femu_i128_t instant, uint64_t task_now_ms,
    femu_fn_dispatch_eligible_t eligible, void *context);
const femu_fn_event_record_t *femu_fn_outbox_lease_and_start_next_at(femu_fn_outbox_t *ob,
                                                                  uint64_t now_ms, femu_i128_t instant,
                                                                  uint64_t task_now_ms);
/* A null ID pointer selects every pending first attempt in the queue. */
uint32_t femu_fn_outbox_run_tasks_now(femu_fn_outbox_t *ob, uint32_t queue, femu_slice_t id);
bool femu_fn_outbox_cancel_pending_task(femu_fn_outbox_t *ob, uint64_t seq_id, uint64_t now_ms,
                                           uint64_t task_now_ms, bool release_name);
bool femu_fn_outbox_complete_at(femu_fn_outbox_t *ob, uint64_t seq_id, bool ok, const char *err_msg,
                                uint64_t now_ms, uint64_t task_now_ms, uint16_t task_status);
bool femu_fn_outbox_complete(femu_fn_outbox_t *ob,
                             uint64_t seq_id,
                             bool ok,
                             const char *err_msg,
                             uint64_t now_ms);
/* Re-queue or fail all currently `Leased`/`Running` events when the Node worker crashes/restarts. */
void femu_fn_outbox_on_worker_crash_at(femu_fn_outbox_t *ob, const char *reason, uint64_t now_ms, uint64_t task_now_ms);
void femu_fn_outbox_on_worker_crash(femu_fn_outbox_t *ob,
                                    const char *reason,
                                    uint64_t now_ms);
/* Promote due `RetryWaiting` events (`due_ms <= now_ms`) to `Pending`; returns count promoted. */
uint32_t femu_fn_outbox_promote_due_retries_at(femu_fn_outbox_t *ob, uint64_t now_ms, uint64_t task_now_ms);
uint32_t femu_fn_outbox_promote_due_retries(femu_fn_outbox_t *ob, uint64_t now_ms);
/* Bump runtime epoch on `:restore` / `/reset`, discarding all active records as `DiscardedStaleEpoch`. */
void femu_fn_outbox_bump_epoch_and_clear(femu_fn_outbox_t *ob,
                                         bool clear_history_and_logs,
                                         uint64_t now_ms);

bool femu_fn_outbox_is_quiescent(const femu_fn_outbox_t *ob,
                                 bool scope_all,
                                 uint32_t active_http_count);

void femu_fn_outbox_append_log(femu_fn_outbox_t *ob,
                               uint64_t timestamp_ms,
                               const char *severity,
                               const char *function_name,
                               const char *invocation_id,
                               const char *message,
                               size_t message_len);

const char *femu_fn_event_state_name(femu_fn_event_state_t st);

/* 7. Deterministic Event IDs & IPC Helpers */
void femu_fn_remote_event_id(const char *project, uint64_t version, char out[32]);
void femu_fn_database_id_bytes(const char *seed, uint8_t bytes[20]);
void femu_fn_event_id_uuid(const char *seed, char out_uuid[37]);
void femu_fn_storage_event_id(const char *seed, char out_id[32]);
void femu_fn_pubsub_subscription_id(const char *project_id,
                                    const char *region,
                                    const char *fn_name,
                                    uint8_t generation,
                                    const char *topic,
                                    char *out_buf,
                                    size_t out_cap);
uint16_t femu_fn_https_error_status_from_name(const char *code_name, const char **out_grpc_status);

/* Length of a complete interim HTTP/1.x response head (`100`, `102..199`) at the start of `buf`, or 0 when
 * `buf` does not start with one (not interim, incomplete, or longer than 64 KiB). Interim heads carry no body
 * and precede the final response; the reference proxy (hyper) drops them. `101` is not interim. */
size_t femu_fn_http_interim_head_len(const uint8_t *buf, size_t len);

#endif
