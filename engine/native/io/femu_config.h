#ifndef FEMU_CONFIG_H
#define FEMU_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_clock.h"
#include "femu_host_guard.h"
#include "femu_scheduler_config.h"
#include "femu_json.h"
#include "femu_profile.h"
#include "femu_slice.h"

extern _Thread_local const char *femu_config_cli_profile;

/* The canonical configuration file (`fireemu.json` / `fireemu.toml`, reference `config.rs` `RuntimeConfig::from_json`
 * and `main.rs` `parse_config_text`), the part this build reads: `profile`, `productionExact`, the project ID, ports and clock
 * of `daemon` (the Realtime Database and Pub/Sub ports among them), `rules.source`, `storage.rules`,
 * `storage.undeclaredBuckets`, `functions.source`, `functions.taskNameReuse`, `auth.improvedEmailPrivacy`, the
 * `appCheck` block, `database.defaultAccess`, `pubsub.*` and `projects.requireDemoPrefix`. A key the reference does not know
 * is refused with the reference's message; a key it knows that this build does not implement is reported through
 * `note` and otherwise ignored, so a configuration written for the reference starts here and says what it lost. */

/* The largest configuration document read (the reference has no bound; this one keeps a hostile file small). */
#define FEMU_CONFIG_MAX_BYTES (1024U * 1024U)
/* The longest path a configuration names (`rules.source`, `storage.rules`, `functions.source`). */
#define FEMU_CONFIG_MAX_PATH 1024U

/* `pubsub.pushMinimumRedeliveryIntervalMillis` (reference `subscription.rs` 42-45): the default and the largest. */
#define FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_DEFAULT_MILLIS 0
#define FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_MAX_MILLIS 600000

/* One entry of `pubsub.projectNumbers`: the project and its number as written (up to 20 digits, so not a u64). */
typedef struct {
  femu_slice_t project;
  femu_slice_t number;
} femu_config_project_number_t;

typedef struct {
  uint64_t max_connections;
  bool max_connections_env;
  uint64_t h2_max_concurrent_streams;
  bool h2_max_concurrent_streams_env;
  uint64_t max_active_transactions;
  bool max_active_transactions_env;
  uint64_t max_worlds;
  bool max_worlds_env;
  uint32_t world_threads;
  bool has_world_threads, world_threads_auto, world_threads_env;
  femu_profile_t profile; /* Includes resolved Eventarc authentication. Credential scopes are validated but not retained. */

  femu_slice_t auth_project; /* Owned by auth_arena. The selected ID is validated after alias resolution. */
  bool firestore_section, storage_section, functions_section;
  bool has_http_port, has_firestore_port, has_storage_port, has_functions_port, has_hosting_port;
  uint16_t http_port, firestore_port, storage_port, functions_port, hosting_port;
  /* `daemon.databasePort` and `daemon.pubsubPort`: naming one also enables that product (reference `config.rs`
   * 5450-5457). */
  bool has_database_port, has_pubsub_port, has_tasks_port, has_eventarc_port, has_hub_port, has_ui_port, has_logging_port;
  bool has_functions_seed;
  uint64_t functions_seed;
  bool functions_tasks_virtual;
  femu_scheduler_config_t scheduler;
  uint64_t functions_max_outbox_records;
  bool functions_allow_localhost_origins_override;
  bool functions_passthrough_env_override;
  bool functions_max_outbox_records_env;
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
  uint16_t database_port, pubsub_port, tasks_port, eventarc_port, hub_port, ui_port, logging_port;

  /* `projects.requireDemoPrefix` (reference default: true): a session's project must start with `demo-`. */
  bool has_require_demo_prefix;
  bool require_demo_prefix;

  /* The `pubsub` section (reference `parse_pubsub`). `pubsub.deadLetterAuthorization` and `database.defaultAccess`
   * are development defaults and live in `profile` (`pubsub_dead_letter_iam`, `database_default_access_locked`).
   * The bearer token is a secret: it is never printed. The strings belong to `pubsub_storage`. */
  int64_t pubsub_push_minimum_redelivery_interval_millis;
  bool pubsub_rest_negative_cache_production; /* `pubsub.restNegativeCache`: `production` (true) or `off` */
  const char *pubsub_local_bearer_token;      /* `pubsub.authentication.localBearerToken`; `NULL` when absent */
  const femu_config_project_number_t *pubsub_project_numbers; /* sorted by project */
  size_t pubsub_project_number_count;
  femu_arena_t *pubsub_storage;

  /* `daemon.clockStart` and `daemon.clock` (`clock_frozen`: frozen unless `daemon.clock` says realtime when the
   * start is pinned; realtime when it is not unless `daemon.clock` says frozen). */
  bool has_clock_start;
  femu_i128_t clock_start;
  bool clock_frozen;
  bool clock_realtime; /* Explicit realtime overrides a later --clock-start. */
  bool has_firestore_create_time;
  femu_i128_t firestore_create_time;

  /* Paths as written (relative ones are relative to the working directory, as the reference reads them); empty
   * when absent. */
  char rules_source[FEMU_CONFIG_MAX_PATH];
  bool rules_disabled;
  char storage_rules[FEMU_CONFIG_MAX_PATH];
  char functions_source[FEMU_CONFIG_MAX_PATH];
  char functions_manifest[FEMU_CONFIG_MAX_PATH];
  bool has_functions_manifest;
  char **functions_runner; /* Owned, NULL-terminated command; NULL when absent. */
  /* `firestore.indexFile`: the default database's index file (`firebase.json`'s default entry wins). */
  char firestore_index_file[FEMU_CONFIG_MAX_PATH];
  char firestore_text_index_file[FEMU_CONFIG_MAX_PATH];
  bool firestore_billing_enabled;
  bool firestore_edition_explicit;
  bool firestore_mongodb, has_text_index_file;
  const char *ineffective[5]; /* Static names of bind and the four accepted limit selectors. */
  size_t ineffective_count;
  uint64_t ttl_sweep_seconds, history_bytes, history_versions; /* Zero versions means no explicit per-path cap. */
  /* `firebaseJson`, as written (relative to the configuration file's directory, reference `main.rs` 2733); empty
   * when absent. The caller reads it (`femu_firebase_json.h`). */
  char firebase_json[FEMU_CONFIG_MAX_PATH];

  /* `firestore.deletedDatabaseIdCooldownSeconds` (0..300): how long a deleted database id stays taken. */
  bool has_deleted_database_id_cooldown;
  int64_t deleted_database_id_cooldown_seconds;

  /* `{"appCheck":<block>}` for `femu_appcheck_configure` (heap, NUL-terminated), or `NULL` when there is no block. */
  char *appcheck_json;

  /* `storage.buckets`, `publicBuckets`, `defaultBucket`, `cors` and `signedUrlKeys` (`femu_storage_config.h`), owned;
   * `NULL` when the configuration sets none of them. The key files are read by `femu_storage_settings_load_keys`. */
  struct femu_storage_settings *storage_settings;

  /* `network.allowNonLoopbackHosts` and `network.allowedHosts` (DNS-rebinding Host guard). */
  bool allow_non_loopback_hosts;
  femu_host_policy_t host_policy;

  /* Owns the Auth settings `profile` points at (`daemon.authProjectNumbers`, `auth.apiKeys`,
   * `auth.customTokenSigners`); `NULL` when the configuration declares none. */
  femu_arena_t *auth_arena;
} femu_config_t;

/* Receives one note (a key this build ignores), without the `note: <label>: ` prefix. */
typedef void (*femu_config_note_fn_t)(void *ctx, const char *text);

/* Parses `text` as JSON, or as TOML when `is_toml`. `label` names the document in messages. On failure `err` holds
 * the reference's message (without the `error: <label>: ` prefix, which a TOML syntax error replaces with its own
 * `<label>:<line>:<column>: `) and `out` owns nothing. `note` may be `NULL`. */
bool femu_config_parse(femu_slice_t text,
                       bool is_toml,
                       const char *label,
                       femu_config_t *out,
                       femu_config_note_fn_t note,
                       void *note_ctx,
                       char *err,
                       size_t err_cap);

/* Reads and parses the file at `path` (TOML when it ends in `.toml`, ASCII case-insensitively). */
bool femu_config_load(const char *path,
                      femu_config_t *out,
                      femu_config_note_fn_t note,
                      void *note_ctx,
                      char *err,
                      size_t err_cap);

/* Formats a nonempty file name for a CLI diagnostic or source label. Free the result after use. */
char *femu_config_display_path(const char *path);

const char *femu_config_load_text_indexes(const femu_config_t *cfg, femu_arena_t *arena, const femu_json_val_t **out,
                                          char *detail, size_t capacity);
/* Only collection identifier failures populate diagnostic. Their messages stand alone. */
const char *femu_config_file_text_indexes(femu_slice_t source, femu_slice_t project, const char *database,
                                          bool exact, femu_arena_t *arena, femu_json_val_t *out, char diagnostic[128]);
/* Whether a name or a text below `v` holds U+0000, which a C string would end at. `path` then names the place and `at` is
 * the length it already has (0 for the caller). */
bool femu_config_nul_at(const femu_json_val_t *v, char *path, size_t cap, size_t at);
const char *femu_config_text_indexes(femu_slice_t json, femu_arena_t *arena, const femu_json_val_t **out);
#define FEMU_TEXT_INDEX_MAX_FIELDS 25U
/* Checks the definitions from `first` on, against the ones before them too, which were checked already. NULL: they are
 * valid. Otherwise `*at` is the refused one, or SIZE_MAX when memory ran out. */
const char *femu_config_text_entries(const femu_json_val_t *entries, size_t count, size_t first, femu_arena_t *arena,
                                     size_t *at);

/* Parse JSON or TOML into the given arena without applying defaults or checking runtime settings. */
bool femu_config_read_raw_cli(const char *path, femu_arena_t *arena, femu_json_val_t *document);

#define FEMU_CONFIG_NO_EFFECT " is accepted for forward compatibility and currently has no effect"

/* Loads a CLI configuration and emits one diagnostic on failure. Pass both inspection arguments for config show. */
bool femu_config_load_cli(const char *path, femu_config_t *out, femu_config_note_fn_t note, void *note_ctx,
                          femu_arena_t *arena, femu_json_val_t *document);

/* Inspect the same bytes whose open handle passed discovery checks. */
bool femu_config_inspect_text(const char *path, femu_slice_t input, femu_config_t *out, femu_arena_t *arena,
                              femu_json_val_t *document, const char *hint);

void femu_config_destroy(femu_config_t *cfg);

/* Recognizes the major.minor.patch portion and optional SemVer prerelease suffix of a release schema URL. */
bool femu_config_release_number(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(len < 5 ==> !return);

/* Loads and validates one file and retains its input document in the caller's inspection arena. */
bool femu_config_load_for_show(const char *path, femu_config_t *out, femu_arena_t *arena, femu_json_val_t *document,
                               char *err, size_t err_cap);

/* Converts a TOML 1.1 document into JSON text in `arena`, as the reference reads configuration files (toml 0.9.12):
 * the whole grammar parses, including arrays of tables and datetimes, but a document holding a datetime or a non-finite
 * float is then refused by the key the reference reports, after a missing schemaVersion. Text that is not UTF-8 is
 * refused first. Syntax errors include the source location. Checked against toml-test and the reference by
 * test/conformance/compare_toml.py. */
bool femu_config_toml_to_json(femu_slice_t text,
                              const char *label,
                              femu_arena_t *arena,
                              femu_slice_t *out_json,
                              char *err,
                              size_t err_cap);

#endif
