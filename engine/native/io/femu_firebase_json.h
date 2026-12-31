#ifndef FEMU_FIREBASE_JSON_H
#define FEMU_FIREBASE_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_bind_hosts.h"
#include "femu_profile.h"
#include "femu_firestore_admin.h"
#include "femu_services.h"
#include "femu_slice.h"
#include "femu_json.h"

/* The Firebase project configuration (`firebase.json`), the part this build reads (reference
 * `crates/fireemu/src/config.rs` `apply_firebase_json` 3956 and `apply_firestore` 4172; `main.rs`
 * `load_project_config` 2702 and `firebase_json_document` 2340):
 *
 * - `firestore`, an object or an array of named-database entries (`database`, `rules`, `indexes` or `index`, and the
 *   deploy hooks `predeploy` / `postdeploy`, accepted and ignored). Every entry's database is declared; the
 *   `(default)` entry's rules and index file stand for the daemon's; a named entry's rules and index file are kept
 *   for that database (`femu_cli up` loads them: `femu_services_declare_database_rules`).
 * - `storage`, a global rules file or an array of targets resolved against the selected project in .firebaserc.
 * - `functions`, in declaration order, with selection deferred until CLI overrides are known.
 * - `emulators.database`, `emulators.pubsub` and `emulators.tasks` (reference `apply_firebase_json` 3991-4100, `emulator_addr` 3410):
 *   naming one enables the product, `port` sets its port. `host` selects a numeric bind address subject to the network policy.
 * - `emulators.auth.port`, `emulators.firestore.port` and `emulators.functions.port` override their canonical ports.
 * - `emulators.hub` pins a loopback listener. Port zero disables discovery.
 * - `emulators.storage.port` selects the dedicated listener, including automatic allocation with port zero.
 *   An entry without a port leaves the previous choice in place. Other emulator entries are reported through `note`.
 * - Every other top-level key is reported through `note` and ignored.
 *
 * Paths are joined to `base_dir` (the directory holding the file, `.` when it has none), as the reference joins
 * them; an absolute path stands as written. */

/* The largest `firebase.json` read (the reference has no bound; this one keeps a hostile file small). */
#define FEMU_FIREBASE_JSON_MAX_BYTES (1024U * 1024U)
/* The longest path kept (after joining). */
#define FEMU_FIREBASE_JSON_MAX_PATH 1024U
/* The Firestore entries kept: `(default)` and the named databases the services can declare. */
#define FEMU_FIREBASE_JSON_MAX_DATABASES 101U
/* The longest database name kept (production's ids are at most 63 bytes; the emulator profile takes any name). */
#define FEMU_FIREBASE_JSON_DATABASE_MAX 64U

#define FEMU_FN_CODEBASE_LIMIT 32U
typedef struct femu_fn_codebase {
  char name[64], runtime[64];
  bool default_source;
  char source[FEMU_FIREBASE_JSON_MAX_PATH];
  char ignore[8192];
} femu_fn_codebase_t;

typedef struct femu_hosting_config femu_hosting_config_t;

typedef struct {
  char database[FEMU_FIREBASE_JSON_DATABASE_MAX]; /* `(default)` when the entry names none */
  char rules[FEMU_FIREBASE_JSON_MAX_PATH];        /* empty: the entry names no rules file */
  char indexes[FEMU_FIREBASE_JSON_MAX_PATH];      /* empty: the entry names no index file */
} femu_firebase_json_database_t;

typedef struct {
  char target[FEMU_FIREBASE_JSON_MAX_PATH]; /* Empty only in the single global rules object. */
  char rules[FEMU_FIREBASE_JSON_MAX_PATH];
} femu_firebase_storage_entry_t;

typedef struct {
  char rules[FEMU_FIREBASE_JSON_MAX_PATH];
  char name[FEMU_FIREBASE_JSON_MAX_PATH];
  bool target, use_default;
} femu_firebase_rtdb_entry_t;

#define FEMU_RTDB_RULE_FILES 64U
#define FEMU_RTDB_RULE_BINDINGS 256U
typedef struct {
  size_t count;
  struct {
    char instance[254];
    const char *path;
  } items[FEMU_RTDB_RULE_BINDINGS];
} femu_rtdb_bindings_t;

typedef struct {
  femu_bind_hosts_t hosts;
  size_t rtdb_count;
  femu_firebase_rtdb_entry_t rtdb[FEMU_RTDB_RULE_FILES];
  size_t storage_count;
  femu_firebase_storage_entry_t storage[FEMU_STORAGE_RULE_TARGETS];
  char remote_template[FEMU_FIREBASE_JSON_MAX_PATH], remote_base[FEMU_FIREBASE_JSON_MAX_PATH];
  bool has_edition, enterprise, strict_keys;
  bool firestore_array;
  size_t database_count;
  /* 解析成功時の所有権は呼び出し側に移る。再利用前と終了時にfreeする。 */
  femu_firebase_json_database_t *databases;
  size_t database_capacity;
  bool has_functions;
  size_t codebase_count;
  femu_fn_codebase_t codebases[64];
  char functions_runtime[64];
  char functions_ignore[8192];
  bool has_hosting;
  char hosting_reason[1024];
  femu_hosting_config_t *hosting;
  char functions_source[FEMU_FIREBASE_JSON_MAX_PATH]; /* empty: no `functions` section */
  /* Each emulator entry records its presence separately from an explicit port. */
  bool has_database, has_database_port;
  bool has_pubsub, has_pubsub_port;
  bool has_tasks, has_tasks_port;
  bool has_eventarc, has_eventarc_port;
  bool has_storage, has_storage_port;
  femu_bind_host_t logging_host;
  bool has_logging, has_logging_port;
  uint16_t logging_port;
  bool has_hub, has_ui, has_hub_port, has_ui_port, has_ui_enabled, ui_enabled;
  bool firestore_emulator, functions_emulator;
  bool has_http_port, has_firestore_port, has_functions_port, has_hosting_port;
  uint16_t http_port, firestore_port, functions_port, hosting_port;
  uint16_t database_port, pubsub_port, tasks_port, eventarc_port, storage_port, hub_port, ui_port;
} femu_firebase_json_t;

/* Return a borrowed range in file order. Apply the process budget after selection. */
bool femu_firebase_select_functions(const femu_firebase_json_t *fb, femu_slice_t only,
                                    const femu_fn_codebase_t **bases, size_t *count, char *error, size_t cap);

/* Resolve CLI Storage settings, including the dedicated listener default. Product selection controls binding. */
void femu_firebase_json_storage_port(const femu_firebase_json_t *fb, bool has_flag, uint16_t flag,
                                     bool *dedicated, uint16_t *port);

/* Receives one note, without a prefix. */
typedef void (*femu_firebase_json_note_fn_t)(void *ctx, const char *text);

/* Reject Fireemu-only keys in a document without schemaVersion. */
bool femu_firebase_json_check_keys(const femu_json_val_t *root, const char *label, char *err, size_t err_cap);

/* Parses `text` (a `firebase.json` document). On failure `err` holds the reference's message (`firebase.json: ...`
 * for a section, `<label>: ...` for the document as a whole) and `out` is cleared. A document carrying
 * `schemaVersion` is a canonical configuration and is refused, as the reference refuses it where a `firebase.json`
 * belongs. `note` may be `NULL`. */
bool femu_firebase_json_parse_network(bool allow, femu_slice_t text, const char *label, const char *base_dir,
                                      femu_firebase_json_t *out, femu_firebase_json_note_fn_t note, void *note_ctx,
                                      char *err, size_t err_cap);
/* A selection starts as zero except for `given` and `named`, may be used again, and keeps an arena to destroy. `NULL`:
 * Hosting is judged as without --only, and its sites are not kept. `out->hosting_reason` says why Hosting is left out:
 * the caller prints it (femu_hosting_print_note). */
bool femu_firebase_json_parse_selected(bool allow, femu_hosting_config_t *selected, femu_slice_t text, const char *label,
                                       const char *base_dir, femu_firebase_json_t *out, femu_firebase_json_note_fn_t note,
                                       void *note_ctx, char *err, size_t err_cap);
bool femu_firebase_json_load_selected(const char *path, bool allow, femu_hosting_config_t *selected, femu_firebase_json_t *out,
                                      femu_firebase_json_note_fn_t note, void *note_ctx, char *err, size_t err_cap);
bool femu_firebase_json_parse(femu_slice_t text,
                              const char *label,
                              const char *base_dir,
                              femu_firebase_json_t *out,
                              femu_firebase_json_note_fn_t note,
                              void *note_ctx,
                              char *err,
                              size_t err_cap);

/* Read .firebaserc beside the Firebase file or in the working directory when there is no Firebase file.
 * Set discovered only for the implicit working-directory lookup without configuration flags.
 * When Storage declares targets, pass a table to bind them against the same resolved ID. */
/* Paths in the bindings borrow the parsed Firebase configuration. */
bool femu_firebase_json_resolve_startup(const char *firebase_path, const femu_firebase_json_t *fb, bool discovered,
                                        const char *requested, femu_slice_t configured, char *project, size_t project_cap,
                                        femu_storage_targets_t *targets, femu_rtdb_bindings_t *bindings, char *err, size_t err_cap);

bool femu_firebase_json_resolve_project(const char *firebase_path, const femu_firebase_json_t *fb, bool discovered,
                                        const char *requested, femu_slice_t configured, char *project, size_t project_cap,
                                        femu_storage_targets_t *targets, char *err, size_t err_cap);

/* Resolve aliases and check selected Hosting and Storage targets without starting a listener. */
bool femu_firebase_json_inspect_project(const char *path, const femu_firebase_json_t *fb, bool discovered,
                                         const char *requested, femu_slice_t configured,
                                         char *err, size_t err_cap);

/* Reads and parses the file at `path`, joining its paths to the file's directory. */
bool femu_firebase_json_load_network(const char *path, bool allow_non_loopback, femu_firebase_json_t *out,
                                     femu_firebase_json_note_fn_t note, void *note_ctx, char *err, size_t err_cap);
bool femu_firebase_json_load(const char *path,
                             femu_firebase_json_t *out,
                             femu_firebase_json_note_fn_t note,
                             void *note_ctx,
                             char *err,
                             size_t err_cap);

/* The checks the daemon makes before it starts (reference `daemon.rs` 2532-2545): under the strict profile every
 * declared database must have an id production could create (`database_id should be 4-63 characters, ...`). The
 * emulator profile takes any name, as the official emulator does. */
bool femu_firebase_json_check_profile(const femu_firebase_json_t *fb,
                                      femu_profile_kind_t profile,
                                      char *err,
                                      size_t err_cap);

/* Declares every named database of `fb` in `svc` (reference `daemon.rs` 2604 `with_declared_databases`): they exist
 * from the start under either profile. `false` with `err` set for a name the services cannot hold. */
bool femu_firebase_json_declare(const femu_firebase_json_t *fb, femu_services_t *svc, char *err, size_t err_cap);

/* The entry of `database` (`NULL` when the file does not declare it). */
const femu_firebase_json_database_t *femu_firebase_json_database(const femu_firebase_json_t *fb, const char *database);

/* Joins `reference` to the directory of `config_path` (a canonical configuration's `firebaseJson`, reference
 * `main.rs` 2733: `project_dir(path).join(reference)`). `false` when the result does not fit. */
bool femu_firebase_json_join(const char *config_path, const char *reference, char *out, size_t cap);

/* Production's rule for a database id `databases.create` accepts (reference `admin/rest.rs` `valid_database_id`):
 * `(default)`, or 4-63 characters of `[a-z0-9-]` starting with a letter and not ending with a hyphen. */
bool femu_firestore_database_id_creatable(femu_slice_t id);

/* Production's refusal text for any other id. */
#define FEMU_FIRESTORE_DATABASE_ID_RULE FEMU_FS_DATABASE_ID_RULE

#endif
