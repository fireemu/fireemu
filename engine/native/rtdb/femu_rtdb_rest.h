#ifndef FEMU_RTDB_REST_H
#define FEMU_RTDB_REST_H

/* The REST API of the Realtime Database: `GET`, `PUT`, `POST` and `DELETE` on `.json` URLs, `ETag`s and the
 * conditional headers, the output options and queries (fireemu-adapter-database/src/rest.rs, request.rs,
 * namespace.rs, access.rs). Every answer and refusal is the reference's, which follows the official emulator
 * (firebase-database-emulator v4.11.2) and, under the strict profile, production where it was recorded.
 *
 * The layers:
 * - femu_rtdb_namespace.c: which namespace a request addresses (`ns`, the `Host`, the default).
 * - femu_rtdb_request.c: the target (path and query parameters), the output options, the query, `timeout`.
 * - femu_rtdb_rest.c: the database (one tree per namespace), who a request is, and the handlers.
 * - femu_rtdb_server.c: the product port (HTTP in, HTTP out) and the daemon's options.
 *
 * - femu_rtdb_rules_store.c, femu_rtdb_rules_eval.c: the rules loaded for each namespace and their decisions.
 *
 * Not served yet, and answered by the one interim refusal `femu_rtdb_rest_pending` until their units land: `PATCH`
 * (RTDB-6) and event streams (RTDB-7). A namespace whose rules
 * were loaded (`PUT /.settings/rules.json`, femu_rtdb_db_load_rules) is judged by them; any other by the rules mode
 * (`RulesMode`).
 *
 * One request is handled from start to end inside `femu_rtdb_rest_handle`, on the reactor thread: the comparison of a
 * conditional write and the write itself are one step, and nothing else runs between them. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_diag_log.h"
#include "femu_rtdb_hash.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_options.h"
#include "femu_rtdb_query.h"
#include "femu_rtdb_request_scan.h"
#include "femu_rtdb_scala_scan.h"
#include "femu_rtdb_tree.h"
#include "femu_slice.h"
#include "pal.h"

/* --- Limits of this layer --- */

/* The largest request body read (reference `ServerConfig::max_body_bytes`: production's REST limit is 256 MB). */
#define FEMU_RTDB_REST_MAX_BODY_BYTES (256U * 1024U * 1024U)
/* What one request may allocate while it is read and answered (the parsed body, the answer's JSON). The reference
 * has no such bound; a request beyond it is refused instead of taking the daemon down. */
#define FEMU_RTDB_REST_ARENA_MAX_BYTES ((size_t)2U * 1024U * 1024U * 1024U)
/* The longest namespace name kept (a DNS name is at most 253 bytes; the reference keeps any length). */
#define FEMU_RTDB_NAMESPACE_MAX_BYTES 253U

/* --- Namespaces (femu_rtdb_namespace.c) --- */

/* `route`: the namespace of a request: the `ns` parameter, else the first label of a `Host` with dots that is not an
 * IP address literal, else `fallback`. The name is lowercased into `out` (`cap` bytes) and its length returned in
 * `*out_len`. False for a name the server refuses (403 `Invalid Firebase database name`): one that does not start
 * with an ASCII letter or digit, holds anything but letters, digits and hyphens, or is longer than `cap`. */
bool femu_rtdb_namespace_route(bool has_ns, femu_slice_t ns, bool has_host, femu_slice_t host, femu_slice_t fallback,
                               uint8_t *out, size_t cap, size_t *out_len);

/* `project_of`: the project a namespace belongs to: `<project>` of `<project>-default-rtdb`, else the name itself. */
#define femu_rtdb_namespace_project(ns) \
  femu_slice_from_bytes((ns).ptr, femu_rtdb_namespace_project_len((ns).ptr, (ns).len))

/* The length of that project: `len` less the 13 bytes of `-default-rtdb` (45 100 101 102 97 117 108 116 45 114 116 100
 * 98) when the name ends with them and is longer. */
size_t femu_rtdb_namespace_project_len(_array const uint8_t *ns, size_t len)
  _requires(ns._length >= len)
  _ensures(return == len || (len > 13 && return == len - 13))
  _ensures(len > 13 ==> ((return == len - 13) ==
                         (ns[len - 13] == 45 && ns[len - 12] == 100 && ns[len - 11] == 101 && ns[len - 10] == 102 &&
                          ns[len - 9] == 97 && ns[len - 8] == 117 && ns[len - 7] == 108 && ns[len - 6] == 116 &&
                          ns[len - 5] == 45 && ns[len - 4] == 114 && ns[len - 3] == 116 && ns[len - 2] == 100 &&
                          ns[len - 1] == 98)));

/* Whether a byte may appear in a namespace name: an ASCII letter, a digit or (`first` false) a hyphen. */
bool femu_rtdb_namespace_byte_ok(uint8_t b, bool first)
  _ensures(return == ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (!first && b == 45)));

/* --- Requests (femu_rtdb_request.c) --- */

/* A refusal before anything is read or written (`Refusal`). The message is a literal or lives in the request's
 * arena. The checks below answer true when the request passes; false with `status` set is the refusal, false with
 * `status == 0` means memory ran out. */
typedef struct {
  uint16_t status; /* 0: no refusal */
  bool plain;      /* the body is the message, not a JSON error object */
  femu_slice_t message;
} femu_rtdb_refusal_t;

typedef struct {
  femu_slice_t name;
  femu_slice_t value;
} femu_rtdb_param_t;

/* The decoded query parameters of a target, in first occurrence order, the last of a repeated name kept. When `count`
 * is at least 16, `by_name` lists the items in the order of their names (bytes, then length) so that a lookup is a
 * binary search; below that it is not set and not read, and a lookup scans. Only `femu_rtdb_split_target` fills it. */
typedef struct {
  femu_rtdb_param_t *items;
  size_t count;
  const size_t *by_name;
} femu_rtdb_params_t;

/* The value of `%XX` given its two digits, or -1 when either is not a hexadecimal digit. */
int femu_rtdb_percent_value(uint8_t hi, uint8_t lo)
  _ensures(return >= -1 && return <= 255)
  _ensures((FEMU_RTDB_REQ_HEXV(hi) < 16 && FEMU_RTDB_REQ_HEXV(lo) < 16) ? (_specint)return == FEMU_RTDB_REQ_HEXV(hi) * 16 + FEMU_RTDB_REQ_HEXV(lo) : return == -1);

/* `percent_escapes_are_well_formed`: whether every `%` of `text` introduces two hexadecimal digits. */
bool femu_rtdb_escapes_well_formed(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return == (_Bool)_inline_pulse(RtdbRequestScan.escapes_ok (reveal val_text) (SizeT.v $(len)) 0 = 1));

/* `percent_decode`: `%XX` decoded (a malformed escape stays as it is), `+` read as a space when `plus_is_space`, and
 * the result read as UTF-8 with each maximal malformed part replaced by U+FFFD, as Rust's `from_utf8_lossy` does.
 * Allocated in `arena`; false when memory ran out. */
bool femu_rtdb_percent_decode(const uint8_t *text, size_t len, bool plus_is_space, femu_arena_t *arena,
                              femu_slice_t *out);

/* Store the raw path and decoded parameters in request-local storage. False on arena exhaustion. */
bool femu_rtdb_split_target(femu_slice_t target, femu_arena_t *arena, femu_slice_t *path, femu_rtdb_params_t *params);

/* The value of parameter `name`; false when it is absent. */
bool femu_rtdb_param(const femu_rtdb_params_t *params, const char *name, femu_slice_t *value);

/* `check_ambiguity`: a parameter given more than once, or more than one credential (`auth`, `access_token`, the
 * `Authorization` headers). False with `*refusal` set, or on memory exhaustion with `refusal->status == 0`. */
bool femu_rtdb_check_ambiguity(femu_slice_t target, size_t authorization_count, femu_arena_t *arena,
                               femu_rtdb_refusal_t *refusal);

/* `names_settings`: whether the first non-empty segment of the decoded path is `.settings`. */
bool femu_rtdb_names_settings(femu_slice_t raw_path, femu_arena_t *arena);

typedef enum {
  FEMU_RTDB_LOCATION_DATA = 0,
  FEMU_RTDB_LOCATION_SETTINGS,
  FEMU_RTDB_LOCATION_INSPECT,
} femu_rtdb_location_kind_t;

typedef struct {
  femu_rtdb_location_kind_t kind;
  femu_rtdb_path_t path;  /* DATA */
  femu_slice_t inspect;   /* INSPECT: what follows `/.inspect/` */
} femu_rtdb_location_t;

/* `location`: the database location a raw path names; `writing` adds the depth limit. False with `*refusal` set
 * (`refusal->status == 0`: memory ran out). */
bool femu_rtdb_location(femu_slice_t raw_path, bool writing, const femu_rtdb_limits_t *limits, femu_arena_t *arena,
                        femu_rtdb_location_t *out, femu_rtdb_refusal_t *refusal);

/* The output options of a request (`Output`). */
typedef struct {
  femu_rtdb_json_style_t style;
  bool silent;
  bool export_format;
  bool shallow;
  bool has_callback;
  femu_slice_t callback;
  bool has_download;
  femu_slice_t download;
} femu_rtdb_output_t;

bool femu_rtdb_output(const femu_rtdb_params_t *params, bool writing, femu_rtdb_output_t *out,
                      femu_rtdb_refusal_t *refusal);
bool femu_rtdb_check_write_size_limit(const femu_rtdb_params_t *params, bool production_shapes,
                                      femu_rtdb_refusal_t *refusal);
/* `check_disable_triggers`; `authorization` is the first `Authorization` header, if any. */
bool femu_rtdb_check_disable_triggers(const femu_rtdb_params_t *params, bool writing, bool has_authorization,
                                      femu_slice_t authorization, femu_rtdb_refusal_t *refusal);
bool femu_rtdb_has_query(const femu_rtdb_params_t *params);

/* `query`: the query of a `GET` that is not shallow, checked in the official emulator's order. `*has_query` says
 * whether the request carries one. The bounds borrow from `arena`. */
bool femu_rtdb_request_query(const femu_rtdb_params_t *params, bool check_timeout, bool lenient, femu_arena_t *arena,
                             bool *has_query, femu_rtdb_query_t *query, femu_rtdb_refusal_t *refusal);

/* A page of the keys of a shallow read (`ShallowPage`). */
typedef struct {
  bool present;
  bool has_start_after;
  femu_slice_t start_after;
  bool has_limit;
  uint32_t limit;
} femu_rtdb_shallow_page_t;

bool femu_rtdb_shallow_page(const femu_rtdb_params_t *params, femu_rtdb_shallow_page_t *out,
                            femu_rtdb_refusal_t *refusal);

/* `timeout`: positive and at most 15 minutes, read as Scala's `Duration(text)`. */
bool femu_rtdb_check_timeout(const femu_rtdb_params_t *params, femu_rtdb_refusal_t *refusal);

typedef enum {
  FEMU_RTDB_DURATION_OK = 0,
  FEMU_RTDB_DURATION_FORMAT, /* not a number and a unit */
  FEMU_RTDB_DURATION_RANGE,  /* beyond what a Scala duration holds */
} femu_rtdb_duration_err_t;

/* `duration_nanos`: the nanoseconds of `text` as Scala 2.12's `Duration.apply(String)` reads it. */
femu_rtdb_duration_err_t femu_rtdb_duration_nanos(const uint8_t *text, size_t len, int64_t *out);

/* How a timeout of `nanos` is judged: 0 accepted, 1 `timeout must be positive`, 2 longer than 15 minutes. */
int femu_rtdb_timeout_class(int64_t nanos)
  _ensures(nanos <= 0 ==> return == 1)
  _ensures(nanos > 0 && nanos <= 900000000000 ==> return == 0)
  _ensures(nanos > 900000000000 ==> return == 2);

/* A limit parameter read as an i64 (`limit`): 0 for a value that is not positive, else the value capped at the
 * largest u32. */
uint32_t femu_rtdb_limit_clamp(int64_t value)
  _ensures(value <= 0 ==> return == 0)
  _ensures(value > 0 && value <= 4294967295 ==> return == value)
  _ensures(value > 4294967295 ==> return == 4294967295);

/* Rust's `str::parse::<i64>`: an optional sign and ASCII digits within the range. */
bool femu_rtdb_parse_i64(_array const uint8_t *text, size_t len, int64_t *out)
  _requires(text._length == len)
  _ensures(return == (_Bool)_inline_pulse(RtdbRequestScan.i64_ok (reveal val_text) (SizeT.v $(len))))
  _ensures((_Bool)_inline_pulse(not (RtdbRequestScan.i64_ok (reveal val_text) (SizeT.v $(len))) || Int64.v $(*out) = RtdbRequestScan.i64_value (reveal val_text) (SizeT.v $(len))))
  _ensures(!return ==> *out == _old(*out));

/* Whether `name` is a JSONP callback this server answers: the reference writes any text into the script; only an
 * identifier path (`[A-Za-z_$][A-Za-z0-9_$]*` joined by dots, at most 128 bytes) cannot run anything else. */
bool femu_rtdb_callback_is_safe(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (len >= 1 && len <= 128 && (_Bool)_inline_pulse(RtdbRequestScan.callback_ok (reveal val_name) (SizeT.v $(len)) 0 1 = 1)));

/* `required_index`: the `.indexOn` entry the query needs, in `out` (`cap` bytes, NUL-terminated); false when it
 * needs none (key and priority order). */
bool femu_rtdb_required_index(const femu_rtdb_query_t *query, char *out, size_t cap);

/* --- The database (femu_rtdb_rest.c) --- */

/* How requests are authorized while no rules are loaded (`RulesMode`). */
typedef enum {
  FEMU_RTDB_RULES_ALLOW_ALL = 0, /* everything is allowed (`database.defaultAccess: open`) */
  FEMU_RTDB_RULES_DENY_ALL,      /* everything but the owner credential is denied (`locked`) */
} femu_rtdb_rules_mode_t;

/* The result of obtaining the JSON claims from an `auth=` ID token. */
typedef enum {
  FEMU_RTDB_TOKEN_VALID,
  FEMU_RTDB_TOKEN_INVALID,
  FEMU_RTDB_TOKEN_RESOURCE_FAILURE,
  FEMU_RTDB_TOKEN_FOREIGN,
  FEMU_RTDB_TOKEN_PROJECT_MISMATCH,
  FEMU_RTDB_TOKEN_ACCOUNT, /* Verified against the daemon Auth store. */
  FEMU_RTDB_TOKEN_NAMED_ACCOUNT /* Verified against a named session Auth store. */
} femu_rtdb_token_result_t;

/* Valid when `token` names a user of the project of `ns` at `now_ms`. On success, `*claims` is JSON text in `arena`. */
typedef femu_rtdb_token_result_t (*femu_rtdb_id_token_fn)(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now_ms,
                                                        femu_arena_t *arena, femu_slice_t *claims);

/* `RestOptions`. */
typedef struct {
  femu_rtdb_options_t core;
  bool (*owns_namespace)(const void *ctx, const femu_slice_t *project, femu_slice_t ns);
  const void *scope_ctx;
  /* The namespace of requests that name none (`fake-server`); it must be a valid name. */
  const char *default_namespace;
  femu_rtdb_rules_mode_t rules;
  /* Counts the requests refused only because their namespace has no rules; NULL: not counted. */
  uint64_t *unruled_denials;
  struct femu_strict_divergences *divergences;
  /* Keeps the refused requests for the diagnostic bundle; NULL: not kept. */
  femu_diag_log_t *denials;
  /* `Credentials::strict`: only `owner` is an administrator, and a credential that names no one is refused. */
  bool credentials_strict;
  /* NULL: the claims of an `auth=` token are read unverified. */
  femu_rtdb_id_token_fn id_tokens;
  void *id_tokens_ctx;
  struct femu_appcheck *appcheck;
  femu_slice_t (*appcheck_project)(const void *scope_ctx, femu_slice_t ns);
  /* Whether `/.inspect/databases.json` answers only the owner credential. */
  bool inspect_needs_owner;
  /* 0: FEMU_RTDB_REST_ARENA_MAX_BYTES. */
  size_t arena_max_bytes;
  /* The largest answer body; a longer one is answered 500 instead (0: FEMU_RTDB_REST_MAX_RESPONSE_BYTES). The
   * reference has no bound; this one keeps an answer inside what the port may queue for a client. */
  size_t response_max_bytes;
} femu_rtdb_rest_options_t;

/* The reference's defaults: `fake-server`, everything allowed, the emulator profile. */
void femu_rtdb_rest_options_init(femu_rtdb_rest_options_t *options);

/* Who a request is (`Access`). */
typedef enum {
  FEMU_RTDB_ACCESS_ANONYMOUS = 0,
  FEMU_RTDB_ACCESS_OWNER,
  FEMU_RTDB_ACCESS_ADMIN,
  FEMU_RTDB_ACCESS_USER,
  FEMU_RTDB_ACCESS_ADMIN_AS_USER,
  FEMU_RTDB_ACCESS_ADMIN_AS_ANONYMOUS,
} femu_rtdb_access_t;

/* Whether `access` passes while no rules are loaded (`bypasses`, then the rules mode): the owner always, anyone
 * else only when everything is allowed. */
bool femu_rtdb_access_allowed(uint32_t access, bool allow_all)
  _ensures(return == (access == 1 || allow_all));

/* Whether `access` administers the rules route (`settings`): the owner, or another administrator while everything
 * is allowed. */
bool femu_rtdb_access_administers(uint32_t access, bool allow_all)
  _ensures(return == (access == 1 || (access == 2 && allow_all)));

typedef struct femu_rtdb_db femu_rtdb_db_t;

/* `Database::new`: an empty database whose push ids draw from `seed`. NULL when memory ran out or the options do
 * not fit (the default namespace, the limits). The options are copied (the default namespace too). */
femu_rtdb_db_t *femu_rtdb_db_create(const femu_rtdb_rest_options_t *options, uint64_t seed);
void femu_rtdb_db_destroy(femu_rtdb_db_t *db);

/* The tree of `ns` if a request reached it (`Database::tree`); NULL otherwise. */
const femu_rtdb_tree_t *femu_rtdb_db_tree(const femu_rtdb_db_t *db, femu_slice_t ns);
/* The namespaces a request reached. */
size_t femu_rtdb_db_namespace_count(const femu_rtdb_db_t *db);
femu_slice_t femu_rtdb_db_namespace_at(const femu_rtdb_db_t *db, size_t index);
void femu_rtdb_db_remove_namespace(femu_rtdb_db_t *db, femu_slice_t ns, bool deleting);

/* `load_rules`: loads `text` (any bytes) as the rules of `ns`, as `PUT /.settings/rules.json` would. False when the
 * name is not one the router answers, the text does not compile (`*detail`, malloc'ed, is the 400 text the request
 * would answer; NULL otherwise) or memory ran out. */
bool femu_rtdb_db_load_rules(femu_rtdb_db_t *db, int64_t now_ms, femu_slice_t ns, femu_slice_t text, char **detail, size_t *detail_len);
/* Loads `text` as the rules of `ns` unless it already has rules, which stay. False when `ns` is left without any. */
bool femu_rtdb_db_inherit_rules(femu_rtdb_db_t *db, femu_slice_t ns, femu_slice_t text);

/* `declare_index`: declares `.indexOn: spec` at `path` of `ns` (the rules will declare them; tests do directly). */
bool femu_rtdb_db_declare_index(femu_rtdb_db_t *db, femu_slice_t ns, const femu_rtdb_path_t *path, femu_slice_t spec);

/* --- Handling a request --- */

typedef struct {
  femu_slice_t name;
  femu_slice_t value;
} femu_rtdb_header_t;

/* `HttpRequest`. */
typedef struct {
  femu_slice_t method;
  femu_slice_t target; /* the path and query */
  const femu_rtdb_header_t *headers;
  size_t header_count;
  femu_slice_t body;
} femu_rtdb_request_t;

#define FEMU_RTDB_RESPONSE_MAX_HEADERS 10U
#define FEMU_RTDB_REST_MAX_RESPONSE_BYTES ((size_t)1024U * 1024U * 1024U)

/* The Realtime Database's product port (femu_rtdb_server.c): the daemon's options, HTTP in and out. */
struct femu_product_ops;
extern const struct femu_product_ops femu_rtdb_product_ops;
/* The database behind the port's context (for tests). */
struct femu_rtdb_db *femu_rtdb_server_db(void *ctx);
typedef void (*femu_rtdb_root_fn)(void *context, femu_slice_t ns, uint64_t client, size_t count, bool sse);
void femu_rtdb_visit_listens(const femu_rtdb_db_t *db, femu_rtdb_root_fn visit, void *context);
void femu_rtdb_visit_resources(const void *server, femu_rtdb_root_fn visit, void *context);
void femu_rtdb_server_reset_scope(void *server, femu_slice_t project, bool deleting);
/* `femu_rtdb_db_load_rules` for the rules a daemon starts with. Those of the daemon's `<project>-default-rtdb` are kept
 * for the sessions created later. */
bool femu_rtdb_server_load_startup_rules(void *server, femu_slice_t ns, femu_slice_t text, char **detail, size_t *detail_len);
/* Gives `<project>-default-rtdb` the startup rules (with their `.indexOn`) of the daemon's own default instance. Rules
 * the instance already has stay. True when there is nothing to inherit; false when the instance would be left without
 * the rules, so the caller must not serve it. */
bool femu_rtdb_server_inherit_rules(void *server, femu_slice_t project);

/* Server snapshots select a project or all unclaimed projects. Standalone databases select an exact namespace or all.
 * Restoring NULL clears selected trees and runtime rules, retaining configured rules and indexes. */
typedef struct femu_rtdb_snapshot femu_rtdb_snapshot_t;
/* Clear data on session creation without erasing rules preloaded by the caller. */
extern const femu_rtdb_snapshot_t femu_rtdb_empty_data;
femu_rtdb_snapshot_t *femu_rtdb_db_snapshot_capture(const femu_rtdb_db_t *db, const femu_slice_t *ns);
/* Does everything of a restore that can fail: after `true`, restoring `snap` over the same scope succeeds. `false`: out
 * of memory, and no stored value changed. */
bool femu_rtdb_db_snapshot_reserve(femu_rtdb_db_t *db, const femu_rtdb_snapshot_t *snap, const femu_slice_t *ns);
bool femu_rtdb_db_snapshot_restore(femu_rtdb_db_t *db, const femu_rtdb_snapshot_t *snap, const femu_slice_t *ns);
/* Gives the new database `dst` the rules, indexes, trees and push-id generator of `src` (a test world,
 * `femu_world_clone.h`). No tree node is copied. `false`: rules could not be compiled again or memory ran out, and
 * `dst` must be destroyed rather than served. */
bool femu_rtdb_db_clone_into(femu_rtdb_db_t *dst, const femu_rtdb_db_t *src);
bool femu_rtdb_server_clone_into(void *dst, const void *src);
void femu_rtdb_snapshot_destroy(femu_rtdb_snapshot_t *snap);
uint64_t femu_rtdb_snapshot_bytes(const femu_rtdb_snapshot_t *snap);
femu_rtdb_snapshot_t *femu_rtdb_server_snapshot_capture(void *server, const femu_slice_t *project);
bool femu_rtdb_server_snapshot_reserve(void *server, const femu_rtdb_snapshot_t *snap, const femu_slice_t *project);
bool femu_rtdb_server_snapshot_restore(void *server, const femu_rtdb_snapshot_t *snap, const femu_slice_t *project);

/* What is not served yet (`femu_rtdb_rest_pending`). */
typedef enum {
  FEMU_RTDB_PENDING_NONE = 0,
  FEMU_RTDB_PENDING_PATCH,     /* RTDB-6 */
  FEMU_RTDB_PENDING_STREAM,    /* RTDB-7 */
  FEMU_RTDB_PENDING_RULES_PUT, /* RTDB-13 */
} femu_rtdb_pending_t;

/* `HttpResponse`. Zero it before the first use and release it with femu_rtdb_response_free. Header names and values
 * are NUL-terminated and live as long as the response. */
typedef struct {
  uint16_t status;
  size_t header_count;
  struct {
    const char *name;
    const char *value;
  } headers[FEMU_RTDB_RESPONSE_MAX_HEADERS];
  femu_rtdb_text_t body;
  /* When true, body is the initial SSE record and the HTTP entity stays open. */
  bool stream;
  /* Set when the answer is the interim refusal of something a later unit serves. */
  femu_rtdb_pending_t pending;
  /* Private: the storage of computed header values. */
  char etag[FEMU_RTDB_HASH_CAP];
  char *owned_value;
} femu_rtdb_response_t;

void femu_rtdb_response_free(femu_rtdb_response_t *response);
/* The value of header `name` (compared without case); NULL when absent. */
const char *femu_rtdb_response_header(const femu_rtdb_response_t *response, const char *name);

/* `Database::handle_from`: handles one request at the server time `now_ms`. `remote` is a peer that is not loopback
 * (the rules route answers loopback peers only). The answer is always filled. If rendering fails after a write
 * commits, the write stays committed and the request receives a 500. */
void femu_rtdb_rest_handle(femu_rtdb_db_t *db, const femu_rtdb_request_t *request, int64_t now_ms, bool remote,
                           femu_rtdb_response_t *response);

/* Recheck a non-owner stream with its original query, current namespace and the write's logical time. */
bool femu_rtdb_rest_can_stream(femu_rtdb_db_t *db, femu_slice_t ns, const femu_rtdb_path_t *path,
                               const femu_rtdb_query_t *query, const femu_rtdb_json_t *auth, femu_rtdb_access_t access,
                               int64_t now_ms);

/* Hooks run in the reactor while the request and its borrowed values are alive. prepare_stream is only called
 * for authorized streams. The normalized query and verified claims or administrator override are borrowed.
 * A false return refuses the initial response. committed_set observes an ordinary PUT, DELETE or POST before
 * its response body is built. A push counts for unfiltered subscriptions containing that child. */
typedef struct {
  void *ctx;
  bool (*prepare_stream)(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *path, femu_rtdb_format_t format,
                         const femu_rtdb_query_t *query, bool anonymous, femu_rtdb_access_t access,
                                 femu_slice_t claims, femu_rtdb_token_result_t verification);
  /* Successful Rules settings and empty PATCH requests can change the read permission without changing data. */
  void (*read_permissions_changed)(void *ctx, femu_slice_t ns);
  void (*committed_set)(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *path,
                        const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after, bool push);
  /* The batch has committed. All paths are normalized and absolute, and only borrowed during the callback. */
  void (*committed_patch)(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base, const femu_rtdb_path_t *paths,
                          size_t count, const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after);
  /* Return zero to commit or an HTTP refusal status to discard the entire write. */
  uint16_t (*admit)(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base,
                  const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after,
                  femu_rtdb_access_t access, const femu_rtdb_json_t *auth);
  void *admit_ctx;
} femu_rtdb_rest_observer_t;

void femu_rtdb_rest_handle_observed(femu_rtdb_db_t *db, const femu_rtdb_request_t *request, int64_t now_ms, bool remote,
                                    const femu_rtdb_rest_observer_t *observer, femu_rtdb_response_t *response);

/* The normalized initial or updated stream view. Start with an empty selection and destroy it after using the
 * view, including on failure. Its heap-owned keys are borrowed by any JSON object members. */
bool femu_rtdb_sse_view(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_rtdb_format_t format,
                        const femu_rtdb_query_t *query, femu_arena_t *arena, femu_rtdb_query_result_t *selected,
                        const femu_rtdb_json_t **out);

/* A compact SSE put or patch event, using a relative path that starts with a slash. */
bool femu_rtdb_sse_event(bool patch, femu_slice_t path, const femu_rtdb_json_t *value, femu_rtdb_text_t *out);

/* Render the same JSON refusal for HTTP transports and REST. */
void femu_rtdb_rest_error(femu_rtdb_response_t *response, uint16_t status, const char *message);

/* The interim refusal of what this build does not serve yet: 400 with a JSON error naming the unit, and
 * `response->pending` set. It is the only place such an answer is made. */
void femu_rtdb_rest_pending(femu_rtdb_pending_t what, femu_rtdb_response_t *response);

/* The indices of `keys` (distinct) in the order of a Scala `immutable.Map` holding them (scala_map.rs `scala_order`,
 * not hashed before): insertion order up to four, the hash trie order from five on. `order` holds `count` entries.
 * False when memory ran out. RTDB-6 owns the multipath order; this is the part reads need. */
bool femu_rtdb_scala_order(const femu_slice_t *keys, size_t count, size_t *order);

/* Java's `String.hashCode` of UTF-8 text (over its UTF-16 code units), then Scala 2.12's `HashMap.improve`. */
uint32_t femu_rtdb_scala_hash(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbScalaHash.hash_from (reveal val_key) (SizeT.v $(len)) 0 0));
uint32_t femu_rtdb_scala_improve(uint32_t hash)
  _ensures((_Bool)_inline_pulse($(return) = RtdbScalaHash.improve $(hash)));

/* `auth=` read as an unverified JWT, or the claims a verifier answered: whether they name a user
 * (`auth_from_claims`): a string `sub`, and an `iat` that is a number as the profile reads one. */
bool femu_rtdb_claims_name_user(femu_slice_t claims_json, bool strict, femu_arena_t *arena);
/* Read the second JWT segment as UTF-8 and distinguish malformed input from an allocation failure. */
femu_rtdb_token_result_t femu_rtdb_jwt_claims_text(femu_slice_t token, femu_arena_t *arena, femu_slice_t *claims);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hook: the `n`th allocation of this layer's own (not the arena's) from now on fails; 0 disarms it. */
void femu_rtdb_rest_debug_fail_at(size_t n);
size_t femu_rtdb_rest_debug_steps(void);
#endif

#endif
