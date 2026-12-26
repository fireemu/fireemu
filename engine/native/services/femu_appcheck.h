#ifndef FEMU_APPCHECK_H
#define FEMU_APPCHECK_H

/* Firebase App Check for the emulator profile, following the reference `fireemu`
 * (`crates/fireemu-core-app-check`, `crates/fireemu-adapter-http/src/app_check.rs`):
 *
 * - a project-scoped registry of apps, debug-token digests and project session epochs;
 * - session tokens signed `RS256` with an RSA-2048 key that belongs to this process alone. The key is
 *   generated from the operating-system CSPRNG on first use, is never written anywhere and never leaves
 *   this module; only its public half is published (`GET /v1/jwks`);
 * - one verifier and one admission decision that Firestore, Storage, Auth and callable Functions all ask,
 *   so that the transports differ only in how a denial looks on the wire;
 * - secret-free observations of every classified request.
 *
 * Nothing here is thread-safe; the server is a single-threaded reactor. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_appcheck_labels.h"
#include "femu_arena.h"
#include "femu_clock.h"
#include "femu_json.h"
#include "femu_slice.h"
#include "femu_wire.h"

/* The bounded sizes of the surface (reference `limits.rs`): hard input budgets, refused above. */
#define FEMU_APPCHECK_MAX_APPS                   1024U
#define FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP   128U
#define FEMU_APPCHECK_MAX_APP_ID_BYTES           256U
#define FEMU_APPCHECK_MAX_PROJECT_ID_BYTES       63U
#define FEMU_APPCHECK_MAX_PROJECT_NUMBER_BYTES   32U
#define FEMU_APPCHECK_MAX_DISPLAY_NAME_BYTES     128U
#define FEMU_APPCHECK_MAX_TOKEN_BYTES            (16U * 1024U)
#define FEMU_APPCHECK_MAX_EXCHANGE_BODY_BYTES    (16U * 1024U)
#define FEMU_APPCHECK_DEFAULT_TOKEN_TTL_SECONDS  3600
#define FEMU_APPCHECK_MIN_TOKEN_TTL_SECONDS      1800
#define FEMU_APPCHECK_MAX_TOKEN_TTL_SECONDS      604800
#define FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT 256U
#define FEMU_APPCHECK_MAX_OBSERVED_PROJECTS      256U
#define FEMU_APPCHECK_MAX_COUNTER_KEYS_PER_PROJECT 1024U
#define FEMU_APPCHECK_MAX_OPERATION_BYTES        96U

typedef struct femu_appcheck femu_appcheck_t;

/* `appCheck.services.*`: the baseline mode of one product. */
typedef enum {
  FEMU_APPCHECK_MODE_OFF = 0,    /* No parsing, no verification, nothing observed */
  FEMU_APPCHECK_MODE_UNENFORCED, /* Classified and verified, never denied */
  FEMU_APPCHECK_MODE_ENFORCED    /* A missing or invalid credential is denied */
} femu_appcheck_mode_t;

typedef enum {
  FEMU_APPCHECK_SVC_AUTH = 0,
  FEMU_APPCHECK_SVC_FIRESTORE,
  FEMU_APPCHECK_SVC_STORAGE,
  FEMU_APPCHECK_SVC_FUNCTIONS, /* Callables: always classified; the callable's own option decides */
  FEMU_APPCHECK_SVC_EXCHANGE,  /* The debug-token exchange itself (label `app-check`) */
  FEMU_APPCHECK_SVC_DATABASE,
  FEMU_APPCHECK_SVC_COUNT
} femu_appcheck_service_t;

/* The `--only` names that participate in App Check activation. */
#define FEMU_APPCHECK_TARGET_AUTH (1U << FEMU_APPCHECK_SVC_AUTH)
#define FEMU_APPCHECK_TARGET_FIRESTORE (1U << FEMU_APPCHECK_SVC_FIRESTORE)
#define FEMU_APPCHECK_TARGET_STORAGE (1U << FEMU_APPCHECK_SVC_STORAGE)
#define FEMU_APPCHECK_TARGET_FUNCTIONS (1U << FEMU_APPCHECK_SVC_FUNCTIONS)
#define FEMU_APPCHECK_TARGET_APPCHECK (1U << FEMU_APPCHECK_SVC_EXCHANGE)
#define FEMU_APPCHECK_TARGET_DATABASE (1U << FEMU_APPCHECK_SVC_DATABASE)
#define FEMU_APPCHECK_TARGET_ALL ((1U << FEMU_APPCHECK_SVC_COUNT) - 1U)

/* The privileged credential a route verified before asking for a bypass. Never inferred from a path. */
typedef enum {
  FEMU_APPCHECK_BYPASS_NONE = 0,
  FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER,
  FEMU_APPCHECK_BYPASS_IDENTITY_TOOLKIT_ADMIN,
  FEMU_APPCHECK_BYPASS_STORAGE_JSON_API,
  FEMU_APPCHECK_BYPASS_STORAGE_DOWNLOAD_TOKEN,
  FEMU_APPCHECK_BYPASS_CONTROL_API
} femu_appcheck_bypass_t;

/* Why a presented credential was refused. Internal and stable; public responses collapse them. */
typedef enum {
  FEMU_APPCHECK_FAIL_NONE = 0,
  FEMU_APPCHECK_FAIL_MALFORMED,
  FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM,
  FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID,
  FEMU_APPCHECK_FAIL_BAD_SIGNATURE,
  FEMU_APPCHECK_FAIL_NOT_YET_VALID,
  FEMU_APPCHECK_FAIL_EXPIRED,
  FEMU_APPCHECK_FAIL_WRONG_ISSUER,
  FEMU_APPCHECK_FAIL_WRONG_AUDIENCE,
  FEMU_APPCHECK_FAIL_UNKNOWN_APP,
  FEMU_APPCHECK_FAIL_APP_DISABLED,
  FEMU_APPCHECK_FAIL_WRONG_PROJECT,
  FEMU_APPCHECK_FAIL_WRONG_EPOCH
} femu_appcheck_failure_t;

typedef enum {
  FEMU_APPCHECK_CRED_BYPASS = 0,
  FEMU_APPCHECK_CRED_MISSING,
  FEMU_APPCHECK_CRED_VALID,
  FEMU_APPCHECK_CRED_INVALID
} femu_appcheck_category_t;

/* One request's decision under one policy snapshot. Slices live in the caller's arena or in the presented
 * header value; nothing here carries the signing key, a digest or an epoch. */
typedef struct {
  bool allowed;
  femu_appcheck_mode_t mode;
  femu_appcheck_category_t category;
  femu_appcheck_failure_t failure;
  const char *public_reason; /* `NULL` when allowed, else `APP_CHECK_REQUIRED` or `APP_CHECK_INVALID` */
  bool has_identity;         /* A verified token on an admitted request */
  femu_slice_t app_id;       /* Verified `sub` */
  femu_slice_t token;        /* The presented token, byte for byte */
  bool *consumption; /* Borrowed only until the next registry change on this reactor turn. */
  femu_slice_t claims_json;  /* The verified payload as JSON text */
} femu_appcheck_decision_t;

/* --- Lifecycle and configuration --- */

femu_appcheck_t *femu_appcheck_create(void);
void femu_appcheck_destroy(femu_appcheck_t *ac);

/* Loads the `appCheck` section of a configuration document. `config_json` is either that section or a
 * whole document carrying it under `appCheck` (a document without one leaves App Check disabled).
 * Validation follows the reference loader: unknown keys, an unsupported signing mode, an out-of-range TTL,
 * a malformed digest, a binding conflict between apps, or a service mode other than `off` while
 * `enabled` is false are all refused, and a refused document changes nothing. `err` receives one line. */
bool femu_appcheck_configure(femu_appcheck_t *ac, femu_slice_t config_json, char *err, size_t err_cap);

/* Whether the exchange, the JWKS and the management routes are served (`appCheck.enabled`). */
bool femu_appcheck_is_served(const femu_appcheck_t *ac);
bool femu_appcheck_is_implicit(const femu_appcheck_t *ac);
/* Apply the daemon's service selection after validating the complete configuration. */
void femu_appcheck_select(femu_appcheck_t *ac, unsigned targets, bool profile_implicit);
femu_appcheck_mode_t femu_appcheck_service_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service);
femu_appcheck_mode_t femu_appcheck_selected_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service);
/* Start the implicit key's worker. The reactor may subsequently wait for it on first key use. */
bool femu_appcheck_prewarm(femu_appcheck_t *ac);

typedef struct {
  const char *kid;
  size_t app_count;
  int64_t token_ttl_seconds;
} femu_appcheck_summary_t;

typedef struct {
  const char *app_id;
  const char *project_id;
  const char *project_number;
  bool enabled;
  size_t static_digest_count;
  size_t dynamic_token_count;
  size_t project_id_len;
  size_t app_id_len;
} femu_appcheck_app_summary_t;

/* Visit a temporary, read-only configuration view. The view and its borrowed metadata live only during the callback.
 * IDs in a configuration view can contain embedded zero bytes. Use the lengths in the summary. */
typedef bool (*femu_appcheck_config_visitor_t)(const femu_appcheck_t *view, void *context);
bool femu_appcheck_inspect_config(const femu_json_val_t *section, unsigned targets, bool implicit,
                                  femu_appcheck_config_visitor_t visit, void *context, char *err, size_t err_cap);

/* Public registry metadata. A NULL key ID means the signing key has not been prepared. Strings are borrowed
 * until reconfiguration or destruction. App indices follow configuration order. */
femu_appcheck_summary_t femu_appcheck_summary(const femu_appcheck_t *ac);
bool femu_appcheck_app_summary(const femu_appcheck_t *ac, size_t index, femu_appcheck_app_summary_t *out);

/* Restore rotates regular tokens and drops observations. Limited tokens require an exact
 * registration in the restored snapshot and the original signing key. */
void femu_appcheck_rotate_epochs(femu_appcheck_t *ac);

/* Prepare every replacement epoch before publishing any reset state. The selected registry is stable on
 * the event loop until commit, which consumes the prepared epochs and clears only the selected rings. */
typedef bool (*femu_appcheck_project_filter_t)(const void *ctx, femu_slice_t project);
typedef struct femu_appcheck_pending_epoch femu_appcheck_pending_epoch_t;
bool femu_appcheck_prepare_scoped_reset(femu_appcheck_t *ac, femu_appcheck_project_filter_t includes,
                                        const void *ctx, femu_appcheck_pending_epoch_t **out);
void femu_appcheck_commit_scoped_reset(femu_appcheck_t *ac, femu_appcheck_project_filter_t includes,
                                       const void *ctx, femu_appcheck_pending_epoch_t *epochs);

/* Snapshots (reference `snapshots.rs` `AppCheck`, registry `capture_dynamic_debug_tokens` and
 * `restore_dynamic_debug_tokens`): the dynamic debug-token registrations are session state, captured with a snapshot
 * into one of `FEMU_APPCHECK_MAX_CAPTURES` slots (the services' snapshot slots) and put back by its restore, which
 * replaces rather than merges (an app the capture does not name gets none). Static registrations are configuration
 * and are never captured. A restore is followed by `femu_appcheck_rotate_epochs`. A reset keeps the dynamic tokens. */
#define FEMU_APPCHECK_MAX_CAPTURES 16U

/* Captures every app's dynamic debug tokens into `slot`, replacing what it held. `false` (nothing changed) on a slot
 * out of range or without memory. A `NULL` App Check has nothing to capture. */
bool femu_appcheck_capture_dynamic_tokens(femu_appcheck_t *ac, size_t slot);
/* Puts `slot`'s capture back. `false` (nothing changed) on a slot without a capture or without memory. */
bool femu_appcheck_restore_dynamic_tokens(femu_appcheck_t *ac, size_t slot);
/* Frees `slot`'s capture (the snapshot was deleted or reset away). */
void femu_appcheck_drop_dynamic_tokens_capture(femu_appcheck_t *ac, size_t slot);

typedef struct femu_appcheck_project_snapshot femu_appcheck_project_snapshot_t;
typedef struct femu_appcheck_project_restore femu_appcheck_project_restore_t;

/* Named session capture is memory-only and owns its data independently of the daemon's checkpoint slots.
 * When App Check is unavailable, capture succeeds with a NULL part. */
bool femu_appcheck_capture_project(femu_appcheck_t *ac, femu_slice_t project, femu_appcheck_project_snapshot_t **out);
uint64_t femu_appcheck_project_snapshot_bytes(const femu_appcheck_project_snapshot_t *snapshot);
void femu_appcheck_project_snapshot_destroy(femu_appcheck_project_snapshot_t *snapshot);

/* Prepare all allocation and the named project's fresh epoch before publishing any product's restore.
 * Commit consumes the prepared data and cannot fail. An uncommitted restore can simply be destroyed. */
bool femu_appcheck_prepare_project_restore(femu_appcheck_t *ac, const femu_appcheck_project_snapshot_t *snapshot,
                                          femu_appcheck_project_restore_t **out);
void femu_appcheck_commit_project_restore(femu_appcheck_t *ac, femu_appcheck_project_restore_t *restore);
void femu_appcheck_project_restore_destroy(femu_appcheck_project_restore_t *restore);

/* Stage a named session's App Check transition before any fallible store changes. Creation
 * preserves dynamic debug tokens, while removal consumes the same stage as an empty restore. */
bool femu_appcheck_prepare_session_transition(femu_appcheck_t *ac, femu_slice_t project,
                                             femu_appcheck_project_restore_t **out);
void femu_appcheck_commit_session_refresh(femu_appcheck_t *ac, femu_appcheck_project_restore_t *prepared);


/* The key ID of this process's signing key (`fireemu-app-check-` and 16 hexadecimal characters), or
 * `NULL` when the key cannot be generated. Generates the key on first use. */
const char *femu_appcheck_key_id(femu_appcheck_t *ac);

/* --- Admin SDK verification (an HTTP function's `getAppCheck().verifyToken()`) ---
 *
 * The Functions runner replaces only the SDK's signature step with a question to the daemon over its own stdio pipe
 * (`tools/runner-node/femu_admin_app_check.mjs`); the daemon answers from the verifier the callable boundary uses,
 * against the runner's project, its current epoch and its app registry, under the Admin policy (a future `iat` is
 * accepted). Nothing is cached on either side. */

/* The reference adapter's bounds on a request (`MAX_REQUEST_ID_BYTES`, `MAX_PROJECT_ID_BYTES`). */
#define FEMU_APPCHECK_ADMIN_MAX_REQUEST_ID_BYTES 128U
#define FEMU_APPCHECK_ADMIN_MAX_PROJECT_ID_BYTES 256U
/* The wire reason of a request the daemon cannot answer (App Check is not served). Never an acceptance. */
#define FEMU_APPCHECK_ADMIN_UNAVAILABLE "unavailable"

/* The wire reason a failure is reported with (`no-matching-kid`, `invalid-signature`, `token-expired`, `malformed`,
 * `claims`, `not-yet-valid`, `unknown-app`), or `NULL` for `FEMU_APPCHECK_FAIL_NONE`, is
 * `femu_appcheck_admin_rejection` in femu_appcheck_labels.h. */

/* Decides one Admin SDK verification by the runner of `runner_project`: `NULL` when the token verifies, else the wire
 * reason. A token for another project is `no-matching-kid` without reading that project; without App Check served the
 * answer is `unavailable`. A decision is recorded as a `functions` observation (`http`, `verifyToken`, unenforced). */
const char *femu_appcheck_verify_for_admin(femu_appcheck_t *ac,
                                           femu_slice_t runner_project,
                                           femu_slice_t project_id,
                                           femu_slice_t token,
                                           femu_i128_t now,
                                           femu_arena_t *arena, bool **consumption);

/* Answers one `appCheck:verify` frame: `{"type":"appCheck:verdict","requestId":...,"ok":true}` or with `"ok":false`
 * and a `reason`. A frame with a usable `requestId` (a non-empty string of at most 128 bytes) but an unusable
 * `projectId` (not a non-empty string of at most 256 bytes) or `token` (not a string of at most 16 KiB) is answered
 * `malformed`; one without a usable `requestId` is not answered (`false`). The reply lives in `arena`. */
bool femu_appcheck_answer_admin_frame(femu_appcheck_t *ac,
                                      femu_slice_t runner_project,
                                      const femu_json_val_t *frame,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_reply);

/* --- Header classification, verification and admission --- */

/* Verifies one presented token against `project_id`: framing, then header (`RS256`, `JWT`, this key's
 * `kid`), then the signature, and only then any claim. */
femu_appcheck_failure_t femu_appcheck_verify_token(femu_appcheck_t *ac,
                                                   femu_slice_t token,
                                                   femu_slice_t project_id,
                                                   femu_i128_t now,
                                                   femu_arena_t *arena,
                                                   femu_slice_t *out_app_id,
                                                   femu_slice_t *out_claims_json);

/* Decides one request from every `X-Firebase-AppCheck` field instance its transport received (zero values:
 * missing; several, a folded `a,b`, an empty, non-visible-ASCII or oversized value: malformed) and records
 * one observation. A service whose mode is `off` does no work at all. `ac == NULL` admits. */
void femu_appcheck_admit(femu_appcheck_t *ac,
                         femu_appcheck_service_t service,
                         femu_slice_t project_id,
                         const char *transport,
                         femu_slice_t operation,
                         femu_appcheck_bypass_t bypass,
                         const femu_slice_t *header_values,
                         size_t header_value_count,
                         femu_i128_t now,
                         femu_arena_t *arena,
                         femu_appcheck_decision_t *out_decision);

/* `femu_appcheck_admit` over the header list of an HTTP/1.1 request. */
void femu_appcheck_admit_http1(femu_appcheck_t *ac,
                               femu_appcheck_service_t service,
                               femu_slice_t project_id,
                               femu_slice_t operation,
                               femu_appcheck_bypass_t bypass,
                               const femu_http1_req_t *req,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_appcheck_decision_t *out_decision);

/* --- Product entry gates: `true` admits; `false` means the denial has been written --- */

/* Firestore REST. `owner` is the emulator's exact owner credential, already verified by the caller. */
bool femu_appcheck_gate_firestore_http1(femu_appcheck_t *ac,
                                        const femu_http1_req_t *req,
                                        femu_slice_t project_id,
                                        femu_slice_t custom_method,
                                        bool owner,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body);

/* Firestore gRPC. `header_values` are the `x-firebase-appcheck` metadata values of the call, in wire order. */
bool femu_appcheck_gate_firestore_grpc(femu_appcheck_t *ac,
                                       femu_slice_t project_id,
                                       bool owner,
                                       const char *operation,
                                       const femu_slice_t *header_values,
                                       size_t header_value_count,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg);

/* A refusal returns the public reason as a string literal, safe to retain until trailers are written. */
bool femu_appcheck_gate_firestore_grpc_with_reason(femu_appcheck_t *ac,
                                       femu_slice_t project_id,
                                       bool owner,
                                       const char *operation,
                                       const femu_slice_t *header_values,
                                       size_t header_value_count,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       const char **out_public_reason);

/* Identity Toolkit, Secure Token and the Auth emulator routes. A path that is none of them is admitted
 * untouched. `admin_bypass` is the owner credential (or a control token the server mapped to it). */
bool femu_appcheck_gate_auth_http1(femu_appcheck_t *ac,
                                   const femu_http1_req_t *req,
                                   const femu_rest_path_t *path,
                                   femu_slice_t default_project_id,
                                   bool admin_bypass,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   const char **out_content_type,
                                   femu_slice_t *out_body);

/* Cloud Storage. `json_api` selects the JSON API dialect (its error envelope, and its privileged bypass:
 * the owner credential, or the server-side request shape while `appCheck.storageServerRequests` is
 * `loopback`). */
bool femu_appcheck_gate_storage_http1(femu_appcheck_t *ac,
                                      const femu_http1_req_t *req,
                                      femu_slice_t project_id,
                                      bool json_api,
                                      bool owner,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body);

/* One Cloud Storage request as the Storage router classified it (reference `storage.rs` `handle_request`,
 * `storage_bypass`, `server_side_bypass`). */
typedef struct {
  bool json_api;       /* The JSON API dialect (every route but the Firebase `/v0` object, bucket and root routes) */
  bool json_api_route; /* A Cloud Storage JSON API route (`is_json_api_route`): it may be server-side traffic */
  bool owner;          /* The emulator's exact owner credential, already verified by the caller */
  bool download_token; /* A Firebase object read whose `token` binds, in constant time, to the object it resolved */
  femu_slice_t operation; /* `storage.read`, `storage.upload`, `storage.delete`, `storage.list`, `storage.request` */
  bool remote_peer;    /* True when the TCP peer is non-loopback (`!req.remote_peer` required for loopback bypass) */
} femu_appcheck_storage_request_t;

/* What an admitted Storage request may do with a resumable session (reference `AdmittedApp`, `UploadAdmission`). */
typedef struct {
  bool privileged; /* The route authenticated a privileged credential or the server-side shape: no binding applies */
  bool bound;      /* An `enforced` admission on a verified token: a session it starts records the app and epoch */
  char app_id[FEMU_APPCHECK_MAX_APP_ID_BYTES + 1U];
  char epoch[33];
} femu_appcheck_storage_admission_t;

/* The per-run Storage capability (reference `admin_capability`): `Authorization: Basic base64("fireemu:" + capability)`
 * on the JSON API, without browser evidence, is the privileged dialect. An empty capability clears it. `false` on
 * OOM or a capability over 256 bytes (nothing changed). Never log it. */
bool femu_appcheck_set_storage_capability(femu_appcheck_t *ac, femu_slice_t capability);

/* Cloud Storage, decided on the router's classification. `true` admits and fills `out_admitted` (never `NULL`);
 * `false` means the denial (`APP_CHECK_REQUIRED` or `APP_CHECK_INVALID` in the dialect's envelope) has been written.
 * Admission comes before the Auth credential, the rules and any mutation. */
bool femu_appcheck_gate_storage_request(femu_appcheck_t *ac,
                                        const femu_http1_req_t *req,
                                        femu_slice_t project_id,
                                        const femu_appcheck_storage_request_t *request,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        femu_appcheck_storage_admission_t *out_admitted,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body);

/* Whether `admitted` may act on a resumable session that recorded (`bound`, `app_id`, `epoch`): an unbound session
 * and a privileged request always may; anything else must be the same app under the same epoch. */
bool femu_appcheck_storage_may_continue(const femu_appcheck_storage_admission_t *admitted,
                                        bool bound,
                                        const char *app_id,
                                        const char *epoch);

/* Writes the refusal of a resumable request from another app (reference `foreign_session`: 403, `APP_CHECK_INVALID`,
 * "this resumable upload belongs to another app") in the dialect's envelope. Returns `false`. */
bool femu_appcheck_storage_foreign_session(bool json_api,
                                           femu_arena_t *arena,
                                           uint16_t *out_status,
                                           const char **out_reason,
                                           const char **out_content_type,
                                           femu_slice_t *out_body);

/* --- HTTP routes on the control listener --- */

/* Whether `path` (without its query) is a verification, exchange, JWKS or debug-token management route. */
bool femu_appcheck_is_route(femu_slice_t path);

/* Serves one App Check route. Returns `false` when `path` is not one or App Check is not served, so the
 * caller's own routing answers. `control_token_ok` is the caller's constant-time verdict on
 * `Authorization: Bearer <control token>`; the management routes require it for every method. */
bool femu_appcheck_handle_http1(femu_appcheck_t *ac,
                                const femu_http1_req_t *req,
                                bool control_token_ok,
                                femu_slice_t default_project_id,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                femu_slice_t *out_body);

/* The body of `GET /v1/sessions/{session}/appCheck/observations` for one project. `false` on OOM. */
bool femu_appcheck_observations_json(femu_appcheck_t *ac,
                                     femu_slice_t session,
                                     femu_slice_t project_id,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_json);

/* --- Token issue for the control plane's test route and for tests --- */

/* Signs `payload_json` with this process's key: `{"alg":"RS256","kid":...,"typ":"JWT"}`. The caller owns
 * what the claims say; nothing is registered. */
bool femu_appcheck_sign_payload(femu_appcheck_t *ac,
                                femu_slice_t payload_json,
                                femu_arena_t *arena,
                                femu_slice_t *out_token);

/* `POST /v1/sessions/default/appCheck:mintToken`: a token for `app_id` in `project_id` with the given
 * `iat` and `exp`, registering the app on first use (a privileged, control-plane-only shortcut around the
 * debug-token exchange). `false` when the registry refuses the app or on OOM. */
bool femu_appcheck_mint_test_token(femu_appcheck_t *ac,
                                   femu_slice_t project_id,
                                   femu_slice_t app_id,
                                   int64_t iat_seconds,
                                   int64_t exp_seconds,
                                   femu_arena_t *arena,
                                   femu_slice_t *out_token);

/* The claim text of a project's current epoch (32 hexadecimal characters) into `out`, for tests that
 * build claims by hand. `false` for a project without one. Never log the value. */
bool femu_appcheck_project_epoch_text(const femu_appcheck_t *ac, femu_slice_t project_id, char out[33]);

#endif
