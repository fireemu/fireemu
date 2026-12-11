#ifndef FEMU_CONTROL_SESSIONS_H
#define FEMU_CONTROL_SESSIONS_H

/* The control API's session registry and the routes around it (reference `fireemu-adapter-http/src/control.rs`):
 *
 *   GET    /v1/sessions            the sessions, by name                              (`handle_with` 1070)
 *   POST   /v1/sessions            `{"project", "name"?, "buckets"?, "apiKeys"?}`     (`create_session` 1652)
 *   GET    /v1/sessions/{name}     the session's clock (every session shares it)      (`clock_route` 3880)
 *   DELETE /v1/sessions/{name}     wipes what a session owns and deregisters it; never the default one
 *                                                                                     (`session_route` 1907)
 *   POST   /v1/sessions/{name}/reset, GET|POST /v1/sessions/{name}/snapshots, POST .../snapshots/{s}:restore,
 *   DELETE .../snapshots/{s}       a named session's own reset and snapshots (`femu_session_scope.h`); the default
 *                                  session's are the server's routes
 *   DELETE /v1/rules               unloads the Firestore ruleset                      (`handle_with` 1131)
 *
 * A session is another project served by the same daemon, with the buckets and the API keys that belong to it
 * (reference `fireemu-core-session/src/tenancy.rs`). Auth serves a named session's project from its own store
 * (`femu_auth_project.c`), Firestore and Cloud Storage verify its tokens against that store, and its tokens carry
 * its lifecycle epoch (`femu_session_scope.h`), whose serial the registry keeps.
 *
 * The routes run from the control port's table (`femu_server.h`), so the server's admission checks (Host, a foreign
 * `Origin`, the control token where the daemon requires it or the caller is a browser) have already passed. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_server.h"
#include "femu_session_scope.h"
#include "femu_slice.h"

/* Bounds this build adds (the reference has none): a hostile caller cannot grow the registry without limit. */
#define FEMU_SESSIONS_MAX 64U           /* sessions, the default one included */
#define FEMU_SESSION_MAX_BUCKETS 64U    /* `buckets` of one session */
#define FEMU_SESSION_MAX_API_KEYS 64U   /* `apiKeys` of one session */
#define FEMU_SESSION_ID_MAX 63U         /* a session name or a project ID */
#define FEMU_SESSION_BUCKET_MAX 222U    /* reference `MAX_BUCKET_NAME_LEN` */
#define FEMU_SESSION_API_KEY_MAX 128U

typedef struct femu_session_registry femu_session_registry_t;

/* A registry holding the `default` session of `default_project` (`NULL` when out of memory).
 * `require_demo_prefix`: a new session's project must start with `demo-` (`projects.requireDemoPrefix`). */
femu_session_registry_t *femu_sessions_create(const char *default_project, bool require_demo_prefix);
void femu_sessions_destroy(femu_session_registry_t *reg);

/* What `POST /v1/sessions` asks for, already taken out of the body. The slices are borrowed. */
typedef struct {
  bool has_project;
  femu_slice_t project;
  bool has_name; /* `name` was a string; otherwise the project names the session */
  femu_slice_t name;
  /* The entries of `buckets` and `apiKeys` in order; `has_*[i]` is false for an entry that is not a string. */
  const femu_slice_t *buckets;
  const bool *bucket_is_string;
  size_t bucket_count;
  const femu_slice_t *api_keys;
  const bool *api_key_is_string;
  size_t api_key_count;
} femu_session_request_t;

/* Registers the session, or refuses it. Returns the HTTP status (200, 400, 409 or 429); on a refusal `message`
 * holds the reference's message (`INVALID_ARGUMENT : ...`, `ALREADY_EXISTS : ...`) and the registry is unchanged. */
uint16_t femu_sessions_add(femu_session_registry_t *reg, const femu_session_request_t *request, char *message,
                           size_t message_cap);

/* Deregisters `name`: 200, 404 when there is no such session, 400 for the default one (which stays). */
uint16_t femu_sessions_remove(femu_session_registry_t *reg, femu_slice_t name);

size_t femu_sessions_count(const femu_session_registry_t *reg);
/* The daemon's own project (the default session's). */
const char *femu_sessions_default_project(const femu_session_registry_t *reg);
/* The project of the `i`-th session in name order (`NULL` past the end). */
const char *femu_sessions_project_at(const femu_session_registry_t *reg, size_t i);
/* The lifecycle serial of the named session (not the default one) serving `project`; `false`: none serves it. */
bool femu_sessions_named_serial(const femu_session_registry_t *reg, femu_slice_t project, uint64_t *out_serial);
/* Draws the next daemon-wide serial for the named session `name`; `false`: no such named session. */
bool femu_sessions_advance(femu_session_registry_t *reg, femu_slice_t name);
/* The Auth store of the named session (not the default one) serving `project` (`NULL`: none serves it), keys as the
 * daemon's own store has them. Owned by the session's row and released with it: a caller holds it for one call only
 * (a registration or removal moves the rows), and takes a `femu_btree_fork_view` of it to keep it longer. */
femu_cow_btree_t *femu_sessions_auth_store(femu_session_registry_t *reg, femu_slice_t project);
/* The snapshots of the named session `name` (`NULL`: no such named session). Released with the session. */
femu_session_snapshots_t *femu_sessions_snapshots(femu_session_registry_t *reg, femu_slice_t name);
/* The project of session `name` (`NULL`: no such session). */
const char *femu_sessions_project(const femu_session_registry_t *reg, femu_slice_t name);
/* The registered project an API key was declared for (`NULL`: none; the default project's keys are the
 * configuration's). For the Auth routes that will serve a session's project. */
const char *femu_sessions_project_of_api_key(const femu_session_registry_t *reg, femu_slice_t key);
/* Whether a session serves `project` (the default one included). */
bool femu_sessions_has_project(const femu_session_registry_t *reg, femu_slice_t project);
/* The project a bucket belongs to (reference `Tenancy::project_of_bucket`): a conventional name
 * (`{p}.appspot.com`, `{p}.firebasestorage.app`) of the default or a registered project names that project, a bucket
 * a session declared names its project, anything else is the default project's. */
const char *femu_sessions_project_of_bucket(const femu_session_registry_t *reg, femu_slice_t bucket);

/* Checks the registry's invariants (the ones `verification/tla/ControlSessions.tla` states): unique names, unique
 * projects, one owner per declared bucket and per API key, the default session present. For tests. */
bool femu_sessions_consistent(const femu_session_registry_t *reg);

/* Diagnostic for an unknown name in session-scoped control routes. */
bool femu_control_session_not_found(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session);

/* A read-only report for the resolved session. The reply borrows the request scratch arena. */
void femu_control_resources(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session, bool get);

/* The control port's route entry for the routes above (listed in `femu_server.c`). */
bool femu_control_sessions_route(femu_server_t *srv,
                                 const femu_http1_req_t *req,
                                 bool control_token_ok,
                                 femu_i128_t now,
                                 femu_server_route_reply_t *reply);

#endif
