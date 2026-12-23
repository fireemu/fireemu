#ifndef FEMU_CONTROL_SESSIONS_H
#define FEMU_CONTROL_SESSIONS_H

/* The control API's session registry and the routes around it (reference `fireemu-adapter-http/src/control.rs`):
 *
 *   GET    /v1/sessions            the sessions, by name                              (`handle_with` 1070)
 *   POST   /v1/sessions            `{"project", "name"?, "buckets"?, "apiKeys"?}`     (`create_session` 1652)
 *   GET    /v1/sessions/{name}     the session's clock (every session shares it)      (`clock_route` 3880)
 *   POST   /v1/sessions/{name}/clock:{action}  plan or apply a move on the shared clock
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

#include "femu_server.h"
#include "femu_session_registry.h"

void femu_sessions_clear_plan(femu_session_registry_t *reg, femu_slice_t name);

/* A copy of the registry for a test world: every session with its project, buckets, API keys, fault plan, serial and a
 * copy-on-write view of its Auth store, but none of its snapshots. NULL: out of memory. */
femu_session_registry_t *femu_sessions_clone(const femu_session_registry_t *reg);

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
