#ifndef FEMU_UI_H
#define FEMU_UI_H

/* The Emulator UI listener (reference `fireemu-adapter-ui`, `fireemu/src/ui.rs`): the embedded single-page app under
 * `/ui` and its same-origin privileged API under `/ui/api`.
 *
 *   GET  /                          302 to /ui/
 *   GET  /ui, /ui/...                the app (SPA fallback; index.html carries window.__FIREEMU__)
 *   GET  /ui/api/config             what this runtime is (project, ports, sessions, the control token)
 *   ANY  /ui/api/firestore/v1/...   Firestore REST on the data port, as `Bearer owner`
 *   GET  /ui/api/firestore/watch    server-sent events: `ready`, `resync` after a write, `reset` after a reset
 *   ANY  /ui/api/auth/...           Identity Toolkit project routes and the Auth emulator routes, as owner
 *   GET  /ui/api/storage/buckets    the buckets of a session's project
 *   ANY  /ui/api/storage/...        the Storage JSON API (`storage/v1`, `upload/storage/v1`, `download/storage/v1`)
 *   ANY  /ui/api/control/...        the control API (`v1/...`, `health/...`) with the control token
 *   ANY  /ui/api/appcheck/...       the App Check summary and the debug-token management routes
 *   GET  /ui/api/functions, hosting the Functions overview and the Hosting site (as far as this build has them)
 *
 * The fronts do not re-implement the products: a request is rewritten (prefix removed, the browser's credential and
 * `Origin` replaced by the daemon's own) and sent over loopback to the port that serves it, so every check of that
 * port (validation, rules bypass for the owner, admission, fault behaviour) applies as for any other client. The
 * request is held until the answer comes back (`femu_product_port.h`).
 *
 * Browser policy (reference `lib.rs` `guard`): the `Host` must be a loopback authority (`localhost`, `127.0.0.0/8`,
 * `[::1]`), a control character in the target is refused, a request carrying an `Origin` must come from a loopback
 * origin, and every API request presents `Authorization: Bearer <control token>`; a token in the query is not
 * accepted. Preflights (`OPTIONS`) are refused: the page is same-origin.
 *
 * The listener is off unless asked for (`femu_cli up --ui-port <n|auto>`); the reference starts it on 4000 by default.
 * It occupies the product-port slot after the registry's products (`FEMU_UI_PRODUCT_SLOT`). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_product_port.h"
#include "femu_product_registry.h"
#include "femu_slice.h"

/* The reference's default port (the Firebase Emulator UI's). */
#define FEMU_UI_DEFAULT_PORT 4000U
/* The product-port slot the UI listens on. */
#define FEMU_UI_PRODUCT_SLOT ((size_t)FEMU_PRODUCT_COUNT)
/* The largest JSON body a route takes (reference `MAX_JSON_BODY_BYTES`). */
#define FEMU_UI_MAX_JSON_BODY_BYTES (256U * 1024U)
/* Forwarded requests and event streams open at once (reference `sse::MAX_STREAMS` for the streams). */
#define FEMU_UI_MAX_FORWARDS 64U
#define FEMU_UI_MAX_STREAMS 64U
/* The largest answer body a front relays: a Storage download of the largest object (16 MiB) with room to spare, kept
 * under what the server queues on one connection (`FEMU_MAX_STORAGE_OBJ_BYTES` + 256 KiB, femu_server.c), so an
 * answer the front accepts always fits the page's connection with the front's own head. */
#define FEMU_UI_MAX_ANSWER_BYTES (16U * 1024U * 1024U + 196608U)
/* The longest project or database name a query parameter may carry (longer ones name none). */
#define FEMU_UI_PROJECT_MAX 255U
/* The sessions the configuration lists (the control registry's own bound, `FEMU_SESSIONS_MAX`). */
#define FEMU_UI_MAX_SESSIONS 64U

extern const femu_product_ops_t femu_ui_ops;

/* Fills `cfg->product_ports[FEMU_UI_PRODUCT_SLOT]` so the UI listens on `port` (0: an OS-assigned port). */
void femu_ui_enable(femu_server_config_t *cfg, uint16_t port);

/* The address the UI listens on, `0` when it is not open. */
uint16_t femu_ui_bound_port(const femu_server_t *srv);

/* --- Pure checks (exported for the tests, the fuzz target and the CBMC harness) --- */

/* Whether `s` holds a NUL or another control character (`< 0x20` or `0x7f`), refused at the boundary. */
bool femu_ui_has_control_chars(femu_slice_t s);
/* Whether a `Host` value is a loopback authority (reference `authority_is_loopback`). */
bool femu_ui_host_is_local(femu_slice_t host);
/* Whether a path the fronts forward is free of dot segments: no segment, once `%XX` escapes are decoded and the
 * decoded path is split on `/`, is `.` or `..`. A forwarded path therefore cannot climb out of the prefix it was
 * admitted under (`firestore/v1/../../emulator/...`, `%2e%2e`). */
bool femu_ui_forward_path_ok(femu_slice_t path);
/* The browser policy in the reference's order (`server.rs` `respond` 72-91, then `guard`): a preflight, a foreign or
 * repeated `Origin`, a repeated `Host`, a missing or non-loopback `Host`, control characters in the target, then for
 * `/ui/api` a `Authorization: Bearer` equal to `token` (an empty `token` admits nobody). NULL admits the request;
 * otherwise the refusal's message, with its status in `*status`. */
const char *femu_ui_guard(femu_slice_t token, const femu_http1_req_t *req, uint16_t *status);

#endif
