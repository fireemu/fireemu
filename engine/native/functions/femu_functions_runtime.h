#ifndef FEMU_FUNCTIONS_RUNTIME_H
#define FEMU_FUNCTIONS_RUNTIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_server.h"
#include "femu_functions.h"
#include "femu_json.h"
#include "femu_rtdb_rest.h"

/* Keep a full function name and the longest scheduler refusal through cold start. */
#define FEMU_FN_STARTUP_ERROR_CAP 2048U
#define FEMU_FN_MAX_HTTP_PROXIES 1024U
#define FEMU_FN_MAX_REQUEST_BODY_BYTES (32U * 1024U * 1024U)
#define FEMU_FN_MAX_RESPONSE_BYTES (64U * 1024U * 1024U)

typedef struct femu_fn_runtime femu_fn_runtime_t;

/* Borrowed until the next manifest reload or runtime destruction. */
const femu_fn_registry_t *femu_fn_runtime_registry(const femu_fn_runtime_t *rt);
/* The logs and deliveries, borrowed until the next runtime call. */
const femu_fn_outbox_t *femu_fn_runtime_outbox(const femu_fn_runtime_t *rt, const femu_fn_env_t **redactions);
/* Why the worker did not start; NULL when it did. */
const char *femu_fn_runtime_startup_error(const femu_fn_runtime_t *rt);
bool femu_fn_database_enabled(const femu_fn_runtime_t *rt);
uint16_t femu_fn_database_publish(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base,
                              const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after,
                              femu_rtdb_access_t access, const femu_rtdb_json_t *auth);

/* Create and cold-start the supervised Functions worker, waiting for its `hello` manifest. */
femu_fn_runtime_t *femu_fn_runtime_create(femu_server_t *srv,
                                          const char *functions_dir,
                                          const struct femu_fn_codebase *codebases, size_t codebase_count,
                                          const char *runtime,
                                          const char *ignore,
                                          const char *runner_script_override,
                                          char *const *runner,
                                          const char *manifest_path,
                                          const uint64_t *message_seed,
                                          char *err_buf,
                                          size_t err_cap);

/* Cleanly terminate the worker process group (`SIGTERM` -> `SIGKILL` + `waitpid`), remove sandbox, free memory. */
void femu_fn_runtime_set_background_triggers(femu_fn_runtime_t *rt, bool enabled);
int femu_fn_runtime_remote_update(femu_fn_runtime_t *rt, femu_slice_t one, femu_slice_t two);
void femu_fn_runtime_destroy(femu_fn_runtime_t *rt);

/* Check whether an `femu_event_loop_t` `user_data` pointer belongs to `rt` (pipes or upstream proxy sockets). */
bool femu_fn_runtime_handle_io_event(femu_fn_runtime_t *rt, void *user_data, uint32_t events);

/* Periodic non-blocking pump called once per `femu_server_step`: dispatches pending outbox events,
 * enforces per-invocation & HTTP proxy deadlines, and wakes any satisfied `:awaitIdle` waiters. */
void femu_fn_runtime_tick(femu_fn_runtime_t *rt);

/* Notify runtime when a client connection `c` closes so any attached proxy/waiter slot is detached. */
void femu_fn_runtime_on_client_conn_closed(femu_fn_runtime_t *rt, femu_conn_t *c);

/* Notify runtime when `VirtualClock` changes (`advance`, `advanceTo`, `set`, `freeze`, `resume`):
 * Sync the worker clock, promote due retries and enqueue due schedules. Return false if Python synchronization failed. */
bool femu_fn_runtime_on_clock_changed(femu_fn_runtime_t *rt, bool forward_progress);

/* Cold-reset runtime on `:restore` or `/reset`: bumps outbox `epoch` (`DiscardedStaleEpoch`), kills the
 * running Node worker to wipe module-global JS state, and respawns a clean worker awaiting `hello`. */
bool femu_fn_runtime_reset_epoch_and_respawn(femu_fn_runtime_t *rt,
                                             bool session_reset,
                                             bool wait_for_hello);

/* Runnable scope excludes only future task schedules and task backoff. Event retries block both scopes. */
bool femu_fn_runtime_is_quiescent(const femu_fn_runtime_t *rt, bool scope_all);

typedef struct {
  uint64_t generation, sequence, runner, log_cursor;
  bool alive;
} femu_fn_ui_cursor_t;

/* The caller owns the returned SSE batch (`*out_len` bytes, `*out_cap` allocated capacity) and the enqueue response. */
char *femu_fn_ui_events(const femu_fn_runtime_t *rt, femu_fn_ui_cursor_t *cursor, bool initial,
                        size_t *out_len, size_t *out_cap);
const femu_fn_def_t *femu_fn_ui_lookup(const femu_fn_runtime_t *rt, femu_slice_t name);
uint16_t femu_fn_ui_enqueue(femu_fn_runtime_t *rt, const femu_fn_def_t *def, const femu_json_val_t *request,
                            femu_arena_t *arena, char **body);

bool femu_fn_ui_alert(femu_fn_runtime_t *rt, femu_slice_t type, femu_slice_t app, femu_slice_t event,
                      uint32_t *delivered);

/* Serialize a read-only Functions console inventory; the caller frees the result. */
char *femu_fn_runtime_ui_inventory(const femu_fn_runtime_t *rt);

/* Serialize the Functions resource service for the default session; the caller frees it. */
char *femu_fn_runtime_resource_service(const femu_fn_runtime_t *rt);

/* A rewrite sends the edited HTTP head once. The runtime retains a copy of the original path for asynchronous replies. */
typedef bool (*femu_fn_send_head_t)(femu_server_t *, femu_conn_t *, const char *, bool, uint16_t, femu_slice_t);
void femu_fn_route_missing(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                           const char *path, femu_fn_send_head_t send_head, const char *type,
                           const char *body, size_t len);
void femu_fn_runtime_handle_rewrite(femu_fn_runtime_t *rt, femu_conn_t *client_conn,
                                    const femu_http1_req_t *req, const char *path, femu_fn_send_head_t send_head);

/* Proxy an incoming HTTP/1.1 request on `--functions-port` (`onRequest` or `onCall`) non-blockingly. */
void femu_fn_runtime_handle_functions_port_http1(femu_fn_runtime_t *rt,
                                                 femu_conn_t *client_conn,
                                                 const femu_http1_req_t *req);

/* How long a Blocking Auth call waits for a function whose timeout is `function_timeout_ms` (reference `functions.rs`
 * `blocking_auth_wait` with `blocking_auth_deadline`). Strict: the function's own timeout when it is within Identity
 * Platform's seven seconds (`*out_own_timeout_first` = true), else seven seconds (false). The emulator profile waits
 * for the function's timeout (true). */
uint64_t femu_fn_blocking_wait_ms(uint32_t function_timeout_ms, bool strict, _out bool *out_own_timeout_first)
  _ensures(*out_own_timeout_first == (!strict || (function_timeout_ms > 0U && function_timeout_ms <= 7000U)))
  _ensures(return == (*out_own_timeout_first ? function_timeout_ms : 7000U));

/* Handle Control Plane Functions/PubSub/AwaitIdle/ClockRunDue endpoints; returns `true` if handled. */
bool femu_fn_runtime_handle_control_http1(femu_fn_runtime_t *rt,
                                          femu_conn_t *client_conn,
                                          const femu_http1_req_t *req);

/* Forward-declared Eventarc types for dispatch from femu_eventarc_port.c. */
struct femu_ea_registry_s;
typedef struct femu_ea_published_event_s femu_ea_published_event_fwd_t;

#endif
