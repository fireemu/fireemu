#include "femu_world_clone.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <dirent.h>
#include <sys/resource.h>
#include <sys/socket.h>
#endif

#include "femu_appcheck.h"
#include "femu_config_port_source.h"
#include "femu_functions_runtime.h"
#include "femu_product_registry.h"
#include "femu_ps_service.h"
#include "femu_services_internal.h"
#include "femu_storage_config.h"
#include "femu_shard.h"
#include "femu_thread.h"
#include "femu_thread_rules.h"

/* Room for the connections a world's clients open, on top of its own descriptors. */
#define WORLD_CONNECTION_RESERVE 16U
/* The descriptors looked at when the open ones are counted: far more than a daemon near a usual limit has open. */
#define WORLD_DESCRIPTOR_SCAN 16384U
/* The root must be able to render a reply even if the shard has already destroyed the server. */
typedef struct {
  uint16_t assert_bound_firestore_port;
  uint16_t bound_http_port, bound_firestore_port, bound_storage_port, bound_functions_port;
  uint16_t bound_product_port[FEMU_SERVER_MAX_PRODUCT_PORTS];
  bool auth_disabled, storage_disabled, storage_capability_published, session_rsa, appcheck;
  char control_token[65], assertion_token[65], project_id[64], storage_capability[33];
  const char *storage_suffix;
} world_view_t;

typedef struct {
  uint64_t generation;
  femu_server_t *server; /* Only during construction and inline execution */
  femu_shard_t *shard;
  world_view_t view;
  bool on_stack;         /* One of its turns is running */
  char name[FEMU_WORLD_NAME_MAX + 1U];
} world_row_t;

/* The file-wide state of a server whose turn another one interrupts. */
typedef struct world_context {
  femu_auth_tenant_context_t tenant;
  femu_ps_service_t *forward;
  const struct world_context *outer; /* What `running` was before */
} world_context_t;

struct femu_world_set {
  size_t cap;        /* Effective world cap (1..FEMU_WORLDS_HARD_MAX) */
  uint32_t *states;  /* FEMU_WORLD_* of each row (length `cap`) */
  world_row_t *rows; /* Length `cap` */
  uint64_t last_generation;
  size_t shard_limit, assigned;
  femu_shard_pool_t *pool;
  size_t next_turn; /* The row the next round begins with */
  const world_context_t *running; /* The root's own state while a world runs; NULL while none does */
  char start_error[FEMU_FN_STARTUP_ERROR_CAP];
};

/* --- Turns --- */

/* A world runs without the file-wide state of a paused request of the parent, which finds it again afterwards. */
static void world_enter(struct femu_world_set *set, world_row_t *row, world_context_t *saved) {
  row->on_stack = true;
  femu_auth_tenant_suspend(&saved->tenant);
  saved->forward = femu_ps_forward_swap(NULL);
  saved->outer = set->running;
  set->running = saved;
}

static void world_leave(struct femu_world_set *set, world_row_t *row, const world_context_t *saved) {
  set->running = saved->outer;
  (void)femu_ps_forward_swap(saved->forward);
  femu_auth_tenant_resume(&saved->tenant);
  row->on_stack = false;
}

void femu_worlds_yield(femu_server_t *world) {
  if (world->world_shard) {
    femu_shard_yield(world);
    return;
  }
  femu_server_t *root = world->world_parent;
  struct femu_world_set *set = root != NULL ? root->worlds : NULL;
  if (!femu_world_may_yield(root != NULL, set != NULL && set->running != NULL)) return;
  /* The root goes on in the state it entered this world with, which its nested turns leave as they find it. */
  const world_context_t *outer = set->running;
  world_context_t own;
  femu_auth_tenant_suspend(&own.tenant);
  femu_auth_tenant_resume(&outer->tenant);
  own.forward = femu_ps_forward_swap(outer->forward);
  femu_server_pump_reentrant_once(root, 0);
  (void)femu_ps_forward_swap(own.forward);
  femu_auth_tenant_resume(&own.tenant);
  if (root->stop_requested) world->stop_requested = true;
}

size_t femu_worlds_shards(const femu_server_t *root) {
  return root->worlds ? femu_shards_started(root->worlds->pool) : 0;
}

int femu_worlds_wait(femu_server_t *root, femu_io_event_t *events, size_t cap, int timeout) {
  if (root->worlds && root->worlds->pool)
    return femu_shards_wait(root->worlds->pool, &root->loop, events, cap, timeout);
  return femu_event_loop_wait(&root->loop, events, cap, timeout);
}

static void worlds_collect(struct femu_world_set *set) {
  femu_shard_msg_t msg;
  while (femu_shards_pop(set->pool, &msg)) {
    if (msg.kind == SHARD_EVT_EXITED) continue;
    world_row_t *row = &set->rows[msg.row];
    /* A close racing fatal still has a STOPPED in flight. Keep its slot reserved until then. */
    if (msg.kind == SHARD_EVT_FATAL && !femu_world_may_run(set->states[msg.row], false)) continue;
    if (row->generation != msg.generation) continue;
    if (msg.kind == SHARD_EVT_ATTACHED) {
      set->states[msg.row] = FEMU_WORLD_LIVE;
      continue;
    }
    femu_shard_retire(row->shard);
    set->assigned--;
    memset(row, 0, sizeof(*row));
    set->states[msg.row] = FEMU_WORLD_DEAD;
  }
}

static void worlds_shutdown(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  femu_shards_shutdown(set->pool);
  while (!femu_shards_finished(set->pool)) {
    femu_shards_wait_completion(set->pool, -1);
    worlds_collect(set);
  }
  femu_shards_join(set->pool, root);
  set->pool = NULL;
}

static void worlds_drain(femu_server_t *root) {
  worlds_collect(root->worlds);
  if (!root->worlds->assigned) worlds_shutdown(root);
}

/* A shard acknowledges destruction. An inline turn may still hold the row until it unwinds. */
static void world_close(femu_server_t *root, size_t i) {
  struct femu_world_set *set = root->worlds;
  if (set->states[i] == FEMU_WORLD_DRAINING) return; /* A paused turn just unwound after DELETE. */
  set->states[i] = femu_world_drain(set->states[i]);
  if (set->rows[i].shard) {
    femu_shard_close(set->rows[i].shard, (uint32_t)i, set->rows[i].generation);
    while (set->states[i] == FEMU_WORLD_DRAINING) {
      if (femu_server_stop_signalled(root)) root->stop_requested = true;
      femu_shards_wait_completion(set->pool, 100);
      worlds_drain(root);
    }
    return;
  }
  femu_event_loop_del(&root->loop, set->rows[i].server->loop.backend_fd);
  set->rows[i].server->stop_requested = true;
  femu_server_close_endpoints(set->rows[i].server);
}

int femu_worlds_turn_begin(femu_server_t *root, int timeout_ms) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return timeout_ms;
  if (set->shard_limit) {
    if (set->pool) worlds_drain(root);
    return timeout_ms;
  }
  int32_t wait = timeout_ms;
  for (size_t i = 0U; i < set->cap; i++) {
    world_row_t *row = &set->rows[i];
    if (!femu_world_may_run(set->states[i], row->on_stack)) continue;
    world_context_t saved;
    int own = -1;
    world_enter(set, row, &saved);
    bool running = femu_server_turn_begin(row->server, &own);
    world_leave(set, row, &saved);
    if (!running) {
      world_close(root, i);
      continue;
    }
    wait = femu_world_timeout(wait, own);
    wait = femu_world_unwatched_timeout(wait, row->server->loop.backend_fd < 0, WORLD_UNWATCHED_WAIT_MS);
  }
  return wait;
}

void femu_worlds_turn_end(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return;
  if (set->shard_limit) {
    if (set->pool) worlds_drain(root);
    return;
  }
  size_t start = set->next_turn;
  set->next_turn = set->cap > 1U ? femu_world_turn_row(start, 1U, set->cap) : 0U;
  for (size_t k = 0U; k < set->cap; k++) {
    size_t i = femu_world_turn_row(start, k, set->cap);
    world_row_t *row = &set->rows[i];
    if (!femu_world_may_run(set->states[i], row->on_stack)) continue;
    world_context_t saved;
    world_enter(set, row, &saved);
    bool running = femu_server_turn_end(row->server, 0);
    world_leave(set, row, &saved);
    if (!running) world_close(root, i); /* A fatal error of one world stops that world alone. */
  }
}

static void world_free(struct femu_world_set *set, size_t i) {
  world_row_t *row = &set->rows[i];
  if (!row->server) return;
  femu_server_destroy(row->server);
  free(row->server);
  memset(row, 0, sizeof(*row));
  set->states[i] = FEMU_WORLD_DEAD;
}

void femu_worlds_reap(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return;
  if (set->shard_limit) {
    if (set->pool) worlds_drain(root);
    return;
  }
  for (size_t i = 0U; i < set->cap; i++) {
    if (femu_world_may_free(set->states[i], root->nested_pump, root->turn_depth, set->rows[i].on_stack)) world_free(set, i);
  }
}

void femu_worlds_destroy(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return;
  if (set->pool) worlds_shutdown(root);
  for (size_t i = 0U; i < set->cap; i++) world_free(set, i);
  free(set->rows);
  free(set->states);
  free(set);
  root->worlds = NULL;
}

/* --- Creation --- */

static uint64_t descriptor_limit(void) {
#ifdef _WIN32
  return UINT64_MAX;
#else
  struct rlimit files;
  if (getrlimit(RLIMIT_NOFILE, &files) != 0) return 0U; /* Unknown: refuse rather than run out halfway. */
  return files.rlim_cur == RLIM_INFINITY ? UINT64_MAX : (uint64_t)files.rlim_cur;
#endif
}

#if !defined(_WIN32) && (defined(__linux__) || defined(__APPLE__))
#if defined(__linux__)
#define WORLD_FD_DIR "/proc/self/fd"
#else
#define WORLD_FD_DIR "/dev/fd"
#endif
static bool descriptors_open_dir(const char *path, uint64_t *out) {
  DIR *dir = opendir(path);
  if (dir == NULL) return false;
  uint64_t open = 0U;
  const struct dirent *ent;
  while ((ent = readdir(dir)) != NULL) open += (uint64_t)(ent->d_name[0] != '.');
  closedir(dir);
  *out = open > 0U ? open - 1U : 0U; /* Exclude the descriptor opened by opendir itself. */
  return true;
}
#endif

static uint64_t descriptors_open(uint64_t limit) {
  uint64_t open = 0U;
#ifndef _WIN32
#ifdef WORLD_FD_DIR
  if (descriptors_open_dir(WORLD_FD_DIR, &open)) return open;
#endif
  uint64_t cap = limit < WORLD_DESCRIPTOR_SCAN ? limit : WORLD_DESCRIPTOR_SCAN;
  for (uint64_t fd = 0U; fd < cap; fd++) open += (uint64_t)(fcntl((int)fd, F_GETFD) != -1);
#else
  (void)limit;
#endif
  return open;
}

/* The debug tokens registered at run time belong to the state a test starts from, unlike the App Check key and epochs,
 * which each world draws for itself so that no token of another one is taken. */
static bool inherit_project_tokens(femu_appcheck_t *to, femu_appcheck_t *from, femu_slice_t project) {
  femu_appcheck_project_snapshot_t *tokens = NULL;
  femu_appcheck_project_restore_t *staged = NULL;
  bool ok = femu_appcheck_capture_project(from, project, &tokens) &&
            femu_appcheck_prepare_project_restore(to, tokens, &staged);
  if (ok) femu_appcheck_commit_project_restore(to, staged);
  femu_appcheck_project_snapshot_destroy(tokens);
  return ok;
}

static bool inherit_debug_tokens(femu_server_t *world, femu_server_t *root) {
  femu_appcheck_app_summary_t app;
  for (size_t i = 0U; femu_appcheck_app_summary(root->services.appcheck, i, &app); i++) {
    femu_slice_t project = femu_slice_from_bytes((const uint8_t *)app.project_id, app.project_id_len);
    if (app.dynamic_token_count > 0U &&
        !inherit_project_tokens(world->services.appcheck, root->services.appcheck, project)) return false;
  }
  return true;
}

static size_t worlds_in(const femu_server_t *root, bool live_only) {
  size_t count = 0U;
  for (size_t i = 0U; root->worlds != NULL && i < root->worlds->cap; i++) {
    uint32_t state = root->worlds->states[i];
    if (live_only ? femu_world_may_run(state, false) : state != FEMU_WORLD_DEAD) count++;
  }
  return count;
}

size_t femu_worlds_live(const femu_server_t *root) { return worlds_in(root, true); }
size_t femu_worlds_held(const femu_server_t *root) { return worlds_in(root, false); }

static uint32_t admit_world(const femu_server_t *root, uint32_t functions) {
  bool runs = femu_world_runs_functions(root->fn_rt != NULL, functions);
  const femu_server_config_t cfg = femu_server_world_config(root, runs);
  uint32_t listeners = 1U + (cfg.firestore_disabled ? 0U : 1U) + (!cfg.storage_disabled && cfg.storage_port_enabled ? 1U : 0U);
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) listeners += cfg.product_ports[i].enabled ? 1U : 0U;
  if (root->assert_bound_firestore_port) ++listeners;
  uint64_t limit = descriptor_limit();
  size_t max_worlds = root->worlds != NULL ? root->worlds->cap : femu_worlds_effective_max(cfg.max_worlds);
  uint64_t needed = femu_world_descriptors(listeners, WORLD_CONNECTION_RESERVE, runs);
  return femu_world_admit(root->world_parent != NULL, root->fn_rt != NULL, functions, femu_worlds_held(root), max_worlds,
                          descriptors_open(limit), needed, limit);
}

static bool worlds_ensure_set(femu_server_t *root) {
  if (root->worlds != NULL) return true;
  size_t cap = femu_worlds_effective_max(root->world_config.max_worlds);
  struct femu_world_set *set = calloc(1U, sizeof(*set));
  if (set == NULL) return false;
  set->states = calloc(cap, sizeof(*set->states));
  set->rows = calloc(cap, sizeof(*set->rows));
  if (set->states == NULL || set->rows == NULL) {
    free(set->rows);
    free(set->states);
    free(set);
    return false;
  }
  set->cap = cap;
  const femu_server_config_t *cfg = &root->world_config;
  set->shard_limit = femu_world_shard_count(cfg->world_threads_auto, cfg->world_threads,
                                             cfg->world_threads_auto ? femu_online_cpus() : 1U, (uint32_t)cap);
  root->worlds = set;
  return true;
}

const char *femu_worlds_start_error(const femu_server_t *root) {
  return root->worlds != NULL ? root->worlds->start_error : "";
}

/* Starts the world's own worker. Its cold start takes a while, during which the root and the other worlds run on. */
static bool start_functions(struct femu_world_set *set, world_row_t *row) {
  world_context_t saved;
  world_enter(set, row, &saved);
  bool started = femu_server_start_world_functions(row->server, set->start_error, sizeof(set->start_error));
  world_leave(set, row, &saved);
  return started;
}

static void world_snapshot(world_view_t *v, const femu_server_t *world) {
  v->bound_http_port = world->bound_http_port;
  v->bound_firestore_port = world->bound_firestore_port;
  v->assert_bound_firestore_port = world->assert_bound_firestore_port;
  v->bound_functions_port = world->bound_functions_port;
  v->bound_storage_port = world->bound_storage_port;
  memcpy(v->bound_product_port, world->bound_product_port, sizeof(v->bound_product_port));
  v->auth_disabled = world->auth_disabled;
  v->storage_disabled = world->services.storage_disabled;
  v->session_rsa = world->services.profile.id_token_signing_session_rsa;
  v->appcheck = femu_appcheck_is_served(world->services.appcheck);
  v->storage_suffix = femu_storage_default_suffix(world->services.storage_settings);
  v->storage_capability_published = world->storage_capability_published;
  memcpy(v->control_token, world->control_token, sizeof(v->control_token));
  v->assertion_token[0] = '\0';
  if (world->bound_firestore_port && !world->services.profile.production_exact)
    memcpy(v->assertion_token, world->assertion_token, sizeof(v->assertion_token));
  memcpy(v->project_id, world->project_id, sizeof(v->project_id));
  memcpy(v->storage_capability, world->storage_capability, sizeof(v->storage_capability));
}

static bool world_attach(femu_server_t *root, size_t i, uint64_t generation) {
  struct femu_world_set *set = root->worlds;
  if (!set->pool) set->pool = femu_shards_create(root, set->shard_limit, set->cap);
  if (!set->pool) return false;
  world_row_t *row = &set->rows[i];
  row->shard = femu_shards_attach(set->pool, (uint32_t)i, generation, row->server);
  if (!row->shard) return false;
  row->server = NULL;
  row->generation = generation;
  set->assigned++;
  while (set->states[i] == FEMU_WORLD_BUILDING) {
    if (femu_server_stop_signalled(root)) root->stop_requested = true;
    femu_shards_wait_completion(set->pool, 100);
    worlds_collect(set);
  }
  return femu_world_handle_live(set->states[i], row->generation, generation);
}

uint32_t femu_worlds_create(femu_server_t *root, femu_slice_t name, uint32_t functions, femu_world_ref_t *out) {
  out->generation = 0U;
  /* A paused request may have swapped in a tenant store. A worker start also owns the generation and error buffer. */
  if (root->nested_pump && root->world_parent == NULL) return FEMU_WORLD_BUSY;
  if (root->worlds && root->worlds->pool) worlds_drain(root);
  uint32_t admit = admit_world(root, functions);
  if (admit != FEMU_WORLD_ADMIT_OK) return admit;
  if (!worlds_ensure_set(root)) return FEMU_WORLD_CREATE_FAILED;
  struct femu_world_set *set = root->worlds;
  size_t i = femu_world_free_row(set->states, set->cap);
  uint64_t generation = femu_world_next_generation(set->last_generation);
  if (i == set->cap || generation == 0U) return FEMU_WORLD_ADMIT_FULL;
  world_row_t *row = &set->rows[i];
  row->server = malloc(sizeof(*row->server));
  if (row->server == NULL) return FEMU_WORLD_CREATE_FAILED;

  set->states[i] = FEMU_WORLD_BUILDING;
  set->start_error[0] = '\0';
  bool rules_ready, wanted = femu_world_runs_functions(root->fn_rt != NULL, functions);
  bool made = femu_server_init_world(row->server, root, wanted, &rules_ready);
  bool watched = made && inherit_debug_tokens(row->server, root) &&
                 (set->shard_limit || row->server->loop.backend_fd < 0 ||
                  femu_event_loop_add(&root->loop, row->server->loop.backend_fd, FEMU_EV_READ, FEMU_WORLD_LOOP_TAG));
  /* Start only once all other resources are ready. The caller still has to deliver the creation reply. */
  bool started = watched && wanted && start_functions(set, row);
  uint32_t publish = femu_world_publish(set->states[i], rules_ready, watched, wanted, started);
  if (publish != FEMU_WORLD_LIVE) {
    set->states[i] = publish;
    if (watched && !set->shard_limit) femu_event_loop_del(&root->loop, row->server->loop.backend_fd);
    if (made) femu_server_destroy(row->server); /* Otherwise its start has cleaned up behind itself. */
    free(row->server);
    memset(row, 0, sizeof(*row));
    return watched && wanted ? FEMU_WORLD_START_FAILED : FEMU_WORLD_CREATE_FAILED;
  }
  world_snapshot(&row->view, row->server);
  if (set->shard_limit && !world_attach(root, i, generation)) {
    if (set->pool && !set->assigned) worlds_shutdown(root);
    world_free(set, i);
    return FEMU_WORLD_CREATE_FAILED;
  }
  set->states[i] = publish;
  set->last_generation = row->generation = generation;
  if (name.len > 0U && name.len < sizeof(row->name)) memcpy(row->name, name.ptr, name.len);
  else (void)snprintf(row->name, sizeof(row->name), "w%llu", (unsigned long long)generation);
  out->generation = generation;
  return FEMU_WORLD_ADMIT_OK;
}

/* The row of a live world, or `set->cap` (0 when no set exists). */
static size_t find_world(const femu_server_t *root, femu_world_ref_t ref) {
  if (root->worlds == NULL) return 0U;
  for (size_t i = 0U; i < root->worlds->cap; i++) {
    if (femu_world_handle_live(root->worlds->states[i], root->worlds->rows[i].generation, ref.generation)) return i;
  }
  return root->worlds->cap;
}

femu_server_t *femu_worlds_get(const femu_server_t *root, femu_world_ref_t ref) {
  if (root->worlds == NULL) return NULL;
  size_t i = find_world(root, ref);
  return i < root->worlds->cap ? root->worlds->rows[i].server : NULL;
}

bool femu_worlds_delete(femu_server_t *root, femu_world_ref_t ref) {
  if (root->worlds == NULL) return false;
  size_t i = find_world(root, ref);
  if (i == root->worlds->cap) return false;
  world_close(root, i);
  return true;
}

/* --- Routes --- */

static bool world_error(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status, const char *reason,
                        const char *message) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 256U);
  char head[40];
  (void)snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_puts(&b, head);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, "}}");
  reply->status = status;
  reply->reason = reason;
  if (!femu_sbuf_finish_arena(&b, &reply->body)) reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
  return true;
}

/* `"key":"127.0.0.1:<port>"`, or `"key":null` for a service the world does not have. */
static void put_endpoint(femu_sbuf_t *b, const char *key, uint16_t port) {
  char text[64];
  if (port != 0U) (void)snprintf(text, sizeof(text), "\"%s\":\"127.0.0.1:%u\"", key, (unsigned)port);
  else (void)snprintf(text, sizeof(text), "\"%s\":null", key);
  (void)femu_sbuf_puts(b, text);
}

static uint16_t storage_port(const world_view_t *world) {
  if (world->storage_disabled) return 0U;
  return world->bound_storage_port != 0U ? world->bound_storage_port : world->bound_firestore_port;
}

static uint16_t auth_port(const world_view_t *world) { return world->auth_disabled ? 0U : world->bound_http_port; }

/* The members every answer has: the id, the label, the state and where the services listen. Never a secret. */
static void put_world(femu_sbuf_t *b, const world_row_t *row, const char *state) {
  const world_view_t *world = &row->view;
  char id[32];
  (void)snprintf(id, sizeof(id), "\"id\":\"w%llu\"", (unsigned long long)row->generation);
  (void)femu_sbuf_puts(b, id);
  (void)femu_sbuf_puts(b, ",\"name\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(row->name));
  (void)femu_sbuf_puts(b, ",\"state\":\"");
  (void)femu_sbuf_puts(b, state);
  (void)femu_sbuf_puts(b, "\",\"endpoints\":{");
  put_endpoint(b, "control", world->bound_http_port);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "firestore", world->bound_firestore_port);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "auth", auth_port(world));
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "storage", storage_port(world));
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "database", world->bound_product_port[FEMU_PRODUCT_DATABASE]);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "pubsub", world->bound_product_port[FEMU_PRODUCT_PUBSUB]);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "functions", world->bound_functions_port);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "tasks", world->bound_product_port[FEMU_PRODUCT_TASKS]);
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, "eventarc", world->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  (void)femu_sbuf_put_byte(b, '}');
}

/* `,"NAME":"127.0.0.1:<port>"` for a service the world has. */
static void put_host(femu_sbuf_t *b, const char *name, uint16_t port) {
  if (port == 0U) return;
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, name, port);
}

/* `STORAGE_EMULATOR_HOST`, a URL that carries the world's own capability when the daemon publishes one. */
static void put_storage_url(femu_sbuf_t *b, const world_view_t *world) {
  char userinfo[64] = "", text[160];
  if (storage_port(world) == 0U) return;
  if (world->storage_capability_published) (void)snprintf(userinfo, sizeof(userinfo), "fireemu:%s@", world->storage_capability);
  (void)snprintf(text, sizeof(text), ",\"STORAGE_EMULATOR_HOST\":\"http://%s127.0.0.1:%u\"", userinfo, (unsigned)storage_port(world));
  (void)femu_sbuf_puts(b, text);
}

/* The variables the ready file gives for a daemon, with this world's ports and secrets. */
static void put_environment(femu_sbuf_t *b, const world_view_t *world) {
  const char *project = world->project_id;
  char text[512];
  (void)snprintf(text, sizeof(text), "\"environment\":{\"GCLOUD_PROJECT\":\"%s\",\"GOOGLE_CLOUD_PROJECT\":\"%s\"", project, project);
  (void)femu_sbuf_puts(b, text);
  put_host(b, "FIRESTORE_EMULATOR_HOST", world->bound_firestore_port);
  put_host(b, "FIREBASE_FIRESTORE_EMULATOR_ADDRESS", world->bound_firestore_port);
  put_host(b, "FIREBASE_AUTH_EMULATOR_HOST", auth_port(world));
  put_host(b, "FIREBASE_STORAGE_EMULATOR_HOST", storage_port(world));
  put_storage_url(b, world);
  put_host(b, "FIREBASE_DATABASE_EMULATOR_HOST", world->bound_product_port[FEMU_PRODUCT_DATABASE]);
  put_host(b, "PUBSUB_EMULATOR_HOST", world->bound_product_port[FEMU_PRODUCT_PUBSUB]);
  put_host(b, "FIREEMU_FUNCTIONS_HOST", world->bound_functions_port);
  put_host(b, "CLOUD_TASKS_EMULATOR_HOST", world->bound_product_port[FEMU_PRODUCT_TASKS]);
  if (world->bound_product_port[FEMU_PRODUCT_EVENTARC] != 0U) {
    (void)snprintf(text, sizeof(text), ",\"CLOUD_EVENTARC_EMULATOR_HOST\":\"http://127.0.0.1:%u\"",
                   (unsigned)world->bound_product_port[FEMU_PRODUCT_EVENTARC]);
    (void)femu_sbuf_puts(b, text);
  }
  uint16_t jwks_port = femu_selected_port(!world->session_rsa, world->bound_http_port);
  if (jwks_port) {
    (void)snprintf(text, sizeof(text), ",\"FIREEMU_AUTH_JWKS_URL\":\"http://127.0.0.1:%u/v1/jwks\"", (unsigned)jwks_port);
    (void)femu_sbuf_puts(b, text);
  }
  if (world->appcheck) {
    put_host(b, "FIREEMU_APP_CHECK_EMULATOR_HOST", world->bound_http_port);
    (void)snprintf(text, sizeof(text), ",\"FIREEMU_APP_CHECK_JWKS_URL\":\"http://127.0.0.1:%u/v1/jwks\"", (unsigned)world->bound_http_port);
    (void)femu_sbuf_puts(b, text);
  }
  (void)snprintf(text, sizeof(text), ",\"FIREEMU_CONTROL_TOKEN\":\"%s\",\"FIREEMU_CONTROL_URL\":\"http://127.0.0.1:%u/v1/\"",
                 world->control_token, (unsigned)world->bound_http_port);
  (void)femu_sbuf_puts(b, text);
  if (getenv("FIREBASE_CONFIG") == NULL) {
    (void)snprintf(text, sizeof(text),
                   ",\"FIREBASE_CONFIG\":\"{\\\"databaseURL\\\":\\\"https://%s-default-rtdb.firebaseio.com\\\","
                   "\\\"projectId\\\":\\\"%s\\\",\\\"storageBucket\\\":\\\"%s.%s\\\"}\"",
                   project, project, project, world->storage_suffix);
    (void)femu_sbuf_puts(b, text);
  }
  (void)femu_sbuf_put_byte(b, '}');
}

static bool world_reply(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status, const char *reason, femu_sbuf_t *b) {
  if (!femu_sbuf_finish_arena(b, &reply->body)) return world_error(srv, reply, 500U, "Internal Server Error", "INTERNAL");
  reply->status = status;
  reply->reason = reason;
  return true;
}

/* Reads `{"name"?, "functions"?: "none"|"isolate"}`. Returns what is wrong with it, or NULL. An unknown member is refused: a
 * misspelt `functions` would otherwise look like a daemon that cannot make worlds. */
static const char *read_options(const femu_http1_req_t *req, femu_arena_t *arena, femu_slice_t *name, uint32_t *functions) {
  if (req->body.len == 0U) return NULL;
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) return "INVALID_JSON_PAYLOAD";
  for (size_t i = 0U; i < body.u.object_val.count; i++) {
    femu_slice_t key = body.u.object_val.members[i].key;
    const femu_json_val_t *value = body.u.object_val.members[i].value;
    femu_slice_t text = value->kind == FEMU_JSON_STRING ? value->u.str_val : femu_slice_from_cstr("");
    if (femu_slice_eq(key, femu_slice_from_cstr("name"))) {
      if (!femu_world_name_ok(text.ptr, text.len)) return "INVALID_ARGUMENT : name must be a string of 1 to 128 bytes without control characters";
      *name = text;
    } else if (femu_slice_eq(key, femu_slice_from_cstr("functions"))) {
      *functions = femu_world_functions_mode(femu_slice_eq(text, femu_slice_from_cstr("none")),
                                             femu_slice_eq(text, femu_slice_from_cstr("isolate")));
      if (*functions == FEMU_WORLD_FUNCTIONS_UNKNOWN) return "INVALID_ARGUMENT : functions must be \"none\" or \"isolate\"";
    } else {
      return "INVALID_ARGUMENT : a world takes only \"name\" and \"functions\"";
    }
  }
  return NULL;
}

/* Non-blocking peek: treat peer EOF or socket error as abandonment so a disconnected creator leaves no world behind. */
static bool world_client_gone(const femu_conn_t *client) {
#ifdef _WIN32
  (void)client;
  return false;
#else
  if (client == NULL || client->fd < 0) return false;
  char byte;
  ssize_t n;
  do {
    n = recv(client->fd, &byte, 1, MSG_PEEK);
  } while (n < 0 && errno == EINTR);
  return n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
#endif
}

static bool reply_create(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply) {
  femu_slice_t name = femu_slice_from_bytes(NULL, 0U);
  uint32_t functions = FEMU_WORLD_FUNCTIONS_UNSAID;
  const char *problem = read_options(req, &srv->scratch_arena, &name, &functions);
  if (problem != NULL) return world_error(srv, reply, 400U, "Bad Request", problem);
  femu_conn_t *client = reply->client;
  if (world_client_gone(client)) {
    return world_error(srv, reply, 503U, "Service Unavailable", "UNAVAILABLE : client disconnected");
  }
  femu_world_ref_t ref;
  uint32_t made = femu_worlds_create(srv, name, functions, &ref);
  static const char *const problems[] = {
      NULL,
      "FAILED_PRECONDITION : this server is itself a world; create worlds on the daemon it was cloned from",
      "FAILED_PRECONDITION : Functions are running; pass {\"functions\":\"isolate\"} to give the world a Functions worker of its own, or {\"functions\":\"none\"} to clone the data without them",
      "RESOURCE_EXHAUSTED : the daemon holds as many worlds as it can; delete one first or raise daemon.maxWorlds / FIREEMU_MAX_WORLDS",
      "RESOURCE_EXHAUSTED : another world would come too close to the open file limit; delete one or raise it (ulimit -n)",
      "FAILED_PRECONDITION : no Functions are running, so there are none to isolate; leave \"functions\" out",
  };
  if (made == FEMU_WORLD_BUSY) {
    reply->headers[reply->header_count++] =
        (femu_http_header_t){femu_slice_from_cstr("Retry-After"), femu_slice_from_cstr("1")};
    return world_error(srv, reply, 503U, "Service Unavailable", "UNAVAILABLE : the daemon is busy, retry world creation");
  }
  if (made == FEMU_WORLD_CREATE_FAILED) {
    return world_error(srv, reply, 500U, "Internal Server Error", "INTERNAL : the world could not be created; nothing was left behind");
  }
  if (made == FEMU_WORLD_START_FAILED) {
    femu_sbuf_t why;
    femu_sbuf_init(&why, &srv->scratch_arena, 256U);
    (void)femu_sbuf_puts(&why, "INTERNAL : the Functions of the world did not start: ");
    (void)femu_sbuf_puts(&why, femu_worlds_start_error(srv));
    femu_slice_t text;
    (void)femu_sbuf_put_byte(&why, '\0');
    return world_error(srv, reply, 500U, "Internal Server Error",
                       femu_sbuf_finish_arena(&why, &text) ? (const char *)text.ptr : "INTERNAL");
  }
  uint16_t status = (uint16_t)femu_world_admit_status(made);
  if (made != FEMU_WORLD_ADMIT_OK) {
    return world_error(srv, reply, status, status == 409U ? "Conflict" : "Too Many Requests", problems[made]);
  }
  size_t i = find_world(srv, ref);
  const world_row_t *row = &srv->worlds->rows[i];
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 2048U);
  (void)femu_sbuf_put_byte(&b, '{');
  put_world(&b, row, "live");
  (void)femu_sbuf_puts(&b, ",\"controlToken\":\"");
  (void)femu_sbuf_puts(&b, row->view.control_token);
  (void)femu_sbuf_puts(&b, "\",");
  if (row->view.assertion_token[0]) {
    (void)femu_sbuf_puts(&b, "\"assertionToken\":\"");
    (void)femu_sbuf_puts(&b, row->view.assertion_token);
    (void)femu_sbuf_puts(&b, "\",");
  }
  if (row->view.assert_bound_firestore_port) {
    put_endpoint(&b, "firestoreAssertHost", row->view.assert_bound_firestore_port);
    (void)femu_sbuf_put_byte(&b, ',');
  }
  put_environment(&b, &row->view);
  (void)femu_sbuf_put_byte(&b, '}');
  (void)world_reply(srv, reply, status, "Created", &b);
  /* The pump skips this paused connection. During a cold start, re-check EOF as abandonment. */
  bool gone = functions == FEMU_WORLD_FUNCTIONS_ISOLATE && world_client_gone(client);
  if (gone || reply->status != status) {
    /* The shard may already be serving this world. Wait for its acknowledgement. */
    world_close(srv, i);
    if (row->server) world_free(srv->worlds, i);
    if (gone) return world_error(srv, reply, 503U, "Service Unavailable", "UNAVAILABLE : client disconnected");
  } else if (client != NULL) {
    client->pending_world = ref.generation;
  }
  return true;
}

static bool reply_list(femu_server_t *srv, femu_server_route_reply_t *reply) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 1024U);
  (void)femu_sbuf_puts(&b, "{\"worlds\":[");
  bool first = true;
  for (size_t i = 0U; srv->worlds != NULL && i < srv->worlds->cap; i++) {
    if (!femu_world_may_run(srv->worlds->states[i], false)) continue;
    (void)femu_sbuf_puts(&b, first ? "{" : ",{");
    first = false;
    put_world(&b, &srv->worlds->rows[i], "live");
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_puts(&b, "]}");
  return world_reply(srv, reply, 200U, "OK", &b);
}

/* `w<generation>`, as `put_world` writes it; generation 0, which names nothing, for any other text. */
static femu_world_ref_t read_id(femu_slice_t id) {
  femu_world_ref_t ref = {0U};
  if (id.len < 2U || id.ptr[0] != 'w' || id.ptr[1] == '0') return ref;
  if (!femu_svc_parse_u64_strict(femu_slice_from_bytes(id.ptr + 1U, id.len - 1U), &ref.generation)) ref.generation = 0U;
  return ref;
}

bool femu_worlds_control_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok, femu_i128_t now,
                               femu_server_route_reply_t *reply) {
  (void)control_token_ok; /* The server's admission already required it where the control API does. */
  (void)now;
  static const char k_collection[] = "/v1/worlds";
  const size_t n = sizeof(k_collection) - 1U;
  femu_slice_t path = req->path_raw;
  bool ours = femu_svc_prefix(path.ptr, path.len, (const uint8_t *)k_collection, n);
  bool collection = ours && path.len == n;
  bool item = ours && path.len > n + 1U && path.ptr[n] == '/';
  uint32_t route = femu_world_route(collection, item, srv->world_parent != NULL,
                                    femu_slice_eq(req->method, femu_slice_from_cstr("GET")),
                                    femu_slice_eq(req->method, femu_slice_from_cstr("POST")),
                                    femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")));
  if (route == FEMU_WORLD_ROUTE_NONE) return false;
  reply->content_type = "application/json";
  /* The answer to a creation holds secrets, and every answer is out of date as soon as a test ends. */
  reply->headers[reply->header_count++] =
      (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("no-store")};
  if (route == FEMU_WORLD_ROUTE_CREATE) return reply_create(srv, req, reply);
  if (route == FEMU_WORLD_ROUTE_LIST) return reply_list(srv, reply);
  if (route == FEMU_WORLD_ROUTE_METHOD) {
    reply->headers[reply->header_count++] =
        (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr(collection ? "GET, POST" : "GET, DELETE")};
    return world_error(srv, reply, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED");
  }
  if (route == FEMU_WORLD_ROUTE_MISSING) return world_error(srv, reply, 404U, "Not Found", "NOT_FOUND");

  femu_world_ref_t ref = read_id(femu_slice_from_bytes(path.ptr + n + 1U, path.len - n - 1U));
  size_t i = find_world(srv, ref);
  bool live = srv->worlds != NULL && i < srv->worlds->cap;
  uint64_t last = srv->worlds != NULL ? srv->worlds->last_generation : 0U;
  bool spent = femu_world_handle_spent(live, ref.generation, last);
  bool deleting = route == FEMU_WORLD_ROUTE_DELETE;
  if (!live && !(deleting && spent)) return world_error(srv, reply, 404U, "Not Found", "NOT_FOUND : no such world");
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 512U);
  if (deleting) {
    char text[64];
    (void)snprintf(text, sizeof(text), "{\"id\":\"w%llu\",\"state\":\"%s\"}", (unsigned long long)ref.generation, live ? "draining" : "dead");
    (void)femu_sbuf_puts(&b, text);
    if (live) (void)femu_worlds_delete(srv, ref);
  } else {
    (void)femu_sbuf_put_byte(&b, '{');
    put_world(&b, &srv->worlds->rows[i], "live");
    (void)femu_sbuf_put_byte(&b, '}');
  }
  return world_reply(srv, reply, 200U, "OK", &b);
}
