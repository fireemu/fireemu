#include "femu_world_clone.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <dirent.h>
#include <sys/resource.h>
#endif

#include "femu_appcheck.h"
#include "femu_product_registry.h"
#include "femu_ps_service.h"
#include "femu_services_internal.h"
#include "femu_storage_config.h"

/* Room for the connections a world's clients open, on top of its own descriptors. */
#define WORLD_CONNECTION_RESERVE 16U
/* The descriptors looked at when the open ones are counted: far more than a daemon near a usual limit has open. */
#define WORLD_DESCRIPTOR_SCAN 16384U
/* How long the root may wait while a world's loop cannot wake it (the poll backend, Windows). */
#define WORLD_UNWATCHED_WAIT_MS 5

typedef struct {
  uint64_t generation;
  femu_server_t *server; /* NULL in a dead row */
  bool on_stack;         /* One of its turns is running */
  char name[FEMU_WORLD_NAME_MAX + 1U];
} world_row_t;

struct femu_world_set {
  size_t cap;        /* Effective world cap (1..FEMU_WORLDS_HARD_MAX) */
  uint32_t *states;  /* FEMU_WORLD_* of each row (length `cap`) */
  world_row_t *rows; /* Length `cap` */
  uint64_t last_generation;
  size_t next_turn; /* The row the next round begins with */
};

/* --- Turns --- */

typedef struct {
  femu_auth_tenant_context_t tenant;
  femu_ps_service_t *forward;
} world_context_t;

/* A world runs without the file-wide state of a paused request of the parent, which finds it again afterwards. */
static void world_enter(world_row_t *row, world_context_t *saved) {
  row->on_stack = true;
  femu_auth_tenant_suspend(&saved->tenant);
  saved->forward = femu_ps_forward_swap(NULL);
}

static void world_leave(world_row_t *row, const world_context_t *saved) {
  (void)femu_ps_forward_swap(saved->forward);
  femu_auth_tenant_resume(&saved->tenant);
  row->on_stack = false;
}

/* Closes the world to the outside at once. Its memory stays: a turn further out may still look at the row. */
static void world_close(femu_server_t *root, size_t i) {
  struct femu_world_set *set = root->worlds;
  set->states[i] = femu_world_drain(set->states[i]);
  femu_event_loop_del(&root->loop, set->rows[i].server->loop.backend_fd);
  femu_server_close_endpoints(set->rows[i].server);
}

int femu_worlds_turn_begin(femu_server_t *root, int timeout_ms) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return timeout_ms;
  int32_t wait = timeout_ms;
  for (size_t i = 0U; i < set->cap; i++) {
    world_row_t *row = &set->rows[i];
    if (!femu_world_may_run(set->states[i], row->on_stack)) continue;
    world_context_t saved;
    int own = -1;
    world_enter(row, &saved);
    bool running = femu_server_turn_begin(row->server, &own);
    world_leave(row, &saved);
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
  size_t start = set->next_turn;
  set->next_turn = set->cap > 1U ? femu_world_turn_row(start, 1U, set->cap) : 0U;
  for (size_t k = 0U; k < set->cap; k++) {
    size_t i = femu_world_turn_row(start, k, set->cap);
    world_row_t *row = &set->rows[i];
    if (!femu_world_may_run(set->states[i], row->on_stack)) continue;
    world_context_t saved;
    world_enter(row, &saved);
    bool running = femu_server_turn_end(row->server, 0);
    world_leave(row, &saved);
    if (!running) world_close(root, i); /* A fatal error of one world stops that world alone. */
  }
}

static void world_free(struct femu_world_set *set, size_t i) {
  world_row_t *row = &set->rows[i];
  femu_server_destroy(row->server);
  free(row->server);
  memset(row, 0, sizeof(*row));
  set->states[i] = FEMU_WORLD_DEAD;
}

void femu_worlds_reap(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return;
  for (size_t i = 0U; i < set->cap; i++) {
    if (femu_world_may_free(set->states[i], root->nested_pump, root->turn_depth, set->rows[i].on_stack)) world_free(set, i);
  }
}

void femu_worlds_destroy(femu_server_t *root) {
  struct femu_world_set *set = root->worlds;
  if (set == NULL) return;
  for (size_t i = 0U; i < set->cap; i++) {
    if (set->rows[i].server != NULL) world_free(set, i);
  }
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

static uint32_t admit_world(const femu_server_t *root, bool functions_none) {
  const femu_server_config_t *cfg = &root->world_config;
  uint32_t listeners = 1U + (cfg->firestore_disabled ? 0U : 1U) +
                       (!cfg->storage_disabled && cfg->storage_port_enabled ? 1U : 0U);
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) listeners += cfg->product_ports[i].enabled ? 1U : 0U;
  uint64_t limit = descriptor_limit();
  size_t max_worlds = root->worlds != NULL ? root->worlds->cap : femu_worlds_effective_max(cfg->max_worlds);
  return femu_world_admit(root->world_parent != NULL, root->fn_rt != NULL, functions_none, femu_worlds_held(root),
                          max_worlds, descriptors_open(limit), femu_world_descriptors(listeners, WORLD_CONNECTION_RESERVE),
                          limit);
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
  root->worlds = set;
  return true;
}

uint32_t femu_worlds_create(femu_server_t *root, femu_slice_t name, bool functions_none, femu_world_ref_t *out) {
  out->generation = 0U;
  uint32_t admit = admit_world(root, functions_none);
  if (admit != FEMU_WORLD_ADMIT_OK) return admit;
  /* A paused request of the root may have its tenant's store in place of the project's. */
  if (root->nested_pump) return FEMU_WORLD_CREATE_FAILED;
  if (!worlds_ensure_set(root)) return FEMU_WORLD_CREATE_FAILED;
  struct femu_world_set *set = root->worlds;
  size_t i = femu_world_free_row(set->states, set->cap);
  uint64_t generation = femu_world_next_generation(set->last_generation);
  if (i == set->cap || generation == 0U) return FEMU_WORLD_ADMIT_FULL;
  world_row_t *row = &set->rows[i];
  row->server = malloc(sizeof(*row->server));
  if (row->server == NULL) return FEMU_WORLD_CREATE_FAILED;

  set->states[i] = FEMU_WORLD_BUILDING;
  bool rules_ready;
  bool made = femu_server_init_world(row->server, root, &rules_ready);
  bool watched = made && inherit_debug_tokens(row->server, root) &&
                 (row->server->loop.backend_fd < 0 ||
                  femu_event_loop_add(&root->loop, row->server->loop.backend_fd, FEMU_EV_READ, FEMU_WORLD_LOOP_TAG));
  set->states[i] = femu_world_publish(set->states[i], rules_ready, watched);
  if (set->states[i] != FEMU_WORLD_LIVE) {
    if (made) femu_server_destroy(row->server); /* Otherwise its start has cleaned up behind itself. */
    free(row->server);
    memset(row, 0, sizeof(*row));
    return FEMU_WORLD_CREATE_FAILED;
  }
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

static uint16_t storage_port(const femu_server_t *world) {
  if (world->services.storage_disabled) return 0U;
  return world->bound_storage_port != 0U ? world->bound_storage_port : world->bound_firestore_port;
}

static uint16_t auth_port(const femu_server_t *world) { return world->auth_disabled ? 0U : world->bound_http_port; }

/* The members every answer has: the id, the label, the state and where the services listen. Never a secret. */
static void put_world(femu_sbuf_t *b, const world_row_t *row, const char *state) {
  const femu_server_t *world = row->server;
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
  (void)femu_sbuf_put_byte(b, '}');
}

/* `,"NAME":"127.0.0.1:<port>"` for a service the world has. */
static void put_host(femu_sbuf_t *b, const char *name, uint16_t port) {
  if (port == 0U) return;
  (void)femu_sbuf_put_byte(b, ',');
  put_endpoint(b, name, port);
}

/* `STORAGE_EMULATOR_HOST`, a URL that carries the world's own capability when the daemon publishes one. */
static void put_storage_url(femu_sbuf_t *b, const femu_server_t *world) {
  char userinfo[64] = "", text[160];
  if (storage_port(world) == 0U) return;
  if (world->storage_capability_published) (void)snprintf(userinfo, sizeof(userinfo), "fireemu:%s@", world->storage_capability);
  (void)snprintf(text, sizeof(text), ",\"STORAGE_EMULATOR_HOST\":\"http://%s127.0.0.1:%u\"", userinfo, (unsigned)storage_port(world));
  (void)femu_sbuf_puts(b, text);
}

/* The variables the ready file gives for a daemon, with this world's ports and secrets. */
static void put_environment(femu_sbuf_t *b, const femu_server_t *world) {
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
  if (femu_appcheck_is_served(world->services.appcheck)) {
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
                   project, project, project, femu_storage_default_suffix(world->services.storage_settings));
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

/* Reads `{"name"?, "functions"?: "none"}`. Returns what is wrong with it, or NULL. An unknown member is refused: a
 * misspelt `functions` would otherwise look like a daemon that cannot make worlds. */
static const char *read_options(const femu_http1_req_t *req, femu_arena_t *arena, femu_slice_t *name, bool *functions_none) {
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
      if (!femu_slice_eq(text, femu_slice_from_cstr("none"))) return "INVALID_ARGUMENT : functions must be \"none\"; a world cannot run Functions";
      *functions_none = true;
    } else {
      return "INVALID_ARGUMENT : a world takes only \"name\" and \"functions\"";
    }
  }
  return NULL;
}

static bool reply_create(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply) {
  femu_slice_t name = femu_slice_from_bytes(NULL, 0U);
  bool functions_none = false;
  const char *problem = read_options(req, &srv->scratch_arena, &name, &functions_none);
  if (problem != NULL) return world_error(srv, reply, 400U, "Bad Request", problem);
  femu_world_ref_t ref;
  uint32_t made = femu_worlds_create(srv, name, functions_none, &ref);
  static const char *const problems[] = {
      NULL,
      "FAILED_PRECONDITION : this server is itself a world; create worlds on the daemon it was cloned from",
      "FAILED_PRECONDITION : Functions are running and a world cannot run them; pass {\"functions\":\"none\"} to clone the data without them",
      "RESOURCE_EXHAUSTED : the daemon holds as many worlds as it can; delete one first or raise daemon.maxWorlds / FIREEMU_MAX_WORLDS",
      "RESOURCE_EXHAUSTED : another world would come too close to the open file limit; delete one or raise it (ulimit -n)",
  };
  if (made == FEMU_WORLD_CREATE_FAILED) {
    return world_error(srv, reply, 500U, "Internal Server Error", "INTERNAL : the world could not be created; nothing was left behind");
  }
  uint16_t status = (uint16_t)femu_world_admit_status(made);
  if (made != FEMU_WORLD_ADMIT_OK) {
    return world_error(srv, reply, status, status == 409U ? "Conflict" : "Too Many Requests", problems[made]);
  }
  const world_row_t *row = &srv->worlds->rows[find_world(srv, ref)];
  femu_sbuf_t b;
  femu_sbuf_init(&b, &srv->scratch_arena, 2048U);
  (void)femu_sbuf_put_byte(&b, '{');
  put_world(&b, row, "live");
  (void)femu_sbuf_puts(&b, ",\"controlToken\":\"");
  (void)femu_sbuf_puts(&b, row->server->control_token);
  (void)femu_sbuf_puts(&b, "\",");
  put_environment(&b, row->server);
  (void)femu_sbuf_put_byte(&b, '}');
  /* A caller that never learns the id could not delete the world. */
  if (b.oom) (void)femu_worlds_delete(srv, ref);
  return world_reply(srv, reply, status, "Created", &b);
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
  if (route == FEMU_WORLD_ROUTE_METHOD) return world_error(srv, reply, 405U, "Method Not Allowed", "METHOD_NOT_ALLOWED");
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
