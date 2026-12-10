#include "femu_auth_internal.h"

#include <string.h>

#include "femu_control_sessions.h"

/* Another project served by the same daemon (a session of the control API, `femu_control_sessions.h`; reference
 * `fireemu-core-session/src/tenancy.rs`, identity_toolkit.rs `request_project` 3388-3411 and `api_key_project`
 * 3477-3501): an Auth request for it runs in that project's own store.
 *
 * The request's project is its path's (`.../projects/{p}/...`), else the project that declared its API key, else the
 * daemon's. A project other than the daemon's that a session registered runs with `svc->auth_store` swapped for a
 * store built from the keys `pj/<project>/` of the daemon's store; what the request changed is written back when it
 * leaves. The first request of such a project copies the daemon's configuration (the session copies the sign-in
 * baseline, as `POST /v1/sessions` does in the reference). A path naming a project no session registered keeps the
 * daemon's store, as before. The scope never outlives one request and the service is single-threaded. */

static const char kDataPrefix[] = "pj/";

static bool pj_is(femu_slice_t s, const char *text) {
  return femu_slice_eq(s, femu_slice_from_cstr(text));
}

/* The project the path names: `[identitytoolkit.googleapis.com/|securetoken.googleapis.com/]{v1,v2,admin/v2,
 * emulator/v1}/projects/{p}...` (`routes::scoped_target`). */
static femu_slice_t pj_path_project(const femu_rest_path_t *rp) {
  for (size_t i = 0U; i + 1U < rp->segment_count && i <= 3U; i++) {
    if (pj_is(rp->segments[i], "projects") && rp->segments[i + 1U].len > 0U) return rp->segments[i + 1U];
  }
  return femu_slice_from_bytes(NULL, 0U);
}

/* `pj/<project>/` to `pj/<project>0`: a project ID never holds a slash (the registry checks it). */
static bool pj_range(femu_arena_t *arena, femu_slice_t project, femu_slice_t *lo, femu_slice_t *hi) {
  size_t p = sizeof(kDataPrefix) - 1U;
  uint8_t *a = (uint8_t *)femu_arena_alloc(arena, p + project.len + 1U);
  uint8_t *b = (uint8_t *)femu_arena_alloc(arena, p + project.len + 1U);
  if (a == NULL || b == NULL) return false;
  memcpy(a, kDataPrefix, p);
  if (project.len > 0U) memcpy(a + p, project.ptr, project.len);
  memcpy(b, a, p + project.len);
  a[p + project.len] = (uint8_t)'/';
  b[p + project.len] = (uint8_t)'0';
  *lo = femu_slice_from_bytes(a, p + project.len + 1U);
  *hi = femu_slice_from_bytes(b, p + project.len + 1U);
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_cow_btree_t *into;
  size_t strip;
  bool failed;
  size_t count;
} pj_copy_t;

static bool pj_copy_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  pj_copy_t *c = (pj_copy_t *)ctx;
  femu_slice_t k = femu_svc_arena_dup(c->arena, femu_slice_from_bytes(key.ptr + c->strip, key.len - c->strip));
  femu_slice_t v = femu_svc_arena_dup(c->arena, val);
  if ((k.ptr == NULL && k.len > 0U) || (v.ptr == NULL && val.len > 0U) || femu_btree_upsert(c->into, k, v, NULL) != FEMU_STORE_OK) {
    c->failed = true;
    return false;
  }
  c->count++;
  return true;
}

/* The project a request is for, when it is a registered project other than `default_project_id`. */
static femu_slice_t pj_selected(const femu_services_t *svc, const femu_rest_path_t *rp, const femu_qparams_t *qp,
                                femu_slice_t default_project_id) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  if (reg == NULL) return none;
  femu_slice_t project = pj_path_project(rp);
  if (project.ptr == NULL) {
    femu_slice_t key;
    if (!femu_svc_get_qparam(qp, "key", &key) || key.len == 0U) return none;
    const char *owner = femu_sessions_project_of_api_key(reg, key);
    if (owner == NULL) return none;
    project = femu_slice_from_cstr(owner);
  }
  if (femu_slice_eq(project, default_project_id) || !femu_sessions_has_project(reg, project)) return none;
  return project;
}

bool auth_project_build_store(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_cow_btree_t *out) {
  femu_btree_init(out);
  femu_slice_t lo, hi;
  if (!pj_range(arena, project, &lo, &hi)) return false;
  pj_copy_t copy = {arena, out, lo.len, false, 0U};
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, lo};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, hi};
  (void)femu_btree_range_scan(&svc->auth_store, from, to, false, 0U, 0U, pj_copy_cb, &copy);
  /* A project's first request starts from the daemon's configuration. */
  for (size_t i = 0U; !copy.failed && copy.count == 0U && i < auth_config_store_key_count(); i++) {
    femu_slice_t k = femu_slice_from_cstr(auth_config_store_key_at(i)), v;
    if (femu_btree_get(&svc->auth_store, k, &v)) {
      femu_slice_t dup = femu_svc_arena_dup(arena, v);
      copy.failed = (dup.ptr == NULL && v.len > 0U) || femu_btree_upsert(out, k, dup, NULL) != FEMU_STORE_OK;
    }
  }
  if (copy.failed) femu_btree_destroy(out);
  return !copy.failed;
}

bool auth_project_enter(femu_services_t *svc,
                        const femu_rest_path_t *rp,
                        const femu_qparams_t *qp,
                        femu_slice_t default_project_id,
                        femu_arena_t *arena,
                        auth_project_scope_t *scope) {
  memset(scope, 0, sizeof(*scope));
  femu_slice_t project = pj_selected(svc, rp, qp, default_project_id);
  if (project.ptr == NULL) return true;
  femu_cow_btree_t tree;
  if (!auth_project_build_store(svc, project, arena, &tree)) return false;
  scope->daemon_store = svc->auth_store;
  svc->auth_store = tree;
  scope->installed_version = svc->auth_store.commit_version;
  scope->project = femu_svc_arena_dup(arena, project);
  scope->active = scope->project.ptr != NULL;
  if (!scope->active) {
    svc->auth_store = scope->daemon_store;
    femu_btree_destroy(&tree);
    return false;
  }
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *keys;
  size_t count;
  size_t cap;
  bool failed;
} pj_keys_t;

static bool pj_keys_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)val;
  pj_keys_t *k = (pj_keys_t *)ctx;
  if (k->count == k->cap) {
    size_t cap = k->cap == 0U ? 32U : k->cap * 2U;
    femu_slice_t *keys = (femu_slice_t *)femu_arena_alloc(k->arena, cap * sizeof(femu_slice_t));
    if (keys == NULL) {
      k->failed = true;
      return false;
    }
    if (k->count > 0U) memcpy(keys, k->keys, k->count * sizeof(femu_slice_t));
    k->keys = keys;
    k->cap = cap;
  }
  k->keys[k->count] = femu_svc_arena_dup(k->arena, key);
  if (k->keys[k->count].ptr == NULL && key.len > 0U) {
    k->failed = true;
    return false;
  }
  k->count++;
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_cow_btree_t *into;
  femu_slice_t prefix;
  bool failed;
} pj_back_t;

static bool pj_back_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  pj_back_t *b = (pj_back_t *)ctx;
  uint8_t *k = (uint8_t *)femu_arena_alloc(b->arena, b->prefix.len + key.len + 1U);
  femu_slice_t v = femu_svc_arena_dup(b->arena, val);
  if (k == NULL || (v.ptr == NULL && val.len > 0U)) {
    b->failed = true;
    return false;
  }
  memcpy(k, b->prefix.ptr, b->prefix.len);
  if (key.len > 0U) memcpy(k + b->prefix.len, key.ptr, key.len);
  if (femu_btree_upsert(b->into, femu_slice_from_bytes(k, b->prefix.len + key.len), v, NULL) != FEMU_STORE_OK) {
    b->failed = true;
    return false;
  }
  return true;
}

bool auth_project_leave(femu_services_t *svc, auth_project_scope_t *scope, femu_arena_t *arena) {
  if (!scope->active) return true;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->daemon_store;
  scope->active = false;
  bool ok = true;
  /* Every write moves the version; an untouched store writes nothing back. */
  if (tree.commit_version != scope->installed_version) {
    femu_slice_t lo, hi;
    ok = pj_range(arena, scope->project, &lo, &hi);
    pj_keys_t old_keys = {arena, NULL, 0U, 0U, false};
    if (ok) {
      femu_range_bound_t from = {FEMU_BOUND_INCLUDED, lo};
      femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, hi};
      (void)femu_btree_range_scan(&svc->auth_store, from, to, false, 0U, 0U, pj_keys_cb, &old_keys);
      ok = !old_keys.failed;
    }
    if (ok) {
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      for (size_t i = 0U; ok && i < old_keys.count; i++) ok = femu_btree_remove(&staged, old_keys.keys[i], NULL) == FEMU_STORE_OK;
      pj_back_t back = {arena, &staged, lo, false};
      if (ok) {
        femu_range_bound_t all = {FEMU_BOUND_UNBOUNDED, femu_slice_from_bytes(NULL, 0U)};
        (void)femu_btree_range_scan(&tree, all, all, false, 0U, 0U, pj_back_cb, &back);
        ok = !back.failed;
      }
      if (ok) {
        femu_btree_adopt_fork(&svc->auth_store, &staged);
      } else {
        femu_btree_destroy(&staged);
      }
    }
  }
  femu_btree_destroy(&tree);
  return ok;
}

bool auth_project_api_key_registered(const femu_services_t *svc, femu_slice_t key) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  return reg != NULL && femu_sessions_project_of_api_key(reg, key) != NULL;
}
