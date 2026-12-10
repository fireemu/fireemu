#include "femu_auth_internal.h"

#include <string.h>

#include "femu_control_sessions.h"

/* Another project served by the same daemon (a session of the control API, `femu_control_sessions.h`; reference
 * `fireemu-core-session/src/tenancy.rs`, identity_toolkit.rs `request_project` 3388-3411 and `api_key_project`
 * 3477-3501): an Auth request for it runs in that project's own store.
 *
 * The request's project is its path's (`.../projects/{p}/...`), else the project that declared its API key, else the
 * daemon's. A project other than the daemon's that a session registered runs with `svc->auth_store` swapped for a
 * fork view of the store the session's row owns (`femu_sessions_auth_store`): taking it costs the same whatever the
 * session holds, and what the request changed is adopted back into the row when it leaves. The first request of
 * such a project copies the daemon's configuration (the session copies the sign-in baseline, as `POST /v1/sessions`
 * does in the reference). A path naming a project no session registered keeps the daemon's store, as before. The
 * scope never outlives one request and the service is single-threaded; a fork view keeps the nodes it reads alive
 * even when the session is reset, restored or removed before it leaves. */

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
  (void)arena;
  femu_btree_init(out);
  femu_session_registry_t *reg = (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
  const femu_cow_btree_t *owned = reg != NULL ? femu_sessions_auth_store(reg, project) : NULL;
  if (owned == NULL) return false;
  femu_btree_fork_view(owned, out);
  /* A project's first request starts from the daemon's configuration (`upsert` copies the bytes). */
  bool ok = true;
  for (size_t i = 0U; ok && out->entry_count == 0U && i < auth_config_store_key_count(); i++) {
    femu_slice_t k = femu_slice_from_cstr(auth_config_store_key_at(i)), v;
    if (femu_btree_get(&svc->auth_store, k, &v)) ok = femu_btree_upsert(out, k, v, NULL) == FEMU_STORE_OK;
  }
  if (!ok) femu_btree_destroy(out);
  return ok;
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

bool auth_project_leave(femu_services_t *svc, auth_project_scope_t *scope, femu_arena_t *arena) {
  (void)arena;
  if (!scope->active) return true;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->daemon_store;
  scope->active = false;
  /* Every write moves the version; an untouched store writes nothing back. */
  femu_session_registry_t *reg = (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
  femu_cow_btree_t *owned = reg != NULL ? femu_sessions_auth_store(reg, scope->project) : NULL;
  if (tree.commit_version != scope->installed_version && owned != NULL) {
    femu_btree_adopt_fork(owned, &tree);
  } else {
    femu_btree_destroy(&tree);
  }
  return true;
}

bool auth_project_api_key_registered(const femu_services_t *svc, femu_slice_t key) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  return reg != NULL && femu_sessions_project_of_api_key(reg, key) != NULL;
}
