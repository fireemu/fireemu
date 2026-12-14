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
 * session holds, and what the request changed is adopted back into the row when it leaves.
 * Session registration copies the sign-in baseline before publishing the named store. A path naming an unregistered project keeps the daemon's store for route validation.
 * The scope lasts one request. Its fork keeps the nodes alive through a session reset, restore or removal. */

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
static femu_slice_t pj_selected(const femu_services_t *svc, const femu_http1_req_t *req, const femu_rest_path_t *rp,
                                const femu_qparams_t *qp, femu_slice_t default_project_id, femu_arena_t *arena) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  if (reg == NULL) return none;
  femu_slice_t project = pj_path_project(rp);
  if (project.ptr == NULL) {
    femu_slice_t key;
    if (!auth_resolve_api_key(svc, req, qp, arena, &key) || key.len == 0U) return none;
    const char *owner = femu_sessions_project_of_api_key(reg, key);
    if (owner == NULL) return none;
    project = femu_slice_from_cstr(owner);
  }
  if (femu_slice_eq(project, default_project_id) || !femu_sessions_has_project(reg, project)) return none;
  return project;
}

femu_slice_t auth_project_resolve_target(const femu_services_t *svc,
                                         const femu_http1_req_t *req,
                                         const femu_rest_path_t *rp,
                                         const femu_qparams_t *qp,
                                         femu_slice_t default_project_id,
                                         femu_arena_t *arena) {
  femu_slice_t selected = pj_selected(svc, req, rp, qp, default_project_id, arena);
  return selected.len > 0U ? selected : default_project_id;
}

bool auth_project_build_store(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_cow_btree_t *out) {
  (void)arena;
  femu_btree_init(out);
  femu_session_registry_t *reg = (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
  const femu_cow_btree_t *owned = reg != NULL ? femu_sessions_auth_store(reg, project) : NULL;
  if (owned == NULL) return false;
  femu_btree_fork_view(owned, out);
  return true;
}

bool auth_project_enter(femu_services_t *svc,
                        const femu_http1_req_t *req,
                        const femu_rest_path_t *rp,
                        const femu_qparams_t *qp,
                        femu_slice_t default_project_id,
                        femu_arena_t *arena,
                        auth_project_scope_t *scope) {
  memset(scope, 0, sizeof(*scope));
  svc->auth_active_project = default_project_id;
  femu_slice_t project = pj_selected(svc, req, rp, qp, default_project_id, arena);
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
  svc->auth_named_project_active = true;
  svc->auth_active_project = scope->project;
  return true;
}

bool auth_project_leave(femu_services_t *svc, auth_project_scope_t *scope, femu_arena_t *arena) {
  (void)arena;
  svc->auth_active_project = femu_slice_from_bytes(NULL, 0U);
  if (!scope->active) return true;
  svc->auth_named_project_active = false;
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

bool auth_project_has_named_sessions(const femu_services_t *svc) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  return reg != NULL && femu_sessions_count(reg) > 1U;
}

static bool pj_known_accounts_method(femu_slice_t cm) {
  if (cm.len == 0U) return true;
  static const char *const k_cm[] = {
      "lookup", "batchCreate", "batchGet", "batchDelete", "delete", "update", "query", "sendOobCode",
  };
  for (size_t i = 0U; i < sizeof(k_cm) / sizeof(k_cm[0]); i++) {
    if (pj_is(cm, k_cm[i])) return true;
  }
  return false;
}

static bool pj_known_v2_idp_collection(femu_slice_t seg) {
  return pj_is(seg, "oauthIdpConfigs") || pj_is(seg, "defaultSupportedIdpConfigs") || pj_is(seg, "inboundSamlConfigs");
}

static bool pj_known_emulator_tenant_resource(femu_slice_t seg) {
  return pj_is(seg, "accounts") || pj_is(seg, "oobCodes") ||
         pj_is(seg, "verificationCodes") || pj_is(seg, "totpCodes");
}

static bool pj_known_emulator_resource(femu_slice_t seg) {
  return pj_is(seg, "config") || pj_known_emulator_tenant_resource(seg);
}

/* Exact match for project/tenant-scoped routes in Rust `identity_toolkit/routes.rs` (Pattern::Project, Tenant,
 * ProjectResource, TenantResource) so unknown paths like `/v1/projects/p/noSuchRoute` or `/v1/projects/p/accounts:bad`
 * are NOT treated as project-scoped. */
bool auth_project_path_has_project(const femu_rest_path_t *rp) {
  if (rp->segment_count < 4U) return false;
  const femu_slice_t *s = rp->segments;
  /* emulator/v1/projects/{p}... */
  if (pj_is(s[0], "emulator") && pj_is(s[1], "v1") && pj_is(s[2], "projects") &&
      s[3].len > 0U && rp->custom_method.len == 0U) {
    if (rp->segment_count == 5U) return pj_known_emulator_resource(s[4]);
    if (rp->segment_count == 7U && pj_is(s[4], "tenants") && s[5].len > 0U) return pj_known_emulator_tenant_resource(s[6]);
    return false;
  }
  if (!pj_is(s[0], "identitytoolkit.googleapis.com")) return false;
  /* v1/projects/{p}... */
  if (pj_is(s[1], "v1") && pj_is(s[2], "projects") && s[3].len > 0U) {
    if (rp->segment_count == 4U) {
      return pj_is(rp->custom_method, "createSessionCookie") || pj_is(rp->custom_method, "queryAccounts");
    }
    if (rp->segment_count == 5U && pj_is(s[4], "accounts")) {
      return pj_known_accounts_method(rp->custom_method);
    }
    if (rp->segment_count == 6U && pj_is(s[4], "tenants") && s[5].len > 0U) {
      return pj_is(rp->custom_method, "createSessionCookie");
    }
    if (rp->segment_count == 7U && pj_is(s[4], "tenants") && s[5].len > 0U && pj_is(s[6], "accounts")) {
      return pj_known_accounts_method(rp->custom_method);
    }
    return false;
  }
  /* v2/projects/{p}... */
  if (pj_is(s[1], "v2") && pj_is(s[2], "projects") && s[3].len > 0U) {
    if (rp->custom_method.len != 0U) return false;
    if (rp->segment_count == 5U) {
      return pj_is(s[4], "tenants") || pj_is(s[4], "config") || pj_known_v2_idp_collection(s[4]);
    }
    if (rp->segment_count == 6U) {
      return (pj_is(s[4], "tenants") || pj_known_v2_idp_collection(s[4])) && s[5].len > 0U;
    }
    if (rp->segment_count == 7U && pj_is(s[4], "tenants") && s[5].len > 0U) {
      return pj_known_v2_idp_collection(s[6]);
    }
    if (rp->segment_count == 8U && pj_is(s[4], "tenants") && s[5].len > 0U && s[7].len > 0U) {
      return pj_known_v2_idp_collection(s[6]);
    }
    return false;
  }
  /* admin/v2/projects/{p}... */
  if (rp->segment_count >= 5U && pj_is(s[1], "admin") && pj_is(s[2], "v2") && pj_is(s[3], "projects") &&
      s[4].len > 0U && rp->custom_method.len == 0U) {
    if (rp->segment_count == 6U) {
      return pj_is(s[5], "config") || pj_known_v2_idp_collection(s[5]);
    }
    if (rp->segment_count == 7U) {
      return pj_known_v2_idp_collection(s[5]) && s[6].len > 0U;
    }
    return false;
  }
  /* identitytoolkit.googleapis.com/emulator/v1/projects/{p}... */
  if (rp->segment_count >= 5U && pj_is(s[1], "emulator") && pj_is(s[2], "v1") && pj_is(s[3], "projects") &&
      s[4].len > 0U && rp->custom_method.len == 0U) {
    if (rp->segment_count == 6U) return pj_known_emulator_resource(s[5]);
    if (rp->segment_count == 8U && pj_is(s[5], "tenants") && s[6].len > 0U) return pj_known_emulator_tenant_resource(s[7]);
    return false;
  }
  return false;
}

const femu_cow_btree_t *auth_project_store_for_api_key(const femu_services_t *svc, femu_slice_t api_key) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  if (reg != NULL && api_key.len > 0U) {
    const char *owner = femu_sessions_project_of_api_key(reg, api_key);
    if (owner != NULL) {
      femu_cow_btree_t *s = femu_sessions_auth_store((femu_session_registry_t *)reg, femu_slice_from_cstr(owner));
      if (s != NULL) return s;
    }
  }
  return &svc->auth_store;
}
