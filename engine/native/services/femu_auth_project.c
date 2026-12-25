#include "femu_auth_internal.h"

#include <string.h>

#include "femu_control_sessions.h"
#include "femu_auth_project_scan.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_token_scan.h"

_Static_assert(FEMU_PJ_EMPTY == FEMU_PJ_M_NONE && FEMU_PJ_OTHER == FEMU_PJ_M_OTHER, "one code for empty and other texts");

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

/* A word of the tables below and its code in femu_auth_project_scan.h. */
typedef struct {
  const char *text;
  uint8_t code;
} pj_word_t;

static femu_slice_t pj_path_project(const femu_rest_path_t *rp) {
  size_t limit = femu_auth_project_limit(rp->segment_count);
  for (size_t i = 0U; i < limit; i++) {
    if (femu_auth_text_is(rp->segments[i].ptr, rp->segments[i].len, (const uint8_t *)"projects", 8U) &&
        rp->segments[i + 1U].len > 0U) {
      return rp->segments[i + 1U];
    }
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
  bool same = femu_auth_text_is(project.ptr, project.len, default_project_id.ptr, default_project_id.len);
  return femu_auth_project_named(same, !same && femu_sessions_has_project(reg, project)) ? project : none;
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
                        femu_slice_t target,
                        auth_project_scope_t *scope) {
  memset(scope, 0, sizeof(*scope));
  scope->prev_active_project = svc->auth_active_project;
  scope->prev_named_project_active = svc->auth_named_project_active;
  svc->auth_active_project = target.len != 0U ? target : default_project_id;
  femu_slice_t project = target;
  if (target.len == 0U) {
    project = pj_selected(svc, req, rp, qp, default_project_id, arena);
  } else {
    const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
    bool same = femu_slice_eq(target, default_project_id);
    if (!femu_auth_project_named(same, reg && femu_sessions_has_project(reg, target))) {
      svc->auth_named_project_active = !same;
      return true;
    }
  }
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
    svc->auth_active_project = scope->prev_active_project;
    svc->auth_named_project_active = scope->prev_named_project_active;
    femu_btree_destroy(&tree);
    return false;
  }
  svc->auth_named_project_active = true;
  svc->auth_active_project = scope->project;
  return true;
}

bool auth_project_leave(femu_services_t *svc, auth_project_scope_t *scope, femu_arena_t *arena) {
  (void)arena;
  svc->auth_active_project = scope->prev_active_project;
  svc->auth_named_project_active = scope->prev_named_project_active;
  if (!scope->active) return true;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->daemon_store;
  scope->active = false;
  /* Every write moves the version; an untouched store writes nothing back. */
  femu_session_registry_t *reg = (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
  femu_cow_btree_t *owned = reg != NULL ? femu_sessions_auth_store(reg, scope->project) : NULL;
  if (femu_auth_project_publish(tree.commit_version, scope->installed_version, owned != NULL)) {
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

static const pj_word_t kPjSegments[] = {
    {"emulator", FEMU_PJ_EMULATOR},
    {"v1", FEMU_PJ_V1},
    {"projects", FEMU_PJ_PROJECTS},
    {"tenants", FEMU_PJ_TENANTS},
    {"identitytoolkit.googleapis.com", FEMU_PJ_HOST},
    {"v2", FEMU_PJ_V2},
    {"admin", FEMU_PJ_ADMIN},
    {"accounts", FEMU_PJ_ACCOUNTS},
    {"config", FEMU_PJ_CONFIG},
    {"oobCodes", FEMU_PJ_OOB_CODES},
    {"verificationCodes", FEMU_PJ_VERIFICATION_CODES},
    {"totpCodes", FEMU_PJ_TOTP_CODES},
    {"oauthIdpConfigs", FEMU_PJ_OAUTH_IDP},
    {"defaultSupportedIdpConfigs", FEMU_PJ_DEFAULT_IDP},
    {"inboundSamlConfigs", FEMU_PJ_SAML},
};

static const pj_word_t kPjMethods[] = {
    {"createSessionCookie", FEMU_PJ_M_SESSION_COOKIE}, {"queryAccounts", FEMU_PJ_M_QUERY_ACCOUNTS},
    {"lookup", FEMU_PJ_M_ACCOUNTS},                    {"batchCreate", FEMU_PJ_M_ACCOUNTS},
    {"batchGet", FEMU_PJ_M_ACCOUNTS},                  {"batchDelete", FEMU_PJ_M_ACCOUNTS},
    {"delete", FEMU_PJ_M_ACCOUNTS},                    {"update", FEMU_PJ_M_ACCOUNTS},
    {"query", FEMU_PJ_M_ACCOUNTS},                     {"sendOobCode", FEMU_PJ_M_ACCOUNTS},
};

/* Exact match for project/tenant-scoped routes in Rust `identity_toolkit/routes.rs` (Pattern::Project, Tenant,
 * ProjectResource, TenantResource) so unknown paths like `/v1/projects/p/noSuchRoute` or `/v1/projects/p/accounts:bad`
 * are NOT treated as project-scoped. The words are read here; the routes are the proved femu_auth_project_scoped. */
bool auth_project_path_has_project(const femu_rest_path_t *rp) {
  /* Each of the first eight segments, then the custom method, gets the code of the first word it equals (the proved
   * femu_auth_text_is): empty and other texts have their own codes. */
  uint8_t codes[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}, method = FEMU_PJ_M_NONE;
  size_t n = rp->segment_count < 8U ? rp->segment_count : 8U;
  for (size_t i = 0U; i <= n; i++) {
    femu_slice_t text = i < n ? rp->segments[i] : rp->custom_method;
    const pj_word_t *table = i < n ? kPjSegments : kPjMethods;
    size_t count = i < n ? sizeof(kPjSegments) / sizeof(kPjSegments[0]) : sizeof(kPjMethods) / sizeof(kPjMethods[0]);
    uint8_t code = text.len == 0U ? FEMU_PJ_EMPTY : FEMU_PJ_OTHER; /* FEMU_PJ_M_NONE and FEMU_PJ_M_OTHER are the same */
    for (size_t w = 0U; w < count && code == FEMU_PJ_OTHER; w++) {
      if (femu_auth_text_is(text.ptr, text.len, (const uint8_t *)table[w].text, strlen(table[w].text))) code = table[w].code;
    }
    if (i < n) codes[i] = code;
    else method = code;
  }
  return femu_auth_project_scoped(codes, rp->segment_count, method);
}

const femu_cow_btree_t *auth_project_store_for_api_key(const femu_services_t *svc, femu_slice_t api_key) {
  const femu_session_registry_t *reg = (const femu_session_registry_t *)svc->profile.auth_sessions;
  if (femu_auth_scope_read(reg != NULL, api_key.len)) {
    const char *owner = femu_sessions_project_of_api_key(reg, api_key);
    if (owner != NULL) {
      femu_cow_btree_t *s = femu_sessions_auth_store((femu_session_registry_t *)reg, femu_slice_from_cstr(owner));
      if (s != NULL) return s;
    }
  }
  return &svc->auth_store;
}
