#include "femu_auth_view.h"

#include "femu_auth_internal.h"

/* See `femu_auth_view.h`. The key shapes are those of `femu_auth_tenant.c` (its header comment); the suites of
 * test/test_strict_storage_6.inc drive every answer here through Auth's own routes, so a change of a shape there
 * fails them. */

#define VIEW_TENANT_ID_MAX 128U

static const char kViewLivePrefix[] = "tenant/";
static const char kViewDeletedPrefix[] = "tgone/";
static const char kViewDataPrefix[] = "tn/";

/* A name a tenant can have (`tn_id_ok`): 1 to 128 letters, digits and hyphens. No other name reaches a store key. */
static bool view_tenant_id_ok(femu_slice_t id) {
  if (id.len == 0U || id.len > VIEW_TENANT_ID_MAX) return false;
  for (size_t i = 0U; i < id.len; i++) {
    uint8_t c = id.ptr[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok) return false;
  }
  return true;
}

/* `<prefix><id>` and, with `rest`, `/<rest>`; `{NULL, 0}` when the arena is exhausted. */
static femu_slice_t view_key(femu_arena_t *arena, const char *prefix, femu_slice_t id, const femu_slice_t *rest) {
  size_t p = strlen(prefix);
  size_t extra = rest != NULL ? 1U + rest->len : 0U;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, p + id.len + extra + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, prefix, p);
  memcpy(buf + p, id.ptr, id.len);
  if (rest != NULL) {
    buf[p + id.len] = (uint8_t)'/';
    memcpy(buf + p + id.len + 1U, rest->ptr, rest->len); /* `rest` is a non-empty account key */
  }
  return femu_slice_from_bytes(buf, p + id.len + extra);
}

static bool view_has(const femu_services_t *svc, const char *prefix, femu_slice_t id, femu_arena_t *arena) {
  femu_slice_t key = view_key(arena, prefix, id, NULL);
  femu_slice_t stored;
  return key.ptr != NULL && femu_btree_get(&svc->auth_store, key, &stored);
}

femu_auth_view_tenant_t femu_auth_view_tenant(const femu_services_t *svc, femu_slice_t tenant, femu_arena_t *arena) {
  if (!view_tenant_id_ok(tenant)) return FEMU_AUTH_VIEW_TENANT_UNKNOWN;
  if (view_has(svc, kViewLivePrefix, tenant, arena)) return FEMU_AUTH_VIEW_TENANT_LIVE;
  if (view_has(svc, kViewDeletedPrefix, tenant, arena)) return FEMU_AUTH_VIEW_TENANT_DELETED;
  return FEMU_AUTH_VIEW_TENANT_UNKNOWN;
}

/* The stored record of `uid` in the tenant's own keys: `*out_found` says whether there is one. `false`: unreadable. */
static bool view_tenant_account(const femu_services_t *svc, femu_slice_t tenant, femu_slice_t uid, femu_arena_t *arena,
                                bool *out_found, auth_user_rec_t *out) {
  *out_found = false;
  if (uid.len == 0U) return true;
  femu_slice_t inner = auth_uid_key(arena, uid);
  if (inner.ptr == NULL) return false;
  femu_slice_t key = view_key(arena, kViewDataPrefix, tenant, &inner);
  if (key.ptr == NULL) return false;
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, key, &stored)) return true;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  femu_json_val_t parsed;
  if (copy.ptr == NULL || femu_json_parse(copy, arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT) return false;
  parse_stored_user(&parsed, out);
  *out_found = true;
  return true;
}

femu_auth_view_account_t femu_auth_view_account(const femu_services_t *svc,
                                                femu_slice_t tenant,
                                                femu_slice_t uid,
                                                femu_arena_t *arena) {
  bool found = false;
  auth_user_rec_t account;
  memset(&account, 0, sizeof(account));
  if (tenant.len == 0U) {
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &account, NULL)) return FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE;
  } else {
    /* Only a tenant that exists has accounts; a deleted one's keys are gone with it. */
    if (femu_auth_view_tenant(svc, tenant, arena) != FEMU_AUTH_VIEW_TENANT_LIVE) return FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN;
    if (!view_tenant_account(svc, tenant, uid, arena, &found, &account)) return FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE;
  }
  if (!found) return FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN;
  return account.disabled ? FEMU_AUTH_VIEW_ACCOUNT_DISABLED : FEMU_AUTH_VIEW_ACCOUNT_ACTIVE;
}

bool femu_auth_view_tenant_claim_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena) {
  /* A `firebase.tenant` that is no string names no tenant (`JsonValue::as_str` in `rules.rs`, `storage.rs` and
   * `validate_token_claims`): the token is the project's, and its epoch is the project's to judge. */
  const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *tenant = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  if (tenant != NULL && tenant->kind != FEMU_JSON_STRING) return true;
  return femu_auth_token_tenant_admitted(svc, claims, arena);
}

bool femu_auth_view_project_epoch_holds(const femu_services_t *svc, const femu_json_val_t *claims) {
  return auth_session_epoch_holds(svc, claims);
}

bool femu_auth_view_session_key_ensure(femu_services_t *svc) {
  return auth_session_key_ensure(svc);
}

bool femu_auth_view_reply_identity_error(femu_arena_t *arena,
                                         uint16_t status,
                                         const char *reason,
                                         const char *message,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  return auth_reply_identity_error(arena, status, reason, message, out_status, out_reason, out_content_type, out_body);
}
