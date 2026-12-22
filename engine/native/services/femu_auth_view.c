#include "femu_auth_view.h"
#include "femu_bearer_scan.h"
#include "femu_auth_stored_json.h"

#include "femu_auth_internal.h"
#include "femu_auth_tenant_scan.h"
#include "femu_auth_extra_scan.h"

_Static_assert(FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE == FEMU_AUTH_VIEW_UNREADABLE && FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN == FEMU_AUTH_VIEW_UNKNOWN &&
                   FEMU_AUTH_VIEW_ACCOUNT_DISABLED == FEMU_AUTH_VIEW_DISABLED && FEMU_AUTH_VIEW_ACCOUNT_ACTIVE == FEMU_AUTH_VIEW_ACTIVE,
               "the verdicts of femu_auth_view_account_verdict");

/* See `femu_auth_view.h`. The key shapes are those of `femu_auth_tenant.c` (its header comment); the suites of
 * test/test_strict_storage_6.inc drive every answer here through Auth's own routes, so a change of a shape there
 * fails them. */

static const char kViewLivePrefix[] = "tenant/";
static const char kViewDeletedPrefix[] = "tgone/";
static const char kViewDataPrefix[] = "tn/";

/* `<prefix><id>` and, with `rest`, `/<rest>`; `{NULL, 0}` when the arena is exhausted. */
static femu_slice_t view_key(femu_arena_t *arena, const char *prefix, femu_slice_t id, const femu_slice_t *rest) {
  size_t p = strlen(prefix);
  size_t space = femu_auth_scope_space(p, id.len, rest != NULL, rest != NULL ? rest->len : 0U, SIZE_MAX);
  if (space == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, space);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text((const uint8_t *)prefix, p, id.ptr, id.len, buf, space);
  if (rest != NULL) femu_auth_scope_tail(buf + p + id.len, rest->ptr, rest->len);
  return femu_slice_from_bytes(buf, space - 1U);
}

static bool view_has(const femu_services_t *svc, const char *prefix, femu_slice_t id, femu_arena_t *arena) {
  femu_slice_t key = view_key(arena, prefix, id, NULL);
  femu_slice_t stored;
  return key.ptr != NULL && femu_btree_get(&svc->auth_store, key, &stored);
}

femu_auth_view_tenant_t femu_auth_view_tenant(const femu_services_t *svc, femu_slice_t tenant, femu_arena_t *arena) {
  if (!femu_auth_tenant_id_ok(tenant.ptr, tenant.len)) return FEMU_AUTH_VIEW_TENANT_UNKNOWN;
  if (view_has(svc, kViewLivePrefix, tenant, arena)) return FEMU_AUTH_VIEW_TENANT_LIVE;
  if (view_has(svc, kViewDeletedPrefix, tenant, arena)) return FEMU_AUTH_VIEW_TENANT_DELETED;
  return FEMU_AUTH_VIEW_TENANT_UNKNOWN;
}

/* The stored record of `uid` in the tenant's own keys: `*out_found` says whether there is one. `false`: unreadable. */
static bool view_tenant_account(const femu_services_t *svc, femu_slice_t tenant, femu_slice_t uid, femu_arena_t *arena,
                                bool *out_found, auth_user_rec_t *out) {
  *out_found = false;
  femu_slice_t inner = auth_uid_key(arena, uid);
  if (inner.ptr == NULL) return false;
  femu_slice_t key = view_key(arena, kViewDataPrefix, tenant, &inner);
  if (key.ptr == NULL) return false;
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, key, &stored)) return true;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  femu_json_val_t parsed;
  bool read = copy.ptr != NULL && femu_auth_parse_stored_user(copy, arena, &parsed) == FEMU_JSON_OK;
  if (!femu_auth_record_readable(read, read && parsed.kind == FEMU_JSON_OBJECT)) return false;
  parse_stored_user(&parsed, out);
  *out_found = true;
  return true;
}

femu_auth_view_account_t femu_auth_view_account(const femu_services_t *svc,
                                                femu_slice_t tenant,
                                                femu_slice_t uid,
                                                const int64_t *auth_time,
                                                femu_arena_t *arena) {
  bool found = false, live = false, readable;
  auth_user_rec_t account;
  memset(&account, 0, sizeof(account));
  bool given = tenant.len > 0U;
  if (!given) {
    readable = load_user_by_uid(&svc->auth_store, uid, arena, &found, &account, NULL);
  } else {
    /* Only a tenant that exists has accounts; a deleted one's keys are gone with it. */
    live = femu_auth_view_tenant(svc, tenant, arena) == FEMU_AUTH_VIEW_TENANT_LIVE;
    readable = femu_auth_scope_read(live, uid.len) && view_tenant_account(svc, tenant, uid, arena, &found, &account);
  }
  bool revoked = femu_bearer_revoked(auth_time != NULL, account.has_valid_since, account.valid_since_sec,
                                     auth_time ? *auth_time : 0);
  return (femu_auth_view_account_t)femu_auth_view_account_verdict(given, live, uid.len == 0U, readable, found,
                                                                  account.disabled || revoked);
}

bool femu_auth_view_tenant_claim_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena) {
  /* A `firebase.tenant` that is no string names no tenant (`JsonValue::as_str` in `rules.rs`, `storage.rs` and
   * `validate_token_claims`): the token is the project's. */
  const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *tenant = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  bool text = tenant != NULL && tenant->kind == FEMU_JSON_STRING;
  uint32_t mode = femu_auth_scope_claim(tenant == NULL || tenant->kind == FEMU_JSON_NULL, text, text ? tenant->u.str_val.len : 0U, true);
  return mode == FEMU_AUTH_CLAIM_PROJECT || femu_auth_token_tenant_admitted(svc, claims, arena);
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
