/* --- Public Auth HTTP/1.1 Dispatcher --- */
#include "femu_auth_blocking.h"

static uint8_t auth_sign_in_token_mask(const femu_services_t *svc) {
  if (svc->on_auth_blocking_policy)
    return svc->on_auth_blocking_policy(svc->trigger_ctx, 1U /* beforeSignIn */, NULL, NULL);
  const femu_profile_t *p = &svc->profile;
  bool restrict_tokens = p->auth_blocking_forward_present;
  uint8_t id = femu_auth_blocking_token_allowed(1U, 1U, restrict_tokens, p->auth_blocking_forward_id_token);
  uint8_t access = femu_auth_blocking_token_allowed(1U, 1U, restrict_tokens, p->auth_blocking_forward_access_token);
  uint8_t refresh = femu_auth_blocking_token_allowed(1U, 1U, restrict_tokens, p->auth_blocking_forward_refresh_token);
  return id | (access << 1U) | (refresh << 2U);
}

/* Verification codes bypass manifest-only SMS hooks. An explicit Admin trigger opts in. */
static bool auth_before_sms(femu_services_t *svc, femu_slice_t phone, femu_i128_t now, femu_arena_t *arena,
                            uint16_t *out_status, const char **out_reason, const char **out_content_type,
                            femu_slice_t *out_body) {
  if (!femu_auth_sms_hook_available(svc->profile.kind == FEMU_PROFILE_STRICT, svc->on_auth_blocking != NULL,
                                    svc->auth_named_project_active)) return true;
  femu_auth_blocking_config_t api;
  if (!femu_auth_blocking_config(svc, 3U, arena, &api)) {
    (void)auth_reply_oom(arena, AUTH_OUT);
    return false;
  }
  if (!api.name.len) return true;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 192U);
  (void)femu_sbuf_puts(&b, "{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSendSms\",\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&b, phone);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t ctx;
  if (!femu_sbuf_finish_arena(&b, &ctx)) {
    (void)auth_reply_oom(arena, AUTH_OUT);
    return false;
  }
  return auth_run_blocking_hook_classified(svc, 3U, NULL, ctx, now, arena, NULL, NULL, NULL, NULL, AUTH_OUT);
}

/* --- Extra Routes (`femu_auth_internal.h`) ---
 * Each file that adds Auth routes owns one entry; an entry declines what it does not serve, so the routes below
 * answer everything no entry takes. Keep one entry per line, each file's line apart from the others. */
static const femu_auth_route_fn_t k_auth_extra_routes[] = {
    femu_auth_public_route, /* femu_auth_public.c */

    femu_auth_providers_route, /* femu_auth_providers.c */

    femu_auth_config_route, /* femu_auth_config.c */

    femu_auth_tenant_route, /* femu_auth_tenant.c */
};

size_t femu_auth_extra_route_count(void) {
  return sizeof(k_auth_extra_routes) / sizeof(k_auth_extra_routes[0]);
}

femu_auth_route_fn_t femu_auth_extra_route_at(size_t index) {
  return index < femu_auth_extra_route_count() ? k_auth_extra_routes[index] : NULL;
}

/* A Secure Token refusal under strict (`secure_token_error_shape`, identity_toolkit.rs 962): no `errors` list, and
 * `status: INVALID_ARGUMENT` on a 400. */
static bool auth_reply_secure_token_invalid(femu_arena_t *arena,
                                            const char *message,
                                            uint16_t *out_status,
                                            const char **out_reason,
                                            const char **out_content_type,
                                            femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

/* The project's number as `daemon.authProjectNumbers` gives it, in decimal, or the project ID itself when none is
 * configured (`refresh`: `store.project_number()` or `store.project_id()`). */
femu_slice_t auth_project_number_or_id(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  for (size_t i = 0U; i < svc->profile.auth_project_number_count; i++) {
    if (!femu_slice_eq(svc->profile.auth_project_numbers[i].project, project)) continue;
    char text[24];
    int n = snprintf(text, sizeof(text), "%" PRIu64, svc->profile.auth_project_numbers[i].number);
    size_t written = femu_auth_formatted_size(n, sizeof(text));
    if (written == 0U) return project;
    femu_slice_t out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, written));
    return out.ptr != NULL ? out : project;
  }
  return project;
}


typedef struct {
  femu_slice_t provider;
  const femu_json_val_t *attributes;
  const femu_json_val_t *claims;
  auth_second_factor_t second;
} auth_refresh_session_t;

typedef struct {
  femu_slice_t uid;
  uint64_t epoch;
  int64_t began;
} auth_oidc_refresh_identity_t;

static auth_oidc_outcome_t auth_oidc_refresh_authenticate(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant,
                                                           uint64_t incarnation, femu_slice_t inner, femu_arena_t *arena,
                                                           auth_oidc_refresh_identity_t *identity) {
  const size_t prefix = FEMU_OIDC_REFRESH_PREFIX_BYTES;
  bool known = inner.len >= prefix && femu_svc_prefix(inner.ptr, inner.len, (const uint8_t *)kOidcRefreshPrefix, prefix);
  femu_slice_t parts[5], uid, nonce, mac;
  uint64_t epoch, issued;
  bool fields = known && femu_oidc_refresh_split(inner, parts) &&
                femu_auth_refresh_number(parts[1].ptr, parts[1].len, false, &epoch) &&
                femu_auth_refresh_number(parts[2].ptr, parts[2].len, true, &issued) &&
                femu_base64url_decode_ex(parts[0], false, arena, &uid) == FEMU_CRYPTO_OK;
  bool decoded = fields && femu_base64url_decode_ex(parts[3], false, arena, &nonce) == FEMU_CRYPTO_OK;
  bool nonce_ok = femu_auth_redemption_material(decoded, decoded ? nonce.len : 0U, AUTH_OIDC_REFRESH_NONCE_BYTES, fields);
  bool mac_decoded = nonce_ok && femu_base64url_decode_ex(parts[4], false, arena, &mac) == FEMU_CRYPTO_OK;
  bool complete = femu_auth_redemption_material(mac_decoded, mac_decoded ? mac.len : 0U, 16U, nonce_ok);
  uint32_t result = femu_auth_redemption_authority(known, complete, known && !complete && arena->allocation_failed);
  if (result == 1U) return AUTH_OIDC_NOT_MINE;
  if (result == 2U) return AUTH_OIDC_REFUSED;
  if (result == 3U) return AUTH_OIDC_OOM;
  uint8_t expected[32];
  if (!auth_oidc_refresh_mac(svc, project, tenant, incarnation, uid, epoch, issued, nonce.ptr, arena, expected)) return AUTH_OIDC_OOM;
  if (!femu_ct_slice_eq(mac, femu_slice_from_bytes(expected, 16U))) return AUTH_OIDC_REFUSED;
  *identity = (auth_oidc_refresh_identity_t){uid, epoch, femu_oidc_refresh_auth_time(issued)};
  return AUTH_OIDC_VERIFIED;
}

auth_oidc_outcome_t auth_oidc_refresh_deleted_tenant(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant,
                                                     uint64_t incarnation, femu_slice_t inner, femu_arena_t *arena) {
  auth_oidc_refresh_identity_t identity;
  return auth_oidc_refresh_authenticate(svc, project, tenant, incarnation, inner, arena, &identity);
}

static bool auth_oidc_refresh_redeem(const femu_services_t *svc, femu_slice_t original, auth_oidc_refresh_identity_t identity,
                                      femu_arena_t *arena, femu_slice_t *out_uid, auth_user_rec_t *out_user,
                                      auth_refresh_session_t *session, int64_t *out_began, const char **out_err) {
  femu_slice_t uid = identity.uid;
  uint8_t key_bytes[AUTH_OIDC_REFRESH_KEY_BYTES];
  femu_slice_t row;
  if (!femu_btree_get(&svc->auth_store, auth_oidc_refresh_key(uid, original, key_bytes), &row)) return true;
  bool found;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL)) return false;
  bool deleted = femu_slice_eq(row, femu_slice_from_cstr(kOidcRefreshDeleted));
  bool current = found && femu_auth_refresh_epoch(out_user->refresh_epoch, out_user->token_version) == identity.epoch;
  bool cutoff = found && out_user->has_valid_since;
  uint32_t decision = femu_auth_redemption_account(true, deleted, found, current, found && out_user->disabled, cutoff,
                                                  cutoff && identity.began < out_user->valid_since_sec);
  if (decision != 0U) {
    if (decision == 1U) *out_err = "USER_NOT_FOUND";
    if (decision == 2U) *out_err = "TOKEN_EXPIRED";
    if (decision == 3U) *out_err = "USER_DISABLED";
    return true;
  }
  femu_json_val_t json;
  femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH + 1U, false};
  if (femu_json_parse_ex(row, arena, opts, &json, NULL) != FEMU_JSON_OK || json.kind != FEMU_JSON_OBJECT) return !arena->allocation_failed;
  const femu_json_val_t *provider = femu_json_object_get(&json, femu_slice_from_cstr("provider"));
  const femu_json_val_t *attributes = femu_json_object_get(&json, femu_slice_from_cstr("attributes"));
  const femu_json_val_t *claims = femu_json_object_get(&json, femu_slice_from_cstr("claims"));
  const femu_json_val_t *kind = femu_json_object_get(&json, femu_slice_from_cstr("second_factor"));
  const femu_json_val_t *identifier = femu_json_object_get(&json, femu_slice_from_cstr("second_factor_identifier"));
  uint32_t format = femu_auth_redemption_record(provider != NULL && provider->kind == FEMU_JSON_STRING,
                                                attributes != NULL && attributes->kind == FEMU_JSON_OBJECT,
                                                claims != NULL && claims->kind == FEMU_JSON_OBJECT,
                                                kind != NULL, kind != NULL && kind->kind == FEMU_JSON_STRING,
                                                identifier != NULL, identifier != NULL && identifier->kind == FEMU_JSON_STRING);
  if (format == 0U) return true;
  *session = (auth_refresh_session_t){.provider = provider->u.str_val, .attributes = attributes, .claims = claims};
  if (format == 2U) session->second = (auth_second_factor_t){kind->u.str_val, identifier->u.str_val};
  *out_uid = uid;
  *out_began = identity.began;
  *out_err = NULL;
  return true;
}

/* The account a refresh token names, or the refusal in `*out_err` (`NULL` when the token is taken); `false` only
 * when the arena is exhausted. `rt.<uid>.<epoch>.<mac>`, or under strict `rt.<uid>.<epoch>.<issued>.<mac>` (see
 * `issue_user_tokens`):
 *   - not this emulator's (shape, MAC): INVALID_REFRESH_TOKEN;
 *   - its account gone: USER_NOT_FOUND, or TOKEN_EXPIRED once the identifier is taken again (another epoch);
 *   - its account disabled: USER_DISABLED;
 *   - strict only, issued in a whole second before the account's `validSince`: TOKEN_EXPIRED (`refresh_session`
 *     enforces revocation; the emulator profile's `stateless_refresh_session` does not). */
static bool auth_redeem_refresh_token(const femu_services_t *svc,
                                      femu_slice_t project,
                                      femu_slice_t rtok,
                                      bool strict,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_uid,
                                      auth_user_rec_t *out_user,
                                      const femu_json_val_t **out_custom_session,
                                      auth_refresh_session_t *out_refresh_session,
                                      int64_t *out_session_began,
                                      const char **out_err) {
  *out_err = "INVALID_REFRESH_TOKEN";
  *out_custom_session = NULL;
  memset(out_refresh_session, 0, sizeof(*out_refresh_session));
  femu_slice_t original = rtok;
  /* A tenant's token renews only in the tenant it names (`auth_tenant_enter` chose it from the prefix). */
  if (!auth_tenant_strip_refresh_prefix(rtok, arena, &rtok)) return true;
  if (strict) {
    auth_oidc_refresh_identity_t identity;
    auth_oidc_outcome_t signed_refresh = auth_oidc_refresh_authenticate(svc, project, auth_tenant_current(),
                                                auth_tenant_current_incarnation(), rtok, arena, &identity);
    if (signed_refresh == AUTH_OIDC_OOM) return false;
    if (signed_refresh == AUTH_OIDC_REFUSED) return true;
    if (signed_refresh == AUTH_OIDC_VERIFIED) {
      return auth_oidc_refresh_redeem(svc, original, identity, arena, out_uid, out_user, out_refresh_session,
                                      out_session_began, out_err);
    }
  }
  /* Strict: a custom-token session's token has `<claims>.<mac>` where the plain one has its MAC (five dots, not four). */
  size_t start = femu_auth_redemption_start(rtok.ptr, rtok.len);
  if (start == 0U) return true;
  femu_slice_t parts[5];
  uint32_t count = 0U;
  for (uint32_t part = 0U; part < 5U; part++) {
    size_t end = femu_svc_find(rtok.ptr, start, rtok.len, (uint8_t)'.');
    size_t next, width;
    count = femu_auth_redemption_field(strict, part, start, end, rtok.len, &next, &width);
    if (count == 0U) return true;
    parts[part] = femu_slice_from_bytes(rtok.ptr + start, width);
    if (count != 1U) break;
    start = next;
  }
  if (count < 3U || count > 5U) return true;
  bool has_session = count == 5U;
  uint64_t epoch = 0ULL;
  uint64_t issued = 0ULL;
  if (!femu_auth_refresh_number(parts[1].ptr, parts[1].len, false, &epoch) ||
      (strict && !femu_auth_refresh_number(parts[2].ptr, parts[2].len, true, &issued))) {
    return true;
  }
  femu_slice_t uid, mac_raw;
  bool decoded = femu_base64url_decode(parts[0], arena, &uid) == FEMU_CRYPTO_OK;
  femu_slice_t tag = parts[count - 1U], metadata = {0};
  size_t split = femu_svc_find(tag.ptr, 0U, tag.len, (uint8_t)'~');
  if (split < tag.len) {
    if (has_session || femu_base64url_decode(femu_slice_from_bytes(tag.ptr, split), arena, &metadata) != FEMU_CRYPTO_OK ||
        metadata.len < 2U || metadata.ptr[0] != 1U) return true;
    tag = femu_slice_from_bytes(tag.ptr + split + 1U, tag.len - split - 1U);
  }
  bool mac_decoded = decoded && femu_base64url_decode(tag, arena, &mac_raw) == FEMU_CRYPTO_OK;
  if (!femu_auth_redemption_material(mac_decoded, mac_decoded ? mac_raw.len : 0U, 16U, decoded)) return true;
  uint8_t exp_mac[32];
  if (!auth_compute_scoped_refresh_mac(svc, auth_tenant_current(), auth_tenant_current_incarnation(), uid, epoch, strict ? &issued : NULL, arena, exp_mac)) return false;
  if (metadata.len != 0U) {
    if (!auth_compute_refresh_session_mac(svc, exp_mac, metadata, arena, exp_mac)) return false;
    if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_mac, 16U))) return true;
    femu_json_val_t row;
    femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH + 1U, false};
    if (femu_json_parse_ex(femu_slice_from_bytes(metadata.ptr + 1U, metadata.len - 1U), arena, opts, &row, NULL) != FEMU_JSON_OK) return true;
    out_refresh_session->attributes = femu_json_object_get(&row, femu_slice_from_cstr("attributes"));
    if (!out_refresh_session->attributes || out_refresh_session->attributes->kind != FEMU_JSON_OBJECT) return true;
    out_refresh_session->provider = auth_json_str_member(&row, "provider");
    if (!out_refresh_session->provider.len) return true;
    out_refresh_session->claims = femu_json_object_get(&row, femu_slice_from_cstr("claims"));
    out_refresh_session->second.kind = auth_json_str_member(&row, "second_factor");
    out_refresh_session->second.enrollment_id = auth_json_str_member(&row, "second_factor_identifier");
  } else if (has_session) {
    femu_slice_t session;
    uint8_t exp_session_mac[32];
    if (femu_base64url_decode(parts[3], arena, &session) != FEMU_CRYPTO_OK) return true;
    if (!auth_compute_refresh_session_mac(svc, exp_mac, session, arena, exp_session_mac)) return false;
    if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_session_mac, 16U))) return true;
    femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
    if (claims == NULL) return false;
    if (femu_json_parse(session, arena, claims) != FEMU_JSON_OK || claims->kind != FEMU_JSON_OBJECT) return true;
    *out_custom_session = claims;
  } else if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_mac, 16U))) {
    return true;
  }
  *out_session_began = femu_auth_redemption_issued(issued);
  bool found = false;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL)) return false;
  *out_uid = uid;
  bool current = found && femu_auth_refresh_epoch(out_user->refresh_epoch, out_user->token_version) == epoch;
  bool cutoff = found && strict && out_user->has_valid_since && out_user->valid_since_sec > 0;
  uint32_t decision = femu_auth_redemption_account(false, false, found, current, found && out_user->disabled, cutoff,
                                                  cutoff && issued < (uint64_t)out_user->valid_since_sec);
  if (decision == 1U) *out_err = "USER_NOT_FOUND";
  else if (decision == 2U) *out_err = "TOKEN_EXPIRED";
  else if (decision == 3U) *out_err = "USER_DISABLED";
  else *out_err = NULL;
  return true;
}

/* --- The Caller's Identity --- */

/* The Google API a path addresses, as the front end names it (`api_service`), or NULL for a path neither Identity
 * Toolkit's nor Secure Token's. */
static const char *auth_api_service(const femu_rest_path_t *rp) {
  bool first = rp->segment_count > 0U;
  bool secure = first && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("securetoken.googleapis.com"));
  bool identity = first && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com"));
  bool www = rp->segment_count >= 2U && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("www.googleapis.com"));
  bool legacy = www && femu_slice_eq(rp->segments[1], femu_slice_from_cstr("identitytoolkit"));
  uint32_t service = femu_auth_service(rp->segment_count, secure, identity, www, legacy);
  if (service == 1U) return "securetoken.googleapis.com";
  if (service == 2U) return "identitytoolkit.googleapis.com";
  return NULL;
}


/* The words of the Identity Toolkit routes, by `femu_auth_route_scan.h` segment code (0 and 1 are no word). */
static const char *const kAuthRouteWords[FEMU_AR_WORDS] = {
    "", "", "identitytoolkit.googleapis.com", "v1", "v2", "projects", "accounts", "admin", "mfaEnrollment",
    "mfaSignIn", "securetoken.googleapis.com", "token", "www.googleapis.com", "identitytoolkit", "v3", "relyingparty",
    "recaptchaParams", "passwordPolicy", "recaptchaConfig", "config", "signupNewUser", "verifyPassword",
    "getAccountInfo", "verifyCustomToken", "tenants", "identityPlatform"};

/* The end-user `v1/accounts:<m>` methods (`routes.rs`). */
static const char kAuthRouteV1AccountMethods[] =
    "signUp\0" "signInWithPassword\0" "signInWithCustomToken\0" "lookup\0" "update\0" "delete\0" "sendOobCode\0"
    "resetPassword\0" "signInWithEmailLink\0" "sendVerificationCode\0" "signInWithPhoneNumber\0" "signInWithIdp\0"
    "createAuthUri\0";

/* The other custom methods, from FEMU_AR_M_START on. */
static const char *const kAuthRouteMethods[] = {"start", "finalize", "withdraw", "queryAccounts", "createSessionCookie", "initializeAuth"};

/* The codes of the first eight segments (empty past the last) and of the custom method, for the proved route
 * kernels of femu_auth_route_scan.h. */
void auth_route_codes(const femu_rest_path_t *rp, uint8_t codes[8], uint8_t *method) {
  for (size_t i = 0U; i < 8U; i++) {
    codes[i] = FEMU_AR_EMPTY;
    if (i >= rp->segment_count || rp->segments[i].len == 0U) continue;
    codes[i] = FEMU_AR_OTHER;
    for (uint8_t w = 2U; w < FEMU_AR_WORDS; w++) {
      if (femu_auth_text_is(rp->segments[i].ptr, rp->segments[i].len, (const uint8_t *)kAuthRouteWords[w], strlen(kAuthRouteWords[w]))) codes[i] = w;
    }
  }
  femu_slice_t cm = rp->custom_method;
  *method = cm.len == 0U ? FEMU_AR_M_NONE : FEMU_AR_M_OTHER;
  if (FEMU_AUTH_NAMED(cm, kAuthRouteV1AccountMethods)) {
    *method = FEMU_AR_M_V1_ACCOUNT;
  }
  for (uint8_t k = 0U; k < sizeof(kAuthRouteMethods) / sizeof(kAuthRouteMethods[0]); k++) {
    if (femu_auth_text_is(cm.ptr, cm.len, (const uint8_t *)kAuthRouteMethods[k], strlen(kAuthRouteMethods[k]))) {
      *method = (uint8_t)(FEMU_AR_M_START + k);
    }
  }
}

/* Whether the path is one of the end-user routes (`routes.rs`, every `end_user` route, whatever its method). */
static bool auth_is_end_user_route(const femu_rest_path_t *rp) {
  uint8_t codes[8] = {0};
  uint8_t method = 0U;
  auth_route_codes(rp, codes, &method);
  return femu_auth_route_end_user(codes, rp->segment_count, method);
}

/* The code of a phone sign-in (`sign_in_with_phone_number`): the session's record key and its number, or the
 * refusal ("" when out of memory). A code lives ten minutes, and one sent for a second factor signs nobody in by its
 * number (`verified.purpose != VerificationPurpose::SignIn`). A consumed or unknown session is INVALID_SESSION_INFO. */
static const char *auth_check_sign_in_code(const femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_key,
                                           femu_slice_t *out_phone) {
  const femu_json_val_t *jsi = femu_json_object_get(jb, femu_slice_from_cstr("sessionInfo"));
  const femu_json_val_t *jcd = femu_json_object_get(jb, femu_slice_from_cstr("code"));
  bool supplied_session = jsi != NULL && jsi->kind == FEMU_JSON_STRING;
  bool supplied_code = jcd != NULL && jcd->kind == FEMU_JSON_STRING;
  if (!femu_auth_sms_supplied(supplied_session, supplied_session ? jsi->u.str_val.len : 0U,
                              supplied_code, supplied_code ? jcd->u.str_val.len : 0U)) {
    return "MISSING_CODE";
  }
  *out_key = auth_vcode_key(arena, jsi->u.str_val);
  femu_slice_t vref;
  if (out_key->ptr == NULL) return "";
  if (!femu_btree_get(&svc->auth_store, *out_key, &vref)) return "INVALID_SESSION_INFO";
  femu_slice_t vcopy = femu_svc_arena_dup(arena, vref);
  femu_json_val_t jv;
  if (femu_json_parse(vcopy, arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) return "";
  const femu_json_val_t *jst = femu_json_object_get(&jv, femu_slice_from_cstr("state"));
  const femu_json_val_t *jexp_cd = femu_json_object_get(&jv, femu_slice_from_cstr("code"));
  const femu_json_val_t *jph = femu_json_object_get(&jv, femu_slice_from_cstr("phoneNumber"));
  bool active = jst == NULL || jst->kind != FEMU_JSON_INT64 || jst->u.int64_val == 1LL;
  bool expected = jexp_cd != NULL && jexp_cd->kind == FEMU_JSON_STRING;
  bool phone = jph != NULL && jph->kind == FEMU_JSON_STRING;
  bool equal = active && expected && phone && femu_ct_slice_eq(jexp_cd->u.str_val, jcd->u.str_val);
  int64_t created_ms = 0;
  bool expired = equal && auth_json_int_member(&jv, "createdAt", &created_ms) &&
                 femu_auth_expired(created_ms, 0U, FEMU_AUTH_SMS_CODE_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
  bool scoped = equal && !expired && femu_json_object_get(&jv, femu_slice_from_cstr("purpose")) != NULL;
  uint32_t result = femu_auth_sms_signin(active, expected, phone, equal, expired, scoped);
  if (result == 1U) return "INVALID_CODE";
  if (result == 2U) return "SESSION_EXPIRED";
  if (result == 3U) return "INVALID_SESSION_INFO";
  *out_phone = jph->u.str_val;
  return NULL;
}

/* A temporary proof (store.rs `issue_temporary_proof` 4305, `check_temporary_proof` 4322): what production answers
 * a link to a number another account holds, and a credential for that number's owner for an hour. It is stored
 * beside the phone codes as `vcode/proof-<sequence>-<128 keyed bits>` in state 2, which no code check accepts and
 * no listing shows, so that whatever ends the codes (a reset, a restore, a project's removal) ends it too. */
#define FEMU_AUTH_TEMPORARY_PROOF_STATE 2LL
#define FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN 96U

/* Spends the code `code_key` and answers a proof of `phone`. */
static bool auth_reply_temporary_proof(femu_services_t *svc,
                                       femu_slice_t code_key,
                                       femu_slice_t phone,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  uint64_t seq = svc->next_oob_seq;
  uint8_t msg[20] = {'t', 'p', 'r', 'f'};
  femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 12U, seq);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  char proof_buf[FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN];
  int pn = snprintf(proof_buf, sizeof(proof_buf), "proof-%" PRIu64 "-", seq);
  size_t prefix = femu_auth_formatted_size(pn, sizeof(proof_buf));
  size_t length = femu_auth_temporary_size(prefix, sizeof(proof_buf));
  if (length == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_appcheck_hex(mac, 16U, (uint8_t *)proof_buf + prefix, sizeof(proof_buf) - prefix);
  femu_slice_t proof = femu_slice_from_bytes((const uint8_t *)proof_buf, length);
  femu_slice_t key = auth_vcode_key(arena, proof);
  femu_sbuf_t vb, rb;
  femu_sbuf_init(&vb, arena, 192U);
  char number[96];
  int nn = snprintf(number, sizeof(number), "{\"state\":%lld,\"createdAt\":%" PRId64 ",\"purpose\":\"temporaryProof\",\"phoneNumber\":",
                    (long long)FEMU_AUTH_TEMPORARY_PROOF_STATE, auth_instant_millis(now));
  size_t metadata = femu_auth_formatted_size(nn, sizeof(number));
  if (metadata == 0U) {
    femu_sbuf_free(&vb);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  (void)femu_sbuf_put(&vb, number, metadata);
  (void)femu_sbuf_put_json_str(&vb, phone);
  (void)femu_sbuf_put_byte(&vb, '}');
  femu_sbuf_init(&rb, arena, 192U);
  (void)femu_sbuf_puts(&rb, "{\"temporaryProof\":");
  (void)femu_sbuf_put_json_str(&rb, proof);
  (void)femu_sbuf_puts(&rb, ",\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&rb, phone);
  (void)femu_sbuf_puts(&rb, ",\"temporaryProofExpiresIn\":\"3600\"}");
  femu_slice_t record, answer;
  if (key.ptr == NULL || !femu_sbuf_finish_arena(&vb, &record) || !femu_sbuf_finish_arena(&rb, &answer)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  auth_room_t room = auth_make_code_room(svc, &staged, AUTH_CODES_PROOF, (femu_slice_t){0}, now, arena);
  if (room == AUTH_ROOM_FULL) {
    femu_btree_destroy(&staged);
    return auth_reply_invalid(arena, AUTH_CODES_FULL_ERROR, AUTH_OUT);
  }
  bool removed = room == AUTH_ROOM_MADE && femu_btree_remove(&staged, code_key, NULL) == FEMU_STORE_OK;
  bool stored = removed && femu_btree_upsert(&staged, key, record, NULL) == FEMU_STORE_OK;
  uint64_t next;
  if (!femu_auth_mfa_published(removed, stored, seq, &next)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_oob_seq = next;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = answer;
  return true;
}

/* Whether `proof` is a live proof of the number the request names: its record key and the number, or the refusal
 * ("" when out of memory). */
static const char *auth_check_temporary_proof(const femu_services_t *svc,
                                              const femu_json_val_t *jb,
                                              femu_slice_t proof,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              femu_slice_t *out_key,
                                              femu_slice_t *out_phone) {
  static const char kPrefix[] = "proof-";
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneNumber"));
  if (jphone == NULL || jphone->kind != FEMU_JSON_STRING) return "MISSING_PHONE_NUMBER";
  bool matches = proof.len >= sizeof(kPrefix) && proof.len < FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN &&
                 femu_svc_prefix(proof.ptr, proof.len, (const uint8_t *)kPrefix, sizeof(kPrefix) - 1U);
  bool controls = matches && femu_auth_has_control(proof.ptr, proof.len);
  if (!femu_auth_temporary_shape(proof.len, sizeof(kPrefix) - 1U, FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN, matches, controls)) {
    return "INVALID_TEMPORARY_PROOF";
  }
  *out_key = auth_vcode_key(arena, proof);
  if (out_key->ptr == NULL) return "";
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, *out_key, &stored)) return "INVALID_TEMPORARY_PROOF";
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  femu_json_val_t record;
  if (copy.ptr == NULL) return "";
  if (femu_json_parse(copy, arena, &record) != FEMU_JSON_OK || record.kind != FEMU_JSON_OBJECT) return "INVALID_TEMPORARY_PROOF";
  int64_t state = 0, created_ms = 0;
  femu_slice_t number = auth_json_str_member(&record, "phoneNumber");
  bool issued = auth_json_int_member(&record, "state", &state) && state == FEMU_AUTH_TEMPORARY_PROOF_STATE;
  bool timed = issued && auth_json_int_member(&record, "createdAt", &created_ms);
  bool expired = timed && femu_auth_expired(created_ms, 0U, FEMU_AUTH_TEMPORARY_PROOF_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
  bool equal = timed && !expired && number.ptr != NULL && femu_ct_slice_eq(number, jphone->u.str_val);
  if (!femu_auth_temporary_valid(issued, timed, expired, number.ptr != NULL, equal)) {
    return "INVALID_TEMPORARY_PROOF";
  }
  *out_phone = number;
  return NULL;
}

/* Production's sign-up answer names the account's display name (`sign_up`, identity_toolkit.rs 10251-10266). */
static void auth_put_sign_up_display_name(const femu_services_t *svc, femu_sbuf_t *b, const auth_user_rec_t *u) {
  if (!femu_auth_signup_display(svc->profile.kind == FEMU_PROFILE_STRICT, u->display_name.len)) return;
  (void)femu_sbuf_puts(b, ",\"displayName\":");
  (void)femu_sbuf_put_json_str(b, u->display_name);
}

/* Whether the path is under a project of Identity Toolkit (`routes.rs`: every `Pattern::Project`, `Tenant`,
 * `ProjectResource` and `TenantResource` route there is of the Admin class). */
static bool auth_is_project_route(const femu_rest_path_t *rp) {
  const femu_slice_t *s = rp->segments;
  bool enough = rp->segment_count >= 4U;
  return femu_auth_project_route(rp->segment_count,
                                 enough && femu_slice_eq(s[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")),
                                 enough && femu_slice_eq(s[1], femu_slice_from_cstr("v1")),
                                 enough && femu_slice_eq(s[1], femu_slice_from_cstr("v2")),
                                 enough && femu_slice_eq(s[2], femu_slice_from_cstr("projects")));
}

/* The first header of that name (given in lower case), into `*out_val` when one is wanted. */
static bool auth_header_value(const femu_http1_req_t *req, const char *lower_name, femu_slice_t *out_val) {
  const size_t n = strlen(lower_name);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!femu_svc_ieq(req->headers[i].name.ptr, req->headers[i].name.len, (const uint8_t *)lower_name, n)) continue;
    if (out_val != NULL) *out_val = req->headers[i].value;
    return true;
  }
  return false;
}

bool auth_header_present(const femu_http1_req_t *req, const char *lower_name) {
  return auth_header_value(req, lower_name, NULL);
}

/* Unified API-key selector matching Rust server.rs:143-165 + identity_toolkit.rs:10044-10094:
 * shared by caller guard, App Check preflight, and project selection (`femu_auth_project.c`). */
bool auth_resolve_api_key(const femu_services_t *svc, const femu_http1_req_t *req, const femu_qparams_t *qp,
                          femu_arena_t *arena, femu_slice_t *out_key) {
  femu_slice_t injected_hdr = femu_slice_from_bytes(NULL, 0U);
  bool has_injected = false;
  if (req != NULL && svc->profile.kind == FEMU_PROFILE_EMULATOR) {
    bool auth = auth_header_present(req, "authorization");
    bool identity = !auth && femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/identitytoolkit.googleapis.com/", 32U);
    bool secure = !auth && !identity && femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/securetoken.googleapis.com/", 28U);
    bool query_key = (identity || secure) && femu_auth_query_has_key(req->query_raw.ptr, req->query_raw.len);
    if (femu_auth_key_header(svc->profile.kind == FEMU_PROFILE_EMULATOR, auth, identity, secure, query_key)) {
      has_injected = auth_header_value(req, "x-goog-api-key", &injected_hdr);
    }
  }
  bool found = false;
  if (req != NULL && req->query_raw.len > 0U) {
    size_t pos = 0U;
    while (pos < req->query_raw.len) {
      size_t amp = femu_svc_find(req->query_raw.ptr, pos, req->query_raw.len, (uint8_t)'&');
      size_t eq = femu_svc_find(req->query_raw.ptr, pos, amp, (uint8_t)'=');
      size_t key_length, start, width, next;
      femu_auth_key_piece(pos, eq, amp, req->query_raw.len, &key_length, &start, &width, &next);
      femu_slice_t raw_k = femu_slice_from_bytes(req->query_raw.ptr + pos, key_length);
      femu_slice_t dec_k;
      if (!femu_svc_percent_decode_ex(raw_k, true, arena, &dec_k)) dec_k = raw_k;
      bool match = femu_slice_eq(dec_k, femu_slice_from_cstr("key")) || femu_slice_eq(dec_k, femu_slice_from_cstr("apiKey"));
      uint32_t action = femu_auth_key_pair(match, found, eq < amp);
      if (action == 1U) return false;
      if (action == 2U) {
        femu_slice_t raw_v = femu_slice_from_bytes(req->query_raw.ptr + start, width);
        femu_slice_t dec_v;
        bool decoded = femu_svc_percent_decode_ex(raw_v, true, arena, &dec_v);
        if (!femu_auth_key_value(found, decoded, decoded ? dec_v.len : 0U)) return false;
        *out_key = dec_v;
        found = true;
      }
      pos = next;
    }
  } else {
    for (size_t i = 0U; qp != NULL && i < qp->count; i++) {
      if (!femu_slice_eq(qp->keys[i], femu_slice_from_cstr("key")) &&
          !femu_slice_eq(qp->keys[i], femu_slice_from_cstr("apiKey"))) {
        continue;
      }
      if (!femu_auth_key_value(found, true, qp->vals[i].len)) return false;
      *out_key = qp->vals[i];
      found = true;
    }
  }
  uint32_t choice = femu_auth_key_choice(found, has_injected, injected_hdr.len);
  if (choice == 2U) *out_key = injected_hdr;
  return choice == 1U || choice == 2U;
}

/* Pre-check body size (413) and JSON syntax (400) before the emulator missing-API-key 403, matching Rust server.rs. */
static bool auth_emulator_body_refused(const femu_http1_req_t *req,
                                       const femu_rest_path_t *rp,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  uint32_t body = femu_auth_key_payload(req->body.len, FEMU_AUTH_MAX_BODY_BYTES);
  if (body == 1U) {
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  if (body == 0U) return false;
  femu_slice_t ct = femu_slice_from_bytes(NULL, 0U);
  if (auth_header_value(req, "content-type", &ct) && ct.len >= 33U &&
      strncasecmp((const char *)ct.ptr, "application/x-www-form-urlencoded", 33U) == 0) {
    return false;
  }
  const char *svc_name = auth_api_service(rp);
  bool secure = svc_name != NULL && strcmp(svc_name, "securetoken.googleapis.com") == 0;
  if (secure) {
    size_t pos = femu_auth_key_skip(req->body.ptr, req->body.len);
    bool present = pos < req->body.len;
    uint8_t first = present ? req->body.ptr[pos] : 0U;
    bool equals = present && first != '{' && first != '[' &&
                  femu_svc_find(req->body.ptr, pos, req->body.len, (uint8_t)'=') < req->body.len;
    if (femu_auth_key_form(secure, present, first, equals)) return false;
  }
  femu_json_val_t parsed;
  femu_json_err_t jerr = femu_json_parse(req->body, arena, &parsed);
  uint32_t result = femu_auth_key_json_result(jerr == FEMU_JSON_OK, jerr == FEMU_JSON_ERR_OOM, arena->allocation_failed);
  if (result == 0U) return false;
  if (result == 1U) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}");
  return true;
}

static bool auth_req_has_tenant_selector(const femu_http1_req_t *req, const femu_qparams_t *qp, femu_arena_t *arena) {
  femu_slice_t q_tid;
  bool query = femu_svc_get_qparam(qp, "tenantId", &q_tid);
  bool object = req->body.len > 0U && req->body.len <= FEMU_AUTH_MAX_BODY_BYTES && req->body.ptr[0] == '{';
  uint32_t source = femu_auth_key_tenant_start(query, query ? q_tid.len : 0U, req->body.len, FEMU_AUTH_MAX_BODY_BYTES, object);
  if (source == 0U) return false;
  if (source == 1U) return true;
  if (source == 2U) return femu_auth_key_refresh(req->body.ptr, req->body.len);
  femu_json_val_t jb;
  if (femu_json_parse(req->body, arena, &jb) != FEMU_JSON_OK || jb.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jtid = femu_json_object_get(&jb, femu_slice_from_cstr("tenantId"));
  const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refresh_token"));
  const femu_json_val_t *jit = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
  uint32_t selector = femu_auth_key_selector(jtid != NULL && jtid->kind == FEMU_JSON_STRING ? jtid->u.str_val.len : 0U,
                                             jrt != NULL && jrt->kind == FEMU_JSON_STRING ? jrt->u.str_val.len : 0U,
                                             jit != NULL && jit->kind == FEMU_JSON_STRING ? jit->u.str_val.len : 0U);
  if (selector != 2U) return selector == 1U;
  femu_slice_t tok = jit->u.str_val;
  size_t d1, d2, start, width;
  (void)femu_auth_jwt_dots(tok.ptr, tok.len, &d1, &d2);
  if (!femu_auth_key_segment(tok.len, d1, d2, &start, &width)) return false;
  femu_slice_t b64 = femu_slice_from_bytes(tok.ptr + start, width);
  femu_slice_t raw;
  if (femu_base64url_decode(b64, arena, &raw) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t claims;
  if (femu_json_parse(raw, arena, &claims) != FEMU_JSON_OK || claims.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  if (fb == NULL || fb->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *tn = femu_json_object_get(fb, femu_slice_from_cstr("tenant"));
  return tn != NULL && tn->kind == FEMU_JSON_STRING && tn->u.str_val.len > 0U;
}

static bool auth_key_in_default_list(const femu_services_t *svc, femu_slice_t key) {
  for (size_t i = 0U; i < svc->profile.auth_api_key_count; i++) {
    femu_slice_t declared = svc->profile.auth_api_keys[i];
    if (femu_auth_text_is(declared.ptr, declared.len, key.ptr, key.len)) return true;
  }
  return false;
}

bool femu_auth_preflight_emulator_api_key(const femu_services_t *svc,
                                          const femu_http1_req_t *req,
                                          const femu_rest_path_t *rp,
                                          const femu_qparams_t *qp,
                                          femu_slice_t default_project_id,
                                          femu_arena_t *arena,
                                          femu_slice_t *out_appcheck_project,
                                          uint16_t *out_status,
                                          const char **out_reason,
                                          const char **out_content_type,
                                          femu_slice_t *out_body) {
  if (out_appcheck_project != NULL) *out_appcheck_project = default_project_id;
  const char *service = auth_api_service(rp);
  if (service == NULL) return false;
  if (out_appcheck_project != NULL) {
    *out_appcheck_project = auth_project_resolve_target(svc, req, rp, qp, default_project_id, arena);
  }
  /* Body size (413) and JSON syntax (400) precede App Check and API-key checks in Rust server.rs regardless of
   * auth.requireClientApiKey or multi-project key routing. */
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool emulator = svc->profile.kind == FEMU_PROFILE_EMULATOR;
  bool user_route = emulator && auth_is_end_user_route(rp);
  uint32_t check = femu_auth_key_preflight(strict, emulator, user_route, req->body.len, FEMU_AUTH_MAX_BODY_BYTES);
  if (check == 1U) {
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  if (check == 2U && auth_emulator_body_refused(req, rp, arena, AUTH_OUT)) {
    return true;
  }
  /* Multi-project unknown-API-key refusal (`api_key_project`, identity_toolkit.rs:3478-3499) runs during store
   * selection BEFORE App Check in both strict and emulator profiles, regardless of `requireClientApiKey`.
   * Requests carrying a tenant selector defer to `auth_tenant_enter` so `TENANT_DELETED`/`USER_NOT_FOUND`
   * keeps its Rust precedence. */
  {
    femu_slice_t mp_key = femu_slice_from_bytes(NULL, 0U);
    bool named = svc->profile.auth_api_key_count == 0U && auth_project_has_named_sessions(svc);
    bool project = named && auth_project_path_has_project(rp);
    bool unknown = femu_auth_key_unknown(svc->profile.auth_api_key_count, named, project);
    bool key = unknown && auth_resolve_api_key(svc, req, qp, arena, &mp_key);
    bool known = key && auth_project_api_key_registered(svc, mp_key);
    bool tenant = key && !known && auth_req_has_tenant_selector(req, qp, arena);
    if (femu_auth_key_unregistered(key, known, tenant)) {
      if (femu_auth_key_check_json(strict, femu_slice_eq(req->method, femu_slice_from_cstr("POST")),
                                   strcmp(service, "identitytoolkit.googleapis.com") == 0, req->body.len)) {
        femu_json_val_t jb_chk;
        if (femu_json_parse(req->body, arena, &jb_chk) != FEMU_JSON_OK || jb_chk.kind != FEMU_JSON_OBJECT) {
          return auth_reply_invalid(arena, "INVALID_JSON_PAYLOAD", AUTH_OUT);
        }
      }
      return auth_reply_identity_text(arena, 400U, "Bad Request", auth_reply_invalid_api_key(strcmp(service, "identitytoolkit.googleapis.com") == 0), 640U, AUTH_OUT);
    }
  }
  bool authorization = user_route && svc->profile.auth_require_client_api_key && auth_header_present(req, "authorization");
  if (!femu_auth_key_required(emulator, user_route, svc->profile.auth_require_client_api_key, authorization)) return false;
  femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
  bool has_key = auth_resolve_api_key(svc, req, qp, arena, &key);
  if (has_key) {
    if (femu_auth_api_key_refused(true, svc->profile.auth_api_key_count > 0U, auth_key_in_default_list(svc, key),
                                  auth_project_api_key_registered(svc, key), auth_project_has_named_sessions(svc),
                                  auth_project_path_has_project(rp))) {
      return auth_reply_identity_text(arena, 400U, "Bad Request", auth_reply_invalid_api_key(strcmp(service, "identitytoolkit.googleapis.com") == 0), 640U, AUTH_OUT);
    }
    return false;
  }
  return auth_reply_emulator_missing_api_key(AUTH_OUT);
}

/* The caller's identity, before any route reads the request (`handle` 4370-4388): under strict an end-user route
 * without a credential needs an API key (`caller_identity_check`), and a key the configuration did not declare is
 * refused in every profile when it declared any (`declared_api_key_check`). `true` when it answered. */
static bool auth_refuse_caller(const femu_services_t *svc,
                               const femu_http1_req_t *req,
                               const femu_rest_path_t *rp,
                               const femu_qparams_t *qp,
                               bool admin_bypass,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  const char *service = auth_api_service(rp);
  if (service == NULL) return false;
  femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
  bool has_key = auth_resolve_api_key(svc, req, qp, arena, &key);
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool emulator = svc->profile.kind == FEMU_PROFILE_EMULATOR;
  bool authorization = auth_header_present(req, "authorization");
  bool user_route = !has_key && !authorization && auth_is_end_user_route(rp);
  uint32_t caller = femu_auth_key_caller(strict, emulator, svc->profile.auth_require_client_api_key, authorization, user_route, has_key);
  if (caller == 1U) return auth_reply_identity_text(arena, 403U, "Forbidden", auth_reply_unregistered(strcmp(service, "securetoken.googleapis.com") != 0), 512U, AUTH_OUT);
  if (caller == 2U) {
    if (auth_emulator_body_refused(req, rp, arena, AUTH_OUT)) return true;
    return auth_reply_emulator_missing_api_key(AUTH_OUT);
  }
  /* An administrative route without an `Authorization` header answers by what the request still carries
   * (`caller_identity_check` 5418-5465, `admin_request_guard` 1735-1752): session management refuses a key in
   * place of a credential in its own words, elsewhere a key names a caller that cannot address a project, and
   * nothing at all is an unregistered caller. */
  bool project = strict && !authorization && auth_is_project_route(rp);
  bool unmatched = strict && !authorization && !project && auth_tenant_saml_method_unmatched(rp, req->method);
  bool cookie = (project || unmatched) && has_key && rp->segment_count == 4U &&
                femu_slice_eq(rp->custom_method, femu_slice_from_cstr("createSessionCookie"));
  uint32_t admin = femu_auth_key_admin(strict, authorization, project, unmatched, has_key, cookie);
  if (admin != 0U) {
    if (admin == 1U) return auth_reply_identity_text(arena, 403U, "Forbidden", auth_reply_unregistered(true), 512U, AUTH_OUT);
    if (admin == 2U) {
      *out_status = 401U;
      *out_reason = "Unauthorized";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr(
          "{\"error\":{\"code\":401,\"message\":\"API keys are not supported by this API. Expected OAuth2 access token or "
          "other authentication credentials that assert a principal. See https://cloud.google.com/docs/authentication\","
          "\"errors\":[{\"message\":\"Login Required.\",\"domain\":\"global\",\"reason\":\"required\",\"location\":"
          "\"Authorization\",\"locationType\":\"header\"}],\"status\":\"UNAUTHENTICATED\",\"details\":[{\"@type\":"
          "\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"CREDENTIALS_MISSING\",\"domain\":\"googleapis.com\","
          "\"metadata\":{\"method\":\"google.cloud.identitytoolkit.v1.SessionManagementService.CreateSessionCookie\","
          "\"service\":\"identitytoolkit.googleapis.com\"}}]}}");
      return true;
    }
    return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.", AUTH_OUT);
  }
  if (!has_key || svc->profile.auth_api_key_count == 0U) return false;
  /* Declared `auth.apiKeys` refusal (`declared_api_key_check`) runs before tenant resolution.
   * Multi-project unknown-API-key refusal when `auth.apiKeys` is empty runs in preflight and after `auth_tenant_enter`. */
  if (!femu_auth_api_key_refused(true, true, auth_key_in_default_list(svc, key),
                                 auth_project_api_key_registered(svc, key), false, true)) {
    return false;
  }
  if (admin_bypass && svc->profile.kind == FEMU_PROFILE_STRICT &&
      auth_tenant_saml_selector_refusal(req, rp, arena, AUTH_OUT)) return true;
  return auth_reply_identity_text(arena, 400U, "Bad Request", auth_reply_invalid_api_key(strcmp(service, "identitytoolkit.googleapis.com") == 0), 640U, AUTH_OUT);
}

static bool auth_dispatch_routes(femu_services_t *svc,
                                 femu_slice_t *location,
                                 const femu_http1_req_t *req,
                                 const femu_rest_path_t *rp,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body);

static bool auth_dispatch_in_project(femu_services_t *svc,
                                     femu_slice_t *location,
                                     const femu_http1_req_t *req,
                                     const femu_rest_path_t *rp,
                                     const femu_qparams_t *qp,
                                     femu_slice_t default_project_id,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body);

/* Whether the path is Firestore REST's (`v1/projects/{p}/databases/{d}/documents...`), the one service answered after
 * Auth on this port (`femu_services_dispatch_http1` step 5). Auth's body bound is the Auth server's alone (reference
 * server.rs 55 `MAX_BODY_BYTES`); a Firestore document holds up to 1 MiB, so its writes must not meet Auth's 413. No
 * Auth route has `databases` in that place. */
static bool auth_path_is_firestore_documents(const femu_rest_path_t *rp) {
  bool enough = rp->segment_count >= 6U;
  return femu_auth_key_documents(rp->segment_count,
                                 enough && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")),
                                 enough && femu_slice_eq(rp->segments[1], femu_slice_from_cstr("projects")),
                                 enough && femu_slice_eq(rp->segments[3], femu_slice_from_cstr("databases")),
                                 enough && femu_slice_eq(rp->segments[5], femu_slice_from_cstr("documents")));
}

static void auth_quota_prune_project(femu_services_t *svc, const char *project, femu_i128_t current_window) {
  size_t keep = 0U;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    size_t next;
    if (femu_auth_quota_compact(strcmp(b->project, project) == 0, b->reserved,
                                femu_i128_cmp(b->window_start, current_window) < 0, keep, i, svc->auth_quota_bucket_count, &next)) {
      svc->auth_quota_buckets[keep] = svc->auth_quota_buckets[i];
    }
    keep = next;
  }
  svc->auth_quota_bucket_count = keep;
}

static void auth_signup_quota_release(femu_services_t *svc, femu_auth_quota_res_t *res) {
  if (svc == NULL || res == NULL || !res->active || res->committed) return;
  res->active = false;
  if (!res->tracked) return;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    if (femu_i128_eq(b->window_start, res->window_start) &&
        strcmp(b->project, res->project) == 0 &&
        strcmp(b->peer_ip, res->peer_ip) == 0) {
      size_t tail;
      femu_auth_quota_return(&b->reserved, b->committed, b->observed_over_limit, i, &svc->auth_quota_bucket_count, &tail);
      if (tail != 0U) memmove(&svc->auth_quota_buckets[i], &svc->auth_quota_buckets[i + 1U], tail * sizeof(*b));
      return;
    }
  }
}

static const char *auth_signup_quota_reserve(femu_services_t *svc, femu_slice_t project, femu_i128_t now,
                                             femu_arena_t *arena, uint16_t *out_err_status) {
  *out_err_status = 400U;
  femu_auth_quota_res_t *res = svc->auth_quota_res;
  if (res == NULL || res->active) return NULL;
  auth_signup_quota_cfg_t qcfg;
  if (!auth_config_load_signup_quota(svc, arena, &qcfg)) {
    *out_err_status = 500U;
    return "INTERNAL";
  }
  if (qcfg.mode == 0U) {
    res->active = true;
    res->tracked = false;
    res->committed = false;
    res->mode = 0U;
    res->token = 0ULL;
    res->generation = qcfg.generation;
    return NULL;
  }
  const char *peer = svc->auth_peer_ip[0] != '\0' ? svc->auth_peer_ip : "127.0.0.1";
  size_t peer_len = strlen(peer);
  if (!femu_auth_quota_peer_valid((const uint8_t *)peer, peer_len)) return "SIGNUP_QUOTA_EXCEEDED";
  femu_i128_t win = femu_i128_from_sec_nanos(femu_auth_hour_start(femu_services_i128_to_ts(now).seconds), 0U);
  char proj_buf[128] = {0};
  size_t plen = femu_auth_quota_project(project.ptr, project.len, (uint8_t *)proj_buf);
  auth_quota_prune_project(svc, proj_buf, win);
  uint64_t limit = auth_quota_temp_active(qcfg.has_temporary, qcfg.temp_start, qcfg.temp_duration, now) ?
      qcfg.temp_quota : qcfg.default_quota_per_hour;
  size_t found_idx = svc->auth_quota_bucket_count;
  size_t proj_bucket_count = 0U;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    bool project_match = strcmp(b->project, proj_buf) == 0;
    bool hour_match = project_match && femu_i128_eq(b->window_start, win);
    femu_auth_quota_scan(i, svc->auth_quota_bucket_count, project_match, hour_match, hour_match && strcmp(b->peer_ip, peer) == 0,
                         &proj_bucket_count, &found_idx);
  }
  uint64_t in_use = 0ULL;
  if (found_idx < svc->auth_quota_bucket_count) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[found_idx];
    in_use = femu_auth_quota_usage(b->committed, b->reserved);
  } else if (!femu_auth_quota_bucket_has_room(proj_bucket_count, (size_t)qcfg.max_tracked_buckets)) {
    *out_err_status = 500U;
    return "SIGNUP_QUOTA_UNAVAILABLE";
  }
  uint8_t dec = femu_auth_quota_decision(qcfg.mode, in_use, limit);
  if (dec == 2U) return "SIGNUP_QUOTA_EXCEEDED";
  if (found_idx == svc->auth_quota_bucket_count) {
    if (svc->auth_quota_bucket_count == svc->auth_quota_bucket_cap) {
      size_t ncap = femu_auth_quota_capacity(svc->auth_quota_bucket_cap, SIZE_MAX / sizeof(femu_auth_quota_bucket_t));
      femu_auth_quota_bucket_t *next = ncap == 0U ? NULL :
          (femu_auth_quota_bucket_t *)realloc(svc->auth_quota_buckets, ncap * sizeof(*next));
      if (next == NULL) {
        *out_err_status = 500U;
        return "INTERNAL";
      }
      svc->auth_quota_buckets = next;
      svc->auth_quota_bucket_cap = ncap;
    }
    found_idx = svc->auth_quota_bucket_count++;
    femu_auth_quota_bucket_t *nb = &svc->auth_quota_buckets[found_idx];
    memset(nb, 0, sizeof(*nb));
    nb->window_start = win;
    memcpy(nb->project, proj_buf, plen + 1U);
    (void)snprintf(nb->peer_ip, sizeof(nb->peer_ip), "%s", peer);
  }
  femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[found_idx];
  res->token = femu_auth_quota_claim(&b->reserved, &svc->auth_quota_next_token);
  res->active = true;
  res->tracked = true;
  res->committed = false;
  res->would_exceed = (dec == 1U);
  res->mode = qcfg.mode;
  res->limit = limit;
  res->generation = qcfg.generation;
  res->window_start = win;
  memcpy(res->project, proj_buf, plen + 1U);
  (void)snprintf(res->peer_ip, sizeof(res->peer_ip), "%s", peer);
  return NULL;
}

static bool auth_signup_quota_commit(femu_services_t *svc, femu_i128_t fallback_now, femu_arena_t *arena) {
  femu_auth_quota_res_t *res = svc->auth_quota_res;
  if (res == NULL || !res->active || res->committed) return true;
  femu_i128_t live_now = svc->auth_now_fn != NULL ? svc->auth_now_fn(svc->auth_now_ctx) : fallback_now;
  auth_signup_quota_cfg_t qcfg;
  if (!auth_config_load_signup_quota(svc, arena, &qcfg)) {
    auth_signup_quota_release(svc, res);
    return false;
  }
  if (!res->tracked) {
    if (!femu_auth_quota_current(false, res->token, res->generation, qcfg.generation, res->mode, qcfg.mode, false, 0U, 0U)) {
      res->active = false;
      return false;
    }
    res->committed = true;
    res->active = false;
    return true;
  }
  femu_i128_t cur_win = femu_i128_from_sec_nanos(femu_auth_hour_start(femu_services_i128_to_ts(live_now).seconds), 0U);
  uint64_t cur_limit = auth_quota_temp_active(qcfg.has_temporary, qcfg.temp_start, qcfg.temp_duration, live_now) ?
      qcfg.temp_quota : qcfg.default_quota_per_hour;
  if (!femu_auth_quota_current(true, res->token, res->generation, qcfg.generation, res->mode, qcfg.mode,
                               femu_i128_eq(res->window_start, cur_win), res->limit, cur_limit)) {
    auth_signup_quota_release(svc, res);
    return false;
  }
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    if (femu_i128_eq(b->window_start, res->window_start) &&
        strcmp(b->project, res->project) == 0 &&
        strcmp(b->peer_ip, res->peer_ip) == 0) {
      if (!femu_auth_quota_consume(&b->reserved, &b->committed, &b->observed_over_limit, res->would_exceed)) {
        res->active = false;
        return false;
      }
      res->committed = true;
      res->active = false;
      return true;
    }
  }
  res->active = false;
  return false;
}

bool femu_auth_dispatch_http1(femu_services_t *svc,
                              femu_slice_t *location,
                              const femu_http1_req_t *req,
                              const femu_rest_path_t *rp,
                              const femu_qparams_t *qp,
                              femu_slice_t default_project_id,
                              bool admin_bypass,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  /* Strict bounds the body of an Auth request before anything reads it, on every route. It is what bounds one
   * `accounts:batchCreate`, which has no row limit under strict, and with it the work a single request can ask of this
   * single-threaded service. The bound leaves room for the 1000 users the Admin SDK sends in one `importUsers`. */
  bool strict_body = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool firestore = strict_body && req->body.len > FEMU_AUTH_MAX_BODY_BYTES && auth_path_is_firestore_documents(rp);
  if (femu_auth_dispatch_size(strict_body, req->body.len, FEMU_AUTH_MAX_BODY_BYTES, firestore)) {
    FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  uint8_t codes[8] = {0}, method = 0U;
  auth_route_codes(rp, codes, &method);
  femu_rest_path_t cookie_path;
  if (femu_auth_cookie_slash(codes, rp->segment_count, method)) {
    cookie_path = *rp;
    cookie_path.segment_count--;
    rp = &cookie_path;
  }
  size_t project_at;
  uint32_t endpoint = femu_auth_account_endpoint(codes, rp->segment_count, method, &project_at);
  /* Normalize client forms before project and tenant selection so every handler sees the same fields. */
  femu_http1_req_t normalized;
  femu_slice_t media;
  static const uint8_t form_type[] = "application/x-www-form-urlencoded";
  if (req->body.len > 0U && req->body.len <= FEMU_AUTH_MAX_BODY_BYTES &&
      femu_auth_client_form(femu_auth_route_end_user(codes, rp->segment_count, method), codes[0], endpoint, method) &&
      auth_header_value(req, "content-type", &media) &&
      femu_svc_ieq(media.ptr, femu_svc_find(media.ptr, 0U, media.len, ';'), form_type, sizeof(form_type) - 1U)) {
    size_t first = femu_json_skip_ws(req->body.ptr, req->body.len, 0U);
    if (first == req->body.len || req->body.ptr[first] != '{') {
      femu_qparams_t fields = {0};
      femu_slice_t raw = req->body, pair;
      while (raw.len != 0U) {
        if (fields.count == sizeof(fields.keys) / sizeof(fields.keys[0]) || raw.ptr[0] == '&' ||
            !femu_svc_take_qparam(&raw, &pair) || raw.len == 1U) {
          return auth_reply_invalid(arena, "Malformed form", AUTH_OUT);
        }
        size_t eq;
        size_t value = femu_svc_form_value(pair.ptr, pair.len, &eq);
        if (eq == 0U || eq == pair.len ||
            !femu_svc_percent_decode_ex(femu_slice_from_bytes(pair.ptr, eq), true, arena, &fields.keys[fields.count]) ||
            !femu_svc_percent_decode_ex(femu_slice_from_bytes(pair.ptr + value, pair.len - value), true, arena, &fields.vals[fields.count])) {
          if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
          return auth_reply_invalid(arena, "Malformed form", AUTH_OUT);
        }
        fields.count++;
        if (raw.len) {
          raw.ptr++;
          raw.len--;
        }
      }
      femu_sbuf_t json;
      femu_sbuf_init(&json, arena, 256U);
      (void)femu_sbuf_put_byte(&json, '{');
      for (size_t i = 0U; i < fields.count; i++) {
        if (i != 0U) (void)femu_sbuf_put_byte(&json, ',');
        (void)femu_sbuf_put_json_str(&json, fields.keys[i]);
        (void)femu_sbuf_put_byte(&json, ':');
        femu_slice_t value = fields.vals[i];
        if (femu_slice_eq(fields.keys[i], femu_slice_from_cstr("returnSecureToken")) &&
            (femu_slice_eq(value, femu_slice_from_cstr("true")) || femu_slice_eq(value, femu_slice_from_cstr("false")))) {
          (void)femu_sbuf_put(&json, value.ptr, value.len);
        } else {
          (void)femu_sbuf_put_json_str(&json, value);
        }
      }
      (void)femu_sbuf_put_byte(&json, '}');
      normalized = *req;
      if (!femu_sbuf_finish_arena(&json, &normalized.body)) return auth_reply_oom(arena, AUTH_OUT);
      req = &normalized;
    }
  }
  /* Production's front end routes by method and path, so a method without an RPC is a page not found before any credential
   * is read. */
  if (strict_body && auth_admin_v2_no_rpc(rp, req->method)) return auth_reply_not_found(AUTH_OUT);
  if (auth_refuse_caller(svc, req, rp, qp, admin_bypass, arena, AUTH_OUT)) return true;
  if (!auth_session_key_ensure(svc)) {
    return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  }
  /* A request for another project a session registered runs in that project's store (`femu_auth_project.c`). */
  /* Resolve an explicit account target before selecting the store, so the account, issuer and audience agree. */
  femu_slice_t target = femu_slice_from_bytes(NULL, 0U);
  {
    if (project_at != 0U) target = rp->segments[project_at];
    bool refresh = rp->custom_method.len == 0U &&
        (rp->segment_count == 2U || (rp->segment_count == 3U &&
         femu_slice_eq(rp->segments[0], femu_slice_from_cstr("securetoken.googleapis.com")))) &&
        femu_slice_eq(rp->segments[rp->segment_count - 2U], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[rp->segment_count - 1U], femu_slice_from_cstr("token"));
    if ((endpoint == 1U || refresh) && req->body.len != 0U && femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
      femu_json_val_t body;
      femu_json_err_t err = femu_json_parse(req->body, arena, &body);
      if (err == FEMU_JSON_ERR_OOM) return auth_reply_oom(arena, AUTH_OUT);
      if (err == FEMU_JSON_OK && body.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *id = femu_json_object_get(&body, femu_slice_from_cstr("targetProjectId"));
        if (id != NULL && id->kind == FEMU_JSON_STRING && id->u.str_val.len != 0U) {
          if (!admin_bypass)
            return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.", AUTH_OUT);
          target = id->u.str_val;
        }
      }
    }
  }
  auth_project_scope_t project;
  if (!auth_project_enter(svc, req, rp, qp, default_project_id, arena, target, &project)) return auth_reply_oom(arena, AUTH_OUT);
  auth_oidc_request_t idp;
  memset(&idp, 0, sizeof(idp));
  idp.outer = svc->oidc_request;
  svc->oidc_request = &idp;
  femu_auth_quota_res_t qres;
  memset(&qres, 0, sizeof(qres));
  qres.outer = svc->auth_quota_res;
  svc->auth_quota_res = &qres;
  bool answered = auth_dispatch_in_project(svc, location, req, rp, qp, svc->auth_active_project, admin_bypass,
                                           now, arena, AUTH_OUT);
  /* Identity Toolkit and Secure Token share this prefix. Count only the final error, including MFA and tenant routes. */
  if (answered && *out_status == 400U && strict_body) {
    static const char *const expired[] = {
        "{\"error\":{\"code\":400,\"message\":\"TOKEN_EXPIRED\"",
        "{\"error\":{\"code\":400,\"message\":\"SESSION_EXPIRED\"",
        "{\"error\":{\"code\":400,\"message\":\"EXPIRED_OOB_CODE\""};
    for (size_t i = 0; i < sizeof expired / sizeof *expired; ++i) {
      if (femu_svc_prefix(out_body->ptr, out_body->len, (const uint8_t *)expired[i], strlen(expired[i]))) {
        FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
        break;
      }
    }
  }
  svc->oidc_request = idp.outer;
  auth_signup_quota_release(svc, &qres);
  svc->auth_quota_res = qres.outer;
  bool left = auth_project_leave(svc, &project, arena);
  uint32_t finish = femu_auth_dispatch_finish(left, answered, left && answered ? *out_status : 0U, idp.continuation);
  bool succeeded = finish == 1U || (finish == 2U && auth_oidc_continuation_finish(svc, &idp, now, arena, out_body));
  if (!succeeded) femu_oidc_used_release(svc->oidc_used, idp.reservation);
  if (!left) return auth_reply_oom(arena, AUTH_OUT);
  return answered;
}

static bool auth_dispatch_in_project(femu_services_t *svc,
                                     femu_slice_t *location,
                                     const femu_http1_req_t *req,
                                     const femu_rest_path_t *rp,
                                     const femu_qparams_t *qp,
                                     femu_slice_t default_project_id,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  /* 未登録のAPIキーではテナントを作らない。削除済みテナントのエラーを先に返す順序は保つ。 */
  const char *service = auth_api_service(rp);
  femu_slice_t mp_key = {0};
  bool key = service != NULL && auth_resolve_api_key(svc, req, qp, arena, &mp_key);
  bool refused = key && femu_auth_api_key_refused(true, svc->profile.auth_api_key_count > 0U, auth_key_in_default_list(svc, mp_key),
                                                 auth_project_api_key_registered(svc, mp_key), auth_project_has_named_sessions(svc),
                                                 auth_project_path_has_project(rp));
  auth_tenant_scope_t scope;
  if (auth_tenant_enter(svc, req, rp, qp, default_project_id, admin_bypass, key, refused, now, arena, &scope, AUTH_OUT)) return true;
  if (refused) {
    if (scope.active && !auth_tenant_leave(svc, &scope, arena)) return auth_reply_oom(arena, AUTH_OUT);
    return auth_reply_identity_text(arena, 400U, "Bad Request", auth_reply_invalid_api_key(strcmp(service, "identitytoolkit.googleapis.com") == 0), 640U, AUTH_OUT);
  }
  if (!scope.active) return auth_dispatch_routes(svc, location, req, rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT);
  bool answered = auth_dispatch_routes(svc, location, req, &scope.rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT);
  if (!auth_tenant_leave(svc, &scope, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return answered;
}

static bool auth_dispatch_routes(femu_services_t *svc,
                                 femu_slice_t *location,
                                 const femu_http1_req_t *req,
                                 const femu_rest_path_t *rp,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(req->path_raw, femu_slice_from_cstr("/emulator/action"))) {
    femu_slice_t mode = {0}, code = {0}, key = {0}, password = {0}, url = {0};
    if (!femu_svc_get_qparam(qp, "apiKey", &key) || !key.len)
      return auth_reply_invalid(arena, "missing apiKey query parameter", AUTH_OUT);
    if (!femu_svc_get_qparam(qp, "oobCode", &code) || !code.len)
      return auth_reply_invalid(arena, "missing oobCode query parameter", AUTH_OUT);
    (void)femu_svc_get_qparam(qp, "mode", &mode);
    (void)femu_svc_get_qparam(qp, "continueUrl", &url);
    bool reset = femu_slice_eq(mode, femu_slice_from_cstr("resetPassword"));
    bool signin = femu_slice_eq(mode, femu_slice_from_cstr("signIn"));
    bool change = femu_slice_eq(mode, femu_slice_from_cstr("verifyAndChangeEmail"));
    if (femu_slice_eq(mode, femu_slice_from_cstr("recoverEmail")))
      return auth_reply_invalid(arena, "Requested mode does not match the OOB code provided.", AUTH_OUT);
    if (!reset && !signin && !change && !femu_slice_eq(mode, femu_slice_from_cstr("verifyEmail")))
      return auth_reply_invalid(arena, "Invalid mode", AUTH_OUT);

    femu_slice_t stored, lookup = auth_oob_key(arena, code);
    femu_json_val_t entry;
    int64_t state, kind, created;
    if (!lookup.ptr) return auth_reply_oom(arena, AUTH_OUT);
    if (!femu_btree_get(&svc->auth_store, lookup, &stored) ||
        femu_json_parse(femu_svc_arena_dup(arena, stored), arena, &entry) != FEMU_JSON_OK ||
        !auth_json_int_member(&entry, "state", &state) ||
        !auth_json_int_member(&entry, "kindId", &kind) ||
        !femu_auth_action_matches(state, kind, reset, signin, change) ||
        (auth_json_int_member(&entry, "createdMs", &created) &&
         femu_auth_expired(created, 0U, 3600, AUTH_SECONDS_NANOS(now))))
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", AUTH_OUT);
    if (reset && (!femu_svc_get_qparam(qp, "newPassword", &password) || !password.len ||
                  femu_slice_eq(password, femu_slice_from_cstr("NEW_PASSWORD_HERE"))))
      return auth_reply_invalid(arena, "Specify a new password with &newPassword=NEW_PASSWORD_HERE", AUTH_OUT);
    if (signin && !url.len) return auth_reply_invalid(arena, "Missing continueUrl query parameter", AUTH_OUT);
    if (url.len) {
      femu_slice_t host;
      if ((!femu_svc_prefix(url.ptr, url.len, (const uint8_t *)"https://", 8U) &&
           !femu_svc_prefix(url.ptr, url.len, (const uint8_t *)"http://", 7U)) || !auth_absolute_uri_host(url, &host))
        return auth_reply_invalid(arena, "INVALID_CONTINUE_URI", AUTH_OUT);
      for (size_t i = 0; i < url.len; ++i)
        if (url.ptr[i] <= 32U || url.ptr[i] == 127U) return auth_reply_invalid(arena, "INVALID_CONTINUE_URI", AUTH_OUT);
    }
    if (signin) {
      /* Preserve the OOB code so the target app can consume the link itself. */
      size_t query;
      size_t fragment = femu_auth_idp_parts(url.ptr, url.len, &query);
      femu_qparams_t original = {0};
      if (query < fragment) {
        femu_slice_t raw = femu_slice_from_bytes(url.ptr + query + 1U, fragment - query - 1U);
        if (femu_svc_count_qparams(raw) > sizeof(original.keys) / sizeof(original.keys[0]))
          return auth_reply_invalid(arena, "INVALID_CONTINUE_URI", AUTH_OUT);
        femu_svc_parse_qparams(raw, arena, &original);
      }
      femu_sbuf_t dest;
      femu_sbuf_init(&dest, arena, 128U);
      (void)femu_sbuf_put(&dest, url.ptr, query);
      bool written[sizeof(qp->keys) / sizeof(qp->keys[0])] = {false};
      bool first = true;
      for (size_t i = 0; i < original.count + qp->count; ++i) {
        bool existing = i < original.count;
        femu_slice_t name = existing ? original.keys[i] : qp->keys[i - original.count];
        femu_slice_t value = existing ? original.vals[i] : qp->vals[i - original.count];
        if (!existing && femu_slice_eq(name, femu_slice_from_cstr("continueUrl"))) continue;
        /* Replace matching parameter names in-place at their first occurrence and drop duplicates. */
        size_t index = 0;
        while (index < qp->count && !femu_slice_eq(name, qp->keys[index])) ++index;
        if (index < qp->count && !femu_slice_eq(name, femu_slice_from_cstr("continueUrl"))) {
          if (written[index]) continue;
          written[index] = true;
          value = qp->vals[index];
        }
        (void)femu_sbuf_put_byte(&dest, first ? '?' : '&');
        first = false;
        femu_slice_t parts[] = {name, value};
        for (size_t j = 0; j < 2; ++j) {
          if (j) (void)femu_sbuf_put_byte(&dest, '=');
          for (size_t k = 0; k < parts[j].len; ++k) {
            uint8_t escaped[3];
            size_t n = femu_auth_oob_uri_byte(parts[j].ptr[k], escaped);
            (void)femu_sbuf_put(&dest, escaped, n);
          }
        }
      }
      (void)femu_sbuf_put(&dest, url.ptr + fragment, url.len - fragment);
      if (!femu_sbuf_finish_arena(&dest, &url)) return auth_reply_oom(arena, AUTH_OUT);
    } else {
      /* Run the same validation and single-use consumption as the standard API without exposing internal account fields. */
      femu_http1_req_t post = *req;
      post.method = femu_slice_from_cstr("POST");
      femu_rest_path_t path = {.segment_count = 3U,
          .segments = {femu_slice_from_cstr("identitytoolkit.googleapis.com"), femu_slice_from_cstr("v1"),
                       femu_slice_from_cstr("accounts")},
          .custom_method = femu_slice_from_cstr(reset ? "resetPassword" : "update")};
      femu_sbuf_t body;
      femu_sbuf_init(&body, arena, 128U);
      (void)femu_sbuf_puts(&body, "{\"oobCode\":");
      (void)femu_sbuf_put_json_str(&body, code);
      if (reset) {
        (void)femu_sbuf_puts(&body, ",\"newPassword\":");
        (void)femu_sbuf_put_json_str(&body, password);
      }
      (void)femu_sbuf_put_byte(&body, '}');
      if (!femu_sbuf_finish_arena(&body, &post.body)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_dispatch_routes(svc, location, &post, &path, qp, default_project_id, false, now, arena, AUTH_OUT))
        return auth_reply_not_found(AUTH_OUT);
      if (*out_status != 200U) return true;
      if (!url.len) {
        femu_sbuf_t result;
        femu_sbuf_init(&result, arena, 128U);
        (void)femu_sbuf_puts(&result, reset ? "{\"success\":\"Password reset.\",\"email\":" :
            change ? "{\"success\":\"The email has been successfully changed.\",\"newEmail\":" :
                     "{\"success\":\"The email has been successfully verified.\",\"email\":");
        (void)femu_sbuf_put_json_str(&result, auth_json_str_member(&entry, change ? "newEmail" : "email"));
        (void)femu_sbuf_put_byte(&result, '}');
        if (!femu_sbuf_finish_arena(&result, out_body)) return auth_reply_oom(arena, AUTH_OUT);
        return true;
      }
    }
    *location = url;
    *out_status = 303U;
    *out_reason = "See Other";
    *out_content_type = "text/plain";
    *out_body = femu_slice_from_cstr("");
    return true;
  }
  for (size_t i = 0U; i < femu_auth_extra_route_count(); i++) {
    if (k_auth_extra_routes[i](svc, req, rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT)) return true;
  }
  /* =========================================================================
   * 1. Emulator Inspection & Account Wipe Routes:
   *    `GET /emulator/v1/projects/{project}/[tenants/{t}/]{oobCodes,verificationCodes}`
   *    `DELETE /emulator/v1/projects/{project}/[tenants/{t}/]accounts`
   * ========================================================================= */
  if (rp->custom_method.len == 0U &&
      ((rp->segment_count == 5U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("emulator")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
        rp->segments[3].len > 0U) ||
       (rp->segment_count == 7U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("emulator")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
        rp->segments[3].len > 0U &&
        femu_slice_eq(rp->segments[4], femu_slice_from_cstr("tenants")) &&
        rp->segments[5].len > 0U))) {
    femu_slice_t leaf = rp->segments[rp->segment_count - 1U];

    /* The current code of every TOTP factor and enrollment session (`emulator_totp_codes`, revealed by
     * default; 404 when `auth.totp.revealCodes` is false or `productionExact` is true). */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("totpCodes"))) {
      if (!svc->profile.auth_totp_reveal_codes) return auth_reply_not_found(AUTH_OUT);
      return auth_emulator_totp_codes(svc, now, arena, AUTH_OUT);
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("oobCodes"))) {
      auth_scan_ctx_t sc;
      memset(&sc, 0, sizeof(sc));
      sc.arena = arena;
      sc.pfx = femu_slice_from_cstr("oob/");
      (void)femu_btree_range_scan(&svc->auth_store,
                                  (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("oob/")},
                                  (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("oob0")},
                                  false, 0U, 0U, auth_scan_cb, &sc);
      if (sc.oom) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"oobCodes\":[");
      size_t em = 0U;
      for (size_t i = 0U; i < sc.count; i++) {
        femu_json_val_t jo;
        if (femu_json_parse(sc.vals[i], arena, &jo) != FEMU_JSON_OK || jo.kind != FEMU_JSON_OBJECT) continue;
        const femu_json_val_t *jst = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        if (jst != NULL && jst->kind == FEMU_JSON_INT64 && jst->u.int64_val != 1LL) continue;
        if (auth_link_lapsed(svc, &jo, now)) continue;
        const femu_json_val_t *jem = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
        const femu_json_val_t *jrt = femu_json_object_get(&jo, femu_slice_from_cstr("requestType"));
        const femu_json_val_t *jlk = femu_json_object_get(&jo, femu_slice_from_cstr("oobLink"));
        if (em > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        (void)femu_sbuf_puts(&rb, "{\"email\":");
        (void)femu_sbuf_put_json_str(&rb, (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_puts(&rb, ",\"oobCode\":");
        (void)femu_sbuf_put_json_str(&rb, sc.keys[i]);
        (void)femu_sbuf_puts(&rb, ",\"oobLink\":");
        (void)femu_sbuf_put_json_str(&rb, auth_world_link(svc, (jlk != NULL && jlk->kind == FEMU_JSON_STRING) ? jlk->u.str_val : femu_slice_from_cstr(""), arena));
        (void)femu_sbuf_puts(&rb, ",\"requestType\":");
        (void)femu_sbuf_put_json_str(&rb, (jrt != NULL && jrt->kind == FEMU_JSON_STRING) ? jrt->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_put_byte(&rb, '}');
        em++;
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("verificationCodes"))) {
      auth_scan_ctx_t sc;
      memset(&sc, 0, sizeof(sc));
      sc.arena = arena;
      sc.pfx = femu_slice_from_cstr("vcode/");
      (void)femu_btree_range_scan(&svc->auth_store,
                                  (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("vcode/")},
                                  (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("vcode0")},
                                  false, 0U, 0U, auth_scan_cb, &sc);
      if (sc.oom) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"verificationCodes\":[");
      /* Oldest first (`verification_codes`): by the sequence number the session names. */
      size_t entries = femu_auth_record_size(1U, sc.count, 0U, SIZE_MAX / sizeof(auth_seq_order_t));
      auth_seq_order_t *order = entries == 0U ? NULL : (auth_seq_order_t *)femu_arena_alloc(arena, entries * sizeof(auth_seq_order_t));
      if (order == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      for (size_t i = 0U; i < sc.count; i++) {
        size_t seq_end = 0U;
        order[i].seq = femu_auth_session_seq(sc.keys[i].ptr, sc.keys[i].len, &seq_end);
        order[i].index = i;
      }
      qsort(order, sc.count, sizeof(order[0]), cmp_auth_seq_order);
      size_t em = 0U;
      for (size_t oi = 0U; oi < sc.count; oi++) {
        size_t i = order[oi].index;
        femu_json_val_t jv;
        if (femu_json_parse(sc.vals[i], arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) continue;
        const femu_json_val_t *jst = femu_json_object_get(&jv, femu_slice_from_cstr("state"));
        if (jst != NULL && jst->kind == FEMU_JSON_INT64 && jst->u.int64_val != 1LL) continue;
        int64_t created;
        if (auth_code_standing(svc, AUTH_CODES_PHONE, &jv, (femu_slice_t){0}, now, &created) == 1U) continue;
        const femu_json_val_t *jph = femu_json_object_get(&jv, femu_slice_from_cstr("phoneNumber"));
        const femu_json_val_t *jcd = femu_json_object_get(&jv, femu_slice_from_cstr("code"));
        if (em > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        (void)femu_sbuf_puts(&rb, "{\"phoneNumber\":");
        (void)femu_sbuf_put_json_str(&rb, (jph != NULL && jph->kind == FEMU_JSON_STRING) ? jph->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_puts(&rb, ",\"sessionInfo\":");
        (void)femu_sbuf_put_json_str(&rb, sc.keys[i]);
        (void)femu_sbuf_puts(&rb, ",\"code\":");
        (void)femu_sbuf_put_json_str(&rb, (jcd != NULL && jcd->kind == FEMU_JSON_STRING) ? jcd->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_put_byte(&rb, '}');
        em++;
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("accounts"))) {
      if (!auth_wipe_accounts(svc, arena)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      /* The store's reset generation moves on: its used OIDC credentials are forgotten (`used_credential_key`). */
      auth_oidc_forget_scope(svc, default_project_id);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{}");
      return true;
    }
  }

  /* =========================================================================
   * 2. Secure Token Refresh: `POST /securetoken.googleapis.com/v1/token` or `POST /v1/token`
   * ========================================================================= */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) && rp->custom_method.len == 0U &&
      ((rp->segment_count == 3U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("securetoken.googleapis.com")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("token"))) ||
       (rp->segment_count == 2U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("token"))))) {
    /* Strict answers a refusal as Secure Token does (`secure_token_error_shape`) and reads the grant type first
     * (`refresh`, identity_toolkit.rs 13738-13745: an empty member is an absent one). */
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    femu_slice_t rtok = femu_slice_from_cstr("");
    femu_slice_t grant = femu_slice_from_bytes(NULL, 0U);
    femu_json_val_t jb;
    if (femu_json_parse(req->body, arena, &jb) == FEMU_JSON_OK && jb.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refresh_token"));
      if (jrt == NULL) jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refreshToken"));
      if (jrt != NULL && jrt->kind == FEMU_JSON_STRING) rtok = jrt->u.str_val;
      grant = auth_json_str_member(&jb, "grant_type");
      if (grant.ptr == NULL) grant = auth_json_str_member(&jb, "grantType");
    } else {
      femu_qparams_t form_qp;
      femu_svc_parse_qparams(req->body, arena, &form_qp);
      if (!femu_svc_get_qparam(&form_qp, "refresh_token", &rtok)) (void)femu_svc_get_qparam(&form_qp, "refreshToken", &rtok);
      if (!femu_svc_get_qparam(&form_qp, "grant_type", &grant)) (void)femu_svc_get_qparam(&form_qp, "grantType", &grant);
    }
    if (strict || rtok.len == 0U) {
      const char *refusal = NULL;
      if (grant.len == 0U) refusal = "MISSING_GRANT_TYPE";
      else if (!femu_slice_eq(grant, femu_slice_from_cstr("refresh_token"))) refusal = "INVALID_GRANT_TYPE";
      else if (rtok.len == 0U) refusal = "MISSING_REFRESH_TOKEN";
      if (refusal != NULL) return auth_reply_secure_token_invalid(arena, refusal, AUTH_OUT);
    }
    const char *refresh_err = NULL;
    femu_slice_t uid;
    auth_user_rec_t urec;
    const femu_json_val_t *custom_session = NULL;
    auth_refresh_session_t refresh_session;
    int64_t session_began = 0;
    if (!auth_redeem_refresh_token(svc, default_project_id, rtok, strict, arena, &uid, &urec, &custom_session, &refresh_session,
                                   &session_began, &refresh_err)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (refresh_err != NULL) {
      return strict ? auth_reply_secure_token_invalid(arena, refresh_err, AUTH_OUT)
                    : auth_reply_invalid(arena, refresh_err, out_status, out_reason, out_content_type, out_body);
    }
    /* A custom-token session stays one, with its developer claims (`refresh`: the session's provider and claims). */
    femu_slice_t prov = custom_session != NULL ? femu_slice_from_cstr("custom") : auth_record_provider(&urec);
    bool has_metadata = refresh_session.provider.ptr != NULL;
    if (has_metadata) {
      prov = refresh_session.provider;
      custom_session = refresh_session.claims;
    }
    femu_slice_t id_tok;
    if (!issue_user_tokens_ex(svc, default_project_id, &urec, custom_session, refresh_session.attributes, prov, has_metadata ? &refresh_session.second : NULL, true, false,
                           strict ? &session_began : NULL, now, arena, &id_tok, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    /* The issuance is recorded with the response (`finish_token_response`). */
    auth_mark_token_issued(AUTH_REFRESH_FIELDS(&urec), femu_svc_instant_parts(now));
    femu_slice_t rt_ujson;
    femu_slice_t rt_uk = auth_uid_key(arena, uid);
    if (rt_uk.ptr == NULL || !serialize_stored_user(&urec, arena, &rt_ujson)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t rt_staged;
    femu_btree_fork_view(&svc->auth_store, &rt_staged);
    if (femu_btree_upsert(&rt_staged, rt_uk, rt_ujson, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&rt_staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"id_token\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    /* The refresh token the request named (`refresh`: `"refresh_token": token`). */
    (void)femu_sbuf_puts(&rb, ",\"refresh_token\":");
    (void)femu_sbuf_put_json_str(&rb, rtok);
    (void)femu_sbuf_puts(&rb, ",\"user_id\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    /* The client SDK reads the ID token from `access_token` (`refresh`: both members carry it). */
    (void)femu_sbuf_puts(&rb, ",\"access_token\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"project_id\":");
    (void)femu_sbuf_put_json_str(&rb, auth_project_number_or_id(svc, default_project_id, arena));
    (void)femu_sbuf_puts(&rb, ",\"expires_in\":\"3600\",\"token_type\":\"Bearer\"}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&rt_staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &rt_staged);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3. Resolve a v2 MFA resource or a v1 account endpoint, including the optional project segment. */
  uint8_t route_codes[8] = {0};
  uint8_t route_method = 0U;
  auth_route_codes(rp, route_codes, &route_method);
  size_t mfa_at = femu_auth_route_v2_mfa(route_codes, rp->segment_count, route_method,
                                          femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", 4U));
  if (mfa_at != 0U) {
    return auth_dispatch_mfa(svc, rp->segments[mfa_at], rp->custom_method, req->body, default_project_id, now, arena, AUTH_OUT);
  }
  size_t project_at;
  uint32_t endpoint = femu_auth_account_endpoint(route_codes, rp->segment_count, route_method, &project_at);
  if (endpoint == 0U) return false;
  bool is_enduser_accounts = endpoint == 1U;
  bool is_project_accounts = endpoint == 2U;
  bool is_project_query_accounts = endpoint == 3U;
  bool is_session_cookie = endpoint == 4U;
  femu_slice_t eff_proj = project_at != 0U ? rp->segments[project_at] : default_project_id;

  /* 3a. Admin `GET .../projects/{project}/accounts:batchGet` */
  if (is_project_accounts && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchGet"))) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t max_sl = femu_slice_from_cstr("");
    bool has_max = femu_svc_get_qparam(qp, "maxResults", &max_sl);
    uint64_t raw_max = 1000ULL;
    bool strict_download = svc->profile.kind == FEMU_PROFILE_STRICT;
    femu_json_val_t page_body;
    bool has_page_body = false;
    if (strict_download && req->body.len > 0U) {
      femu_json_err_t err = femu_json_parse(req->body, arena, &page_body);
      if (err == FEMU_JSON_ERR_OOM) return auth_reply_oom(arena, AUTH_OUT);
      has_page_body = err == FEMU_JSON_OK && page_body.kind == FEMU_JSON_OBJECT;
    }
    if (!has_max && has_page_body) {
      const femu_json_val_t *value = femu_json_object_get(&page_body, femu_slice_from_cstr("maxResults"));
      if (value != NULL) {
        has_max = true;
        if (value->kind == FEMU_JSON_STRING) max_sl = value->u.str_val;
        else if (femu_json_write(value, arena, &max_sl) != FEMU_JSON_OK) return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    if (has_max && max_sl.len > 0U && max_sl.ptr[0] == (uint8_t)'+') {
      max_sl.ptr++;
      max_sl.len--;
    }
    if (has_max && !femu_svc_parse_u64_strict(max_sl, &raw_max)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : maxResults must be a number", out_status, out_reason, out_content_type, out_body);
    }
    uint64_t clamped = FemuStorageAuthSpec_st_clamp_page_max(has_max, raw_max, 1000ULL);
    /* Production answers `maxResults` 0 with no user (`admin_batch_get`, 13242-13250). */
    if (has_max && raw_max == 0ULL) clamped = 0ULL;
    femu_slice_t cursor = femu_slice_from_cstr("");
    bool has_cursor_query = femu_svc_get_qparam(qp, "nextPageToken", &cursor);
    if (!has_cursor_query && has_page_body) {
      const femu_json_val_t *value = femu_json_object_get(&page_body, femu_slice_from_cstr("nextPageToken"));
      if (value != NULL && value->kind == FEMU_JSON_STRING) cursor = value->u.str_val;
    }
    bool has_cursor = cursor.len > 0U;

    auth_scan_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    sc.arena = arena;
    sc.pfx = femu_slice_from_cstr("uid/");
    (void)femu_btree_range_scan(&svc->auth_store,
                                (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                                (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")},
                                false, 0U, 0U, auth_scan_cb, &sc);
    if (sc.oom) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    size_t st = 0U;
    if (has_cursor) {
      while (st < sc.count && femu_slice_cmp(sc.keys[st], cursor) <= 0) st++;
    }
    size_t first;
    size_t take = femu_auth_query_page(sc.count, (uint64_t)st, (size_t)clamped, &first);
    st = first;
    bool has_more = take < sc.count - st;

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[");
    size_t listed = 0U;
    for (size_t i = 0U; i < take; i++) {
      bool written = false;
      femu_json_val_t stored_user;
      if (strict_download && femu_auth_parse_stored_user(sc.vals[st + i], arena, &stored_user) == FEMU_JSON_OK && stored_user.kind == FEMU_JSON_OBJECT) {
        auth_user_rec_t rec;
        parse_stored_user(&stored_user, &rec);
        if (listed > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        if (!auth_download_hash_material(svc, &rec, arena) || !auth_put_account_info(&rb, &rec, arena, svc->profile.kind, false)) {
          femu_sbuf_free(&rb);
          return auth_reply_oom(arena, AUTH_OUT);
        }
        listed++;
        continue;
      }
      if (strict_download) continue;
      if (!auth_put_stored_account_info(&rb, sc.vals[st + i], listed > 0U, arena, &written, svc->profile.kind)) {
        femu_sbuf_free(&rb);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (written) listed++;
    }
    (void)femu_sbuf_put_byte(&rb, ']');
    if (listed == 0U) {
      /* A page without a user has no `users` (`admin_batch_get`, 13281-13284). */
      femu_sbuf_free(&rb);
      femu_sbuf_init(&rb, arena, 96U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\"");
    }
    if (has_more && take > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)femu_sbuf_put_json_str(&rb, sc.keys[st + take - 1U]);
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  bool is_admin_create = is_project_accounts && rp->custom_method.len == 0U;
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST")) || (rp->custom_method.len == 0U && !is_admin_create)) {
    return false;
  }

  bool is_batch_create = is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchCreate"));
  bool is_admin_query = is_project_query_accounts ||
                        (is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("query")));
  femu_json_val_t jb;
  memset(&jb, 0, sizeof(jb));
  if (req->body.len == 0U) {
    jb.kind = FEMU_JSON_OBJECT;
  } else {
    /* Imported timestamps distinguish the token -0 from integer zero and quote unsigned values exactly in errors. */
    femu_json_err_t parsed = is_batch_create ? femu_json_parse_preserve_number_kinds(req->body, arena, &jb)
                                             : femu_json_parse(req->body, arena, &jb);
    /* Account handlers read optional fields from a Value. Non-objects have no named fields. */
    bool detailed = is_batch_create || (is_admin_query && svc->profile.kind == FEMU_PROFILE_EMULATOR);
    uint32_t issue = femu_auth_account_json_issue(detailed, parsed == FEMU_JSON_OK, true);
    if (issue == 2U) return auth_reply_malformed_json(req, arena, AUTH_OUT);
    if (issue == 1U) return auth_reply_invalid(arena, "Malformed JSON", AUTH_OUT);
  }

  /* The administrator's own routes: creation, the session cookie, import and bulk deletion. */
  if (is_admin_create || is_session_cookie || is_batch_create ||
      (is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchDelete")))) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_admin_create) return auth_admin_create(svc, &jb, now, arena, out_status, out_reason, out_content_type, out_body);
    if (is_session_cookie) {
      return auth_create_session_cookie(svc, &jb, eff_proj, now, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_batch_create) {
      return auth_admin_batch_create(svc, &jb, now, arena, out_status, out_reason, out_content_type, out_body);
    }
    return auth_admin_batch_delete(svc, &jb, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* 3b. Admin `POST .../projects/{project}/accounts:query` & `:queryAccounts` */
  if (is_admin_query) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    return auth_admin_query(svc, &jb, arena, AUTH_OUT);
  }

  /* Project-scoped `/projects/{project}/accounts:*` calls require `Bearer owner` */
  if (is_project_accounts && !admin_bypass) {
    return femu_services_reply_svc_err(
        FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
  }

  femu_slice_t cm = rp->custom_method;

  if (is_enduser_accounts || is_project_accounts) {
    const char *denial = auth_config_denial(svc, cm, is_enduser_accounts, &jb, now, arena);
    if (denial != NULL) return auth_reply_invalid(arena, denial, out_status, out_reason, out_content_type, out_body);
    if (is_enduser_accounts && auth_may_create_end_user(svc, cm, &jb, now, arena)) {
      uint16_t qst = 400U;
      const char *qdenial = auth_signup_quota_reserve(svc, default_project_id, now, arena, &qst);
      if (qdenial != NULL) {
        if (strcmp(qdenial, "INTERNAL") == 0) return auth_reply_oom(arena, AUTH_OUT);
        if (qst == 500U) return auth_reply_quota_unavailable(AUTH_OUT);
        return auth_reply_invalid(arena, qdenial, out_status, out_reason, out_content_type, out_body);
      }
    }
  }

  /* 3c. `accounts:signUp` (Email/Password, Anonymous `{}`, & `idToken` Anonymous Upgrade!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signUp"))) {
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    const femu_json_val_t *jlid = femu_json_object_get(&jb, femu_slice_from_cstr("localId"));
    const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));

    /* `localId` is the administrator's parameter: on the end-user route any non-null one is refused before
     * anything else is looked at (reference `sign_up`, `UNEXPECTED_PARAMETER : User ID`), so a caller cannot
     * choose the uid of the account it creates. */
    if (!admin_bypass && jlid != NULL && jlid->kind != FEMU_JSON_NULL) {
      return auth_reply_invalid(arena, "UNEXPECTED_PARAMETER : User ID", out_status, out_reason, out_content_type, out_body);
    }
    if (jdn != NULL && jdn->kind == FEMU_JSON_STRING && femu_auth_has_control(jdn->u.str_val.ptr, jdn->u.str_val.len)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
    }
    if (jem != NULL && jem->kind != FEMU_JSON_NULL && jem->kind != FEMU_JSON_STRING)
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : email must be a string", AUTH_OUT);
    femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
    /* Any non-null `idToken` names a session to upgrade (reference `sign_up`: `has_session`); an empty or
     * non-string one is then refused as an invalid token, never read as absent. */
    bool has_tok = (jtok != NULL && jtok->kind != FEMU_JSON_NULL);
    bool pw_is_string = (jpw != NULL && jpw->kind == FEMU_JSON_STRING);

    /* Reference order (`sign_up`): the email is missing before the password is, and both before anything is
     * verified. An administrator's creation may carry an email without a password. */
    if (!admin_bypass && (has_tok || jem != NULL || jpw != NULL)) {
      if (email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      if (!pw_is_string || jpw->u.str_val.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_PASSWORD", out_status, out_reason, out_content_type, out_body);
      }
    }
    /* An empty password is no password for the administrator either (reference `sign_up`, which refuses it
     * from any caller): the address is missing first, then the password. */
    if (admin_bypass && pw_is_string && jpw->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, email.len == 0U ? "MISSING_EMAIL" : "MISSING_PASSWORD", out_status, out_reason,
                                out_content_type, out_body);
    }
    if (!has_tok) {
      const char *pw_refusal =
          (!admin_bypass && pw_is_string) ? femu_auth_password_refusal_text(femu_auth_password_refusal(jpw->u.str_val.ptr, jpw->u.str_val.len)) : NULL;
      if (pw_refusal == NULL && pw_is_string) pw_refusal = auth_config_password_policy_refusal(svc, jpw->u.str_val, false, NULL, arena);
      if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (pw_refusal != NULL) {
        return auth_reply_invalid(arena, pw_refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (email.len > 0U && !femu_auth_email_storable(email.ptr, email.len, femu_utf8_validate(email.ptr, email.len))) {
        return auth_reply_invalid(arena, "INVALID_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
    }

    if (has_tok) {
      /* Upgrade existing anonymous account in-place! */
      femu_slice_t up_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (jtok->kind != FEMU_JSON_STRING ||
          !auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &up_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t urec;
      if (!load_user_by_uid(&svc->auth_store, up_uid, arena, &found, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (email.len == 0U || jpw == NULL || jpw->kind != FEMU_JSON_STRING || jpw->u.str_val.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      /* The session is authenticated before its password and address are judged (reference order). */
      {
        const char *pw_refusal = femu_auth_password_refusal_text(femu_auth_password_refusal(jpw->u.str_val.ptr, jpw->u.str_val.len));
        if (pw_refusal == NULL) pw_refusal = auth_config_password_policy_refusal(svc, jpw->u.str_val, false, NULL, arena);
        if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
        if (pw_refusal != NULL || !femu_auth_email_storable(email.ptr, email.len, femu_utf8_validate(email.ptr, email.len))) {
          return auth_reply_invalid(arena, pw_refusal != NULL ? pw_refusal : "INVALID_EMAIL", out_status,
                                              out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t new_ek = auth_email_key(arena, email);
      if (new_ek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, email, up_uid)) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t old_email = urec.email;
      urec.email = auth_stored_email(new_ek);
      if (jdn != NULL && jdn->kind == FEMU_JSON_STRING) urec.display_name = jdn->u.str_val;
      char pwh[65];
      auth_hash_password_hex(svc, jpw->u.str_val, pwh);
      urec.password_hash = femu_slice_from_bytes((const uint8_t *)pwh, 64U);
      auth_mark_password_set(AUTH_PASSWORD_FIELDS(&urec), auth_instant_millis(now));

      auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), false);
      femu_slice_t ujson, id_tok, ref_tok;
      femu_slice_t uk = auth_uid_key(arena, up_uid);
      if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
          !issue_user_jwt_and_refresh_ex(svc, eff_proj, &urec, NULL, femu_slice_from_cstr("password"), now, arena, &id_tok, &ref_tok)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      if (old_email.len > 0U) {
        femu_slice_t oek = auth_email_key(arena, old_email);
        if (oek.ptr == NULL || (!femu_slice_eq(oek, new_ek) && femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK)) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (femu_btree_upsert(&staged, new_ek, up_uid, NULL) != FEMU_STORE_OK ||
          femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 512U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, up_uid);
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
      auth_put_sign_up_display_name(svc, &rb, &urec);
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    femu_slice_t ek = femu_slice_from_bytes(NULL, 0U);
    if (email.len > 0U) {
      ek = auth_email_key(arena, email);
      if (ek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, email, femu_slice_from_bytes(NULL, 0U))) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
    }

    femu_slice_t uid;
    uint64_t next_seq_after = svc->next_uid_seq;
    bool used_auto = false;
    if (jlid != NULL && jlid->kind == FEMU_JSON_STRING && jlid->u.str_val.len > 0U) {
      uid = jlid->u.str_val;
    } else {
      if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &uid, &next_seq_after)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc->next_uid_seq = next_seq_after;
      used_auto = true;
    }
    femu_slice_t uk = auth_uid_key(arena, uid);
    if (uk.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t ex_u;
    if (femu_btree_get(&svc->auth_store, uk, &ex_u)) {
      return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
    }

    char pw_hex[65] = {0};
    bool has_pw = (jpw != NULL && jpw->kind == FEMU_JSON_STRING && jpw->u.str_val.len > 0U);
    if (jpw != NULL && jpw->kind == FEMU_JSON_STRING) {
      auth_hash_password_hex(svc, jpw->u.str_val, pw_hex);
    }

    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    uint64_t assigned_tv = svc->next_token_version;
    urec.uid = uid;
    urec.email = email.len > 0U ? auth_stored_email(ek) : email;
    urec.display_name = (jdn != NULL && jdn->kind == FEMU_JSON_STRING) ? jdn->u.str_val : femu_slice_from_cstr("");
    urec.password_hash = femu_slice_from_bytes((const uint8_t *)pw_hex, strlen(pw_hex));
    urec.token_version = assigned_tv;

    bool is_anon = (email.len == 0U && !has_pw);
    const femu_json_val_t *sess_claims = NULL;
    auth_new_account_refusal_t su_refusal;
    memset(&su_refusal, 0, sizeof(su_refusal));
    /* Identity Platform runs no blocking function for anonymous sign-up (`identity_toolkit.rs`:
     * `runs_hooks = !matches!(sign_in_method, Some("anonymous" | "custom"))`, where a sign-up without a
     * string `password` is "anonymous"). */
    if (!admin_bypass && has_pw) {
      if (!auth_run_blocking_hook_classified(svc,
                                  0U, /* beforeCreate */
                                  &urec,
                                  femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"password\"}"),
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL, out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
      /* beforeSignIn runs even when beforeCreate's response disabled the account; whether the new account
       * gets a session is decided after it is created (below). */
      if (!auth_run_before_sign_in_with_ctx(svc, true, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"password\"}"),
          now, arena, &sess_claims, NULL, &su_refusal, AUTH_OUT)) {
        return true;
      }
    }

    /* Re-verify UID & email uniqueness against live `svc->auth_store` and assign fresh
     * `token_version` AFTER `beforeCreate` / `beforeSignIn` (which may pump re-entrant Auth RPCs!). */
    (void)used_auto;
    {
      femu_slice_t ex_u2;
      if (femu_btree_get(&svc->auth_store, uk, &ex_u2)) {
        return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
      }
      if (email.len > 0U && auth_email_taken(&svc->auth_store, arena, email, femu_slice_from_bytes(NULL, 0U))) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
    }
    assigned_tv = svc->next_token_version;
    urec.token_version = assigned_tv;
    auth_mark_created(AUTH_CREATED_FIELDS(&urec), auth_instant_millis(now));
    if (has_pw) auth_mark_password_set(AUTH_PASSWORD_FIELDS(&urec), auth_instant_millis(now));
    /* An account an admin creates has not signed in (`lastSignInTime` absent in its events). */
    if (!admin_bypass) auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), false);

    femu_slice_t ujson, id_tok, ref_tok;
    if (!serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(svc,
                                       eff_proj,
                                       &urec,
                                       sess_claims,
                                       is_anon ? femu_slice_from_cstr("anonymous") : femu_slice_from_cstr("password"),
                                       now,
                                       arena,
                                       &id_tok,
                                       &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_auth_store_session_claims(svc->profile.kind == FEMU_PROFILE_STRICT, false, sess_claims != NULL)) {
      const femu_json_val_t empty = {.kind = FEMU_JSON_OBJECT};
      femu_svc_err_t err = auth_oidc_refresh_stage(svc, &staged, default_project_id, &urec, femu_slice_from_cstr("password"),
                                                   &empty, sess_claims, NULL, now, arena, &ref_tok);
      if (err != FEMU_SVC_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(err, arena, AUTH_OUT);
      }
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    if (!is_anon) {
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
    }
    auth_put_sign_up_display_name(svc, &rb, &urec);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        (email.len > 0U && femu_btree_upsert(&staged, ek, uid, NULL) != FEMU_STORE_OK)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_stage_user_event(svc, 0U, &urec, false, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (!svc->auth_named_project_active && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = assigned_tv + 1ULL;
    auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(true, su_refusal.refused, urec.disabled)) {
      return auth_reply_kept_new_account(&su_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3d. `accounts:signInWithPassword` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithPassword"))) {
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    /* Reference order (`sign_in_with_password`): the email is checked (present, has an `@`) before the password. */
    {
      const char *refusal = NULL;
      if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
        refusal = "MISSING_EMAIL";
      } else if (jem->u.str_val.len == 0U || memchr(jem->u.str_val.ptr, '@', jem->u.str_val.len) == NULL) {
        refusal = "INVALID_EMAIL";
      } else if (jpw == NULL || jpw->kind != FEMU_JSON_STRING || jpw->u.str_val.len == 0U) {
        refusal = "MISSING_PASSWORD";
      }
      if (refusal != NULL) {
        return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    /* With improved email privacy an unknown address and a wrong password are one answer
     * (`verify_password_with_imports`); the password is hashed either way. */
    bool private_answers = auth_load_project_config(svc).improved_email_privacy;
    const char *unknown_email = private_answers ? "INVALID_LOGIN_CREDENTIALS" : "EMAIL_NOT_FOUND";
    char got_hex[65];
    auth_hash_password_hex(svc, jpw->u.str_val, got_hex);
    /* The address's owner a password sign-in reaches (`password_owner_by_email`, store.rs 5299): of several, the
     * earliest with a password. */
    bool owned = false;
    femu_slice_t uid;
    if (!auth_email_password_owner(&svc->auth_store, arena, jem->u.str_val, &owned, &uid)) return auth_reply_oom(arena, AUTH_OUT);
    if (!owned) {
      return auth_reply_invalid(arena, unknown_email, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, unknown_email, out_status, out_reason, out_content_type, out_body);
    }
    /* The official emulator reports a disabled account before it checks the password. */
    if (urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    /* An imported foreign hash is checked under its spec (`verify_password_with_imports`); one that cannot be
     * evaluated fails the sign-in internally, as production does. */
    femu_slice_t imported_hash = femu_slice_from_bytes(NULL, 0U);
    if (auth_password_hash_is_imported(urec.password_hash)) {
      imported_hash = urec.password_hash;
      auth_imported_verdict_t verdict =
          auth_imported_hash_check(svc->profile.kind == FEMU_PROFILE_STRICT, imported_hash, jpw->u.str_val, arena);
      if (verdict == AUTH_IMPORTED_OOM) return auth_reply_oom(arena, AUTH_OUT);
      if (verdict == AUTH_IMPORTED_FAILURE) return auth_reply_backend_error(AUTH_OUT);
      if (verdict != AUTH_IMPORTED_MATCH) {
        return auth_reply_invalid(arena, private_answers ? "INVALID_LOGIN_CREDENTIALS" : "INVALID_PASSWORD", AUTH_OUT);
      }
    } else if (urec.password_hash.len != 64U ||
               !femu_ct_slice_eq(urec.password_hash, femu_slice_from_bytes((const uint8_t *)got_hex, 64U))) {
      return auth_reply_invalid(arena, private_answers ? "INVALID_LOGIN_CREDENTIALS" : "INVALID_PASSWORD", out_status,
                                out_reason, out_content_type, out_body);
    }
    /* Authenticated first, then the policy's forced upgrade (`validate_existing_password_for_signin`, store.rs
     * 5226-5227): a refusal moves no timestamp and issues nothing. */
    femu_slice_t notifications = {0};
    {
      const char *upgrade = auth_config_password_policy_refusal(svc, jpw->u.str_val, true, &notifications, arena);
      if (upgrade != NULL && upgrade[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (upgrade != NULL) return auth_reply_invalid(arena, upgrade, AUTH_OUT);
    }
    /* Enrolled second factors: the sign-in continues at `mfaSignIn`, where beforeSignIn runs. */
    if (auth_second_factor_required(svc, &urec)) {
      /* Production keeps the password sign-in's displayName, empty when the account has none (10690-10698,
       * 10800-10812); the official emulator's pending answer has no profile member. */
      femu_slice_t prefix = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#VerifyPasswordResponse\",\"registered\":true");
      if (auth_mfa_production(svc->profile.kind)) {
        femu_sbuf_t pb;
        size_t initial = femu_auth_record_size(128U, urec.display_name.len, 0U, SIZE_MAX);
        if (initial == 0U) return auth_reply_oom(arena, AUTH_OUT);
        femu_sbuf_init(&pb, arena, initial);
        (void)femu_sbuf_put(&pb, prefix.ptr, prefix.len);
        (void)femu_sbuf_puts(&pb, ",\"displayName\":");
        (void)femu_sbuf_put_json_str(&pb, urec.display_name);
        if (!femu_sbuf_finish_arena(&pb, &prefix)) return auth_reply_oom(arena, AUTH_OUT);
      }
      return auth_begin_second_factor(svc, &urec, femu_slice_from_cstr("password"), prefix, femu_slice_from_bytes(NULL, 0U), now,
                                      arena, AUTH_OUT);
    }
    uint64_t pre_tver = urec.token_version;
    const femu_json_val_t *sess_claims = NULL;
    bool mod_user = false;
    auth_blocking_delta_t pw_delta;
    if (!auth_run_blocking_hook_classified(svc,
                                1U, /* beforeSignIn */
                                &urec,
                                femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"password\"}"),
                                now,
                                arena,
                                &sess_claims,
                                &mod_user,
                                &pw_delta,
                                NULL, out_status,
                                out_reason,
                                out_content_type,
                                out_body)) {
      return true;
    }
    /* Reload live user after `beforeSignIn` only when a blocking hook could have run,
     * re-verifying credential epoch & password hash and applying ONLY hook deltas onto `live_u`. */
    if (svc->on_auth_blocking != NULL && !svc->auth_named_project_active) {
      bool still_found = false;
      auth_user_rec_t live_u;
      if (!load_user_by_uid(&svc->auth_store, uid, arena, &still_found, &live_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!still_found) {
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      /* The credential the password was checked against must still be the account's: the imported hash itself,
       * or this emulator's digest of the password. */
      femu_slice_t checked = imported_hash.ptr != NULL ? imported_hash : femu_slice_from_bytes((const uint8_t *)got_hex, 64U);
      if (live_u.token_version != pre_tver || live_u.password_hash.len != checked.len ||
          !femu_ct_slice_eq(live_u.password_hash, checked)) {
        return auth_reply_invalid(arena, "INVALID_PASSWORD", out_status, out_reason, out_content_type, out_body);
      }
      /* The first successful sign-in against an imported hash replaces it with the digest of the now-known
       * password; `passwordUpdatedAt` stays the import's. */
      if (imported_hash.ptr != NULL) live_u.password_hash = femu_slice_from_bytes((const uint8_t *)got_hex, 64U);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      auth_apply_blocking_delta(&live_u, &pw_delta);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      urec = live_u;
    } else if (imported_hash.ptr != NULL) {
      urec.password_hash = femu_slice_from_bytes((const uint8_t *)got_hex, 64U);
    }
    /* Every completed sign-in is stored: it moves lastLoginAt and, with a secure token, lastRefreshAt. A legacy
     * token is no issuance (`sign_in_with_password` 10715-10731: `record_sign_in` alone). */
    const femu_json_val_t *secure = femu_json_object_get(&jb, femu_slice_from_cstr("returnSecureToken"));
    bool legacy = auth_wants_legacy_token(svc->profile.kind == FEMU_PROFILE_STRICT, auth_tenant_current().len,
                                          secure != NULL && secure->kind == FEMU_JSON_BOOL && secure->u.bool_val);
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), legacy);
    /* For non-legacy sign-in (single upsert), defer the upsert until after response serialization so
     * `svc->auth_store` stays uniquely owned and takes the in-place B+Tree update path without fork/adopt.
     * Legacy sign-in updates two keys atomically via a forked view. */
    femu_slice_t uk = auth_uid_key(arena, uid);
    femu_slice_t nujson;
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &nujson)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged_u;
    bool persist_claims = femu_auth_store_session_claims(svc->profile.kind == FEMU_PROFILE_STRICT, legacy, sess_claims != NULL);
    if (legacy || persist_claims) {
      femu_btree_fork_view(&svc->auth_store, &staged_u);
      if (femu_btree_upsert(&staged_u, uk, nujson, NULL) != FEMU_STORE_OK ||
          (legacy && femu_btree_upsert(&staged_u, femu_slice_from_cstr(kAuthLegacyIssuedKey), femu_slice_from_cstr("1"), NULL) != FEMU_STORE_OK)) {
        femu_btree_destroy(&staged_u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t id_tok, ref_tok = femu_slice_from_cstr("");
    if (legacy ? !auth_issue_legacy_token(svc, eff_proj, &urec, femu_slice_from_cstr("password"), NULL, now, arena, &id_tok)
               : !issue_user_jwt_and_refresh_ex(svc, eff_proj, &urec, sess_claims, femu_slice_from_cstr("password"), now, arena,
                                                &id_tok, &ref_tok)) {
      if (legacy || persist_claims) femu_btree_destroy(&staged_u);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (persist_claims) {
      const femu_json_val_t empty = {.kind = FEMU_JSON_OBJECT};
      femu_svc_err_t err = auth_oidc_refresh_stage(svc, &staged_u, default_project_id, &urec, femu_slice_from_cstr("password"),
                                                   &empty, sess_claims, NULL, now, arena, &ref_tok);
      if (err != FEMU_SVC_OK) {
        femu_btree_destroy(&staged_u);
        return femu_services_reply_svc_err(err, arena, AUTH_OUT);
      }
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyPasswordResponse\",\"registered\":true,\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    (void)femu_sbuf_puts(&rb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, urec.email);
    (void)femu_sbuf_puts(&rb, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(&rb, urec.display_name);
    if (notifications.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"userNotifications\":");
      (void)femu_sbuf_put(&rb, notifications.ptr, notifications.len);
    }
    if (urec.photo_url.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"profilePicture\":");
      (void)femu_sbuf_put_json_str(&rb, urec.photo_url);
    }
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    if (!legacy) {
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      if (legacy || persist_claims) femu_btree_destroy(&staged_u);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (legacy || persist_claims) {
      femu_btree_adopt_fork(&svc->auth_store, &staged_u);
    } else if (femu_btree_upsert(&svc->auth_store, uk, nujson, NULL) != FEMU_STORE_OK) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3e. `accounts:lookup` (EndUser `idToken` + Admin `localId` / `email` / `phoneNumber` arrays) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("lookup"))) {
    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    bool strict_lookup = svc->profile.kind == FEMU_PROFILE_STRICT;
    /* Production reads a null token as none (`verify_session_accepting_with_leeway`). */
    if (strict_lookup && jtok != NULL && jtok->kind == FEMU_JSON_NULL) jtok = NULL;
    if (jtok != NULL) {
      femu_slice_t tok_sl = femu_slice_from_cstr("");
      if (jtok->kind == FEMU_JSON_STRING) tok_sl = jtok->u.str_val;
      else if (jtok->kind == FEMU_JSON_ARRAY && jtok->u.array_val.count > 0U &&
               jtok->u.array_val.items[0].kind == FEMU_JSON_STRING) {
        tok_sl = jtok->u.array_val.items[0].u.str_val;
      }
      femu_slice_t uid = femu_slice_from_cstr("");
      const char *terr = "INVALID_ID_TOKEN";
      if (!auth_verify_account_token(svc, eff_proj, tok_sl, now, arena, &uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson;
      if (!femu_btree_get(&svc->auth_store, auth_uid_key(arena, uid), &ujson)) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      size_t initial = femu_auth_record_size(256U, ujson.len, 0U, SIZE_MAX);
      if (initial == 0U) return auth_reply_oom(arena, AUTH_OUT);
      femu_sbuf_init(&rb, arena, initial);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[");
      bool written = false;
      if (!auth_put_stored_account_info(&rb, ujson, false, arena, &written, svc->profile.kind)) {
        femu_sbuf_free(&rb);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }
    /* `federatedUserId` (`federated_identifiers`): an array of `{providerId, rawId}`, judged before anything is
     * looked up. */
    const femu_json_val_t *jfeds = femu_json_object_get(&jb, femu_slice_from_cstr("federatedUserId"));
    if (jfeds != NULL && (jfeds->kind == FEMU_JSON_NULL || !admin_bypass)) jfeds = NULL;
    if (jfeds != NULL && jfeds->kind != FEMU_JSON_ARRAY) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}", AUTH_OUT);
    }
    for (size_t i = 0U; jfeds != NULL && i < jfeds->u.array_val.count; i++) {
      const femu_json_val_t *item = &jfeds->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}", AUTH_OUT);
      }
      if (auth_json_str_member(item, "providerId").ptr == NULL || auth_json_str_member(item, "rawId").ptr == NULL) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId items require string providerId and rawId", AUTH_OUT);
      }
    }
    /* Production answers an Admin lookup without identifiers as if it lacked a token (`lookup`, 11107-11110). */
    if (!admin_bypass || auth_lookup_identifier_count(&jb) == 0U) {
      return auth_reply_invalid(arena, "MISSING_ID_TOKEN", out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[");
    size_t em = 0U;
    femu_json_val_t singleton;
    const femu_json_val_t *jlids = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("localId")), &singleton);
    /* An account named by several identifiers is reported once: its stored record is one place in the tree. */
    size_t ids = femu_auth_selector_total(auth_json_array_count(&jb, "localId"), false, auth_json_array_count(&jb, "email"), SIZE_MAX);
    size_t contacts = femu_auth_selector_total(auth_json_array_count(&jb, "phoneNumber"), false, auth_json_array_count(&jb, "federatedUserId"), SIZE_MAX);
    size_t seen_bytes;
    size_t seen_cap = femu_auth_lookup_allocation(ids, contacts, 4U, SIZE_MAX, &seen_bytes);
    size_t seen_count = 0U, seen_at = 0U;
    uint64_t *seen = seen_cap > 0U ? (uint64_t *)femu_arena_alloc(arena, seen_bytes) : NULL;
    if (seen == NULL) {
      femu_sbuf_free(&rb);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    memset(seen, 0, seen_bytes);
    if (jlids != NULL && jlids->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jlids->u.array_val.count; i++) {
        if (jlids->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uj;
        if (femu_btree_get(&svc->auth_store, auth_uid_key(arena, jlids->u.array_val.items[i].u.str_val), &uj)) {
          if (!auth_lookup_first_time(seen, seen_cap, &seen_count, (uint64_t)(uintptr_t)uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    const femu_json_val_t *jems = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("email")), &singleton);
    if (jems != NULL && jems->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jems->u.array_val.count; i++) {
        if (jems->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uj;
        /* Every owner of the address, in creation order (`users_by_email`, store.rs 5282). */
        auth_email_owner_t *owners = NULL;
        size_t owner_count = 0U;
        if (!auth_email_owners(&svc->auth_store, arena, jems->u.array_val.items[i].u.str_val, &owners, &owner_count)) {
          femu_sbuf_free(&rb);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (femu_auth_selector_total(seen_count, false, owner_count, SIZE_MAX) > seen_cap / 2U) {
          /* Room to remember every owner, so that one named twice is still reported once. */
          size_t bytes;
          size_t cap = femu_auth_lookup_allocation(seen_count, owner_count, seen_cap, SIZE_MAX, &bytes);
          uint64_t *grown = cap > 0U ? (uint64_t *)femu_arena_alloc(arena, bytes) : NULL;
          if (grown == NULL) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          memset(grown, 0, bytes);
          for (size_t k = 0U; k < seen_cap; k++) {
            if (seen[k] != 0U) (void)femu_auth_seen_add(grown, cap, (size_t)(seen[k] >> 4U) % cap, seen[k], &seen_at);
          }
          seen = grown;
          seen_cap = cap;
        }
        for (size_t k = 0U; k < owner_count; k++) {
          if (!femu_btree_get(&svc->auth_store, auth_uid_key(arena, owners[k].uid), &uj)) continue;
          if (!auth_lookup_first_time(seen, seen_cap, &seen_count, (uint64_t)(uintptr_t)uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    const femu_json_val_t *jphs = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("phoneNumber")), &singleton);
    if (jphs != NULL && jphs->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jphs->u.array_val.count; i++) {
        if (jphs->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uid_r, uj;
        femu_slice_t pk = auth_phone_key(arena, jphs->u.array_val.items[i].u.str_val);
        if (pk.ptr != NULL && femu_btree_get(&svc->auth_store, pk, &uid_r) &&
            femu_btree_get(&svc->auth_store, auth_uid_key(arena, femu_svc_arena_dup(arena, uid_r)), &uj)) {
          if (!auth_lookup_first_time(seen, seen_cap, &seen_count, (uint64_t)(uintptr_t)uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    for (size_t i = 0U; jfeds != NULL && i < jfeds->u.array_val.count; i++) {
      const femu_json_val_t *item = &jfeds->u.array_val.items[i];
      femu_slice_t uid_r, uj;
      femu_slice_t fk = auth_idp_key(arena, auth_json_str_member(item, "providerId"), auth_json_str_member(item, "rawId"));
      if (fk.ptr == NULL) {
        femu_sbuf_free(&rb);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (femu_btree_get(&svc->auth_store, fk, &uid_r) &&
          femu_btree_get(&svc->auth_store, auth_uid_key(arena, femu_svc_arena_dup(arena, uid_r)), &uj)) {
        if (!auth_lookup_first_time(seen, seen_cap, &seen_count, (uint64_t)(uintptr_t)uj.ptr)) continue;
        bool written = false;
        if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
          femu_sbuf_free(&rb);
          return auth_reply_oom(arena, AUTH_OUT);
        }
        if (written) em++;
      }
    }
    if (em == 0U) {
      /* No match is an absent `users`, not an empty list (`lookup`, 11148-11153). */
      femu_sbuf_free(&rb);
      femu_sbuf_init(&rb, arena, 64U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\"}");
    } else {
      (void)femu_sbuf_puts(&rb, "]}");
    }
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3f. `accounts:createAuthUri` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("createAuthUri"))) {
    /* Strict reads a `providerId` first, as production answers it (record-oidc 39209e). */
    const femu_json_val_t *jprov = femu_json_object_get(&jb, femu_slice_from_cstr("providerId"));
    bool disabled;
    if (!auth_default_idp_check(svc, auth_json_str_member(&jb, "providerId"), arena, &disabled)) return auth_reply_oom(arena, AUTH_OUT);
    if (disabled) return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", AUTH_OUT);
    if (svc->profile.kind == FEMU_PROFILE_STRICT && jprov != NULL && jprov->kind != FEMU_JSON_NULL) {
      femu_slice_t answer, refusal;
      auth_oidc_outcome_t uri = auth_oidc_create_auth_uri(svc, now, &jb, arena, &answer, &refusal);
      if (uri == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (uri == AUTH_OIDC_REFUSED) {
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (uri == AUTH_OIDC_VERIFIED) {
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = answer;
        return true;
      }
      return femu_services_reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED", "Sign-in with IDP is not yet supported.",
                                          out_status, out_reason, out_content_type, out_body);
    }
    if (jprov == NULL && auth_json_str_member(&jb, "identifier").ptr == NULL)
      return auth_reply_invalid(arena, "MISSING_IDENTIFIER", AUTH_OUT);
    const femu_json_val_t *jcu = femu_json_object_get(&jb, femu_slice_from_cstr("continueUri"));
    if (jcu == NULL || jcu->kind != FEMU_JSON_STRING || jcu->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_CONTINUE_URI", out_status, out_reason, out_content_type, out_body);
    }
    if (!femu_auth_http_uri(jcu->u.str_val.ptr, jcu->u.str_val.len)) {
      return auth_reply_invalid(arena, "INVALID_CONTINUE_URI", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jpid = femu_json_object_get(&jb, femu_slice_from_cstr("providerId"));
    if (jpid != NULL && jpid->kind == FEMU_JSON_STRING && jpid->u.str_val.len > 0U) {
      return femu_services_reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED",
                                          "Sign-in with IDP is not yet supported.",
                                          out_status, out_reason, out_content_type, out_body);
    }

    char sid[48];
    uint64_t sid_seq = svc->next_oob_seq;
    int sn = snprintf(sid, sizeof(sid), "sess-%" PRIu64, sid_seq);
    femu_slice_t sid_sl = femu_slice_from_bytes((const uint8_t *)sid, (size_t)sn);

    const femu_json_val_t *jid = femu_json_object_get(&jb, femu_slice_from_cstr("identifier"));
    if (jid == NULL || jid->kind != FEMU_JSON_STRING || jid->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_IDENTIFIER", out_status, out_reason, out_content_type, out_body);
    }
    if (!femu_auth_email_identifier(jid->u.str_val.ptr, jid->u.str_val.len)) {
      return auth_reply_invalid(arena, "INVALID_IDENTIFIER", out_status, out_reason, out_content_type, out_body);
    }
    /* Under improved email privacy the answer reveals nothing about the address (`create_auth_uri`). */
    if (auth_load_project_config(svc).improved_email_privacy) {
      if (svc->auth_privacy_note_pending) {
        svc->auth_privacy_note_pending = false;
        fputs("hint: auth: createAuthUri omitted sign-in methods because auth.improvedEmailPrivacy = true (strict default); "
              "FirebaseUI and fetchSignInMethodsForEmail require auth.improvedEmailPrivacy = false in fireemu.toml\n",
              stderr);
        fflush(stderr);
      }
      femu_sbuf_t hidden;
      femu_sbuf_init(&hidden, arena, 128U);
      (void)femu_sbuf_puts(&hidden, "{\"kind\":\"identitytoolkit#CreateAuthUriResponse\",\"sessionId\":");
      (void)femu_sbuf_put_json_str(&hidden, sid_sl);
      (void)femu_sbuf_put_byte(&hidden, '}');
      if (!femu_sbuf_finish_arena(&hidden, out_body)) {
        return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      }
      svc->next_oob_seq = sid_seq + 1ULL;
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }
    femu_slice_t uid_r;
    bool reg = false;
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    if (femu_btree_get(&svc->auth_store, auth_email_key(arena, jid->u.str_val), &uid_r)) {
      femu_slice_t uid_c = femu_svc_arena_dup(arena, uid_r);
      if (!load_user_by_uid(&svc->auth_store, uid_c, arena, &reg, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_sbuf_t pm;
    femu_sbuf_init(&pm, arena, 128U);
    size_t pc = 0U;
    if (reg && urec.password_hash.len > 0U) {
      (void)femu_sbuf_puts(&pm, "\"password\"");
      pc++;
    }
    if (reg && urec.email_link_signin) {
      if (pc > 0U) (void)femu_sbuf_put_byte(&pm, ',');
      (void)femu_sbuf_puts(&pm, "\"emailLink\"");
      pc++;
    }
    for (size_t i = 0U; reg && i < urec.provider_count; i++) {
      if (pc > 0U) (void)femu_sbuf_put_byte(&pm, ',');
      (void)femu_sbuf_put_json_str(&pm, urec.providers[i].provider_id);
      pc++;
    }
    femu_slice_t pm_sl;
    if (!femu_sbuf_finish_arena(&pm, &pm_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    size_t initial = femu_auth_record_size(256U, pm_sl.len, pm_sl.len, SIZE_MAX);
    if (initial == 0U) return auth_reply_oom(arena, AUTH_OUT);
    femu_sbuf_init(&rb, arena, initial);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#CreateAuthUriResponse\",\"registered\":");
    (void)femu_sbuf_puts(&rb, reg ? "true" : "false");
    (void)femu_sbuf_puts(&rb, ",\"sessionId\":");
    (void)femu_sbuf_put_json_str(&rb, sid_sl);
    if (svc->profile.kind != FEMU_PROFILE_STRICT || pm_sl.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"allProviders\":[");
      (void)femu_sbuf_put(&rb, pm_sl.ptr, pm_sl.len);
      (void)femu_sbuf_puts(&rb, "],\"signinMethods\":[");
      (void)femu_sbuf_put(&rb, pm_sl.ptr, pm_sl.len);
      (void)femu_sbuf_puts(&rb, "]");
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    svc->next_oob_seq = sid_seq + 1ULL;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3g. `accounts:signInWithIdp` (OAuth IDP sign-in, linking, & unverified-email `needConfirmation`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithIdp"))) {
    bool strict_signed = svc->profile.kind == FEMU_PROFILE_STRICT && svc->profile.auth_idp_assertions_signed;
    /* Strict keeps bounded local `pendingToken` continuations (`IdpContinuationPolicy::LocalBounded`): one resumed
     * here, before anything else is read, becomes the request it continues, which is verified again. */
    bool resuming = false;
    if (svc->profile.kind == FEMU_PROFILE_STRICT && svc->oidc_request != NULL) {
      femu_slice_t refusal;
      auth_oidc_outcome_t resumed =
          auth_oidc_continuation_begin(svc, default_project_id, strict_signed ? FEMU_OIDC_AUTHORITY_SIGNED : FEMU_OIDC_AUTHORITY_FIXTURE,
                                       &jb, now, arena, svc->oidc_request, &refusal);
      if (resumed == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (resumed == AUTH_OIDC_REFUSED) {
        FEMU_TRIAGE_COUNT_IF(svc, auth_idp_assertion, svc->profile.kind == FEMU_PROFILE_STRICT);
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      resuming = resumed == AUTH_OIDC_VERIFIED;
    }
    const femu_json_val_t *jru = femu_json_object_get(&jb, femu_slice_from_cstr("requestUri"));
    if (jru == NULL || jru->kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "MISSING_REQUEST_URI", out_status, out_reason, out_content_type, out_body);
    }
    if (!femu_auth_uri_absolute(jru->u.str_val.ptr, jru->u.str_val.len)) {
      return auth_reply_invalid(arena, "INVALID_REQUEST_URI", out_status, out_reason, out_content_type, out_body);
    }
    /* Strict with signed assertions (AUTH-FEDERATION owner decision O4) verifies the ID token with the issuer keys
     * of `auth.idpSigners` before anything changes, and reserves a nonce-bearing credential, kept only if the
     * sign-in answers 200 (`femu_auth_dispatch_http1` settles it). */
    auth_oidc_verified_t oidc = {0};
    bool oidc_verified = false;
    bool strict_fixture = svc->profile.kind == FEMU_PROFILE_STRICT && !strict_signed;
    auth_idp_fixture_t fixture = {0};
    if (strict_signed) {
      femu_slice_t refusal;
      auth_oidc_outcome_t verdict = auth_oidc_strict_check(svc, default_project_id, &jb, resuming, now, arena, &oidc, &refusal);
      unsigned hint = femu_auth_idp_note(verdict == AUTH_OIDC_REFUSED, oidc.unverified_assertion, FEMU_NOTE_IDP);
      uint64_t reservation = 0U;
      if (verdict == AUTH_OIDC_VERIFIED) verdict = auth_oidc_reserve(svc, &oidc, now, arena, &refusal, &reservation);
      if (verdict == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (verdict == AUTH_OIDC_REFUSED) {
        FEMU_TRIAGE_NOTE(true, &svc->strict_divergences, auth_idp_assertion, hint,
                         "note: auth: signed IdP assertion required. Supply matching signer JWKs or remove auth.idpSigners before setting auth.idpAssertions = \"fixture\".\n");
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (verdict == AUTH_OIDC_VERIFIED) {
        oidc_verified = true;
        if (svc->oidc_request != NULL) svc->oidc_request->reservation = reservation;
      }
    } else if (strict_fixture) {
      femu_slice_t refusal;
      auth_oidc_outcome_t verdict = auth_oidc_fixture_check(svc, &jb, arena, &fixture, &refusal);
      if (verdict == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (verdict == AUTH_OIDC_REFUSED) {
        FEMU_TRIAGE_COUNT_IF(svc, auth_idp_assertion, true);
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t provider_id = femu_slice_from_cstr("");
    femu_slice_t cred_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_id_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_acc_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_ref_tok = femu_slice_from_cstr("");
    if (oidc_verified) {
      provider_id = oidc.provider_id;
      cred_tok = oidc.subject; /* Verified SAML supplies a NameID without an OAuth token. */
      inbound_id_tok = oidc.id_token;
    } else if (strict_fixture) {
      provider_id = fixture.provider;
      cred_tok = fixture.credential;
      inbound_id_tok = fixture.id_token;
      inbound_acc_tok = fixture.access_token;
      inbound_ref_tok = fixture.refresh_token;
    } else {
      /* Extract `query` and `#fragment` from `requestUri`, then merge `query < postBody < fragment` */
      femu_slice_t ru = jru->u.str_val;
      size_t qmark;
      size_t hash = femu_auth_idp_parts(ru.ptr, ru.len, &qmark);
      femu_qparams_t qp_uri, qp_post, qp_frag;
      memset(&qp_uri, 0, sizeof(qp_uri));
      memset(&qp_post, 0, sizeof(qp_post));
      memset(&qp_frag, 0, sizeof(qp_frag));
      if (qmark < hash) {
        femu_svc_parse_qparams(femu_slice_from_bytes(ru.ptr + qmark + 1U, hash - qmark - 1U), arena, &qp_uri);
      }
      const femu_json_val_t *jpb = femu_json_object_get(&jb, femu_slice_from_cstr("postBody"));
      // tmt:ignore[comparison-boundary,integer-threshold] an empty or one-byte postBody holds no key=value pair to read
      if (jpb != NULL && jpb->kind == FEMU_JSON_STRING && jpb->u.str_val.len > 0U) {
        femu_svc_parse_qparams(jpb->u.str_val, arena, &qp_post);
      }
      // tmt:ignore[comparison-boundary,comparison-margin] an empty or one-byte fragment holds no key=value pair to read
      if (hash < ru.len && hash + 1U < ru.len) {
        femu_svc_parse_qparams(femu_slice_from_bytes(ru.ptr + hash + 1U, ru.len - hash - 1U), arena, &qp_frag);
      }

      femu_slice_t idp_id_tok = femu_slice_from_cstr("");
      femu_slice_t idp_acc_tok = femu_slice_from_cstr("");
      femu_slice_t idp_ref_tok = femu_slice_from_cstr("");
      femu_slice_t auth_id_tok = femu_slice_from_cstr("");
      femu_slice_t auth_acc_tok = femu_slice_from_cstr("");
      const femu_qparams_t *layers[3] = {&qp_uri, &qp_post, &qp_frag};
      for (size_t l = 0U; l < 3U; l++) {
        femu_slice_t v;
        if (femu_svc_get_qparam(layers[l], "providerId", &v) && v.len > 0U) provider_id = v;
        if (femu_svc_get_qparam(layers[l], "SAMLResponse", &v) && v.len > 0U) fixture.saml_response = v;
        if (femu_svc_get_qparam(layers[l], "id_token", &v)) {
          idp_id_tok = v;
          if (v.len > 0U) auth_id_tok = v;
        }
        if (femu_svc_get_qparam(layers[l], "oauthIdToken", &v) && v.len > 0U) auth_id_tok = v;
        (void)femu_svc_get_qparam(layers[l], "expires_in", &fixture.expires_in);
        if (femu_svc_get_qparam(layers[l], "access_token", &v)) {
          idp_acc_tok = v;
          if (v.len > 0U) auth_acc_tok = v;
        }
        if (femu_svc_get_qparam(layers[l], "refresh_token", &v)) idp_ref_tok = v;
      }
      inbound_id_tok = idp_id_tok;
      inbound_acc_tok = idp_acc_tok;
      inbound_ref_tok = idp_ref_tok;
      cred_tok = auth_id_tok.len > 0U ? auth_id_tok : auth_acc_tok;
    }
    bool disabled;
    if (!auth_default_idp_check(svc, provider_id, arena, &disabled)) return auth_reply_oom(arena, AUTH_OUT);
    if (disabled) return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", AUTH_OUT);
    femu_slice_t raw_sub, a_email, a_dname, a_photo, fixture_raw = {0};
    femu_json_val_t fixture_claims = {.kind = FEMU_JSON_OBJECT};
    femu_json_val_t sign_in_attributes = {.kind = FEMU_JSON_OBJECT};
    bool a_ev = false;
    bool fixture_attributes = false;
    if (oidc_verified) {
      if (!auth_oidc_user_info(&oidc, arena, &raw_sub, &a_email, &a_ev, &a_dname, &a_photo) ||
          !auth_oidc_sign_in_attributes(&oidc, arena, &sign_in_attributes)) return auth_reply_oom(arena, AUTH_OUT);
    } else {
      femu_svc_err_t parsed = parse_idp_assertion(cred_tok, fixture.saml_response, provider_id, arena, &raw_sub,
                                                  &a_email, &a_ev, &a_dname, &a_photo, &fixture_claims,
                                                  &sign_in_attributes, &fixture_raw, &fixture_attributes, inbound_id_tok, inbound_acc_tok, fixture.expires_in);
      if (parsed == FEMU_SVC_ERR_OOM) return auth_reply_oom(arena, AUTH_OUT);
      FEMU_TRIAGE_COUNT_IF(svc, auth_idp_assertion, strict_fixture && parsed != FEMU_SVC_OK);
      if (parsed != FEMU_SVC_OK) return auth_reply_invalid(arena, parsed == FEMU_SVC_ERR_INVALID_ARGUMENT ?
                                                          "INVALID_IDP_RESPONSE" : "INVALID_CREDENTIAL", AUTH_OUT);
    }
    const femu_json_val_t *attributes = oidc_verified || fixture_attributes ? &sign_in_attributes : NULL;
    if (svc->profile.kind == FEMU_PROFILE_STRICT) {
      const femu_slice_t fields[] = {provider_id, raw_sub, a_email, a_dname, a_photo};
      const char *control = auth_federated_text_error(fields);
      if (control != NULL) return auth_reply_invalid(arena, control, out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t ikey = auth_idp_key(arena, provider_id, raw_sub);
    if (ikey.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t existing_idp_uid_ref;
    bool has_existing_idp = femu_btree_get(&svc->auth_store, ikey, &existing_idp_uid_ref);
    femu_slice_t existing_idp_uid = femu_slice_from_cstr("");
    auth_user_rec_t idp_owner_u;
    memset(&idp_owner_u, 0, sizeof(idp_owner_u));
    if (has_existing_idp) {
      existing_idp_uid = femu_svc_arena_dup(arena, existing_idp_uid_ref);
      if (existing_idp_uid_ref.len > 0U && existing_idp_uid.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool owner_found = false;
      if (!load_user_by_uid(&svc->auth_store, existing_idp_uid, arena, &owner_found, &idp_owner_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!owner_found || !user_has_idp_provider(&idp_owner_u, provider_id, raw_sub)) {
        has_existing_idp = false;
        existing_idp_uid = femu_slice_from_cstr("");
      }
    }

    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    /* Any non-null `idToken` names a session to link the identity to (reference `sign_in_with_idp`); an empty or
     * non-string one is then refused as an invalid token, never read as absent (which would create an account). */
    bool has_session_tok = (jtok != NULL && jtok->kind != FEMU_JSON_NULL);
    const femu_json_val_t *jret_cred = femu_json_object_get(&jb, femu_slice_from_cstr("returnIdpCredential"));
    bool return_idp_cred = (jret_cred != NULL && jret_cred->kind == FEMU_JSON_BOOL && jret_cred->u.bool_val);

    auth_user_rec_t target_u;
    memset(&target_u, 0, sizeof(target_u));
    bool is_new_user = false;
    bool resolved_by_idp_index = false; /* The federated identity itself selected the (existing) user */
    bool email_recycled = false;
    bool assigned_new_tv = false;
    uint64_t assigned_tv = svc->next_token_version;
    femu_slice_t recycled_old_phone = femu_slice_from_cstr("");
    auth_idp_info_t removed_provs[FEMU_AUTH_MAX_PROVIDERS];
    size_t removed_prov_cnt = 0U;
    uint64_t next_seq_after = svc->next_uid_seq;
    bool used_auto_uid = false;

    /* Keep the provider and account spellings identical to the email index, even when the UTF-8 length changes. */
    femu_slice_t owner_key = {0};
    if (a_email.len != 0U) {
      owner_key = auth_email_key(arena, a_email);
      if (owner_key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      a_email = auth_stored_email(owner_key);
    }

    if (has_session_tok) {
      femu_slice_t sess_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (jtok->kind != FEMU_JSON_STRING ||
          !verify_id_token_uid(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      const char *refusal = has_existing_idp && !femu_slice_eq(existing_idp_uid, sess_uid)
                                ? "FEDERATED_USER_ID_ALREADY_LINKED" : NULL;
      if (!refusal) {
        bool found = false;
        if (!load_user_by_uid(&svc->auth_store, sess_uid, arena, &found, &target_u, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!found) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        if (a_email.len && !auth_load_project_config(svc).allow_duplicate_emails &&
            auth_email_taken(&svc->auth_store, arena, a_email, target_u.uid)) {
          refusal = "EMAIL_EXISTS";
        }
        for (size_t i = 0U; refusal == NULL && i < target_u.provider_count; i++) {
          if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && !femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
            refusal = "PROVIDER_ALREADY_LINKED";
          }
        }
      }
      if (refusal) {
        if (oidc_verified || !return_idp_cred)
          return auth_oidc_link_refusal(&oidc, a_ev, return_idp_cred, refusal, arena, out_status, out_reason, out_content_type, out_body);
        femu_sbuf_t rb;
        femu_sbuf_init(&rb, arena, 256U);
        (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"errorMessage\":");
        (void)femu_sbuf_put_json_str(&rb, femu_slice_from_cstr(refusal));
        (void)femu_sbuf_puts(&rb, ",\"providerId\":");
        (void)femu_sbuf_put_json_str(&rb, provider_id);
        (void)femu_sbuf_puts(&rb, ",\"federatedId\":");
        (void)femu_sbuf_put_json_str(&rb, raw_sub);
        if (a_email.len) {
          (void)femu_sbuf_puts(&rb, ",\"email\":");
          (void)femu_sbuf_put_json_str(&rb, a_email);
        }
        (void)femu_sbuf_put(&rb, fixture_raw.ptr, fixture_raw.len);
        (void)femu_sbuf_put_byte(&rb, '}');
        if (!femu_sbuf_finish_arena(&rb, out_body)) return auth_reply_oom(arena, AUTH_OUT);
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }
    } else if (has_existing_idp) {
      target_u = idp_owner_u;
      resolved_by_idp_index = true;
    }

    /* IdP sign-in: the address is matched only when the project keeps one account per
     * address; `emailRecycled` reports that its owner already linked this provider under another subject. */
    bool oidc_owner_recycled = false;
    bool match_email = !auth_load_project_config(svc).allow_duplicate_emails;
    if (!has_session_tok && !has_existing_idp) {
      femu_slice_t em_uid_ref;
      if (match_email && owner_key.ptr != NULL && femu_btree_get(&svc->auth_store, owner_key, &em_uid_ref)) {
        if (!a_ev && oidc_verified) {
          /* The owner must confirm before linking: its ID and the providers it links (an empty list left out). */
          bool owner_found = false;
          auth_user_rec_t owner;
          if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, em_uid_ref), arena, &owner_found, &owner, NULL) ||
              !owner_found) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_sbuf_t x;
          femu_sbuf_init(&x, arena, 256U);
          (void)femu_sbuf_puts(&x, ",\"localId\":");
          (void)femu_sbuf_put_json_str(&x, owner.uid);
          (void)femu_sbuf_puts(&x, ",\"needConfirmation\":true");
          for (size_t i = 0U; i < owner.provider_count; i++) {
            (void)femu_sbuf_puts(&x, i == 0U ? ",\"verifiedProvider\":[" : ",");
            (void)femu_sbuf_put_json_str(&x, owner.providers[i].provider_id);
          }
          if (owner.provider_count > 0U) (void)femu_sbuf_put_byte(&x, ']');
          femu_slice_t extra;
          if (!femu_sbuf_finish_arena(&x, &extra)) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          return auth_oidc_reply_base(&oidc, a_ev, extra, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!a_ev) {
          /* Unverified email collision -> `200 OK` `needConfirmation: true`, no tokens minted! */
          femu_sbuf_t rb;
          femu_sbuf_init(&rb, arena, 256U);
          (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"needConfirmation\":true,\"email\":");
          (void)femu_sbuf_put_json_str(&rb, a_email);
          (void)femu_sbuf_puts(&rb, ",\"providerId\":");
          (void)femu_sbuf_put_json_str(&rb, provider_id);
          (void)femu_sbuf_puts(&rb, ",\"federatedId\":");
          (void)femu_sbuf_put_json_str(&rb, raw_sub);
          (void)femu_sbuf_put(&rb, fixture_raw.ptr, fixture_raw.len);
          (void)femu_sbuf_put_byte(&rb, '}');
          if (!femu_sbuf_finish_arena(&rb, out_body)) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          *out_status = 200U;
          *out_reason = "OK";
          *out_content_type = "application/json";
          return true;
        }
        bool found = false;
        if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, em_uid_ref), arena, &found, &target_u, NULL) || !found) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        for (size_t i = 0U; oidc_verified && i < target_u.provider_count; i++) {
          if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && !femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
            oidc_owner_recycled = true;
          }
        }
    if (!target_u.email_verified && !target_u.disabled) {
          /* Verified IDP assertion onto an unverified account recycles old unverified credentials (`store.rs:4606-4612, 4653-4678`) */
          email_recycled = true;
          assigned_new_tv = true;
          target_u.password_hash = femu_slice_from_cstr("");
          recycled_old_phone = target_u.phone_number;
          target_u.phone_number = femu_slice_from_cstr("");
          for (size_t i = 0U; i < target_u.provider_count && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS; i++) {
            removed_provs[removed_prov_cnt++] = target_u.providers[i];
          }
          target_u.provider_count = 0U;
          target_u.email_verified = true;
          /* `recycle_account_for_verified_idp_email`: nothing minted under the old owner survives. */
          auth_advance_valid_since(&target_u.has_valid_since, &target_u.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
          target_u.tokens_revoked = target_u.tokens_revoked || svc->profile.kind == FEMU_PROFILE_STRICT;
          auth_advance_valid_since(&target_u.has_emulator_valid_since, &target_u.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), true);
        }
      } else {
        if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &target_u.uid, &next_seq_after)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        target_u.email = a_email;
        target_u.email_verified = a_ev;
        /* A new IdP account does not take an address another account holds
         * (`DuplicateIdpEmail::Omitted`, record-saml 7789f0, observed for OIDC). */
        if ((oidc_verified || !match_email) && a_email.len > 0U &&
            auth_email_taken(&svc->auth_store, arena, a_email, femu_slice_from_bytes(NULL, 0U))) {
          target_u.email = femu_slice_from_cstr("");
          target_u.email_verified = false;
        }
        target_u.federated_created = oidc_verified;
        target_u.display_name = a_dname;
        target_u.photo_url = a_photo;
        target_u.token_version = assigned_tv;
        assigned_new_tv = true;
        is_new_user = true;
        used_auto_uid = true;
      }
    }

    if (target_u.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }

    /* Strict OIDC (record-oidc 39209e): a returning account signs in with its stored identity, so its profile and
     * provider information stay as they were (`stored_identity_or`); a link sets no address (`link_federated`);
     * otherwise the identity's name and picture replace the account's (`link_profile_from_identity`). */
    bool oidc_keeps_address = oidc_verified && (has_session_tok || resolved_by_idp_index);
    femu_slice_t oidc_dname = a_dname, oidc_photo = a_photo;
    if (oidc_verified && resolved_by_idp_index) {
      oidc_dname = femu_slice_from_cstr("");
      oidc_photo = femu_slice_from_cstr("");
      for (size_t i = 0U; i < target_u.provider_count; i++) {
        if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
          oidc_dname = target_u.providers[i].display_name;
          oidc_photo = target_u.providers[i].photo_url;
        }
      }
    }
    bool claim_email = false;
    if (oidc_keeps_address) {
      /* Nothing about the address. */
    } else if (target_u.email.len == 0U && a_email.len > 0U) {
      femu_slice_t cek = auth_email_key(arena, a_email);
      if (cek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      /* Only an address no other account holds: an address several accounts share after a strict import is not
       * given to another one by a link (`link_federated`, store.rs 4462-4500, sets no address). */
      if (!auth_email_taken(&svc->auth_store, arena, a_email, target_u.uid)) {
        target_u.email = a_email;
        target_u.email_verified = a_ev;
        claim_email = true;
      }
    } else if (a_ev && a_email.len > 0U && femu_svc_ieq(target_u.email.ptr, target_u.email.len, a_email.ptr, a_email.len)) {
      target_u.email_verified = true;
    }
    if (oidc_verified) {
      if (!has_session_tok && oidc_dname.len > 0U) target_u.display_name = oidc_dname;
      if (!has_session_tok && oidc_photo.len > 0U) target_u.photo_url = oidc_photo;
    } else {
      // tmt:ignore[comparison-boundary] an empty name over an empty name changes nothing
      if (target_u.display_name.len == 0U && a_dname.len > 0U) target_u.display_name = a_dname;
      // tmt:ignore[comparison-boundary] an empty photo over an empty photo changes nothing
      if (target_u.photo_url.len == 0U && a_photo.len > 0U) target_u.photo_url = a_photo;
    }

    bool p_exists = false;
    for (size_t i = 0U; i < target_u.provider_count; i++) {
      if (oidc_verified && resolved_by_idp_index && femu_slice_eq(target_u.providers[i].provider_id, provider_id) &&
          femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
        p_exists = true; /* the stored identity, unchanged */
        break;
      }
      if (femu_slice_eq(target_u.providers[i].provider_id, provider_id)) {
        // tmt:ignore[comparison-boundary,integer-threshold] after a recycle the account has no identity left, so at most one is replaced here
        if (!femu_slice_eq(target_u.providers[i].raw_id, raw_sub) && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS) {
          removed_provs[removed_prov_cnt++] = target_u.providers[i];
        }
        target_u.providers[i].raw_id = raw_sub;
        if (a_email.len > 0U) target_u.providers[i].email = a_email;
        if (a_dname.len > 0U) target_u.providers[i].display_name = a_dname;
        if (a_photo.len > 0U) target_u.providers[i].photo_url = a_photo;
        p_exists = true;
        break;
      }
    }
    if (!p_exists) {
      if (target_u.provider_count >= FEMU_AUTH_MAX_PROVIDERS) {
        return auth_reply_invalid(arena, "PROVIDER_LIMIT_EXCEEDED",
                                            out_status, out_reason, out_content_type, out_body);
      }
      auth_idp_info_t *np = &target_u.providers[target_u.provider_count++];
      *np = (auth_idp_info_t){0};
      np->provider_id = provider_id;
      np->raw_id = raw_sub;
      np->email = a_email;
      np->display_name = a_dname;
      np->photo_url = a_photo;
    }

    if (used_auto_uid) {
      svc->next_uid_seq = next_seq_after;
      used_auto_uid = false;
    }
    /* An existing account with second factors stops at them (reference `finish_sign_in_with_attributes_and_credentials`,
     * which every IdP result reaches, a link included): the identity is linked as the assertion asks, the answer is
     * the assertion's own members with a pending credential, and the hooks run when the second factor completes. */
    if (!is_new_user && auth_second_factor_required(svc, &target_u)) {
      femu_cow_btree_t gate_staged;
      femu_btree_fork_view(&svc->auth_store, &gate_staged);
      bool staged_ok = true;
      // tmt:ignore[comparison-boundary,integer-threshold] removing an absent key succeeds, and a stored phone number is at least eight bytes
      if (recycled_old_phone.len > 0U) {
        staged_ok = auth_phone_remove_owner(&gate_staged, arena, recycled_old_phone, target_u.uid);
      }
      for (size_t i = 0U; staged_ok && i < removed_prov_cnt; i++) {
        femu_slice_t oik = auth_idp_key(arena, removed_provs[i].provider_id, removed_provs[i].raw_id);
        staged_ok = auth_remove_owner(&gate_staged, arena, auth_provider_index(oik), target_u.uid);
      }
      femu_slice_t gek = (claim_email && target_u.email.len > 0U) ? auth_email_key(arena, target_u.email)
                                                                  : femu_slice_from_cstr("");
      staged_ok = staged_ok && auth_add_owner(&gate_staged, arena, auth_provider_index(ikey), target_u.uid) &&
                  (gek.len == 0U || femu_btree_upsert(&gate_staged, gek, target_u.uid, NULL) == FEMU_STORE_OK);
      femu_sbuf_t pb;
      femu_sbuf_init(&pb, arena, 256U);
      (void)femu_sbuf_puts(&pb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"federatedId\":");
      (void)femu_sbuf_put_json_str(&pb, raw_sub);
      (void)femu_sbuf_puts(&pb, ",\"providerId\":");
      (void)femu_sbuf_put_json_str(&pb, provider_id);
      (void)femu_sbuf_put(&pb, fixture_raw.ptr, fixture_raw.len);
      if (target_u.email.len > 0U) {
        (void)femu_sbuf_puts(&pb, target_u.email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
      }
      if (email_recycled) (void)femu_sbuf_puts(&pb, ",\"emailRecycled\":true");
      (void)femu_sbuf_puts(&pb, ",\"isNewUser\":false");
      femu_slice_t gate_prefix;
      if (!staged_ok || !femu_sbuf_finish_arena(&pb, &gate_prefix)) {
        femu_btree_destroy(&gate_staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      uint64_t gate_tv = svc->next_token_version;
      if (assigned_new_tv) target_u.token_version = gate_tv;
      femu_slice_t gate_blocking_ctx = {0}, gate_profile = {0};
      /* A pending sign-in exposes only the verified attributes retained with that credential. */
      bool blocking_enabled = svc->on_auth_blocking != NULL && !svc->auth_named_project_active;
      if (oidc_verified && blocking_enabled && svc->profile.functions_auth_blocking_token_production &&
          femu_json_write(attributes, arena, &gate_profile) != FEMU_JSON_OK) {
        femu_btree_destroy(&gate_staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (blocking_enabled && (svc->on_auth_blocking_policy || svc->profile.auth_forward_inbound_credentials)) {
        uint8_t allow_mask = auth_sign_in_token_mask(svc);
        femu_slice_t kept_id = (allow_mask & 1U) != 0U ? inbound_id_tok : femu_slice_from_bytes(NULL, 0U);
        femu_slice_t kept_acc = (allow_mask & 2U) != 0U ? inbound_acc_tok : femu_slice_from_bytes(NULL, 0U);
        femu_slice_t kept_ref = (allow_mask & 4U) != 0U ? inbound_ref_tok : femu_slice_from_bytes(NULL, 0U);
        if (femu_auth_hook_credential(kept_id.len, kept_acc.len, kept_ref.len) &&
            !auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                         kept_id, kept_acc, kept_ref, gate_profile, &gate_blocking_ctx)) {
          femu_btree_destroy(&gate_staged);
          return auth_reply_oom(arena, AUTH_OUT);
        }
      }
      if (gate_profile.len && !gate_blocking_ctx.len) {
        femu_slice_t empty = {0};
        if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                         empty, empty, empty, gate_profile, &gate_blocking_ctx)) {
          femu_btree_destroy(&gate_staged);
          return auth_reply_oom(arena, AUTH_OUT);
        }
      }
      bool answered = auth_begin_second_factor_staged_ex(
          svc, &target_u, provider_id, attributes, gate_blocking_ctx, gate_prefix,
          &gate_staged, now, arena, out_status, out_reason, out_content_type, out_body);
      if (answered && *out_status == 200U && assigned_new_tv) svc->next_token_version = gate_tv + 1ULL;
      return answered;
    }
    femu_slice_t blocking_profile = {0};
    bool blocking_enabled = svc->on_auth_blocking != NULL && !svc->auth_named_project_active;
    if (blocking_enabled && svc->profile.kind == FEMU_PROFILE_STRICT &&
        svc->profile.functions_auth_blocking_token_production &&
        !auth_blocking_profile(arena, provider_id, oidc_verified ? &oidc.claims : &fixture_claims, &blocking_profile))
      return auth_reply_oom(arena, AUTH_OUT);
    uint64_t idp_pre_tver = target_u.token_version;
    femu_slice_t ujson, id_tok, ref_tok = femu_slice_from_cstr("");
    femu_slice_t uk = auth_uid_key(arena, target_u.uid);
    const femu_json_val_t *idp_sess_claims = NULL;
    auth_blocking_delta_t idp_delta;
    memset(&idp_delta, 0, sizeof(idp_delta));
    bool oidc_recheck = oidc_verified && blocking_enabled;
    if (is_new_user) {
      if (is_enduser_accounts) {
        uint16_t qst = 400U;
        const char *qdenial = auth_signup_quota_reserve(svc, default_project_id, now, arena, &qst);
        if (qdenial != NULL) {
          if (strcmp(qdenial, "INTERNAL") == 0) return auth_reply_oom(arena, AUTH_OUT);
          if (qst == 500U) return auth_reply_quota_unavailable(AUTH_OUT);
          return auth_reply_invalid(arena, qdenial, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t bc_ctx;
      if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeCreate", provider_id,
                                       inbound_id_tok, inbound_acc_tok, inbound_ref_tok, blocking_profile, &bc_ctx)) {
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (!auth_run_blocking_hook_classified(svc,
                                  0U, /* beforeCreate */
                                  &target_u,
                                  bc_ctx,
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL, out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
    }
    auth_new_account_refusal_t idp_refusal;
    femu_slice_t bsi_ctx;
    if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                     inbound_id_tok, inbound_acc_tok, inbound_ref_tok, blocking_profile, &bsi_ctx)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    if (!auth_run_before_sign_in_with_ctx(svc, is_new_user, &target_u, bsi_ctx, now, arena, &idp_sess_claims,
                                          &idp_delta, &idp_refusal, out_status, out_reason, out_content_type,
                                          out_body)) {
      return true;
    }
    if (oidc_recheck) {
      auth_oidc_outcome_t trust = auth_oidc_recheck_provider(svc, &oidc, arena);
      if (trust == AUTH_OIDC_OOM) return auth_reply_oom(arena, AUTH_OUT);
      if (trust != AUTH_OIDC_VERIFIED) return auth_reply_invalid(arena, "INVALID_IDP_RESPONSE", AUTH_OUT);
    }
    if (!is_new_user && target_u.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user) {
      femu_slice_t ex_chk;
      if (uk.ptr != NULL && femu_btree_get(&svc->auth_store, uk, &ex_chk)) {
        return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
      }
      if (femu_btree_get(&svc->auth_store, ikey, &ex_chk)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
      }
      if (target_u.email.len > 0U && !email_recycled) {
        femu_slice_t ek_chk = auth_email_key(arena, target_u.email);
        if (ek_chk.ptr != NULL && auth_email_taken(&svc->auth_store, arena, target_u.email, femu_slice_from_bytes(NULL, 0U))) {
          return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
      }
    } else {
      /* Reload live existing user after `beforeSignIn` and re-validate liveness, credential epoch, & IdP index */
      bool still_found = false;
      auth_user_rec_t live_u;
      if (!load_user_by_uid(&svc->auth_store, target_u.uid, arena, &still_found, &live_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!still_found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      if (live_u.token_version != idp_pre_tver) {
        return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ik_owner;
      bool ik_live = femu_btree_get(&svc->auth_store, ikey, &ik_owner);
      if (ik_live && !femu_slice_eq(ik_owner, live_u.uid)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
      }
      /* The user was chosen BY this federated identity. If it was unlinked while the hook ran, the same
       * request would no longer resolve to this user, so it must not link the identity back and sign in
       * (the reference re-runs the request on the live store and compares the resulting uid). */
      if (resolved_by_idp_index && (!ik_live || !user_has_idp_provider(&live_u, provider_id, raw_sub))) {
        return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
      }
      removed_prov_cnt = 0U;
      recycled_old_phone = femu_slice_from_cstr("");
      claim_email = false;
      if (email_recycled) {
        if (live_u.email_verified || !femu_svc_ieq(live_u.email.ptr, live_u.email.len, a_email.ptr, a_email.len)) {
          return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
        }
        live_u.password_hash = femu_slice_from_cstr("");
        recycled_old_phone = live_u.phone_number;
        live_u.phone_number = femu_slice_from_cstr("");
        for (size_t i = 0U; i < live_u.provider_count && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS; i++) {
          removed_provs[removed_prov_cnt++] = live_u.providers[i];
        }
        live_u.provider_count = 0U;
        live_u.email_verified = true;
        auth_advance_valid_since(&live_u.has_valid_since, &live_u.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
        live_u.tokens_revoked = live_u.tokens_revoked || svc->profile.kind == FEMU_PROFILE_STRICT;
        auth_advance_valid_since(&live_u.has_emulator_valid_since, &live_u.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), true);
      } else if (!oidc_keeps_address) {
        if (live_u.email.len == 0U && a_email.len > 0U) {
          femu_slice_t cek = auth_email_key(arena, a_email);
          if (cek.ptr == NULL) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          /* As before the hooks: only an address no other account holds. */
          if (!auth_email_taken(&svc->auth_store, arena, a_email, live_u.uid)) {
            live_u.email = a_email;
            live_u.email_verified = a_ev;
            claim_email = true;
          }
        } else if (a_ev && a_email.len > 0U && femu_svc_ieq(live_u.email.ptr, live_u.email.len, a_email.ptr, a_email.len)) {
          live_u.email_verified = true;
        }
      }
      if (oidc_verified) {
        if (!has_session_tok && oidc_dname.len > 0U) live_u.display_name = oidc_dname;
        if (!has_session_tok && oidc_photo.len > 0U) live_u.photo_url = oidc_photo;
      } else {
        // tmt:ignore[comparison-boundary] an empty name over an empty name changes nothing
        if (live_u.display_name.len == 0U && a_dname.len > 0U) live_u.display_name = a_dname;
        // tmt:ignore[comparison-boundary] an empty photo over an empty photo changes nothing
        if (live_u.photo_url.len == 0U && a_photo.len > 0U) live_u.photo_url = a_photo;
      }

      bool p_ex2 = false;
      for (size_t i = 0U; i < live_u.provider_count; i++) {
        if (oidc_verified && resolved_by_idp_index && femu_slice_eq(live_u.providers[i].provider_id, provider_id) &&
            femu_slice_eq(live_u.providers[i].raw_id, raw_sub)) {
          p_ex2 = true; /* the stored identity, unchanged */
          break;
        }
        if (femu_slice_eq(live_u.providers[i].provider_id, provider_id)) {
          // tmt:ignore[comparison-boundary,integer-threshold] after a recycle the account has no identity left, so at most one is replaced here
          if (!femu_slice_eq(live_u.providers[i].raw_id, raw_sub) && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS) {
            removed_provs[removed_prov_cnt++] = live_u.providers[i];
          }
          live_u.providers[i].raw_id = raw_sub;
          if (a_email.len > 0U) live_u.providers[i].email = a_email;
          if (a_dname.len > 0U) live_u.providers[i].display_name = a_dname;
          if (a_photo.len > 0U) live_u.providers[i].photo_url = a_photo;
          p_ex2 = true;
          break;
        }
      }
      if (!p_ex2) {
        // tmt:ignore[comparison-boundary,integer-threshold] the limit was enforced before the blocking function ran, which cannot add identities
        if (live_u.provider_count >= FEMU_AUTH_MAX_PROVIDERS) {
          return auth_reply_invalid(arena, "PROVIDER_LIMIT_EXCEEDED",
                                              out_status, out_reason, out_content_type, out_body);
        }
        auth_idp_info_t *np = &live_u.providers[live_u.provider_count++];
        *np = (auth_idp_info_t){0};
        np->provider_id = provider_id;
        np->raw_id = raw_sub;
        np->email = a_email;
        np->display_name = a_dname;
        np->photo_url = a_photo;
      }
      auth_apply_blocking_delta(&live_u, &idp_delta);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      target_u = live_u;
    }
    if (assigned_new_tv) {
      assigned_tv = svc->next_token_version;
      target_u.token_version = assigned_tv;
    }
    if (is_new_user) auth_mark_created(AUTH_CREATED_FIELDS(&target_u), auth_instant_millis(now));
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&target_u), femu_svc_instant_parts(now), false);
    bool kept_without_session = auth_new_account_kept_without_session(is_new_user, idp_refusal.refused, target_u.disabled);
    if (uk.ptr == NULL || !serialize_stored_user(&target_u, arena, &ujson) ||
        !issue_user_tokens_ex(svc, eff_proj, &target_u, idp_sess_claims, attributes, provider_id,
                           NULL, false, false, NULL, now, arena, &id_tok, oidc_verified ? NULL : &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    // tmt:ignore[comparison-boundary,integer-threshold] removing an absent key succeeds, and a stored phone number is at least eight bytes
    if (recycled_old_phone.len > 0U) {
      if (!auth_phone_remove_owner(&staged, arena, recycled_old_phone, target_u.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    for (size_t i = 0U; i < removed_prov_cnt; i++) {
      femu_slice_t oik = auth_idp_key(arena, removed_provs[i].provider_id, removed_provs[i].raw_id);
      if (!auth_remove_owner(&staged, arena, auth_provider_index(oik), target_u.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t tek = ((is_new_user || claim_email) && target_u.email.len > 0U)
                           ? auth_email_key(arena, target_u.email)
                           : femu_slice_from_cstr("");
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        !auth_add_owner(&staged, arena, auth_provider_index(ikey), target_u.uid) ||
        ((is_new_user || claim_email) && target_u.email.len > 0U &&
         (tek.ptr == NULL || femu_btree_upsert(&staged, tek, target_u.uid, NULL) != FEMU_STORE_OK))) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (oidc_verified && !kept_without_session) {
      femu_svc_err_t refresh = auth_oidc_refresh_stage(svc, &staged, default_project_id, &target_u, provider_id,
                                                      &sign_in_attributes, idp_sess_claims, NULL, now, arena, &ref_tok);
      if (refresh != FEMU_SVC_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(refresh, arena, AUTH_OUT);
      }
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    femu_slice_t tenant = auth_tenant_current();
    bool answer_verified;
    bool scoped = femu_auth_idp_answer(tenant.len, target_u.email.len > 0U && femu_slice_eq(target_u.email, a_email),
                                       target_u.email_verified, a_ev, &answer_verified);
    if (oidc_verified) {
      /* `strict_oidc_answer` over `idp_response_base`, `isNewUser` only when true, the stored account deciding
       * `emailVerified` when its address is the identity's (`stored_email_verified`). */
      (void)femu_sbuf_put_byte(&rb, '{');
      bool based = auth_oidc_put_answer_base(&oidc, answer_verified, arena, &rb);
      (void)femu_sbuf_puts(&rb, ",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, target_u.uid);
      if (oidc_owner_recycled) (void)femu_sbuf_puts(&rb, ",\"emailRecycled\":true");
      if (is_new_user) (void)femu_sbuf_puts(&rb, ",\"isNewUser\":true");
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
      if (!based) rb.oom = true; /* finishing then fails, and frees the buffer */
    } else {
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"federatedId\":");
    (void)femu_sbuf_put_json_str(&rb, raw_sub);
    (void)femu_sbuf_puts(&rb, ",\"providerId\":");
    (void)femu_sbuf_put_json_str(&rb, provider_id);
    (void)femu_sbuf_put(&rb, fixture_raw.ptr, fixture_raw.len);
    (void)femu_sbuf_puts(&rb, ",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, target_u.uid);
    if (target_u.email.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, target_u.email);
      (void)femu_sbuf_puts(&rb, target_u.email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
    }
    if (email_recycled) {
      (void)femu_sbuf_puts(&rb, ",\"emailRecycled\":true");
    }
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new_user ? "true" : "false");
    }
    if (scoped) {
      (void)femu_sbuf_puts(&rb, ",\"tenantId\":");
      (void)femu_sbuf_put_json_str(&rb, tenant);
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user && !auth_stage_user_event(svc, 0U, &target_u, false, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (!svc->auth_named_project_active && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (assigned_new_tv) svc->next_token_version = assigned_tv + 1ULL;
    if (used_auto_uid) svc->next_uid_seq = next_seq_after;
    if (is_new_user) auth_commit_user_event(svc);
    if (kept_without_session) {
      return auth_reply_kept_new_account(&idp_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3h. `accounts:sendOobCode` (EndUser & Admin `returnOobLink`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("sendOobCode"))) {
    /* The Admin generator (project and tenant routes) refuses an array or scalar body before reading it, as the
     * reference does since its fix for the panic on such bodies; a `null` body reads as an empty request. */
    if (is_project_accounts && admin_bypass && jb.kind != FEMU_JSON_OBJECT && jb.kind != FEMU_JSON_NULL) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jret = femu_json_object_get(&jb, femu_slice_from_cstr("returnOobLink"));
    bool want_link = (jret != NULL && jret->kind == FEMU_JSON_BOOL && jret->u.bool_val);
    if (want_link && !admin_bypass) {
      return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION", out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t rtype = auth_json_str_member(&jb, "requestType");
    if (rtype.ptr == NULL) {
      return auth_reply_invalid(arena, "MISSING_REQ_TYPE", out_status, out_reason, out_content_type, out_body);
    }
    if (svc->profile.kind == FEMU_PROFILE_STRICT && !rtype.len) return auth_reply_invalid(arena, "MISSING_REQ_TYPE", AUTH_OUT);
    /* The official emulator refuses a continue URL that is not absolute once the request type is read (`send_oob_code`
     * 13957); the strict profile checks it in production's words once the address is known (below). */
    femu_slice_t early_url = auth_json_str_member(&jb, "continueUrl");
    bool known_type = femu_slice_eq(rtype, femu_slice_from_cstr("PASSWORD_RESET")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("EMAIL_SIGNIN")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_EMAIL")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_AND_CHANGE_EMAIL"));
    if (svc->profile.kind != FEMU_PROFILE_STRICT && known_type && early_url.len > 0U && !femu_auth_uri_absolute(early_url.ptr, early_url.len)) {
      return auth_reply_invalid(arena, "INVALID_CONTINUE_URI : ((expected an absolute URI with valid scheme and host))",
                                out_status, out_reason, out_content_type, out_body);
    }
    uint8_t kind_id = 0U;
    const char *mode_str = "resetPassword";
    femu_slice_t email = femu_slice_from_cstr("");
    femu_slice_t new_email = femu_slice_from_cstr("");
    femu_slice_t orig_email = femu_slice_from_cstr("");
    femu_slice_t target_uid = femu_slice_from_cstr("");
    bool has_uid_tver = false;
    bool has_orig_email = false;
    uint64_t uid_tver = 0ULL;

    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    if (jem != NULL && jem->kind == FEMU_JSON_STRING) email = jem->u.str_val;
    const femu_json_val_t *jnem = femu_json_object_get(&jb, femu_slice_from_cstr("newEmail"));
    if (jnem != NULL && jnem->kind == FEMU_JSON_STRING) new_email = jnem->u.str_val;

    if (femu_slice_eq(rtype, femu_slice_from_cstr("PASSWORD_RESET"))) {
      kind_id = 1U;
      mode_str = "resetPassword";
      /* Only a missing address is MISSING_EMAIL (reference `send_oob_code`: `str_field`); the empty one is
       * looked up, and no account has it. */
      if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t uid_r;
      if (svc->profile.kind == FEMU_PROFILE_STRICT && !femu_auth_email_storable(email.ptr, email.len, femu_utf8_validate(email.ptr, email.len)))
        return auth_reply_invalid(arena, "INVALID_EMAIL", AUTH_OUT);
      femu_slice_t reset_key = auth_email_key(arena, email);
      if (reset_key.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!femu_btree_get(&svc->auth_store, reset_key, &uid_r)) {
        /* Improved email privacy: an unknown address is answered as if a mail had been sent, and no code
         * is created, for the Admin link generator too (`send_oob_code`, `hidden`). */
        if (auth_load_project_config(svc).improved_email_privacy) {
          femu_sbuf_t hidden;
          size_t initial = femu_auth_record_size(128U, email.len, 0U, SIZE_MAX);
          if (initial == 0U) return auth_reply_oom(arena, AUTH_OUT);
          femu_sbuf_init(&hidden, arena, initial);
          (void)femu_sbuf_puts(&hidden, "{\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":");
          (void)femu_sbuf_put_json_str(&hidden, email);
          (void)femu_sbuf_put_byte(&hidden, '}');
          return auth_reply_json_ok(&hidden, arena, out_status, out_reason, out_content_type, out_body);
        }
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      target_uid = femu_svc_arena_dup(arena, uid_r);
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled && svc->profile.kind != FEMU_PROFILE_STRICT) {
        return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
      }
      email = ur.email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("EMAIL_SIGNIN"))) {
      kind_id = 2U;
      mode_str = "signIn";
      /* Strict: the Admin generator too is refused while email links are off (`send_oob_code` 13992); the
       * official emulator always has them on. */
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        auth_sign_in_switches_t sw = auth_load_sign_in_switches(svc, arena);
        if (!sw.email_enabled || sw.password_required) {
          return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", out_status, out_reason, out_content_type, out_body);
        }
      }
      if (email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t link_key = auth_email_key(arena, email);
      if (link_key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      email = auth_stored_email(link_key);
      if (!memchr(email.ptr, '@', email.len)) return auth_reply_invalid(arena, "INVALID_EMAIL", AUTH_OUT);
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        if (!auth_tenant_current().len && early_url.ptr == NULL) return auth_reply_invalid(arena, "MISSING_CONTINUE_URI", AUTH_OUT);
        femu_slice_t owner;
        if (femu_btree_get(&svc->auth_store, link_key, &owner)) {
          bool found = false;
          auth_user_rec_t ur;
          if (!load_user_by_uid(&svc->auth_store, owner, arena, &found, &ur, NULL)) return auth_reply_oom(arena, AUTH_OUT);
          if (found && ur.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
        }
      }
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_EMAIL"))) {
      kind_id = 3U;
      mode_str = "verifyEmail";
      const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
      /* Any string `idToken`, the empty one included, selects the account by its session (reference
       * `send_oob_code`: `str_field(body, "idToken").is_some()`). */
      if (jtok != NULL && jtok->kind == FEMU_JSON_STRING) {
        const char *terr = "INVALID_ID_TOKEN";
        if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &target_uid, &terr)) {
          return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
        }
      } else if (admin_bypass) {
        /* The Admin generator selects the account by its address (reference `send_oob_code`): no address is
         * MISSING_EMAIL, an unknown one (the empty one included) USER_NOT_FOUND. */
        if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
          return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t uid_r;
        femu_slice_t ek = auth_email_key(arena, email);
        if (ek.ptr == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_btree_get(&svc->auth_store, ek, &uid_r)) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        target_uid = femu_svc_arena_dup(arena, uid_r);
      } else {
        return auth_reply_invalid(arena, "MISSING_ID_TOKEN", out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled && svc->profile.kind != FEMU_PROFILE_STRICT) {
        return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
      }
      if (ur.email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      email = ur.email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_AND_CHANGE_EMAIL"))) {
      kind_id = 4U;
      mode_str = "verifyAndChangeEmail";
      const char *terr = "INVALID_ID_TOKEN";
      /* Strict Admin change links select the account by email even when a token is supplied. */
      bool by_email = admin_bypass && svc->profile.kind == FEMU_PROFILE_STRICT;
      if (!by_email && !resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &target_uid, &terr)) {
        if (!admin_bypass || strcmp(terr, "MISSING_LOCAL_ID") != 0) return auth_reply_invalid(arena, terr, AUTH_OUT);
        by_email = true;
      }
      if (by_email) {
        if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
          return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t uid_r;
        femu_slice_t ek = auth_email_key(arena, email);
        if (ek.ptr == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_btree_get(&svc->auth_store, ek, &uid_r)) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        target_uid = femu_svc_arena_dup(arena, uid_r);
      }
      if (new_email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_NEW_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled && svc->profile.kind != FEMU_PROFILE_STRICT) {
        return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
      }
      femu_slice_t change_key = auth_email_key(arena, new_email);
      if (change_key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      new_email = auth_stored_email(change_key);
      if (svc->profile.kind == FEMU_PROFILE_STRICT && !femu_auth_email_storable(new_email.ptr, new_email.len, femu_utf8_validate(new_email.ptr, new_email.len)))
        return auth_reply_invalid(arena, "INVALID_NEW_EMAIL", AUTH_OUT);
      bool taken = auth_email_taken(&svc->auth_store, arena, new_email, target_uid);
      auth_project_config_t config = auth_load_project_config(svc);
      if (svc->profile.kind == FEMU_PROFILE_STRICT && config.improved_email_privacy && (taken || femu_slice_eq(new_email, ur.email))) {
        femu_sbuf_t hidden;
        femu_sbuf_init(&hidden, arena, 128U);
        (void)femu_sbuf_puts(&hidden, "{\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":");
        (void)femu_sbuf_put_json_str(&hidden, ur.email);
        (void)femu_sbuf_put_byte(&hidden, '}');
        return auth_reply_json_ok(&hidden, arena, AUTH_OUT);
      }
      if (taken && !config.allow_duplicate_emails) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      orig_email = ur.email;
      has_orig_email = true;
      email = ur.email.len > 0U ? ur.email : new_email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else {
      if (svc->profile.kind == FEMU_PROFILE_STRICT && !femu_slice_eq(rtype, femu_slice_from_cstr("OOB_REQ_TYPE_UNSPECIFIED"))) {
        femu_sbuf_t msg;
        femu_sbuf_init(&msg, arena, 128U);
        auth_put_rust_debug_str(&msg, rtype);
        femu_slice_t detail;
        if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
        femu_slice_t field = femu_slice_from_cstr("req_type");
        femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, field,
            femu_slice_from_cstr("type.googleapis.com/google.cloud.identitytoolkit.v1.OobReqType"), FEMU_GOOGLE_LITERAL, detail);
        if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
        return auth_reply_proto_field_error(arena, field, message, AUTH_OUT);
      }
      return auth_reply_invalid(arena, "INVALID_REQ_TYPE", out_status, out_reason, out_content_type, out_body);
    }
    /* The code outlives this request, and the address is announced in the log. */
    if (femu_auth_has_control(email.ptr, email.len) || femu_auth_has_control(new_email.ptr, new_email.len)) {
      return auth_reply_invalid(arena, "INVALID_EMAIL", out_status, out_reason, out_content_type, out_body);
    }

    /* Strict: production's continue-URL checks once the address is known (`send_oob_code` 14076,
     * `unauthorized_continue_url` 14196): a URL without a host, then a host outside `authorizedDomains`. */
    femu_slice_t continue_url = auth_json_str_member(&jb, "continueUrl");
    if (svc->profile.kind == FEMU_PROFILE_STRICT && continue_url.ptr != NULL) {
      femu_slice_t host;
      if (!auth_absolute_uri_host(continue_url, &host)) {
        return auth_reply_invalid(arena, "INVALID_CONTINUE_URI : Missing domain in continue url", out_status, out_reason,
                                  out_content_type, out_body);
      }
      if (!auth_config_authorizes_domain(svc, eff_proj, host, arena)) {
        return auth_reply_invalid(arena, "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project", out_status, out_reason,
                                  out_content_type, out_body);
      }
    }

    femu_slice_t locale = {0};
    bool mobile = false, in_app = false;
    if (svc->profile.kind == FEMU_PROFILE_STRICT) {
      if (auth_json_str_member(&jb, "linkDomain").len > 0U) {
        return auth_reply_invalid(arena, "INVALID_HOSTING_LINK_DOMAIN : The provided hosting link domain is not configured in Firebase Hosting or is not owned by the current project. This cannot be a default hosting domain (web.app or firebaseapp.com).", AUTH_OUT);
      }
      const femu_json_val_t *handle = femu_json_object_get(&jb, femu_slice_from_cstr("canHandleCodeInApp"));
      in_app = handle != NULL && handle->kind == FEMU_JSON_BOOL && handle->u.bool_val;
      if (in_app && continue_url.ptr == NULL) return auth_reply_invalid(arena, "MISSING_CONTINUE_URI", AUTH_OUT);
      mobile = auth_json_str_member(&jb, "iOSBundleId").len || auth_json_str_member(&jb, "androidPackageName").len;
      const femu_json_val_t *doc = cfg_load_doc(svc, arena);
      if (doc == NULL) return auth_reply_oom(arena, AUTH_OUT);
      const femu_json_val_t *members = femu_json_object_get(doc, femu_slice_from_cstr("members"));
      locale = auth_json_str_member(femu_json_object_get(members, femu_slice_from_cstr("notification")), "defaultLocale");
      femu_slice_t domain = auth_json_str_member(femu_json_object_get(members, femu_slice_from_cstr("mobileLinksConfig")), "domain");
      if (femu_authcfg_dynamic_unavailable(in_app, mobile, femu_slice_eq(domain, femu_slice_from_cstr("FIREBASE_DYNAMIC_LINK_DOMAIN"))))
        return auth_reply_invalid(arena, "DYNAMIC_LINK_NOT_ACTIVATED : FDL domain is not configured", AUTH_OUT);
    }

    /* Identity Platform invokes beforeSendEmail for password reset and email link sign-in. */
    if (svc->profile.kind == FEMU_PROFILE_STRICT && (kind_id == 1U || kind_id == 2U)) {
      femu_sbuf_t email_ctx;
      femu_sbuf_init(&email_ctx, arena, 192U + email.len);
      (void)femu_sbuf_puts(&email_ctx, "{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSendEmail\",\"email\":");
      (void)femu_sbuf_put_json_str(&email_ctx, email);
      (void)femu_sbuf_puts(&email_ctx, ",\"emailType\":");
      (void)femu_sbuf_put_json_str(&email_ctx, kind_id == 2U ? femu_slice_from_cstr("EMAIL_SIGN_IN") : rtype);
      /* beforeSendEmail uses the project resource, including for a tenant link. */
      (void)femu_sbuf_put_byte(&email_ctx, '}');
      femu_slice_t email_ctx_sl;
      if (!femu_sbuf_finish_arena(&email_ctx, &email_ctx_sl)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook_classified(svc, 2U, NULL, email_ctx_sl, now, arena, NULL, NULL, NULL, NULL, AUTH_OUT)) return true;
    }

    uint64_t seq = svc->next_oob_seq;
    uint8_t msg[20] = {'o', 'o', 'b', kind_id};
    femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
    femu_tx_pack_u64_be(msg + 12U, seq);
    uint8_t mac[32];
    femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
    char code_buf[64];
    int cn = snprintf(code_buf, sizeof(code_buf), "oob-%" PRIu64 "-%02x%02x%02x%02x%02x%02x%02x%02x",
                      seq, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]);
    femu_slice_t oob_code = femu_slice_from_bytes((const uint8_t *)code_buf, (size_t)cn);

    femu_slice_t host_hdr = femu_slice_from_cstr("localhost");
    (void)femu_http1_get_header(req, "host", &host_hdr);
    femu_sbuf_t lb;
    femu_sbuf_init(&lb, arena, 160U);
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host_hdr.ptr, host_hdr.len);
    (void)femu_sbuf_puts(&lb, "/emulator/action?mode=");
    (void)femu_sbuf_puts(&lb, mode_str);
    (void)femu_sbuf_puts(&lb, "&lang=");
    if (!locale.len) locale = femu_slice_from_cstr("en");
    for (size_t i = 0; i < locale.len; ++i) {
      uint8_t escaped[3];
      size_t count = femu_auth_oob_uri_byte(locale.ptr[i], escaped);
      (void)femu_sbuf_put(&lb, escaped, count);
    }
    (void)femu_sbuf_puts(&lb, "&oobCode=");
    (void)femu_sbuf_put(&lb, oob_code.ptr, oob_code.len);
    (void)femu_sbuf_puts(&lb, "&apiKey=fake-api-key");
    femu_slice_t action_tenant = auth_tenant_current();
    if (action_tenant.len) {
      (void)femu_sbuf_puts(&lb, "&tenantId=");
      for (size_t i = 0; i < action_tenant.len; ++i) {
        uint8_t escaped[3];
        size_t count = femu_auth_oob_uri_byte(action_tenant.ptr[i], escaped);
        (void)femu_sbuf_put(&lb, escaped, count);
      }
    }
    /* Mobile apps wrap either the entire action URL or only its continuation. */
    femu_slice_t handler = {0};
    if (mobile) {
      femu_sbuf_t prefix;
      femu_sbuf_init(&prefix, arena, 128U);
      (void)femu_sbuf_puts(&prefix, "https://");
      (void)femu_sbuf_put(&prefix, eff_proj.ptr, eff_proj.len);
      (void)femu_sbuf_puts(&prefix, ".firebaseapp.com/__/auth/links?link=");
      if (!femu_sbuf_finish_arena(&prefix, &handler)) return auth_reply_oom(arena, AUTH_OUT);
    }
    if (continue_url.len > 0U) {
      (void)femu_sbuf_puts(&lb, "&continueUrl=");
      femu_slice_t parts[] = {handler, continue_url};
      for (size_t part = mobile && !in_app ? 0U : 1U; part < 2U; ++part) {
        for (size_t ci = 0U; ci < parts[part].len; ++ci) {
          uint8_t escaped[3];
          size_t count = femu_auth_oob_uri_byte(parts[part].ptr[ci], escaped);
          (void)femu_sbuf_put(&lb, escaped, count);
        }
      }
    }
    femu_slice_t oob_link;
    if (!femu_sbuf_finish_arena(&lb, &oob_link)) return auth_reply_oom(arena, AUTH_OUT);
    if (mobile && in_app) {
      femu_sbuf_t wrapped;
      femu_sbuf_init(&wrapped, arena, 256U);
      (void)femu_sbuf_put(&wrapped, handler.ptr, handler.len);
      for (size_t ci = 0U; ci < oob_link.len; ++ci) {
        uint8_t escaped[3];
        size_t count = femu_auth_oob_uri_byte(oob_link.ptr[ci], escaped);
        (void)femu_sbuf_put(&wrapped, escaped, count);
      }
      if (!femu_sbuf_finish_arena(&wrapped, &oob_link)) return auth_reply_oom(arena, AUTH_OUT);
    }

    femu_sbuf_t ob;
    femu_sbuf_init(&ob, arena, 256U);
    char kh[32];
    int khn = snprintf(kh, sizeof(kh), "{\"state\":1,\"kindId\":%u", (unsigned)kind_id);
    (void)femu_sbuf_put(&ob, kh, (size_t)khn);
    (void)femu_sbuf_puts(&ob, ",\"requestType\":");
    (void)femu_sbuf_put_json_str(&ob, rtype);
    (void)femu_sbuf_puts(&ob, ",\"email\":");
    (void)femu_sbuf_put_json_str(&ob, email);
    (void)femu_sbuf_puts(&ob, ",\"newEmail\":");
    (void)femu_sbuf_put_json_str(&ob, new_email);
    (void)femu_sbuf_puts(&ob, ",\"uid\":");
    (void)femu_sbuf_put_json_str(&ob, target_uid);
    char stamp[64];
    int stamp_len = snprintf(stamp, sizeof(stamp), ",\"createdMs\":%" PRId64, auth_instant_millis(now));
    (void)femu_sbuf_put(&ob, stamp, (size_t)stamp_len);
    if (svc->profile.kind == FEMU_PROFILE_STRICT) has_uid_tver = false;
    if (has_uid_tver) {
      char tvb[64];
      int tvbn = snprintf(tvb, sizeof(tvb), ",\"hasUidTver\":true,\"uidTver\":%" PRIu64, uid_tver);
      (void)femu_sbuf_put(&ob, tvb, (size_t)tvbn);
    }
    if (has_orig_email) {
      (void)femu_sbuf_puts(&ob, ",\"hasOrigEmail\":true,\"origEmail\":");
      (void)femu_sbuf_put_json_str(&ob, orig_email);
    }
    (void)femu_sbuf_puts(&ob, ",\"oobLink\":");
    (void)femu_sbuf_put_json_str(&ob, oob_link);
    (void)femu_sbuf_put_byte(&ob, '}');
    femu_slice_t orec_sl;
    femu_slice_t okey = auth_oob_key(arena, oob_code);
    if (okey.ptr == NULL || !femu_sbuf_finish_arena(&ob, &orec_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, email);
    if (want_link) {
      (void)femu_sbuf_puts(&rb, ",\"oobCode\":");
      (void)femu_sbuf_put_json_str(&rb, oob_code);
      (void)femu_sbuf_puts(&rb, ",\"oobLink\":");
      (void)femu_sbuf_put_json_str(&rb, oob_link);
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_auth_replace_link(svc->profile.kind == FEMU_PROFILE_STRICT, kind_id) &&
        !auth_stage_retire_links(&staged, arena, kind_id, target_uid, email)) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    auth_room_t room = auth_make_code_room(svc, &staged, AUTH_CODES_LINK, (femu_slice_t){0}, now, arena);
    if (room == AUTH_ROOM_FULL) {
      femu_btree_destroy(&staged);
      return auth_reply_invalid(arena, AUTH_CODES_FULL_ERROR, AUTH_OUT);
    }
    if (room == AUTH_ROOM_OOM || femu_btree_upsert(&staged, okey, orec_sl, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_oob_seq = seq + 1ULL;
    if (svc->auth_log_action_codes_active && !want_link) {
      if (kind_id == 1U) {
        auth_log_notice(svc, "To reset the password for %.*s, follow this link: %.*s&newPassword=NEW_PASSWORD_HERE\n",
                (int)email.len, (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 2U) {
        auth_log_notice(svc, "To sign in as %.*s, follow this link: %.*s\n", (int)email.len,
                (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 3U) {
        auth_log_notice(svc, "To verify the email address %.*s, follow this link: %.*s\n", (int)email.len,
                (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 4U) {
        auth_log_notice(svc, "To verify and change the email address from %.*s to %.*s, follow this link: %.*s\n",
                (int)email.len, (const char *)email.ptr, (int)new_email.len, (const char *)new_email.ptr,
                (int)oob_link.len, (const char *)oob_link.ptr);
      }
      fflush(stdout);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3i. `accounts:resetPassword` (`checkActionCode` inspect without `newPassword` vs single-use `PASSWORD_RESET` consume!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("resetPassword"))) {
    const femu_json_val_t *jc = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    if (jc == NULL || jc->kind != FEMU_JSON_STRING || jc->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jnpw = femu_json_object_get(&jb, femu_slice_from_cstr("newPassword"));
    bool inspect_only = (jnpw == NULL || jnpw->kind == FEMU_JSON_NULL);
    if (!inspect_only && (jnpw->kind != FEMU_JSON_STRING || jnpw->u.str_val.len == 0U)) {
      return auth_reply_invalid(arena, "WEAK_PASSWORD", out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t okey = auth_oob_key(arena, jc->u.str_val);
    femu_slice_t oref;
    uint8_t o_state = 0U, o_kind = 0U;
    femu_json_val_t jo;
    memset(&jo, 0, sizeof(jo));
    if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
      femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
      if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
        if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
        if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
      }
    }
    /* A sign-in link supplied with a password is inspected and stays usable under strict. */
    bool production = svc->profile.kind == FEMU_PROFILE_STRICT;
    int64_t created;
    if (production && o_kind == 1U && auth_json_int_member(&jo, "createdMs", &created) &&
        femu_auth_expired(created, 0U, 3600, AUTH_SECONDS_NANOS(now))) {
      return auth_reply_invalid(arena, "EXPIRED_OOB_CODE", AUTH_OUT);
    }
    if (auth_link_lapsed(svc, &jo, now)) o_state = 0U;
    uint8_t req_kind = o_kind >= 1U && o_kind <= 4U ? femu_auth_action_kind(production, o_kind, inspect_only) : 1U;
    uint8_t trc = FemuStorageAuthSpec_auth_oob_transition(o_state, inspect_only || req_kind == 2U, req_kind, o_kind);
    if (trc == 0U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jem = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
    const femu_json_val_t *jnem = femu_json_object_get(&jo, femu_slice_from_cstr("newEmail"));
    const femu_json_val_t *jrt_s = femu_json_object_get(&jo, femu_slice_from_cstr("requestType"));
    const femu_json_val_t *juid = femu_json_object_get(&jo, femu_slice_from_cstr("uid"));
    const femu_json_val_t *jhtv = femu_json_object_get(&jo, femu_slice_from_cstr("hasUidTver"));
    const femu_json_val_t *jtv = femu_json_object_get(&jo, femu_slice_from_cstr("uidTver"));
    const femu_json_val_t *jhoe = femu_json_object_get(&jo, femu_slice_from_cstr("hasOrigEmail"));
    const femu_json_val_t *joe = femu_json_object_get(&jo, femu_slice_from_cstr("origEmail"));
    femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
    femu_slice_t new_email = (jnem != NULL && jnem->kind == FEMU_JSON_STRING) ? jnem->u.str_val : femu_slice_from_cstr("");
    femu_slice_t rtype_str = (jrt_s != NULL && jrt_s->kind == FEMU_JSON_STRING)
                                 ? jrt_s->u.str_val
                                 : femu_slice_from_cstr("PASSWORD_RESET");
    femu_slice_t oob_uid = (juid != NULL && juid->kind == FEMU_JSON_STRING) ? juid->u.str_val : femu_slice_from_cstr("");
    bool has_uid_tver = (jhtv != NULL && jhtv->kind == FEMU_JSON_BOOL && jhtv->u.bool_val &&
                         // tmt:ignore[comparison-boundary,integer-threshold] stored codes carry the account's token version, which starts at 1
                         jtv != NULL && jtv->kind == FEMU_JSON_INT64 && jtv->u.int64_val >= 0LL);
    uint64_t uid_tver = has_uid_tver ? (uint64_t)jtv->u.int64_val : 0ULL;
    bool has_orig_email = (jhoe != NULL && jhoe->kind == FEMU_JSON_BOOL && jhoe->u.bool_val &&
                           joe != NULL && joe->kind == FEMU_JSON_STRING);
    femu_slice_t orig_email = has_orig_email ? joe->u.str_val : femu_slice_from_cstr("");

    if (trc == 1U) {
      /* `checkActionCode` / `verifyPasswordResetCode`: reject codes whose bound account/epoch/email was recycled or changed */
      if (!production && has_uid_tver) {
        femu_slice_t chk_uid = oob_uid;
        if (o_kind == 1U || o_kind == 3U) {
          femu_slice_t ek = auth_email_key(arena, email);
          femu_slice_t cur_uid_ref;
          if (ek.ptr == NULL) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!femu_btree_get(&svc->auth_store, ek, &cur_uid_ref)) {
            return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
          }
          chk_uid = femu_svc_arena_dup(arena, cur_uid_ref);
        }
        bool found = false;
        auth_user_rec_t urec;
        if (!load_user_by_uid(&svc->auth_store, chk_uid, arena, &found, &urec, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!found || (oob_uid.len > 0U && !femu_slice_eq(chk_uid, oob_uid)) || urec.token_version != uid_tver ||
            (o_kind == 4U && has_orig_email && !femu_svc_ieq(urec.email.ptr, urec.email.len, orig_email.ptr, orig_email.len))) {
          return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 224U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#ResetPasswordResponse\",\"requestType\":");
      (void)femu_sbuf_put_json_str(&rb, rtype_str);
      if (o_kind != 2U) {
        (void)femu_sbuf_puts(&rb, ",\"email\":");
        (void)femu_sbuf_put_json_str(&rb, email);
      }
      if (new_email.len > 0U) {
        (void)femu_sbuf_puts(&rb, ",\"newEmail\":");
        (void)femu_sbuf_put_json_str(&rb, new_email);
      }
      (void)femu_sbuf_put_byte(&rb, '}');
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* Emulator: validate password constraints and policy after OOB code type check and before account lookup, leaving
     * the code unconsumed on refusal (`identity_toolkit.rs:14273`). */
    if (svc->profile.kind == FEMU_PROFILE_EMULATOR) {
      const char *weak = femu_auth_password_refusal_text(femu_auth_password_refusal(jnpw->u.str_val.ptr, jnpw->u.str_val.len));
      if (weak == NULL) weak = auth_config_password_policy_refusal(svc, jnpw->u.str_val, false, NULL, arena);
      if (weak != NULL && weak[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (weak != NULL) return auth_reply_invalid(arena, weak, AUTH_OUT);
    }

    /* Strict resets follow the current owner of the address. Only the emulator binds the original token version. */
    femu_slice_t ek = auth_email_key(arena, email);
    if (ek.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t cur_uid_ref;
    bool has_owner = (email.len > 0U && femu_btree_get(&svc->auth_store, ek, &cur_uid_ref));
    femu_slice_t cur_uid = has_owner ? femu_svc_arena_dup(arena, cur_uid_ref) : femu_slice_from_cstr("");
    if (has_owner && cur_uid_ref.len > 0U && cur_uid.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (has_owner && !load_user_by_uid(&svc->auth_store, cur_uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    bool epoch_invalid = (!has_owner || !found ||
                          (!production && oob_uid.len > 0U && !femu_slice_eq(cur_uid, oob_uid)) ||
                          (!production && has_uid_tver && urec.token_version != uid_tver));
    /* Strict: the new password is judged as a registration's and by the project's policy once the code's account
     * is known and before the code is spent (`reset_password` 14274-14302, `validate_password_for`). */
    if (!epoch_invalid && svc->profile.kind == FEMU_PROFILE_STRICT) {
      const char *weak = femu_auth_password_refusal_text(femu_auth_password_refusal(jnpw->u.str_val.ptr, jnpw->u.str_val.len));
      if (weak == NULL) weak = auth_config_password_policy_refusal(svc, jnpw->u.str_val, false, NULL, arena);
      if (weak != NULL && weak[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (weak != NULL) return auth_reply_invalid(arena, weak, AUTH_OUT);
    }
    if (production && epoch_invalid) return auth_reply_invalid(arena, "USER_NOT_FOUND", AUTH_OUT);
    if (epoch_invalid || urec.disabled) {
      /* Spend the stale or disabled-account code (`identity_toolkit.rs:14295, 14308`) */
      femu_cow_btree_t staged_rm;
      femu_btree_fork_view(&svc->auth_store, &staged_rm);
      if (femu_btree_remove(&staged_rm, okey, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged_rm);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged_rm);
      return auth_reply_invalid(arena, epoch_invalid ? "INVALID_OOB_CODE" : "USER_DISABLED",
                                          out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 192U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#ResetPasswordResponse\",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, email);
    (void)femu_sbuf_puts(&rb, ",\"requestType\":\"PASSWORD_RESET\"}");
    femu_slice_t rbody_sl;
    if (!femu_sbuf_finish_arena(&rb, &rbody_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    char pwh[65];
    auth_hash_password_hex(svc, jnpw->u.str_val, pwh);
    uint64_t assigned_tv = svc->next_token_version;
    urec.password_hash = femu_slice_from_bytes((const uint8_t *)pwh, 64U);
    auth_mark_password_set(AUTH_PASSWORD_FIELDS(&urec), auth_instant_millis(now));
    urec.email_verified = true;
    urec.token_version = assigned_tv;

    femu_slice_t ujson;
    femu_slice_t uk = auth_uid_key(arena, cur_uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = assigned_tv + 1ULL;
    *out_body = rbody_sl;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3j. `accounts:signInWithEmailLink` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithEmailLink"))) {
    const femu_json_val_t *jc = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    if (jem == NULL || jem->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_EMAIL", AUTH_OUT);
    if (jc == NULL || jc->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_OOB_CODE", AUTH_OUT);
    if (jc == NULL || jc->kind != FEMU_JSON_STRING || jc->u.str_val.len == 0U ||
        jem == NULL || jem->kind != FEMU_JSON_STRING || jem->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t okey = auth_oob_key(arena, jc->u.str_val);
    femu_slice_t oref;
    uint8_t o_state = 0U, o_kind = 0U;
    femu_json_val_t jo;
    if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
      femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
      if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
        if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
        if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
      }
    }
    if (o_state != 0U && auth_link_lapsed(svc, &jo, now)) o_state = 0U;
    if (FemuStorageAuthSpec_auth_oob_transition(o_state, false, 2U /* EMAIL_SIGNIN */, o_kind) != 2U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jo_em = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
    femu_slice_t lek = auth_email_key(arena, jem->u.str_val);
    if (lek.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    femu_slice_t email = auth_stored_email(lek);
    if (jo_em == NULL || jo_em->kind != FEMU_JSON_STRING || !femu_slice_eq(jo_em->u.str_val, email)) {
      return auth_reply_invalid(arena, "INVALID_EMAIL : The email provided does not match the sign-in email address.", AUTH_OUT);
    }
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    bool is_new = false, used_auto = false;
    uint64_t next_seq_after = svc->next_uid_seq;
    femu_slice_t uid_r;
    bool strict_link = svc->profile.kind == FEMU_PROFILE_STRICT;
    const femu_json_val_t *link_id = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    if (link_id && link_id->kind != FEMU_JSON_NULL && link_id->kind != FEMU_JSON_STRING)
      return auth_reply_invalid(arena, "INVALID_ID_TOKEN", AUTH_OUT);
    femu_slice_t link_token = auth_json_str_member(&jb, "idToken");
    bool linking = link_token.ptr != NULL;
    femu_slice_t former = femu_slice_from_cstr("");
    if (linking) {
      femu_slice_t target;
      const char *err = "INVALID_ID_TOKEN";
      if (!auth_verify_account_token(svc, eff_proj, link_token, now, arena, &target, &err))
        return auth_reply_invalid(arena, err, AUTH_OUT);
      if (auth_email_taken(&svc->auth_store, arena, email, target)) return auth_reply_invalid(arena, "EMAIL_EXISTS", AUTH_OUT);
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, target, arena, &found, &urec, NULL)) return auth_reply_oom(arena, AUTH_OUT);
      if (!found) return auth_reply_invalid(arena, "USER_NOT_FOUND", AUTH_OUT);
      former = urec.email;
      urec.email = email;
    } else if (femu_btree_get(&svc->auth_store, lek, &uid_r)) {
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, uid_r), arena, &found, &urec, NULL) || !found) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (urec.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      /* Enrolled second factors: the link proves the address and is spent; the sign-in continues at
       * `mfaSignIn`, where beforeSignIn runs. */
      if (auth_second_factor_required(svc, &urec)) {
        urec.email_verified = true;
        if (strict_link) urec.email_link_signin = true;
        return auth_begin_second_factor(
            svc, &urec, femu_slice_from_cstr("password"),
            strict_link ? femu_slice_from_cstr("{\"kind\":\"identitytoolkit#EmailLinkSigninResponse\"")
                        : femu_slice_from_cstr("{\"kind\":\"identitytoolkit#EmailLinkSigninResponse\",\"isNewUser\":false"), okey,
            now, arena, AUTH_OUT);
      }
    } else {
      if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &urec.uid, &next_seq_after)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      urec.email = email;
      urec.token_version = svc->next_token_version;
      is_new = true;
      used_auto = true;
    }
    urec.email_verified = true;

    /* Blocking functions: beforeCreate for a new user, beforeSignIn for every email-link sign-in. The hooks
     * may re-enter Auth, so the uid sequence is advanced first and everything the request relied on is
     * re-read from the live store afterwards. */
    if (used_auto) {
      svc->next_uid_seq = next_seq_after;
      used_auto = false;
    }
    uint64_t el_pre_tver = urec.token_version;
    const femu_json_val_t *el_sess_claims = NULL;
    auth_blocking_delta_t el_delta;
    memset(&el_delta, 0, sizeof(el_delta));
    if (is_new &&
        !auth_run_blocking_hook_classified(svc,
                                0U, /* beforeCreate */
                                &urec,
                                femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"emailLink\"}"),
                                now, arena, NULL, NULL, NULL,
                                NULL, out_status, out_reason, out_content_type, out_body)) {
      return true;
    }
    auth_new_account_refusal_t el_refusal;
    if (!auth_run_before_sign_in_with_ctx(svc, is_new, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"emailLink\"}"),
          now, arena, &el_sess_claims, &el_delta, &el_refusal, AUTH_OUT)) {
      return true;
    }
    if (!is_new && urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    {
      femu_slice_t live_ref;
      if (!femu_btree_get(&svc->auth_store, okey, &live_ref)) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      bool email_live = femu_btree_get(&svc->auth_store, lek, &live_ref);
      if (is_new) {
        femu_slice_t uk_chk = auth_uid_key(arena, urec.uid);
        femu_slice_t ex_chk;
        if (email_live || (uk_chk.ptr != NULL && femu_btree_get(&svc->auth_store, uk_chk, &ex_chk))) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        urec.token_version = svc->next_token_version;
      } else {
        bool still_found = false;
        auth_user_rec_t live_u;
        if (!load_user_by_uid(&svc->auth_store, urec.uid, arena, &still_found, &live_u, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!still_found || (linking ? ((email_live && !femu_slice_eq(live_ref, live_u.uid)) || !femu_slice_eq(former, live_u.email))
                                     : (!email_live || !femu_slice_eq(live_ref, live_u.uid) || !femu_slice_eq(live_u.email, email)))) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.token_version != el_pre_tver) {
          return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
        }
        if (strict_link && !linking && !live_u.email_verified && live_u.password_hash.len) {
          live_u.password_hash = femu_slice_from_cstr("");
          live_u.tokens_revoked = true;
          auth_advance_valid_since(&live_u.has_emulator_valid_since, &live_u.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), true);
          auth_advance_valid_since(&live_u.has_valid_since, &live_u.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
        }
        live_u.email = email;
        live_u.email_verified = true;
        auth_apply_blocking_delta(&live_u, &el_delta);
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        urec = live_u;
      }
    }

    if (strict_link) urec.email_link_signin = true;
    if (strict_link && is_new) urec.email_link_created = true;
    if (is_new) auth_mark_created(AUTH_CREATED_FIELDS(&urec), auth_instant_millis(now));
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), false);
    femu_slice_t ujson, id_tok, ref_tok;
    femu_slice_t uk = auth_uid_key(arena, urec.uid);
    femu_slice_t uek = auth_email_key(arena, urec.email);
    if (uk.ptr == NULL || uek.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(
            svc, eff_proj, &urec, el_sess_claims, femu_slice_from_cstr("password"), now, arena, &id_tok, &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (former.len && !femu_slice_eq(former, email)) {
      femu_slice_t old_key = auth_email_key(arena, former);
      if (!old_key.ptr || femu_btree_remove(&staged, old_key, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        femu_btree_upsert(&staged, uek, urec.uid, NULL) != FEMU_STORE_OK ||
        femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#EmailLinkSigninResponse\",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, urec.uid);
    (void)femu_sbuf_puts(&rb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, urec.email);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new ? "true}" : "false}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_stage_user_event(svc, 0U, &urec, false, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (!svc->auth_named_project_active && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (is_new) svc->next_token_version = urec.token_version + 1ULL;
    if (used_auto) svc->next_uid_seq = next_seq_after;
    if (is_new) auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(is_new, el_refusal.refused, urec.disabled)) {
      return auth_reply_kept_new_account(&el_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3k. `accounts:sendVerificationCode` & `accounts:signInWithPhoneNumber` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("sendVerificationCode"))) {
    const femu_json_val_t *jph = femu_json_object_get(&jb, femu_slice_from_cstr("phoneNumber"));
    if (jph == NULL || jph->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_PHONE_NUMBER", AUTH_OUT);
    if (!femu_auth_phone_e164(jph->u.str_val.ptr, jph->u.str_val.len)) {
      return auth_reply_invalid(arena, "INVALID_PHONE_NUMBER", out_status, out_reason, out_content_type, out_body);
    }
    if (svc->profile.kind == FEMU_PROFILE_STRICT) {
      const femu_json_val_t *doc = cfg_load_doc(svc, arena);
      if (doc == NULL) return auth_reply_oom(arena, AUTH_OUT);
      const femu_json_val_t *members = femu_json_object_get(doc, femu_slice_from_cstr("members"));
      const femu_json_val_t *sms = femu_json_object_get(members, femu_slice_from_cstr("smsRegionConfig"));
      const femu_json_val_t *allow = femu_json_object_get(sms, femu_slice_from_cstr("allowlistOnly"));
      const femu_json_val_t *regions = allow ? femu_json_object_get(allow, femu_slice_from_cstr("allowedRegions"))
          : femu_json_object_get(femu_json_object_get(sms, femu_slice_from_cstr("allowByDefault")), femu_slice_from_cstr("disallowedRegions"));
      {
        size_t region_count = regions && regions->kind == FEMU_JSON_ARRAY ? regions->u.array_val.count : 0U;
        /* Calling codes and NANP areas from identity_toolkit/phone_region.rs. */
        static const struct { const char *prefix, *region; } codes[] = {
          {"+1204", "CA"}, {"+1226", "CA"}, {"+1236", "CA"}, {"+1249", "CA"}, {"+1250", "CA"}, {"+1257", "CA"},
          {"+1263", "CA"}, {"+1289", "CA"}, {"+1306", "CA"}, {"+1343", "CA"}, {"+1354", "CA"}, {"+1365", "CA"},
          {"+1367", "CA"}, {"+1368", "CA"}, {"+1382", "CA"}, {"+1387", "CA"}, {"+1403", "CA"}, {"+1416", "CA"},
          {"+1418", "CA"}, {"+1428", "CA"}, {"+1431", "CA"}, {"+1437", "CA"}, {"+1438", "CA"}, {"+1450", "CA"},
          {"+1460", "CA"}, {"+1468", "CA"}, {"+1474", "CA"}, {"+1506", "CA"}, {"+1514", "CA"}, {"+1519", "CA"},
          {"+1548", "CA"}, {"+1579", "CA"}, {"+1581", "CA"}, {"+1584", "CA"}, {"+1587", "CA"}, {"+1600", "CA"},
          {"+1604", "CA"}, {"+1613", "CA"}, {"+1622", "CA"}, {"+1639", "CA"}, {"+1647", "CA"}, {"+1672", "CA"},
          {"+1683", "CA"}, {"+1705", "CA"}, {"+1709", "CA"}, {"+1742", "CA"}, {"+1753", "CA"}, {"+1778", "CA"},
          {"+1780", "CA"}, {"+1782", "CA"}, {"+1807", "CA"}, {"+1819", "CA"}, {"+1825", "CA"}, {"+1867", "CA"},
          {"+1873", "CA"}, {"+1879", "CA"}, {"+1902", "CA"}, {"+1905", "CA"}, {"+1942", "CA"}, {"+1242", "BS"},
          {"+1246", "BB"}, {"+1264", "AI"}, {"+1268", "AG"}, {"+1284", "VG"}, {"+1340", "VI"}, {"+1345", "KY"},
          {"+1441", "BM"}, {"+1473", "GD"}, {"+1649", "TC"}, {"+1658", "JM"}, {"+1664", "MS"}, {"+1670", "MP"},
          {"+1671", "GU"}, {"+1684", "AS"}, {"+1721", "SX"}, {"+1758", "LC"}, {"+1767", "DM"}, {"+1784", "VC"},
          {"+1787", "PR"}, {"+1809", "DO"}, {"+1829", "DO"}, {"+1849", "DO"}, {"+1868", "TT"}, {"+1869", "KN"},
          {"+1876", "JM"}, {"+1939", "PR"}, {"+20", "EG"}, {"+27", "ZA"}, {"+30", "GR"}, {"+31", "NL"},
          {"+32", "BE"}, {"+33", "FR"}, {"+34", "ES"}, {"+36", "HU"}, {"+40", "RO"}, {"+41", "CH"},
          {"+43", "AT"}, {"+45", "DK"}, {"+46", "SE"}, {"+48", "PL"}, {"+49", "DE"}, {"+51", "PE"},
          {"+52", "MX"}, {"+53", "CU"}, {"+54", "AR"}, {"+55", "BR"}, {"+56", "CL"}, {"+57", "CO"},
          {"+58", "VE"}, {"+60", "MY"}, {"+62", "ID"}, {"+63", "PH"}, {"+64", "NZ"}, {"+65", "SG"},
          {"+66", "TH"}, {"+81", "JP"}, {"+82", "KR"}, {"+84", "VN"}, {"+86", "CN"}, {"+90", "TR"},
          {"+91", "IN"}, {"+92", "PK"}, {"+93", "AF"}, {"+94", "LK"}, {"+95", "MM"}, {"+98", "IR"},
          {"+234", "NG"}, {"+254", "KE"}, {"+351", "PT"}, {"+352", "LU"}, {"+353", "IE"}, {"+354", "IS"},
          {"+380", "UA"}, {"+420", "CZ"}, {"+421", "SK"}, {"+852", "HK"}, {"+853", "MO"}, {"+855", "KH"},
          {"+880", "BD"}, {"+886", "TW"}, {"+966", "SA"}, {"+971", "AE"}, {"+972", "IL"}, {"+974", "QA"},
        };
        femu_slice_t number = jph->u.str_val;
        bool nanp = number.len == 12U && number.ptr[1] == '1';
        const char *region = nanp ? "US" : NULL;
        for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
          if (codes[i].prefix[1] == '1' && !nanp) continue;
          if (femu_svc_prefix(number.ptr, number.len, (const uint8_t *)codes[i].prefix, strlen(codes[i].prefix))) {
            region = codes[i].region;
            break;
          }
        }
        bool listed = false, us = false;
        for (size_t i = 0; i < region_count; ++i) {
          const femu_json_val_t *item = &regions->u.array_val.items[i];
          if (item->kind != FEMU_JSON_STRING) continue;
          listed |= region && femu_slice_eq(item->u.str_val, femu_slice_from_cstr(region));
          us |= femu_slice_eq(item->u.str_val, femu_slice_from_cstr("US"));
        }
        if (femu_authcfg_sms_denied(region != NULL, nanp, allow != NULL, region_count != 0U, listed, us)) {
          FEMU_TRIAGE_NOTE(true, &svc->strict_divergences, auth_sms_region, FEMU_NOTE_SMS,
                           "note: auth: SMS blocked by smsRegionConfig. Check the destination region in the project's allowlist or denylist.\n");
          return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : SMS unable to be sent until this region enabled by the app developer.", AUTH_OUT);
        }
      }
    }
    if (!auth_before_sms(svc, jph->u.str_val, now, arena, AUTH_OUT)) return true;
    uint64_t seq = svc->next_oob_seq;
    femu_slice_t sinfo, vkey, vrec_sl, vcode;
    if (!auth_draw_phone_code(svc, jph->u.str_val, NULL, now, arena, &sinfo, &vkey, &vrec_sl, &vcode)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 192U);
    /* Production's response is the session alone; the emulator profile names its kind. */
    (void)femu_sbuf_puts(&rb, svc->profile.kind == FEMU_PROFILE_STRICT
                                  ? "{\"sessionInfo\":"
                                  : "{\"kind\":\"identitytoolkit#IdentitytoolkitRelyingpartySendVerificationCodeResponse\",\"sessionInfo\":");
    (void)femu_sbuf_put_json_str(&rb, sinfo);
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    auth_room_t room = auth_make_code_room(svc, &staged, AUTH_CODES_PHONE, (femu_slice_t){0}, now, arena);
    if (room == AUTH_ROOM_FULL) {
      femu_btree_destroy(&staged);
      return auth_reply_invalid(arena, AUTH_CODES_FULL_ERROR, AUTH_OUT);
    }
    if (room == AUTH_ROOM_OOM || femu_btree_upsert(&staged, vkey, vrec_sl, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_oob_seq = seq + 1ULL;
    if (svc->auth_log_action_codes_active) {
      auth_log_notice(svc, "To verify the phone number %.*s, use the code %.*s.\n", (int)jph->u.str_val.len,
              (const char *)jph->u.str_val.ptr, (int)vcode.len, (const char *)vcode.ptr);
      fflush(stdout);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithPhoneNumber"))) {
    /* The verified number: by a proof of it under strict (`sign_in_with_temporary_proof`), else by a code. A proof
     * signs in to the number's owner whatever session the request names, and is not spent. */
    const femu_json_val_t *jproof =
        svc->profile.kind == FEMU_PROFILE_STRICT ? femu_json_object_get(&jb, femu_slice_from_cstr("temporaryProof")) : NULL;
    bool by_proof = jproof != NULL && jproof->kind == FEMU_JSON_STRING;
    femu_slice_t vkey, phone;
    const char *code_refusal = by_proof ? auth_check_temporary_proof(svc, &jb, jproof->u.str_val, now, arena, &vkey, &phone)
                                        : auth_check_sign_in_code(svc, &jb, now, arena, &vkey, &phone);
    if (code_refusal != NULL) {
      return code_refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, code_refusal, AUTH_OUT);
    }
    femu_slice_t pkey = auth_phone_key(arena, phone);
    if (pkey.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    bool has_tok = (!by_proof && jtok != NULL && jtok->kind == FEMU_JSON_STRING && jtok->u.str_val.len > 0U);
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    bool is_new = false, used_auto = false;
    bool resolved_by_phone_index = false; /* The phone number itself selected the (existing) user */
    uint64_t next_seq_after = svc->next_uid_seq;
    femu_slice_t old_phone = femu_slice_from_cstr("");

    if (has_tok) {
      femu_slice_t sess_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ex_puid;
      if (femu_btree_get(&svc->auth_store, pkey, &ex_puid) && !femu_slice_eq(ex_puid, sess_uid)) {
        if (svc->profile.kind == FEMU_PROFILE_STRICT) return auth_reply_temporary_proof(svc, vkey, phone, now, arena, AUTH_OUT);
        return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, phone, pkey, sess_uid);
      if (refusal != NULL) {
        if (refusal[0] == '\0' || femu_btree_remove(&svc->auth_store, vkey, NULL) != FEMU_STORE_OK) return auth_reply_oom(arena, AUTH_OUT);
        return auth_reply_invalid(arena, refusal, AUTH_OUT);
      }
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, sess_uid, arena, &found, &urec, NULL) || !found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      old_phone = urec.phone_number;
      urec.phone_number = phone;
    } else {
      femu_slice_t puid_ref;
      if (femu_btree_get(&svc->auth_store, pkey, &puid_ref)) {
        resolved_by_phone_index = true;
        bool found = false;
        if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, puid_ref), arena, &found, &urec, NULL) || !found) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (urec.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        /* Enrolled second factors: the code is spent; the sign-in continues at `mfaSignIn`. */
        if (auth_second_factor_required(svc, &urec)) {
          femu_sbuf_t pb;
          femu_sbuf_init(&pb, arena, 64U);
          (void)femu_sbuf_puts(&pb, "{\"phoneNumber\":");
          (void)femu_sbuf_put_json_str(&pb, phone);
          (void)femu_sbuf_puts(&pb, ",\"isNewUser\":false");
          femu_slice_t prefix;
          if (!femu_sbuf_finish_arena(&pb, &prefix)) return auth_reply_oom(arena, AUTH_OUT);
          return auth_begin_second_factor(svc, &urec, femu_slice_from_cstr("phone"), prefix,
                                          by_proof ? femu_slice_from_cstr("") : vkey, now, arena, AUTH_OUT);
        }
      } else {
        if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &urec.uid, &next_seq_after)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        urec.phone_number = phone;
        urec.token_version = svc->next_token_version;
        is_new = true;
        used_auto = true;
      }
    }

    if (used_auto) {
      svc->next_uid_seq = next_seq_after;
      used_auto = false;
    }
    uint64_t ph_pre_tver = urec.token_version;
    const femu_json_val_t *ph_sess_claims = NULL;
    auth_blocking_delta_t ph_delta;
    memset(&ph_delta, 0, sizeof(ph_delta));
    if (is_new) {
      if (!auth_run_blocking_hook_classified(svc,
                                  0U, /* beforeCreate */
                                  &urec,
                                  femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"phone\"}"),
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL, out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
    }
    auth_new_account_refusal_t ph_refusal;
    if (!auth_run_before_sign_in_with_ctx(svc, is_new, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"phone\"}"),
          now, arena, &ph_sess_claims, &ph_delta, &ph_refusal, AUTH_OUT)) {
      return true;
    }
    if (!is_new && urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    /* Re-verify SMS verification code & phone/UID/account liveness after Blocking Auth hooks */
    {
      femu_slice_t vlive;
      if (!femu_btree_get(&svc->auth_store, vkey, &vlive)) {
        return auth_reply_invalid(arena, "INVALID_CODE", out_status, out_reason, out_content_type, out_body);
      }
      if (is_new) {
        femu_slice_t ex_chk;
        femu_slice_t uk_chk = auth_uid_key(arena, urec.uid);
        if ((uk_chk.ptr != NULL && femu_btree_get(&svc->auth_store, uk_chk, &ex_chk)) ||
            femu_btree_get(&svc->auth_store, pkey, &ex_chk)) {
          return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        urec.token_version = svc->next_token_version;
      } else {
        if (has_tok) {
          femu_slice_t sess_uid2;
          const char *terr2 = "INVALID_ID_TOKEN";
          if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid2, &terr2) ||
              !femu_slice_eq(sess_uid2, urec.uid)) {
            return auth_reply_invalid(arena, terr2, out_status, out_reason, out_content_type, out_body);
          }
        }
        bool still_found = false;
        auth_user_rec_t live_u;
        if (!load_user_by_uid(&svc->auth_store, urec.uid, arena, &still_found, &live_u, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!still_found) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.token_version != ph_pre_tver) {
          return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t pk_owner;
        bool pk_live = femu_btree_get(&svc->auth_store, pkey, &pk_owner);
        if (pk_live && !femu_slice_eq(pk_owner, live_u.uid)) {
          return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        if (has_tok) {
          const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, phone, pkey, live_u.uid);
          if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
        }
        /* Same rule as federated sign-in: a number removed while the hook ran must not be set back. */
        if (resolved_by_phone_index && (!pk_live || !femu_slice_eq(live_u.phone_number, phone))) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        old_phone = live_u.phone_number;
        live_u.phone_number = phone;
        auth_apply_blocking_delta(&live_u, &ph_delta);
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        urec = live_u;
      }
    }

    if (is_new) auth_mark_created(AUTH_CREATED_FIELDS(&urec), auth_instant_millis(now));
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), false);
    femu_slice_t ujson, id_tok, ref_tok;
    femu_slice_t uk = auth_uid_key(arena, urec.uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(
            svc, eff_proj, &urec, ph_sess_claims, femu_slice_from_cstr("phone"), now, arena, &id_tok, &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (old_phone.len > 0U && !femu_slice_eq(old_phone, phone)) {
      if (!auth_phone_remove_owner(&staged, arena, old_phone, urec.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        !auth_phone_add_owner(&staged, arena, phone, urec.uid) ||
        (!by_proof && femu_btree_remove(&staged, vkey, NULL) != FEMU_STORE_OK)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, urec.uid);
    (void)femu_sbuf_puts(&rb, ",\"phoneNumber\":");
    (void)femu_sbuf_put_json_str(&rb, phone);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new ? "true}" : "false}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_stage_user_event(svc, 0U, &urec, false, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (!svc->auth_named_project_active && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (is_new) svc->next_token_version = urec.token_version + 1ULL;
    if (used_auto) svc->next_uid_seq = next_seq_after;
    if (is_new) auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(is_new, ph_refusal.refused, urec.disabled)) {
      return auth_reply_kept_new_account(&ph_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3l. `accounts:update` (incl. `oobCode` `VERIFY_EMAIL` / `VERIFY_AND_CHANGE_EMAIL`, `deleteAttribute`, `deleteProvider`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("update"))) {
    const femu_json_val_t *joob = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    const femu_json_val_t *session_token = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    bool session_update = svc->profile.kind == FEMU_PROFILE_STRICT && session_token != NULL && session_token->kind != FEMU_JSON_NULL;
    if (!admin_bypass && jb.kind == FEMU_JSON_OBJECT && jb.u.object_val.count == 0U) {
      return auth_reply_invalid(arena, "INVALID_REQ_TYPE : Unsupported request parameters.", out_status, out_reason, out_content_type, out_body);
    }
    if (joob != NULL && joob->kind == FEMU_JSON_STRING && joob->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    if (!session_update && joob != NULL && joob->kind == FEMU_JSON_STRING) {
      femu_slice_t okey = auth_oob_key(arena, joob->u.str_val);
      femu_slice_t oref;
      uint8_t o_state = 0U, o_kind = 0U;
      femu_json_val_t jo;
      if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
        femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
        if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
          const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
          const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
          if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
          if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
        }
      }
      if (o_state != 0U && auth_link_lapsed(svc, &jo, now)) o_state = 0U;
      if (o_state != 1U || (o_kind != 3U && o_kind != 4U)) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *juid = femu_json_object_get(&jo, femu_slice_from_cstr("uid"));
      const femu_json_val_t *jem_oob = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
      const femu_json_val_t *jnem = femu_json_object_get(&jo, femu_slice_from_cstr("newEmail"));
      const femu_json_val_t *jhtv = femu_json_object_get(&jo, femu_slice_from_cstr("hasUidTver"));
      const femu_json_val_t *jtv = femu_json_object_get(&jo, femu_slice_from_cstr("uidTver"));
      const femu_json_val_t *jhoe = femu_json_object_get(&jo, femu_slice_from_cstr("hasOrigEmail"));
      const femu_json_val_t *joe = femu_json_object_get(&jo, femu_slice_from_cstr("origEmail"));
      femu_slice_t uid = (juid != NULL && juid->kind == FEMU_JSON_STRING) ? juid->u.str_val : femu_slice_from_cstr("");
      bool has_uid_tver = (jhtv != NULL && jhtv->kind == FEMU_JSON_BOOL && jhtv->u.bool_val &&
                           // tmt:ignore[comparison-boundary,integer-threshold] stored codes carry the account's token version, which starts at 1
                           jtv != NULL && jtv->kind == FEMU_JSON_INT64 && jtv->u.int64_val >= 0LL);
      uint64_t uid_tver = has_uid_tver ? (uint64_t)jtv->u.int64_val : 0ULL;
      bool has_orig_email = (jhoe != NULL && jhoe->kind == FEMU_JSON_BOOL && jhoe->u.bool_val &&
                             joe != NULL && joe->kind == FEMU_JSON_STRING);
      femu_slice_t orig_email = has_orig_email ? joe->u.str_val : femu_slice_from_cstr("");
      if (svc->profile.kind == FEMU_PROFILE_STRICT && o_kind == 3U) {
        femu_slice_t current;
        femu_slice_t address = auth_email_key(arena, auth_json_str_member(&jo, "email"));
        if (!address.ptr) return auth_reply_oom(arena, AUTH_OUT);
        if (!femu_btree_get(&svc->auth_store, address, &current)) return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", AUTH_OUT);
        uid = femu_svc_arena_dup(arena, current);
        if (!uid.ptr) return auth_reply_oom(arena, AUTH_OUT);
      }
      bool found = false;
      auth_user_rec_t urec;
      if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      bool stale_email =
          (o_kind == 3U && (jem_oob == NULL || jem_oob->kind != FEMU_JSON_STRING || jem_oob->u.str_val.len == 0U ||
                            !femu_svc_ieq(urec.email.ptr, urec.email.len, jem_oob->u.str_val.ptr, jem_oob->u.str_val.len))) ||
          (o_kind == 4U && has_orig_email && !femu_svc_ieq(urec.email.ptr, urec.email.len, orig_email.ptr, orig_email.len));
      if (svc->profile.kind != FEMU_PROFILE_STRICT && ((has_uid_tver && urec.token_version != uid_tver) || stale_email)) {
        femu_cow_btree_t staged_rm;
        femu_btree_fork_view(&svc->auth_store, &staged_rm);
        if (femu_btree_remove(&staged_rm, okey, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged_rm);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_btree_adopt_fork(&svc->auth_store, &staged_rm);
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      if (urec.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t old_email = urec.email;
      if (o_kind == 4U && jnem != NULL && jnem->kind == FEMU_JSON_STRING && jnem->u.str_val.len > 0U) {
        femu_slice_t nek = auth_email_key(arena, jnem->u.str_val);
        if (nek.ptr == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (auth_email_taken(&svc->auth_store, arena, jnem->u.str_val, uid)) {
          return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        if (svc->profile.kind == FEMU_PROFILE_STRICT) {
          if (!urec.initial_email.len) urec.initial_email = old_email;
          urec.tokens_revoked = true;
          auth_advance_valid_since(&urec.has_emulator_valid_since, &urec.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), true);
          auth_advance_valid_since(&urec.has_valid_since, &urec.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
        }
        urec.email = auth_stored_email(nek);
      }
      urec.email_verified = true;
      femu_slice_t ujson;
      femu_slice_t uk = auth_uid_key(arena, uid);
      femu_slice_t uek = urec.email.len > 0U ? auth_email_key(arena, urec.email) : femu_slice_from_cstr("");
      if (uk.ptr == NULL || (urec.email.len > 0U && uek.ptr == NULL) || !serialize_stored_user(&urec, arena, &ujson)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      if (old_email.len > 0U && !femu_auth_email_equal(old_email, urec.email)) {
        femu_slice_t oek = auth_email_key(arena, old_email);
        if (oek.ptr == NULL || femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if ((svc->profile.kind == FEMU_PROFILE_STRICT && o_kind == 4U &&
           !auth_stage_retire_links(&staged, arena, 3U, uid, old_email)) ||
          (urec.email.len > 0U && femu_btree_upsert(&staged, uek, uid, NULL) != FEMU_STORE_OK) ||
          femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
          femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SetAccountInfoResponse\",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, uid);
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
      (void)femu_sbuf_puts(&rb, ",\"emailVerified\":true");
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        /* Production's answer names the profile, the providers and the redacted hash (`account_update_answer`
         * 14462-14487). */
        auth_put_profile_str(&rb, ",\"displayName\":", urec.display_name, false);
        if (o_kind == 4U) auth_put_profile_str(&rb, ",\"newEmail\":", urec.email, false);
        auth_put_profile_str(&rb, ",\"photoUrl\":", urec.photo_url, false);
        auth_put_provider_user_info(&rb, &urec);
        (void)femu_sbuf_puts(&rb, urec.password_hash.len > 0U ? ",\"passwordHash\":\"" FEMU_AUTH_REDACTED_PASSWORD_HASH "\"" : "");
      }
      (void)femu_sbuf_put_byte(&rb, '}');
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    bool has_admin_only =
        (femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("emailVerified")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("mfa")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("linkProviderUserInfo")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("disableUser")) != NULL);
    bool strict_update = svc->profile.kind == FEMU_PROFILE_STRICT;
    if (has_admin_only && !admin_bypass && !strict_update) {
      return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", out_status, out_reason, out_content_type, out_body);
    }
    /* `linkProviderUserInfo` (`parse_identity`), read before the account is looked at. */
    auth_idp_info_t link = {0};
    bool has_link = false;
    const femu_json_val_t *jlink = femu_json_object_get(&jb, femu_slice_from_cstr("linkProviderUserInfo"));
    if (admin_bypass && jlink != NULL && jlink->kind != FEMU_JSON_NULL) {
      const char *link_refusal = auth_parse_identity(jlink, arena, &link);
      if (link_refusal != NULL && link_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (link_refusal != NULL) return auth_reply_invalid(arena, link_refusal, AUTH_OUT);
      has_link = true;
    }
    /* Official emulator privileged update requires non-empty `localId` before anything else, and when a non-empty
     * `idToken` is also present, the token selects the user and skips the early policy check (`update`, 11703-11752).
     * Under strict, any string `localId` (including empty) takes the `localId` branch and runs early policy validation. */
    const femu_json_val_t *jearly_lid = femu_json_object_get(&jb, femu_slice_from_cstr("localId"));
    const femu_json_val_t *jearly_tok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    const femu_json_val_t *jearly_pw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    bool official_privileged = admin_bypass && !strict_update;
    if (official_privileged &&
        (jearly_lid == NULL || jearly_lid->kind != FEMU_JSON_STRING || jearly_lid->u.str_val.len == 0U)) {
      return auth_reply_invalid(arena, "MISSING_LOCAL_ID", AUTH_OUT);
    }
    bool token_names_the_user =
        official_privileged && jearly_tok != NULL && jearly_tok->kind == FEMU_JSON_STRING && jearly_tok->u.str_val.len > 0U;
    bool use_local_id = admin_bypass && !token_names_the_user && jearly_lid != NULL && jearly_lid->kind == FEMU_JSON_STRING;
    if (use_local_id && jearly_pw != NULL && jearly_pw->kind == FEMU_JSON_STRING &&
        femu_auth_password_refusal_text(femu_auth_password_refusal(jearly_pw->u.str_val.ptr, jearly_pw->u.str_val.len)) == NULL) {
      const char *early_refusal = auth_config_password_policy_refusal(svc, jearly_pw->u.str_val, false, NULL, arena);
      if (early_refusal != NULL && early_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (early_refusal != NULL) return auth_reply_invalid(arena, early_refusal, AUTH_OUT);
    }

    femu_slice_t uid = femu_slice_from_cstr("");
    const char *auth_err = "INVALID_ID_TOKEN";
    if (use_local_id) {
      uid = jearly_lid->u.str_val;
    } else if (!resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
      return auth_reply_invalid(arena, auth_err, out_status, out_reason, out_content_type, out_body);
    }
    if (strict_update && !admin_bypass) {
      /* The session is verified; now its administrative fields are judged (`update`, 11783-11804; recording
       * privilege/valid-token-admin-fields). `emailVerified` is dropped (`parse_client_update`). */
      const femu_json_val_t *jclient_ca = femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes"));
      const femu_json_val_t *jclient_dis = femu_json_object_get(&jb, femu_slice_from_cstr("disableUser"));
      if (jclient_ca != NULL && jclient_ca->kind != FEMU_JSON_NULL) {
        return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION", AUTH_OUT);
      }
      if (jlink != NULL) {
        return auth_reply_invalid(arena, "UNEXPECTED_PARAMETER : link_provider_user_info is not allowed with ID token.", AUTH_OUT);
      }
      if (femu_json_object_get(&jb, femu_slice_from_cstr("mfa")) != NULL ||
          (jclient_dis != NULL && jclient_dis->kind != FEMU_JSON_NULL)) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", AUTH_OUT);
      }
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t attributes;
    if (!auth_opt_str(&jb, "customAttributes", &attributes)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : customAttributes must be a string", AUTH_OUT);
    }
    const char *claims_refusal = auth_account_claims(attributes, arena, false, &urec);
    if (claims_refusal != NULL && claims_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
    if (claims_refusal != NULL) return auth_reply_invalid(arena, claims_refusal, AUTH_OUT);

    femu_slice_t old_email = urec.email;
    femu_slice_t old_phone = urec.phone_number;
    auth_idp_info_t old_provs[FEMU_AUTH_MAX_PROVIDERS];
    size_t old_prov_cnt = urec.provider_count;
    // tmt:ignore[comparison-boundary] copying zero identities does nothing
    if (old_prov_cnt > 0U) memcpy(old_provs, urec.providers, old_prov_cnt * sizeof(auth_idp_info_t));

    /* `phoneNumber` (reference `parse_update`): a string, normalized to E.164 before anything is checked against
     * the store; null keeps the number. Whether another account holds it is judged after `deleteProvider`,
     * which clears it. */
    femu_slice_t raw_phone;
    if (!auth_opt_str(&jb, "phoneNumber", &raw_phone)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : phoneNumber must be a string", out_status, out_reason,
                                out_content_type, out_body);
    }
    if (raw_phone.ptr != NULL) {
      bool phone_oom = false;
      femu_slice_t phone;
      if (!auth_normalize_phone(raw_phone, arena, &phone, &phone_oom)) {
        if (phone_oom) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        return auth_reply_invalid(arena, "INVALID_PHONE_NUMBER", out_status, out_reason, out_content_type, out_body);
      }
      urec.phone_number = phone;
    }

    /* Java string length, so UTF-16 units (`parse_update`: 257 is refused). */
    const femu_json_val_t *jlong_dn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    if (strict_update && jlong_dn != NULL && jlong_dn->kind == FEMU_JSON_STRING &&
        (size_t)femu_auth_utf16_units(jlong_dn->u.str_val.ptr, jlong_dn->u.str_val.len) > FEMU_AUTH_MAX_DISPLAY_NAME_UTF16_UNITS) {
      return auth_reply_invalid(arena, "INVALID_PROFILE_ATTRIBUTE : Display name too long.", AUTH_OUT);
    }

    /* `deleteAttribute` is read whole before anything is applied (`parse_update`), on both routes. */
    const femu_json_val_t *jda = femu_json_object_get(&jb, femu_slice_from_cstr("deleteAttribute"));
    unsigned delete_mask = 0U;
    size_t delete_bad_index = 0U;
    femu_slice_t delete_bad_name = {0};
    const char *delete_refusal = auth_delete_attributes(jda, &delete_mask, &delete_bad_index, &delete_bad_name);
    if (delete_refusal != NULL && delete_refusal[0] == '\0') {
      return auth_reply_delete_attribute_value(arena, delete_bad_index, delete_bad_name, AUTH_OUT);
    }
    if (delete_refusal != NULL) return auth_reply_invalid(arena, delete_refusal, AUTH_OUT);

    bool email_changed = false;
    const femu_json_val_t *jnew_em = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    /* Improved email privacy takes the address change, and its removal, away from the session itself: the new
     * address has to be proved through an out-of-band code. The administrator's update stays (`update`,
     * `self_service`). */
    if ((jnew_em != NULL || (delete_mask & AUTH_DELETE_EMAIL) != 0U) && !admin_bypass &&
        auth_load_project_config(svc).improved_email_privacy) {
      if (jnew_em == NULL) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : Please verify the new email before changing email.",
                                  AUTH_OUT);
      }
      bool has_at = jnew_em->kind == FEMU_JSON_STRING && jnew_em->u.str_val.len > 0U &&
                    memchr(jnew_em->u.str_val.ptr, '@', jnew_em->u.str_val.len) != NULL;
      return auth_reply_invalid(arena,
                                has_at ? "OPERATION_NOT_ALLOWED : Please verify the new email before changing email."
                                       : "INVALID_EMAIL",
                                out_status, out_reason, out_content_type, out_body);
    }
    if (jnew_em != NULL) {
      /* Reference `validate_email_update`: the same storability a sign-up requires, for an administrator too. */
      if (jnew_em->kind != FEMU_JSON_STRING || jnew_em->u.str_val.len == 0U ||
          !femu_auth_email_storable(jnew_em->u.str_val.ptr, jnew_em->u.str_val.len, femu_utf8_validate(jnew_em->u.str_val.ptr, jnew_em->u.str_val.len))) {
        return auth_reply_invalid(arena, "INVALID_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t nek = auth_email_key(arena, jnew_em->u.str_val);
      if (nek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, jnew_em->u.str_val, uid)) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      if (!femu_slice_eq(old_email, auth_stored_email(nek))) {
        /* Production keeps `emailVerified` through an administrator's change; a session's own starts
         * unverified (`update`, 11961-11967). */
        if (!(strict_update && admin_bypass)) urec.email_verified = false;
        email_changed = true;
      }
      urec.email = auth_stored_email(nek);
    }

    /* The administrator's `mfa` (`set_phone_factors`): its `enrollments` replace every factor, and without them
     * it clears them; judged against the account as stored, before this request disables it. */
    size_t mfa_factor_count = 0U;
    const femu_json_val_t *jmfa = femu_json_object_get(&jb, femu_slice_from_cstr("mfa"));
    if (jmfa != NULL && jmfa->kind != FEMU_JSON_NULL) {
      const femu_json_val_t *jenr =
          jmfa->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jmfa, femu_slice_from_cstr("enrollments")) : NULL;
      const char *mfa_refusal =
          auth_admin_phone_factors(svc, jenr, urec.disabled, &urec, now, arena, &urec.mfa_factors_json,
                                   &mfa_factor_count);
      if (mfa_refusal != NULL && mfa_refusal[0] == '\0') {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (mfa_refusal != NULL) {
        return auth_reply_invalid(arena, mfa_refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    /* Strict keeps a member set to the empty string apart from one never set (`Change::Set`). */
    if (jdn != NULL && jdn->kind == FEMU_JSON_STRING) {
      urec.display_name = jdn->u.str_val;
      urec.display_name_empty = strict_update && jdn->u.str_val.len == 0U;
    }
    const femu_json_val_t *jpu = femu_json_object_get(&jb, femu_slice_from_cstr("photoUrl"));
    if (jpu != NULL && jpu->kind == FEMU_JSON_STRING) {
      if (femu_auth_has_control(jpu->u.str_val.ptr, jpu->u.str_val.len)) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : photoUrl must not contain control characters", AUTH_OUT);
      }
      urec.photo_url = jpu->u.str_val;
      urec.photo_url_empty = strict_update && jpu->u.str_val.len == 0U;
    }
    const femu_json_val_t *jev = femu_json_object_get(&jb, femu_slice_from_cstr("emailVerified"));
    if (strict_update && !admin_bypass) jev = NULL;
    bool verified_before_request = urec.email_verified;
    if (jev != NULL && jev->kind == FEMU_JSON_BOOL) urec.email_verified = jev->u.bool_val;
    const femu_json_val_t *jdis = femu_json_object_get(&jb, femu_slice_from_cstr("disableUser"));
    if (jdis != NULL && jdis->kind == FEMU_JSON_BOOL) urec.disabled = jdis->u.bool_val;
    bool disabling = jdis != NULL && jdis->kind == FEMU_JSON_BOOL && jdis->u.bool_val;

    /* `validSince` (`parse_valid_since`): a string of decimal digits or a non-negative whole number of seconds. */
    bool has_revoke_at = false;
    int64_t revoke_at = 0;
    const femu_json_val_t *jvs = femu_json_object_get(&jb, femu_slice_from_cstr("validSince"));
    if (jvs != NULL) {
      uint32_t issue = 0U;
      if (jvs->kind == FEMU_JSON_STRING) {
        issue = femu_auth_valid_since_text(jvs->u.str_val.ptr, jvs->u.str_val.len, &revoke_at);
      } else if (jvs->kind == FEMU_JSON_INT64 && jvs->u.int64_val >= 0) {
        revoke_at = jvs->u.int64_val;
      } else {
        issue = 1U;
      }
      if (issue == 2U) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : validSince is out of range", AUTH_OUT);
      }
      if (issue == 1U) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : validSince must be a non-negative whole second", out_status,
                                  out_reason, out_content_type, out_body);
      }
      has_revoke_at = true;
    }

    char new_pw_hex[65] = {0};
    const femu_json_val_t *jnew_pw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    bool password_changed = (jnew_pw != NULL && jnew_pw->kind == FEMU_JSON_STRING);
    if (password_changed) {
      /* Reference `validate_password_for`: an account's own change meets the registration rule; an administrator
       * may set a short password (`validate_admin_password`) but not an empty, over-long or control-bearing one. */
      uint32_t password_issue = femu_auth_update_password(jnew_pw->u.str_val.ptr, jnew_pw->u.str_val.len, admin_bypass);
      const char *pw_refusal = femu_auth_password_refusal_text(password_issue);
      if (pw_refusal == NULL) pw_refusal = auth_config_password_policy_refusal(svc, jnew_pw->u.str_val, false, NULL, arena);
      if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (pw_refusal != NULL) {
        return auth_reply_invalid(arena, pw_refusal, out_status, out_reason, out_content_type, out_body);
      }
      auth_hash_password_hex(svc, jnew_pw->u.str_val, new_pw_hex);
      urec.password_hash = femu_slice_from_bytes((const uint8_t *)new_pw_hex, 64U);
      auth_mark_password_set(AUTH_PASSWORD_FIELDS(&urec), auth_instant_millis(now));
    }

    /* The deletions (`update`): the address after a new one was set, so both go (`clear_email`), with its
     * verification, which the administrator's removal keeps when it was true and the request's `emailVerified`
     * still sets; the password before a new one is set, so a new one stays (`clear_password`). */
    if ((delete_mask & AUTH_DELETE_DISPLAY_NAME) != 0U) {
      urec.display_name = femu_slice_from_cstr("");
      urec.display_name_empty = false;
    }
    if ((delete_mask & AUTH_DELETE_PHOTO_URL) != 0U) {
      urec.photo_url = femu_slice_from_cstr("");
      urec.photo_url_empty = false;
    }
    if ((delete_mask & AUTH_DELETE_EMAIL) != 0U) {
      urec.email = femu_slice_from_cstr("");
      urec.email_verified = admin_bypass && verified_before_request;
      if (jev != NULL && jev->kind == FEMU_JSON_BOOL) urec.email_verified = jev->u.bool_val;
    }
    if ((delete_mask & AUTH_DELETE_PASSWORD) != 0U && !password_changed) urec.password_hash = femu_slice_from_cstr("");

    /* The identity replaces the account's identity at its provider and is listed last (`link_federated`); the
     * unlinks follow (`update`: link, then unlink). */
    if (has_link) {
      size_t kept = 0U;
      for (size_t k = 0U; k < urec.provider_count; k++) {
        if (!femu_slice_eq(urec.providers[k].provider_id, link.provider_id)) urec.providers[kept++] = urec.providers[k];
      }
      if (kept >= FEMU_AUTH_MAX_PROVIDERS) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : too many linked identities", AUTH_OUT);
      }
      urec.providers[kept++] = link;
      urec.provider_count = kept;
    }
    const femu_json_val_t *jdp = femu_json_object_get(&jb, femu_slice_from_cstr("deleteProvider"));
    if (jdp != NULL && jdp->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jdp->u.array_val.count; i++) {
        if (jdp->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t dp = jdp->u.array_val.items[i].u.str_val;
        if (femu_slice_eq(dp, femu_slice_from_cstr("password"))) {
          urec.password_hash = femu_slice_from_cstr("");
        } else if (femu_slice_eq(dp, femu_slice_from_cstr("phone"))) {
          urec.phone_number = femu_slice_from_cstr("");
        } else {
          size_t w = 0U;
          for (size_t k = 0U; k < urec.provider_count; k++) {
            if (!femu_slice_eq(urec.providers[k].provider_id, dp)) urec.providers[w++] = urec.providers[k];
          }
          urec.provider_count = w;
        }
      }
    }
    if (raw_phone.ptr != NULL && urec.phone_number.len > 0U) {
      const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, urec.phone_number,
                                                          auth_phone_key(arena, urec.phone_number), uid);
      if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
    }
    /* An identity another account holds is refused, whether or not this request also unlinks it (`update`,
     * 11896-11903). */
    if (has_link) {
      femu_slice_t link_owner;
      femu_slice_t lk = auth_idp_key(arena, link.provider_id, link.raw_id);
      if (lk.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      if (femu_btree_get(&svc->auth_store, lk, &link_owner) && !femu_slice_eq(link_owner, uid)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", AUTH_OUT);
      }
    }

    /* A new password or address ends the sessions issued before it (`update`: `implicit_revocation`), and
     * the address change moves `validSince` to its second. Only then does the answer carry tokens, and only
     * for the session's own enabled account: an administrator's update answers none. */
    bool implicit_revocation = password_changed || email_changed;
    bool credentials_changed = implicit_revocation || has_revoke_at;
    /* The session epoch is what a password sign-in in flight compares after its blocking function ran, and
     * an administrator's address change made meanwhile must not refuse that sign-in. So that one change
     * moves `validSince` without ending sessions; the reference ends them as well. */
    bool ends_sessions = password_changed || (email_changed && !admin_bypass);
    uint64_t assigned_tv = svc->next_token_version;
    if (ends_sessions) urec.token_version = assigned_tv;
    /* `update`: a credential change, or disabling in the emulator profile, revokes the earlier seconds
     * (`revoke_tokens`); an address change sets the emulator's `validSince` to its second
     * (`assign_emulator_valid_since`); the administrator's `validSince` is taken as given, earlier or later
     * (`set_valid_since`), and the number 0 leaves the account without the emulator's (`clear_emulator_valid_since`).
     * A client's `validSince` revokes nothing but still answers tokens. */
    if (implicit_revocation || (disabling && svc->profile.kind != FEMU_PROFILE_STRICT)) {
      auth_advance_valid_since(&urec.has_valid_since, &urec.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
    }
    bool admin_since = has_revoke_at && admin_bypass;
    bool number_zero = admin_since && jvs->kind == FEMU_JSON_INT64 && jvs->u.int64_val == 0;
    urec.tokens_revoked = femu_auth_since_marked(svc->profile.kind == FEMU_PROFILE_STRICT, urec.tokens_revoked,
                                                 implicit_revocation, admin_since, number_zero);
    if (email_changed) auth_advance_valid_since(&urec.has_emulator_valid_since, &urec.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), true);
    if (admin_since) {
      int64_t wall = femu_services_i128_to_ts(auth_wall_now()).seconds;
      int64_t virtual_sec = femu_services_i128_to_ts(now).seconds;
      revoke_at = femu_auth_revoke_now(revoke_at, wall, virtual_sec, svc->auth_clock_realtime);
      urec.has_valid_since = true;
      urec.valid_since_sec = revoke_at;
      urec.has_emulator_valid_since = !number_zero;
      urec.emulator_valid_since_sec = revoke_at;
    }
    bool answers_tokens = credentials_changed && !admin_bypass && !urec.disabled;
    femu_slice_t session_provider = femu_slice_from_cstr("password");
    if (answers_tokens && !password_changed) {
      const femu_json_val_t *jsess = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
      if (jsess != NULL && jsess->kind == FEMU_JSON_STRING) {
        session_provider = femu_svc_arena_dup(arena, auth_id_token_sign_in_provider(svc, jsess->u.str_val, arena));
      }
    }
    /* A tenant's credential change without `returnSecureToken` answers a legacy token naming the tenant, and no
     * session (`update` 12074-12091; recording atb/tenant/settings#password-off-update-password). */
    const femu_json_val_t *jsecure = femu_json_object_get(&jb, femu_slice_from_cstr("returnSecureToken"));
    bool secure_asked = jsecure != NULL && jsecure->kind == FEMU_JSON_BOOL && jsecure->u.bool_val;
    bool answers_legacy = answers_tokens && strict_update && auth_tenant_current().len > 0U && !secure_asked;
    if (answers_tokens && !answers_legacy) auth_mark_token_issued(AUTH_REFRESH_FIELDS(&urec), femu_svc_instant_parts(now));
    femu_slice_t nujson;
    femu_slice_t id_tok = femu_slice_from_cstr("");
    femu_slice_t ref_tok = femu_slice_from_cstr("");
    femu_slice_t uk = auth_uid_key(arena, uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &nujson) ||
        (answers_legacy && !auth_issue_legacy_token(svc, eff_proj, &urec, session_provider, NULL, now, arena, &id_tok)) ||
        (answers_tokens && !answers_legacy &&
         !issue_user_jwt_and_refresh_ex(svc, eff_proj, &urec, NULL, session_provider, now, arena, &id_tok, &ref_tok))) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (old_email.len > 0U && (urec.email.len == 0U || !femu_auth_email_equal(old_email, urec.email))) {
      femu_slice_t oek = auth_email_key(arena, old_email);
      if (oek.ptr == NULL || femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (old_phone.len > 0U && !femu_slice_eq(old_phone, urec.phone_number)) {
      if (!auth_phone_remove_owner(&staged, arena, old_phone, urec.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    for (size_t i = 0U; i < old_prov_cnt; i++) {
      bool still_there = false;
      for (size_t k = 0U; k < urec.provider_count; k++) {
        if (femu_slice_eq(old_provs[i].provider_id, urec.providers[k].provider_id) &&
            femu_slice_eq(old_provs[i].raw_id, urec.providers[k].raw_id)) {
          still_there = true;
          break;
        }
      }
      if (!still_there) {
        femu_slice_t oik = auth_idp_key(arena, old_provs[i].provider_id, old_provs[i].raw_id);
        if (!auth_remove_owner(&staged, arena, auth_provider_index(oik), urec.uid)) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
    }
    /* The identity this request linked, when it is still there after the unlinks. */
    for (size_t k = 0U; has_link && k < urec.provider_count; k++) {
      if (!femu_slice_eq(urec.providers[k].provider_id, link.provider_id) || !femu_slice_eq(urec.providers[k].raw_id, link.raw_id)) continue;
      femu_slice_t nik = auth_idp_key(arena, link.provider_id, link.raw_id);
      if (!auth_add_owner(&staged, arena, auth_provider_index(nik), uid)) {
        femu_btree_destroy(&staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    femu_slice_t uek = urec.email.len > 0U ? auth_email_key(arena, urec.email) : femu_slice_from_cstr("");
    if ((urec.email.len > 0U && (uek.ptr == NULL || femu_btree_upsert(&staged, uek, uid, NULL) != FEMU_STORE_OK)) ||
        (urec.phone_number.len > 0U && !auth_phone_add_owner(&staged, arena, urec.phone_number, uid)) ||
        femu_btree_upsert(&staged, uk, nujson, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    /* An administrator's answer carries no `newEmail`. */
    auth_put_update_answer(&rb, &urec,
                           (email_changed && !admin_bypass) ? urec.email : femu_slice_from_cstr(""));
    if (answers_tokens) {
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      /* The refresh token and its lifetime only when the request asks with `returnSecureToken`. */
      if (secure_asked) {
        (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
        (void)femu_sbuf_put_json_str(&rb, ref_tok);
        (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
      }
    }
    (void)femu_sbuf_puts(&rb, "}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (ends_sessions) svc->next_token_version = assigned_tv + 1ULL;
    svc->next_oob_seq += mfa_factor_count;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3m. `accounts:delete` (Cleans `uid/`, `email/`, `phone/`, & all `idp/` indices atomically!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("delete"))) {
    femu_slice_t uid = femu_slice_from_cstr("");
    const char *auth_err = "INVALID_ID_TOKEN";
    if (!resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
      return auth_reply_invalid(arena, auth_err, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
    }
    /* An end user may not delete their account while `client.permissions.disabledUserDeletion` is on
     * (`delete_user_by_id_as`, store.rs 2619); the administrator may. */
    if (!admin_bypass && auth_load_sign_in_switches(svc, arena).disabled_user_deletion) {
      return auth_reply_invalid(arena, "ADMIN_ONLY_OPERATION", out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if ((svc->profile.kind == FEMU_PROFILE_STRICT && !auth_stage_retire_links(&staged, arena, 0U, urec.uid, urec.email)) ||
        !auth_staged_remove_user(&staged, &urec, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_stage_user_event(svc, 1U, &urec, false, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    auth_commit_user_event(svc);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#DeleteAccountResponse\"}");
    return true;
  }

  /* 3n. `accounts:signInWithCustomToken` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithCustomToken"))) {
    return auth_sign_in_with_custom_token(svc, &jb, eff_proj, now, arena, out_status, out_reason, out_content_type,
                                          out_body);
  }

  /* `accounts:<a method that is none>` on either route. */
  return auth_reply_not_found(out_status, out_reason, out_content_type, out_body);
}

femu_auth_mint_err_t femu_auth_mint_id_token(femu_services_t *svc,
                                             const femu_cow_btree_t *store,
                                             femu_slice_t project_id,
                                             femu_slice_t local_id,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_id_tok) {
  if (svc == NULL || arena == NULL || out_id_tok == NULL) return FEMU_AUTH_MINT_OOM;
  *out_id_tok = femu_slice_from_bytes(NULL, 0U);
  if (!auth_session_key_ensure(svc)) return FEMU_AUTH_MINT_OOM;
  const femu_cow_btree_t *tree = store != NULL ? store : &svc->auth_store;
  bool found = false;
  auth_user_rec_t u;
  bool loaded = load_user_by_uid(tree, local_id, arena, &found, &u, NULL);
  uint32_t candidate = femu_auth_mint_candidate(loaded, found, loaded && found && u.disabled);
  if (candidate != FEMU_AUTH_MINT_OK) return (femu_auth_mint_err_t)candidate;
  if (!issue_user_tokens_ex(svc, project_id, &u, NULL, NULL, auth_record_provider(&u), NULL, false, true, NULL, now,
                            arena, out_id_tok, NULL)) {
    return FEMU_AUTH_MINT_OOM;
  }
  return FEMU_AUTH_MINT_OK;
}

#include "femu_auth_widget_templates.inc"

typedef enum { AUTH_WIDGET_TEXT, AUTH_WIDGET_CSS, AUTH_WIDGET_URI } auth_widget_context_t;

/* All three HTML contexts share the same fallible buffer writer. The formatters produce at most six bytes per input byte. */
static bool auth_widget_put_html(femu_sbuf_t *b, femu_slice_t s, auth_widget_context_t context) {
  uint8_t escaped[6] = {0};
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t byte = s.ptr[i];
    size_t length;
    if (context == AUTH_WIDGET_URI) length = auth_widget_put_uri_comp(byte, escaped);
    else if (context == AUTH_WIDGET_CSS) length = auth_widget_put_css_url_html(byte, escaped);
    else length = femu_auth_widget_entity(byte, escaped);
    if (!femu_sbuf_put(b, escaped, length)) return false;
  }
  return true;
}

static bool auth_widget_query_param(femu_slice_t query, const char *name, femu_arena_t *arena, femu_slice_t *out) {
  size_t nlen = strlen(name);
  size_t i = 0U;
  while (i < query.len) {
    size_t start = i;
    size_t key_end, from, to;
    i = femu_auth_query_pair(query.ptr, start, query.len, &key_end, &from, &to);
    if (key_end == from || !femu_auth_text_is(query.ptr + start, key_end - start, (const uint8_t *)name, nlen)) continue;
    size_t width = to - from;
    size_t capacity = femu_auth_record_size(1U, width, 0U, SIZE_MAX);
    if (capacity == 0U) return false;
    uint8_t *decoded = (uint8_t *)femu_arena_alloc(arena, capacity);
    if (decoded == NULL) return false;
    size_t count = femu_auth_widget_decode(query.ptr + from, width, decoded, capacity);
    *out = femu_slice_from_bytes(decoded, count);
    return count > 0U;
  }
  return false;
}

typedef struct {
  femu_arena_t *arena;
  femu_sbuf_t *out;
  femu_slice_t provider_id;
  bool has_items;
  bool oom;
} auth_widget_scan_t;

static bool auth_widget_scan_cb(femu_slice_t key, femu_slice_t val, void *ud) {
  (void)key;
  auth_widget_scan_t *ctx = (auth_widget_scan_t *)ud;
  if (ctx->oom) return false;
  femu_slice_t copy = femu_svc_arena_dup(ctx->arena, val);
  if (val.len > 0U && copy.ptr == NULL) {
    ctx->oom = true;
    return false;
  }
  femu_json_val_t ju;
  if (femu_auth_parse_stored_user(copy, ctx->arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
    return true;
  }
  auth_user_rec_t u;
  parse_stored_user(&ju, &u);
  for (size_t i = 0U; i < u.provider_count; i++) {
    const auth_idp_info_t *p = &u.providers[i];
    if (!femu_slice_eq(p->provider_id, ctx->provider_id)) continue;
    femu_sbuf_t claims;
    femu_sbuf_init(&claims, ctx->arena, 256U);
    bool ok = femu_sbuf_puts(&claims, "{\"aud\":\"\",\"email\":");
    if (ok) ok = (p->email.ptr != NULL) ? femu_sbuf_put_json_str(&claims, p->email) : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"email_verified\":true,\"exp\":0,\"iat\":0,\"iss\":\"\",\"name\":");
    if (ok) ok = femu_auth_profile_field(p->display_name.len, p->display_name_empty)
                     ? femu_sbuf_put_json_str(&claims, p->display_name)
                     : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"picture\":");
    if (ok) ok = femu_auth_profile_field(p->photo_url.len, p->photo_url_empty)
                     ? femu_sbuf_put_json_str(&claims, p->photo_url)
                     : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"sub\":");
    if (ok) ok = femu_sbuf_put_json_str(&claims, p->raw_id);
    if (ok) ok = femu_sbuf_put_byte(&claims, '}');
    if (!ok) { femu_sbuf_free(&claims); ctx->oom = true; return false; }

    if (ctx->has_items && !femu_sbuf_put_byte(ctx->out, '\n')) { femu_sbuf_free(&claims); ctx->oom = true; return false; }
    ctx->has_items = true;
    ok = femu_sbuf_puts(ctx->out, "<li class=\"js-reuse-account mdc-list-item mdc-ripple-upgraded\" tabindex=\"0\" data-id-token=\"") &&
         auth_widget_put_html(ctx->out, femu_slice_from_bytes(claims.buf, claims.len), AUTH_WIDGET_URI) &&
         femu_sbuf_puts(ctx->out, "\">\n          <span class=\"mdc-list-item__ripple\"></span>");
    femu_sbuf_free(&claims);
    if (ok) {
      if (p->photo_url.len > 0U) {
        ok = femu_sbuf_puts(ctx->out, "\n            <span class=\"mdc-list-item__graphic profile-photo\" style=\"background-image: url('") &&
             auth_widget_put_html(ctx->out, p->photo_url, AUTH_WIDGET_CSS) &&
             femu_sbuf_puts(ctx->out, "')\"></span>");
      } else {
        ok = femu_sbuf_puts(ctx->out, "\n            <span class=\"mdc-list-item__graphic material-icons\" aria-hidden=true>person</span>");
      }
    }
    if (ok) {
      ok = femu_sbuf_puts(ctx->out, "\n          <span class=\"mdc-list-item__text\"><span class=\"mdc-list-item__primary-text\">") &&
           (p->display_name.len > 0U ? auth_widget_put_html(ctx->out, p->display_name, AUTH_WIDGET_TEXT)
                                     : femu_sbuf_puts(ctx->out, "(No display name)")) &&
           femu_sbuf_puts(ctx->out, "</span>\n          <span class=\"mdc-list-item__secondary-text fallback-secondary-text\" id=\"reuse-email\">") &&
           (p->email.len > 0U ? auth_widget_put_html(ctx->out, p->email, AUTH_WIDGET_TEXT) : true) &&
           femu_sbuf_puts(ctx->out, "</span>\n      </li>");
    }
    if (!ok) { ctx->oom = true; return false; }
  }
  return true;
}

bool femu_auth_widget_handle(const femu_services_t *svc,
                             femu_slice_t method,
                             femu_slice_t path_raw,
                             femu_slice_t query_raw,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  bool is_handler = femu_slice_eq(path_raw, femu_slice_from_cstr("/emulator/auth/handler"));
  bool is_iframe = femu_slice_eq(path_raw, femu_slice_from_cstr("/emulator/auth/iframe"));
  uint32_t route = femu_auth_widget_route(is_handler, is_iframe, femu_slice_eq(method, femu_slice_from_cstr("GET")));
  if (route == 0U) return false;
  if (route == 1U) {
    *out_status = 405U;
    *out_reason = "Method Not Allowed";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\",\"errors\":[{\"message\":\"METHOD_NOT_ALLOWED\",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
    return true;
  }
  if (route == 2U) {
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "text/html; charset=utf-8";
    *out_body = femu_slice_from_bytes(FEMU_AUTH_IFRAME_HTML, FEMU_AUTH_IFRAME_HTML_LEN);
    return true;
  }
  femu_slice_t api_key = {0}, provider_id = {0};
  if (!auth_widget_query_param(query_raw, "apiKey", arena, &api_key) ||
      !auth_widget_query_param(query_raw, "providerId", arena, &provider_id)) {
    *out_status = 400U;
    *out_reason = "Bad Request";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"authEmulator\":{\"error\":\"missing apiKey or providerId query parameters\"}}");
    return true;
  }
  femu_sbuf_t html;
  femu_sbuf_init(&html, arena, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS_LEN + FEMU_AUTH_WIDGET_AFTER_PROVIDERS_LEN + 512U);
  bool ok = femu_sbuf_put(&html, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS_LEN);
  if (ok) {
    extern const femu_cow_btree_t *auth_project_store_for_api_key(const femu_services_t *svc, femu_slice_t api_key);
    const femu_cow_btree_t *store = auth_project_store_for_api_key(svc, api_key);
    auth_widget_scan_t scan = {.arena = arena, .out = &html, .provider_id = provider_id, .has_items = false, .oom = false};
    femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")};
    femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")};
    (void)femu_btree_range_scan(store, lo, hi, false, 0U, 0U, auth_widget_scan_cb, &scan);
    if (scan.oom) ok = false;
  }
  if (ok) ok = femu_sbuf_put(&html, FEMU_AUTH_WIDGET_AFTER_PROVIDERS, FEMU_AUTH_WIDGET_AFTER_PROVIDERS_LEN);
  if (ok) ok = femu_sbuf_finish_arena(&html, out_body);
  else femu_sbuf_free(&html);
  if (!ok) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"authEmulator\":{\"error\":\"internal error\"}}");
    return true;
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "text/html; charset=utf-8";
  return true;
}
