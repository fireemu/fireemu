/* --- Public Auth HTTP/1.1 Dispatcher --- */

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

#include "femu_auth_dispatch_accounts.inc"
#include "femu_auth_dispatch_idp.inc"
#include "femu_auth_dispatch_email.inc"
#include "femu_auth_dispatch_phone.inc"
#include "femu_auth_dispatch_update.inc"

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
