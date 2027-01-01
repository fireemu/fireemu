/* --- Auth Service (Identity Toolkit REST + Secure Token JWT) --- */

_Static_assert(FEMU_SVC_OK == 0 && FEMU_SVC_ERR_OOM == 1 && FEMU_SVC_ERR_PERMISSION_DENIED == 7, "Credential status codes");
_Static_assert(FEMU_BEARER_OK == 0 && FEMU_BEARER_MALFORMED == 1 && FEMU_BEARER_ISSUER == 5 && FEMU_BEARER_AUDIENCE == 6, "Bearer verdict codes");
/* The caller a verified session token names: `request.auth` from its claims. `false`: out of memory. */
bool femu_rules_auth_from_claims(const femu_json_val_t *claims, femu_arena_t *arena, femu_cel_auth_t *out_auth) {
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || cel_tok == NULL ||
      !plain_json_to_fs_value_ex(claims, arena, &fv_tok, NULL) || !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }
  out_auth->present = true;
  out_auth->uid = femu_svc_arena_dup(arena, jsub->u.str_val);
  if (jsub->u.str_val.len > 0U && out_auth->uid.ptr == NULL) return false;
  out_auth->token_map = cel_tok;
  return true;
}

/* A token of a session that signs its tokens (`auth.idTokenSigning: session-rsa`), verified against the session key
 * and judged for `audience` at `now` (`femu_bearer.h`; reference `jwt.rs` `decode_token` with the store's signer,
 * `validate_token_claims`): the strict profile reads the times as production does, the emulator profile only `exp`.
 * `*out_verdict` says why a token was refused. */
static bool auth_session_token_caller(const femu_services_t *svc, bool firestore,
                                      femu_slice_t tok,
                                      femu_slice_t audience,
                                      femu_i128_t now,
                                      int64_t expiry_leeway_secs,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      femu_bearer_verdict_t *out_verdict,
                                      bool *out_store_unavailable,
                                      femu_bearer_result_t *out_signed_result) {
  femu_bearer_policy_t policy = {audience, femu_services_i128_to_ts(now).seconds, expiry_leeway_secs,
                                 svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED};
  femu_bearer_result_t scratch;
  femu_bearer_result_t *verified = out_signed_result != NULL ? out_signed_result : &scratch;
  *out_verdict = femu_bearer_decode(svc, tok, arena, verified);
  if (*out_verdict != FEMU_BEARER_OK) return false;
  const femu_json_val_t *aud = femu_json_object_get(&verified->claims, femu_slice_from_cstr("aud"));
  if (firestore && svc->profile.auth_allow_cross_project_id_tokens && aud && aud->kind == FEMU_JSON_STRING &&
      aud->u.str_val.len && !femu_slice_eq(aud->u.str_val, audience)) {
    verified->cross_project = true;
    policy.project = aud->u.str_val;
    policy.strict_times = true;
    policy.expiry_leeway_secs = 0;
  }
  /* The token is judged against the store of the project it is for (`store_for`): a named session's own. The store
   * is swapped in for the verification only and put back before returning. */
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, policy.project, arena, &store)) {
    if (out_store_unavailable != NULL) *out_store_unavailable = true;
    *out_verdict = FEMU_BEARER_MALFORMED;
    return false;
  }
  *out_verdict = femu_bearer_check_claims(svc, &policy, arena, verified);
  if (*out_verdict == FEMU_BEARER_OK && (verified->cross_project || store.restored_tokens)) {
    *out_verdict = femu_bearer_check_account(svc, arena, verified);
  }
  femu_session_store_leave(scoped, &store);
  bool materialized = *out_verdict == FEMU_BEARER_OK && femu_rules_auth_from_claims(&verified->claims, arena, out_auth);
  *out_verdict = (femu_bearer_verdict_t)femu_fs_claim_result(*out_verdict, materialized);
  return *out_verdict == FEMU_BEARER_OK;
}

/* Signing sessions accept their own tokens only. Other sessions admit an unsigned token with this project's audience and a string subject, without consulting account or time claims. */
static bool auth_extract_bearer_checked(const femu_services_t *svc,
                                        femu_slice_t auth_header,
                                        femu_slice_t audience,
                                        femu_i128_t now,
                                        int64_t expiry_leeway_secs,
                                        femu_arena_t *arena,
                                        femu_cel_auth_t *out_auth,
                                        bool *out_is_admin_bypass,
                                        bool *out_store_unavailable) {
  bool signs = femu_bearer_session_signs(svc);
  memset(out_auth, 0, sizeof(*out_auth));
  if (out_is_admin_bypass != NULL) *out_is_admin_bypass = false;
  uint32_t kind = femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len);
  if (kind == 0U) return true;
  if (kind == 1U) return false;
  if (kind == 2U) {
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    return true;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (signs) {
    femu_bearer_verdict_t verdict;
    return auth_session_token_caller(svc, false, tok, audience, now, expiry_leeway_secs, arena, out_auth, &verdict,
                                     out_store_unavailable, NULL);
  }
  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
  if (jaud == NULL || jaud->kind != FEMU_JSON_STRING || audience.len == 0U || !femu_slice_eq(jaud->u.str_val, audience)) return false;
  const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) return false;
  return femu_rules_auth_from_claims(&jv.payload, arena, out_auth);
}

/* `auth_extract_bearer_checked` for the emulator's own project. */
bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, svc->project_id, now, 0, arena, out_auth, out_is_admin_bypass, NULL);
}

/* `auth_extract_bearer_checked` for the project a request names; an empty `project` is the emulator's own. */
bool femu_auth_extract_bearer_for_project(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                     out_auth, out_is_admin_bypass, NULL);
}

femu_svc_err_t femu_auth_extract_bearer_for_project_status(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  bool store_unavailable = false;
  bool accepted = auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                               out_auth, out_is_admin_bypass, &store_unavailable);
  return (femu_svc_err_t)femu_fs_credential_result(accepted, store_unavailable, arena->allocation_failed);
}

/* Production's refusal texts for a credential (reference adapter-grpc `rules.rs`). */
static const char kFsExpiredCredentials[] = "Missing or invalid authentication.";
/* How long past `exp` Firestore still honours an ID token (reference `FIRESTORE_EXPIRY_LEEWAY_SECONDS`). */
#define FS_TOKEN_EXPIRY_LEEWAY_SECS 30
static const char kFsInvalidCredentials[] =
    "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid "
    "authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.";

/* A whole-number claim (`JsonValue::as_i64`). */
static bool fs_claim_i64(const femu_json_val_t *claims, const char *name, int64_t *out) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* The caller an `Authorization` value names on Firestore under the strict profile (reference adapter-grpc `rules.rs`
 * `principal_from_authorization_with_project` with `TokenAcceptance::Verified`; core-auth `jwt.rs`
 * `verify_firestore_rules_token`, `validate_token_claims`, `check_auth_time` and `mock_fallback`): an unsigned token
 * (this build issues no signed one) of this project's issuer and audience, naming a subject, with whole-number
 * `iat` and `auth_time` not in the future and an `exp` less than 30 s past (the account is not read, as Firestore
 * does not); failing that, while unsigned ID tokens are allowed, the SDK's mock token of this project's audience
 * naming a subject. A tenant claim is not judged (the reference verifies it against that tenant's store, or the
 * project's once the tenant is removed). On refusal `*out_err` and the detail are production's: an expired token
 * UNAUTHENTICATED, a value that is no JWT the front end's OAuth text, the rest PERMISSION_DENIED. */
static bool fs_extract_bearer_verified(femu_services_t *svc,
                                       femu_slice_t auth_header,
                                       femu_slice_t project,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_cel_auth_t *out_auth,
                                       bool *out_is_admin_bypass,
                                       femu_svc_err_t *out_err,
                                       bool probe,
                                       femu_bearer_result_t *out_signed_result) {
  memset(out_auth, 0, sizeof(*out_auth));
  *out_is_admin_bypass = false;
  *out_err = FEMU_SVC_OK;
  uint32_t kind = femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len);
  if (kind == 0U) return true;
  *out_err = fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, "Missing or insufficient permissions.");
  if (kind == 1U) return false;
  if (kind == 2U) {
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    *out_is_admin_bypass = true;
    return true;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  size_t first = femu_svc_find(tok.ptr, 0U, tok.len, '.');
  size_t second = first < tok.len ? femu_svc_find(tok.ptr, first + 1U, tok.len, '.') : tok.len;
  size_t third = second < tok.len ? femu_svc_find(tok.ptr, second + 1U, tok.len, '.') : tok.len;
  uint32_t shape = femu_fs_jwt_shape(tok.len, first, second, third);
  if (shape == 0U) {
    /* A bearer value that is not a JWT is taken for an OAuth access token by the front end. */
    *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsInvalidCredentials);
    return false;
  }
  femu_bearer_result_t local;
  if (!out_signed_result) out_signed_result = &local;
  const femu_json_val_t *claims;
  if (femu_bearer_session_signs(svc)) {
    /* A signing session: only its own RS256 token, and no mock token (`mock_fallback`). Firestore honours a token
     * 30 s past `exp` (`FIRESTORE_EXPIRY_LEEWAY_SECONDS`); only an expired token is UNAUTHENTICATED. */
    femu_bearer_verdict_t verdict;
    if (!auth_session_token_caller(svc, true, tok, project, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth, &verdict,
                                   NULL, out_signed_result)) {
      claims = out_signed_result->decoded ? &out_signed_result->claims : NULL;
      if (verdict == FEMU_BEARER_EXPIRED) {
        if (!probe && svc->profile.kind == FEMU_PROFILE_STRICT) FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
        *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
      goto refused;
    }
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  claims = &jv.payload;
  const femu_json_val_t *jaud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  if (jaud && jaud->kind == FEMU_JSON_STRING && jaud->u.str_val.len && !femu_slice_eq(jaud->u.str_val, project)) {
    if (!svc->profile.auth_allow_cross_project_id_tokens) goto refused;
    bool valid = false;
    if (femu_slice_eq(jaud->u.str_val, svc->project_id) || femu_session_is_named(svc, jaud->u.str_val)) {
      femu_bearer_result_t foreign = {.claims = *claims, .decoded = true, .cross_project = true};
      femu_bearer_policy_t policy = {jaud->u.str_val, femu_services_i128_to_ts(now).seconds, 0, true};
      femu_session_store_scope_t store;
      if (!femu_session_store_enter(svc, policy.project, arena, &store)) return false;
      valid = femu_bearer_check_claims(svc, &policy, arena, &foreign) == FEMU_BEARER_OK &&
              femu_bearer_check_account(svc, arena, &foreign) == FEMU_BEARER_OK;
      femu_session_store_leave(svc, &store);
    }
    if (!valid) {
      bool permitted = svc->profile.auth_allow_unsigned_id_tokens;
      femu_slice_t raw;
      bool sdk_header = permitted && shape == 2U &&
                        femu_base64url_decode(femu_slice_from_bytes(tok.ptr, first), arena, &raw) == FEMU_CRYPTO_OK &&
                        femu_slice_eq(raw, femu_slice_from_cstr("{\"alg\":\"none\",\"type\":\"JWT\"}"));
      bool sub_ok = jsub != NULL && jsub->kind == FEMU_JSON_STRING;
      if (!femu_fs_mock_allowed(permitted, shape, sdk_header, true, sub_ok)) return false;
    }
    goto accepted;
  }
  bool aud_ok = project.len > 0U && jaud != NULL && jaud->kind == FEMU_JSON_STRING && femu_slice_eq(jaud->u.str_val, project);
  bool sub_ok = jsub != NULL && jsub->kind == FEMU_JSON_STRING;

  static const char kIssuerPrefix[] = "https://securetoken.google.com/";
  size_t prefix_len = sizeof(kIssuerPrefix) - 1U;
  const femu_json_val_t *jiss = femu_json_object_get(claims, femu_slice_from_cstr("iss"));
  bool verified = jiss != NULL && jiss->kind == FEMU_JSON_STRING && femu_fs_issuer_span(jiss->u.str_val.len, prefix_len, project.len) &&
                  memcmp(jiss->u.str_val.ptr, kIssuerPrefix, prefix_len) == 0 &&
                  memcmp(jiss->u.str_val.ptr + prefix_len, project.ptr, project.len) == 0 && aud_ok;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  int64_t exp_at = 0, issued_at = 0, auth_time = 0;
  bool expired = false;
  /* A tenant's token must name a tenant the project made (one that exists, or that left in this run), and a named
   * session's token its current epoch, judged before the expiry (`WrongTenant`, `WrongSessionEpoch`) against the
   * project's own store (`store_for`). */
  if (verified) {
    femu_session_store_scope_t store;
    if (!femu_session_store_enter(svc, project, arena, &store)) return false;
    if (femu_bearer_unsigned_claims_refused(svc, project, claims, arena)) verified = false;
    if (verified && store.restored_tokens) {
      femu_bearer_result_t restored = {.claims = *claims, .decoded = true};
      if (femu_bearer_check_account(svc, arena, &restored) != FEMU_BEARER_OK) {
        femu_session_store_leave(svc, &store);
        return false;
      }
    }
    femu_session_store_leave(svc, &store);
  }
  if (verified) {
    bool has_exp = fs_claim_i64(claims, "exp", &exp_at);
    bool has_iat = fs_claim_i64(claims, "iat", &issued_at);
    bool has_auth = fs_claim_i64(claims, "auth_time", &auth_time);
    uint32_t times = femu_fs_unsigned_times(now_secs, has_exp, exp_at, has_iat, issued_at, sub_ok, has_auth, auth_time);
    verified = times == 1U;
    expired = times == 2U;
  }

  if (!verified) {
    /* The mock-token fallback (`mock_fallback`): only the SDK's exact shape, while unsigned ID tokens are allowed. */
    bool permitted = svc->profile.auth_allow_unsigned_id_tokens;
    femu_slice_t raw;
    bool sdk_header = permitted && shape == 2U &&
                      femu_base64url_decode(femu_slice_from_bytes(tok.ptr, first), arena, &raw) == FEMU_CRYPTO_OK &&
                      femu_slice_eq(raw, femu_slice_from_cstr("{\"alg\":\"none\",\"type\":\"JWT\"}"));
    if (!femu_fs_mock_allowed(permitted, shape, sdk_header, aud_ok, sub_ok)) {
      if (expired) {
        if (!probe && svc->profile.kind == FEMU_PROFILE_STRICT) FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
        *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
      return false;
    }
  }

accepted:
  if (!femu_rules_auth_from_claims(claims, arena, out_auth)) return false;
  svc->fs_err_detail = NULL;
  *out_err = FEMU_SVC_OK;
  return true;

refused:
  if (claims && femu_fs_note_refusal(probe, svc->fs_cross_project_noted, svc->profile.kind == FEMU_PROFILE_STRICT,
                                     svc->profile.auth_allow_cross_project_id_tokens)) {
    const femu_json_val_t *aud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
    if (aud && aud->kind == FEMU_JSON_STRING && aud->u.str_val.len && !femu_slice_eq(aud->u.str_val, project)) {
      svc->fs_cross_project_noted = true;
      fprintf(stderr, "note: Firestore rejected an ID token for another project. For multi-project worker tests, "
                      "set auth.allowCrossProjectIdTokens = true or FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS=true.\n");
    }
  }
  return false;
}

/* While `auth.allowCrossProjectIdTokens` is set, the caller that a token of a project other than `audience` names,
 * verified against its own project. For a token that the caller's own reading has refused; it leaves no error text. */
static bool fs_extract_cross_project(femu_services_t *svc,
                                     femu_slice_t auth_header,
                                     femu_slice_t audience,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     femu_cel_auth_t *out_auth,
                                     bool *out_is_admin_bypass) {
  if (!svc->profile.auth_allow_cross_project_id_tokens ||
      femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len) != 3U ||
      !femu_bearer_names_other_project(svc, femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U), audience,
                                       arena)) {
    return false;
  }
  femu_svc_err_t ignored;
  bool accepted =
      fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, &ignored, false, NULL);
  svc->fs_err_detail = NULL;
  return accepted;
}

bool femu_auth_extract_storage_bearer(femu_services_t *svc,
                                      femu_slice_t auth_header,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      bool *out_is_admin_bypass) {
  return femu_auth_extract_bearer(svc, auth_header, now, arena, out_auth, out_is_admin_bypass) ||
         fs_extract_cross_project(svc, auth_header, svc->project_id, now, arena, out_auth, out_is_admin_bypass);
}

/* The caller of a Firestore request: the strict profile verifies the token (`fs_extract_bearer_verified`); the
 * emulator profile reads it as `auth_extract_bearer_checked` does, refusing with UNAUTHENTICATED. What the emulator
 * profile refuses may still be another project's token, so allowing those never refuses a token. */
static bool fs_extract_bearer(femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_slice_t project,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass,
                              femu_svc_err_t *out_err,
                              bool probe,
                              femu_bearer_result_t *out_signed_result) {
  bool bypass = svc != NULL && svc->rules_disabled;
  uint32_t route = femu_fs_routed_auth(bypass, !bypass && svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED,
                                      !bypass && svc->profile.auth_allow_unsigned_id_tokens);
  if (route == 0U) {
    if (out_auth != NULL) memset(out_auth, 0, sizeof(*out_auth));
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    if (out_err != NULL) *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_slice_t audience = project.len > 0U ? project : svc->project_id;
  if (route != 3U) {
    bool ok = fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, out_err,
                                         probe, out_signed_result);
    if (!ok && route == 2U) {
      svc->fs_err_detail = NULL;
      *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
    }
    return ok;
  }
  *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
  return auth_extract_bearer_checked(svc, auth_header, audience, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth,
                                     out_is_admin_bypass, NULL) ||
         fs_extract_cross_project(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass);
}

/* The audience an HTTP request's token must name: the project of a `v1/projects/{p}/...` path, else the emulator's
 * own (Storage's buckets, Identity Toolkit and the rest are the emulator's project's). */
static femu_slice_t http_request_audience(const femu_services_t *svc, const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  // tmt:ignore[comparison-boundary,integer-threshold] a path of 13 or 14 bytes under /v1/projects/ names no endpoint, so its audience is never used
  if (req->path_raw.len > 13U && femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/v1/projects/", 13U) &&
      femu_rest_split_and_decode_path(req->path_raw, arena, &rp) == FEMU_WIRE_OK && rp.segment_count >= 3U &&
      femu_fs_project_route(rp.segment_count, femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")),
                            femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")), rp.segments[2].len)) {
    return rp.segments[2];
  }
  return svc->project_id;
}

/* The gRPC method a Firestore REST route transcodes to, as production's front end names it in the `ErrorInfo` of a
 * refused credential (reference adapter-grpc `rest/mod.rs` `transcoded_method`): a document read is
 * `GetOrListDocuments`; the action is the text after the last `:` of the raw path's last segment, read before
 * decoding. NULL for any other route. */
static const char *fs_rest_transcoded_method(const femu_http1_req_t *req) {
  femu_slice_t p = req->path_raw;
  size_t seg = p.len ? femu_svc_after_last(p.ptr, 0U, p.len, '/') : 0U;
  size_t action_at = p.len ? femu_svc_after_last(p.ptr, seg, p.len, ':') : 0U;
  femu_slice_t m = req->method;
  if (action_at == seg) {
    static const char *const kPlain[][2] = {{"GET", "GetOrListDocuments"},
                                             {"POST", "CreateDocument"},
                                             {"PATCH", "UpdateDocument"},
                                             {"DELETE", "DeleteDocument"}};
    for (size_t i = 0U; i < sizeof(kPlain) / sizeof(kPlain[0]); i++) {
      if (femu_slice_eq(m, femu_slice_from_cstr(kPlain[i][0]))) return kPlain[i][1];
    }
    return NULL;
  }
  if (!femu_slice_eq(m, femu_slice_from_cstr("POST"))) return NULL;
  femu_slice_t action = femu_slice_from_bytes(p.ptr + action_at, p.len - action_at);
  static const char *const kActions[][2] = {{"commit", "Commit"},
                                             {"batchWrite", "BatchWrite"},
                                             {"batchGet", "BatchGetDocuments"},
                                             {"beginTransaction", "BeginTransaction"},
                                             {"rollback", "Rollback"},
                                             {"runQuery", "RunQuery"},
                                             {"runAggregationQuery", "RunAggregationQuery"},
                                             {"listCollectionIds", "ListCollectionIds"},
                                             {"partitionQuery", "PartitionQuery"},
                                             {"executePipeline", "ExecutePipeline"}};
  for (size_t i = 0U; i < sizeof(kActions) / sizeof(kActions[0]); i++) {
    if (femu_slice_eq(action, femu_slice_from_cstr(kActions[i][0]))) return kActions[i][1];
  }
  return NULL;
}

static const char *fs_fault_operation(femu_slice_t rpc) {
  static const char *const reads[] = {"GetOrListDocuments", "GetDocument", "ListDocuments", "BatchGetDocuments", "RunQuery",
                                      "RunAggregationQuery", "ListCollectionIds", "PartitionQuery", "ExecutePipeline"};
  static const char *const writes[] = {"Commit", "BatchWrite", "CreateDocument", "UpdateDocument", "DeleteDocument"};
  bool read = false, write = false;
  for (size_t i = 0; i < sizeof(reads)/sizeof(*reads); i++)
    if (femu_slice_eq(rpc, femu_slice_from_cstr(reads[i]))) read = true;
  for (size_t i = 0; i < sizeof(writes)/sizeof(*writes); i++)
    if (femu_slice_eq(rpc, femu_slice_from_cstr(writes[i]))) write = true;
  switch (femu_fs_fault_category(femu_slice_eq(rpc, femu_slice_from_cstr("BeginTransaction")), read, write)) {
    case 3U: return "firestore.commit";
    case 2U: return "firestore.read";
    case 1U: return "firestore.beginTransaction";
    default: return NULL;
  }
}

static bool fs_grpc_fault(femu_services_t *svc, femu_slice_t project, const char *operation, bool webchannel, femu_i128_t *now,
                          uint32_t *status, const char **message) {
  femu_fault_t fault = femu_fault_decide(svc, project, operation, NULL, NULL);
  if (fault.delayed_commit) *now = fault.after;
  uint32_t action = femu_fs_fault_action(fault.http != 0U, fault.drop, webchannel);
  if (action == 0U) return false;
  svc->fault_drop = action == 2U;
  *status = fault.grpc;
  *message = fault.message;
  return true;
}


/* A signed token rejected for the target audience can still name an authenticated caller of another project.
 * Recheck the already signature-verified claims only to distinguish a RunQuery audience denial from a front-end denial. */
static femu_bearer_verdict_t fs_foreign_run_query_caller(femu_services_t *svc,
                                       const femu_http1_req_t *req,
                                       femu_slice_t target,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_bearer_result_t *signed_result,
                                       femu_rest_path_t *path) {
  if (!femu_fs_other_audience(femu_fs_lowercase_id(target.ptr, target.len), signed_result->decoded, signed_result->verdict)) {
    return FEMU_BEARER_MALFORMED;
  }
  const femu_json_val_t *aud = femu_json_object_get(&signed_result->claims, femu_slice_from_cstr("aud"));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING || aud->u.str_val.len == 0U ||
      femu_slice_eq(aud->u.str_val, target)) {
    return FEMU_BEARER_MALFORMED;
  }
  femu_slice_t issuer_project = aud->u.str_val;
  if (!femu_slice_eq(issuer_project, svc->project_id) && !femu_session_is_named(svc, issuer_project)) return FEMU_BEARER_MALFORMED;
  if (femu_rest_split_and_decode_path(req->path_raw, arena, path) != FEMU_WIRE_OK || path->segment_count < 6U ||
      !femu_fs_foreign_route(path->segment_count, femu_slice_eq(path->segments[5], femu_slice_from_cstr("documents")),
                             femu_slice_eq(path->custom_method, femu_slice_from_cstr("runQuery")))) {
    return FEMU_BEARER_MALFORMED;
  }

  femu_session_store_scope_t scope;
  if (!femu_session_store_enter(svc, issuer_project, arena, &scope)) return FEMU_BEARER_MALFORMED;
  femu_bearer_policy_t policy = {
      issuer_project, femu_services_i128_to_ts(now).seconds, FS_TOKEN_EXPIRY_LEEWAY_SECS, true};
  femu_bearer_verdict_t verdict = femu_bearer_check_claims(svc, &policy, arena, signed_result);
  if (verdict == FEMU_BEARER_OK && scope.restored_tokens)
    verdict = femu_bearer_check_account(svc, arena, signed_result);
  femu_session_store_leave(svc, &scope);
  return verdict;
}
