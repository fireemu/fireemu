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
