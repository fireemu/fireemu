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
