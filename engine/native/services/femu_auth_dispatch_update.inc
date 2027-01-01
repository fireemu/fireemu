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
