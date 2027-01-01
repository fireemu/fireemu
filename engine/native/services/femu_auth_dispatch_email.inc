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
