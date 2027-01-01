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
    if (!auth_before_sms(svc, jph->u.str_val, NULL, false, now, arena, AUTH_OUT)) return true;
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
