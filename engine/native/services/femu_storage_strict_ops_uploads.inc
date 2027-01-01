/* --- JSON API Dialect: Uploads --- */

static bool se_gcs_incomplete(se_ctx_t *c, femu_storage_upload_t *u) {
  if (u->received > 0U) {
    se_hdr_out(c, "range", se_fmt(c, "bytes=0-%zu", u->received - 1U));
    /* Strict: the checksums of the bytes held (reference `running_hashes`; production sends them with every 308 that
     * names a range, lean-v5). */
    if (c->strict) {
      uint8_t md5[16], crc[4];
      se_session_digests(u, md5, crc);
      femu_slice_t crc_text;
      if (femu_base64_std_encode(femu_slice_from_bytes(crc, 4U), c->arena, &crc_text) != FEMU_CRYPTO_OK) return se_oom(c);
      se_hdr_out(c, "x-goog-running-hash", se_fmt(c, "crc32c=%.*s", (int)crc_text.len, (const char *)crc_text.ptr));
      uint8_t hex[32];
      femu_svc_hex(md5, 16U, hex);
      se_hdr_out(c, "x-range-md5", se_fmt(c, "%.*s", 32, (const char *)hex));
    }
  }
  femu_slice_t no308;
  if (se_hdr(c, "x-guploader-no-308", &no308)) {
    femu_slice_t trimmed = trim_ascii_ws(no308);
    if (femu_storage_no_308_value(trimmed.ptr, trimmed.len)) {
      se_hdr_out(c, "x-http-status-code-override", femu_slice_from_cstr("308"));
      return se_reply(c, 200U, SE_CT_PLAIN, femu_slice_from_bytes(NULL, 0U));
    }
  }
  return se_reply(c, 308U, SE_CT_PLAIN, femu_slice_from_bytes(NULL, 0U));
}

static bool se_gcs_resumable_put(se_ctx_t *c, femu_slice_t bucket, femu_slice_t id) {
  /* Reference `gcs_resumable_put`: the app that started the session, then the `Content-Range`, then the session's
   * phase, and only then the bucket the URL names. */
  femu_storage_upload_t *u = se_find_session(c, true, id, bucket);
  bool own_bucket = u != NULL;
  if (!own_bucket) u = se_find_session_anywhere(c, true, id);
  if (u == NULL) return se_plain_status(c, 404U);
  if (!se_ac_may_continue(c, u, true)) return true;
  if (u->state == FEMU_ST_UPLOAD_INVALIDATED) goto bad_chunk;
  femu_slice_t range = femu_slice_from_cstr("");
  bool has_range = se_hdr(c, "content-range", &range);
  bool probe = false, star_zero = false, has_total = false;
  uint64_t start = 0ULL, end = 0ULL, total = 0ULL;
  /* `bytes START-*`/`*` is how `@google-cloud/storage` streams an object of unknown length in one request. */
  bool open_ended = has_range && femu_storage_open_range(range.ptr, range.len, &start, &has_total, &total);
  femu_slice_t trimmed = trim_ascii_ws(range);
  bool ranged = has_range && !open_ended;
  uint32_t form = 0U;
  if (ranged && femu_svc_prefix(trimmed.ptr, trimmed.len, (const uint8_t *)"bytes ", 6U)) {
    form = femu_storage_content_range(range.ptr, range.len, &start, &end, &has_total, &total);
  }
  probe = form == 1U;
  star_zero = form == 2U;
  if (femu_storage_bad_range(ranged, form, start, end)) {
    femu_sbuf_t message;
    femu_sbuf_init(&message, c->arena, 128U);
    (void)femu_sbuf_puts(&message, "invalid Content-Range ");
    (void)femu_sbuf_put_json_str(&message, range);
    femu_slice_t text;
    if (!femu_sbuf_finish_arena(&message, &text)) return se_oom(c);
    return se_gcs_err(c, 400U, text, "invalid");
  }
  /* A cancelled session answers 499 to a status query and to a chunk alike (recorded); only a finalized session has
   * an object to report, and a chunk sent into any other ended session is the bare 400. An empty-body `bytes STAR/N`
   * probe whose total matches `u->received` finalizes an active session (used by Go's resumable client). */
  bool probe_finalize = femu_storage_probe_finalizes(u->state, has_range, probe, star_zero, has_total, total,
                                                     u->has_declared_total, (uint64_t)u->received, c->req->body.len);
  bool status_check = has_range && (probe || star_zero) && !probe_finalize;
  uint32_t phase = femu_storage_json_phase(u->state, status_check, own_bucket);
  if (phase == 499U) return se_session_cancelled(c, u);
  if (phase == 400U || phase == 404U) return se_plain_status(c, (uint16_t)phase);
  if (phase == 200U) {
    se_obj_meta_t stored;
    bool found = false;
    if (!se_load(c, u->final_generation != 0ULL, u->final_generation, bucket,
                 femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len), &stored, &found)) {
      return se_oom(c);
    }
    return found ? se_reply_gcs_object(c, &stored) : se_plain_status(c, 404U);
  }
  if (phase == 308U) return se_gcs_incomplete(c, u);
  uint64_t width;
  uint32_t span = probe_finalize
                      ? 0U
                      : femu_storage_chunk_span(ranged, start, end, c->req->body.len, has_total, total, &width);
  if (span == 1U) {
    return se_gcs_err(c, 400U, se_fmt(c, "Content-Range spans %" PRIu64 " bytes but the body has %zu",
                                    width, c->req->body.len), "invalid");
  }
  if (span == 2U) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Content-Range exceeds the declared total"), "invalid");
  }
  if (!has_range) {
    has_total = true;
    total = (uint64_t)c->req->body.len;
  }
  if (!probe_finalize && start > (uint64_t)u->received) {
    return se_gcs_err(c, 400U, se_fmt(c, "upload offset mismatch, expected %zu", u->received), "invalid");
  }
  femu_slice_t size_mismatch = femu_slice_from_cstr("upload size mismatch");
  se_session_mark_t mark = se_session_mark(u);
  if (has_total) {
    uint32_t refusal = femu_storage_declared_size(total, femu_storage_object_limit(&c->svc->profile),
                                                   u->has_declared_total, u->declared_total);
    if (refusal == 413U) {
      return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
    }
    if (refusal == 400U) {
      return se_gcs_err(c, 400U, size_mismatch, "invalid");
    }
  }
  bool finalize = probe_finalize || femu_storage_end_upload(has_range, open_ended, has_total, end, total);
  if (femu_storage_json_bad_chunk(c->strict, finalize, c->req->body.len)) {
    u->rejected_chunk_bytes = c->req->body.len;
    se_close_session(c, u, FEMU_ST_UPLOAD_INVALIDATED);
    u->received = 0U;
    goto bad_chunk;
  }
  if (has_total) {
    u->has_declared_total = true;
    u->declared_total = total;
  }
  /* Retries may cover retained bytes. Only the unseen suffix can affect the object or its digests. */
  size_t prefix = femu_storage_chunk_prefix(c->strict, finalize, c->req->body.len);
  size_t overlap = (size_t)femu_storage_replay_prefix((uint64_t)u->received, start, (uint64_t)prefix);
  femu_slice_t chunk = femu_slice_from_bytes(NULL, 0U);
  if (overlap < prefix) {
    chunk = femu_slice_from_bytes(c->req->body.ptr + overlap, prefix - overlap);
  }
  uint64_t declared_next;
  if (chunk.len > 0U && u->has_declared_total &&
      FemuStorageAuthSpec_st_resumable_chunk_step((uint64_t)u->received, (uint64_t)u->received, (uint64_t)chunk.len,
                                                 u->declared_total, &declared_next) != 0U) {
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    u->received = 0U;
    return se_gcs_err(c, 400U, size_mismatch, "invalid");
  }
  upload_append_result_t appended = se_session_append(c, u, chunk, &mark);
  if (appended != UPLOAD_APPENDED) return se_append_refusal(c, u, appended);
  if (!finalize) return se_gcs_incomplete(c, u);
  if (u->has_declared_total && (uint64_t)u->received != u->declared_total) {
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    u->received = 0U;
    return se_gcs_err(c, 400U, size_mismatch, "invalid");
  }
  se_obj_meta_t m;
  if (!se_session_meta(c, u, &m)) return se_oom(c);
  /* XML guards belong to the session. JSON guards travel in the session URL. */
  se_pre_t pre;
  se_pre_t initial = {.has_gen_match = u->xml_has_gen_match, .gen_match = u->xml_gen_match,
                      .has_meta_match = u->xml_has_meta_match, .meta_match = u->xml_meta_match};
  if (!se_preconditions(c, "if", &pre) ||
      ((initial.has_gen_match || initial.has_meta_match) && !se_upload_guard(c, m.bucket, m.name, &initial, NULL)) ||
      !se_upload_guard(c, m.bucket, m.name, &pre, NULL)) {
    se_session_rollback(c, u, &mark);
    return true;
  }
  se_acl_request(c, &m, "predefinedAcl", false, NULL);
  if (!se_session_hashes_hold(c, u, true)) return true;
  (void)se_gcs_commit(c, &m, femu_slice_from_bytes(NULL, 0U), u, (femu_slice_t){0});
  if (*c->status == 200U) {
    u->final_generation = m.generation;
    se_close_session(c, u, FEMU_ST_UPLOAD_FINAL);
  }
  se_session_rollback(c, u, &mark);
  return true;

bad_chunk:
  return se_reply(c, 400U, SE_CT_PLAIN,
                    se_fmt(c, "Invalid request.  The number of bytes uploaded is required to be equal or greater than 262144, "
                              "except for the final request (it's recommended to be the exact multiple of 262144).  "
                              "The received request contained %zu bytes, which does not meet this requirement.", u->rejected_chunk_bytes));
}

static bool se_gcs_start_resumable(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, femu_slice_t content_type,
                                   const femu_json_val_t *doc, bool use_encoding, femu_slice_t encoding,
                                   const se_pre_t *xml, femu_slice_t metadata) {
  se_hashes_t declared;
  if (!se_session_declared(c, doc, true, &declared)) return true;

  if (use_encoding) {
    /* Save the init parameter in the budgeted session document. The final PUT can have a different query. */
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 128U);
    (void)femu_sbuf_puts(&b, "{\"contentEncoding\":");
    (void)femu_sbuf_put_json_str(&b, encoding);
    bool nonempty = doc->kind == FEMU_JSON_OBJECT && doc->u.object_val.count != 0U;
    size_t tail = femu_storage_session_tail(nonempty, metadata.len);
    if (tail) {
      (void)femu_sbuf_puts(&b, ",");
      (void)femu_sbuf_put(&b, metadata.ptr + 1U, tail);
    } else {
      (void)femu_sbuf_puts(&b, "}");
    }
    if (!femu_sbuf_finish_arena(&b, &metadata)) return se_oom(c);
  }
  femu_storage_upload_t *u = se_open_session(c, true, bucket, name, content_type, metadata);
  if (u == NULL) return se_gcs_err(c, 429U, femu_slice_from_cstr("too many uploads in progress"), "rateLimitExceeded");
  if (xml) {
    u->xml_has_gen_match = xml->has_gen_match;
    u->xml_gen_match = xml->gen_match;
    u->xml_has_meta_match = xml->has_meta_match;
    u->xml_meta_match = xml->meta_match;
  }
  se_session_expect(u, &declared);
  /* Strict keeps the starter's origin for the session's 499 (reference `set_upload_origin`); one that does not fit
   * is not kept. */
  femu_slice_t starter_origin = femu_slice_from_cstr("");
  if (c->strict && se_hdr(c, "origin", &starter_origin) && femu_storage_header_safe(starter_origin.ptr, starter_origin.len)) {
    (void)se_slot_set_text(u->origin, sizeof(u->origin), &u->origin_len, starter_origin);
  }
  femu_slice_t query = xml ? femu_slice_from_cstr("uploadType=resumable") : c->req->query_raw;
  se_hdr_out(c, "location",
             se_fmt(c, "http://%.*s/upload/storage/v1/b/%.*s/o?%.*s&upload_id=%s", (int)c->host.len,
                    (const char *)c->host.ptr, (int)bucket.len, (const char *)bucket.ptr,
                    (int)query.len, (const char *)query.ptr, u->upload_id));
  return se_plain_text(c, xml ? 201U : 200U, "");
}

static bool se_gcs_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t method = c->req->method, id = femu_slice_from_cstr("");
  bool supplied_id = femu_svc_get_qparam(c->qp, "upload_id", &id);
  uint32_t route = femu_storage_upload_route(supplied_id, id.len, se_is(method, "DELETE"), se_is(method, "PUT"));
  if (route == 400U) return se_plain_status(c, 400U);
  if (route == 1U) {
    femu_storage_upload_t *u = se_find_session(c, true, id, bucket);
    if (u == NULL) return se_plain_status(c, 404U);
    if (!se_ac_may_continue(c, u, false)) return true;
    /* A session that finished is not cancelled (reference `cancel_upload`: `UploadFinalized`); a cancelled one
     * answers the 499 again. */
    uint32_t cancel = femu_storage_cancel_step(u->state);
    if (cancel == 0U) return se_gcs_err(c, 400U, femu_slice_from_cstr("upload already finalized"), "invalid");
    if (cancel == 1U) se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    return se_session_cancelled(c, u);
  }
  if (route == 2U) return se_gcs_resumable_put(c, bucket, id);
  if (!se_gcs_expand(c)) return true;
  femu_slice_t upload_type = femu_slice_from_cstr(""), name = femu_slice_from_cstr("");
  (void)femu_svc_get_qparam(c->qp, "uploadType", &upload_type);
  bool has_name = femu_svc_get_qparam(c->qp, "name", &name) && name.len > 0U;
  femu_slice_t content_type = femu_slice_from_cstr("");
  se_obj_meta_t m;
  femu_slice_t bytes = c->req->body;
  bool from_data_part = false, media_typed = false;
  const femu_json_val_t *doc = NULL;
  bool resumable = se_is(upload_type, "resumable");
  if (resumable) {
    if (!se_parse_metadata_json(c, c->req->body, false, &doc))
      return c->strict ? se_gcs_parse_error(c, false) : se_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid");
  } else if (se_is(upload_type, "multipart")) {
    femu_slice_t boundary, meta_part, media_ct;
    (void)se_fwd(c, "content-type", &content_type);
    bool bounded = extract_multipart_boundary(content_type, &boundary);
    bool typed;
    femu_slice_t whole = c->req->body;
    bool split = bounded && parse_multipart_two_parts(whole, boundary, &meta_part, &media_ct, &bytes, c->strict, &typed, &media_typed);
    if (split && !typed) {
      if (c->strict) return se_gcs_err(c, 400U, femu_slice_from_cstr("Parse Error"), "parseError");
      return se_fb_err(c, 400U, femu_slice_from_cstr(k_storage_missing_part_type));
    }
    if (!split || meta_part.len == 0U || !se_parse_metadata_json(c, meta_part, false, &doc)) {
      if (c->strict && bounded && !split) {
        /* Production (recorded, lean-v4; reference `gcs_upload`): a body that is not two parts is
         * `invalidPayloadSize` with the part count. */
        size_t parts = se_multipart_part_count(whole, boundary);
        if (parts != 2U) {
          return se_gcs_err(c, 400U, se_fmt(c, "Payload size invalid. Expected 2-3 payloads. Actual size: %zu", parts),
                            "invalidPayloadSize");
        }
      }
      femu_slice_t word;
      if (c->strict && split && se_bare_word_after_brace(meta_part, &word)) {
        /* The one malformed metadata part recorded (lean-v4, lean-v5: `{invalid-json`): the JSON API parser's
         * message, typed `text/html`, with the text after the brace and a caret under its end. */
        femu_slice_t message;
        if (!femu_json_esf_render_storage_eof(word, c->arena, &message)) return se_oom(c);
        (void)se_prod_gcs_err(c, 400U, message, "invalid", NULL, NULL);
        *c->ct = "text/html; charset=UTF-8";
        return true;
      }
      return se_fb_err(c, 400U, femu_slice_from_cstr("Unexpected number of parts in request body"));
    }
    /* Production falls back to the data part when the resource does not name a type. */
    content_type = c->strict ? media_ct : femu_slice_from_cstr("");
    from_data_part = c->strict;
  }
  if (doc != NULL && !has_name) {
    const femu_json_val_t *jname = femu_json_object_get(doc, femu_slice_from_cstr("name"));
    if (jname != NULL && jname->kind == FEMU_JSON_STRING && jname->u.str_val.len > 0U) {
      name = jname->u.str_val;
      has_name = true;
    }
  }
  if (!has_name) return se_plain_status(c, 400U);
  /* The official emulator drops one leading `/` of an uploaded name; production keeps `/x` and `x` apart (recorded,
   * STORAGE-RULES-S9; reference `gcs_upload` `strip_leading`), and so does strict. */
  if (!c->strict && name.len > 1U && name.ptr[0] == '/') name = femu_slice_from_bytes(name.ptr + 1U, name.len - 1U);
  if (!se_upload_name_ok(c, bucket, name, false)) return true;
  if (doc != NULL) {
    const femu_json_val_t *jct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      content_type = femu_slice_from_cstr("");
      from_data_part = false;
    } else if (resumable || !from_data_part) {
      (void)se_fwd(c, "x-upload-content-type", &content_type);
    }
  } else {
    (void)se_fwd(c, "content-type", &content_type);
  }
  femu_slice_t encoding = {0};
  (void)femu_svc_get_qparam(c->qp, "contentEncoding", &encoding);
  bool use_encoding = femu_storage_query_encoding(se_is(upload_type, "media"), resumable,
      femu_json_object_get(doc, femu_slice_from_cstr("contentEncoding")) != NULL, encoding.len);
  if (use_encoding && (femu_utf8_has_control_char(encoding) || !femu_storage_header_safe(encoding.ptr, encoding.len)))
    return se_gcs_err(c, 400U, femu_slice_from_cstr("invalid contentEncoding"), "invalid");
  if (resumable && !se_session_metadata_ok(c, doc, true, content_type)) return true;
  se_pre_t pre;
  if (!se_preconditions(c, "if", &pre)) return true;
  if (!femu_storage_content_type_fits(from_data_part, content_type.len) || !femu_storage_header_safe(content_type.ptr, content_type.len)) {
    content_type = femu_slice_from_cstr("");
    from_data_part = false;
  }
  if (resumable) return se_gcs_start_resumable(c, bucket, name, content_type, doc, use_encoding, encoding, NULL, trim_ascii_ws(c->req->body));
  se_new_meta(&m, bucket, name);
  const char *refusal = se_apply_patch(c, &m, doc, SE_PATCH_UPLOAD);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  m.gcs_unset_content_type = from_data_part && !media_typed;
  if (content_type.len > 0U || (from_data_part && media_typed)) m.content_type = content_type;
  if (use_encoding) {
    m.content_encoding = encoding;
    m.has_content_encoding = true;
  }
  if (!se_hashes_verified(c, doc, bytes)) return true;
  se_acl_request(c, &m, "predefinedAcl", false, doc);
  if ((uint64_t)bytes.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  femu_slice_t token = {0};
  if (!se_upload_guard(c, bucket, name, &pre, &token)) return true;
  return se_gcs_commit(c, &m, bytes, NULL, token);
}
