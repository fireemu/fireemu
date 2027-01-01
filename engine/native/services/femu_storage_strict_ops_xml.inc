/* --- XML API: signed URLs and the anonymous read (strict) ---
 *
 * Reference `storage.rs` `xml_read_admission`, `xml_style_put`, `xml_style_delete`, `judged_signed_url`,
 * `check_signed_headers`, `check_content_length_range` and `verify_signed_url`. */

/* The headers the reference's storage server forwards to the handler (`storage_server.rs` `FORWARDED_HEADERS`, the
 * App Check header aside), plus the V4 payload hash. A header outside the list is absent to the handler. */
static const char *const k_se_forwarded[] = {
    "x-goog-resumable", "x-goog-copy-source", "x-goog-metadata-directive",
    "cache-control", "content-disposition", "content-encoding", "content-language",
    "authorization",       "content-type",           "content-range",
    "x-goog-if-generation-match", "x-goog-if-metageneration-match",
    "x-goog-content-length-range", "range",          "x-goog-hash",
    "content-md5",         "x-goog-upload-protocol", "x-goog-upload-command",
    "x-goog-upload-offset", "x-http-method-override", "x-goog-upload-header-content-type",
    "x-goog-upload-header-content-length", "x-upload-content-type", "x-upload-content-length",
    "origin",              "sec-fetch-site",         "sec-fetch-mode",
    "sec-fetch-dest",      "referer",                "cookie",
    "x-goog-api-client", "x-goog-content-sha256", "x-goog-storage-class"};

/* `StorageRequest::header`: a forwarded header's value; a repeated one reads as empty. A value that is not text is
 * absent, except `Authorization` and the browser metadata, which are kept as they are. */
static bool se_fwd_header(const se_ctx_t *c, femu_slice_t lower, femu_slice_t *out) {
  bool forwarded = lower.len > 12U && femu_svc_prefix(lower.ptr, lower.len, (const uint8_t *)"x-goog-meta-", 12U);
  for (size_t i = 0U; i < sizeof(k_se_forwarded) / sizeof(k_se_forwarded[0]) && !forwarded; i++) {
    forwarded = se_is(lower, k_se_forwarded[i]);
  }
  if (!forwarded) return false;
  size_t seen = 0U;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_slice_t name = c->req->headers[i].name;
    if (!femu_storage_forward_name(name.ptr, name.len, lower.ptr, lower.len)) continue;
    if (seen++ != 0U) break;
    value = c->req->headers[i].value;
  }
  bool kept_raw = se_is(lower, "authorization") || se_is(lower, "origin") || se_is(lower, "sec-fetch-site") ||
                  se_is(lower, "sec-fetch-dest") || se_is(lower, "referer") || se_is(lower, "cookie");
  bool text = seen == 1U && !kept_raw && femu_storage_header_text(value.ptr, value.len, true);
  uint32_t form = femu_storage_forward_value(seen, kept_raw, text);
  if (form == 0U) return false;
  *out = form == 1U ? femu_slice_from_cstr("") : value;
  return true;
}

static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out) {
  return se_fwd_header(c, femu_slice_from_cstr(lower), out);
}

/* The headers a V4 signature sees: the forwarded ones and `host`. */
static bool se_signed_header_value(void *ctx, femu_slice_t lower, femu_slice_t *out) {
  const se_ctx_t *c = (const se_ctx_t *)ctx;
  if (se_is(lower, "host")) return se_hdr(c, "host", out);
  return se_fwd_header(c, lower, out);
}

static bool se_sbuf_slice(femu_sbuf_t *b, femu_slice_t s) { return femu_sbuf_put(b, s.ptr, s.len); }

/* Rust's `{:?}` of a string: quoted, with `"`, `\`, NUL, tab, line feed and carriage return escaped and any other
 * control character as `\u{..}`. */
static femu_slice_t se_debug_quote(se_ctx_t *c, femu_slice_t s) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(2U, s.len, 1U, SIZE_MAX));
  (void)femu_sbuf_put_byte(&b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    char esc[12];
    uint32_t class = femu_storage_debug_class(ch);
    if (class == 0U && femu_storage_debug_c1(s.ptr, s.len, i)) {
      class = 6U;
      ch = s.ptr[++i];
    }
    if (class == 6U) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else {
      /* The character itself, or a backslash and its letter. */
      static const char k_letters[] = {0, 0, '0', 't', 'n', 'r'};
      size_t at = 0U;
      if (class != 0U) esc[at++] = '\\';
      esc[at++] = class > 1U ? k_letters[class] : (char)ch;
      esc[at] = '\0';
    }
    (void)femu_sbuf_puts(&b, esc);
  }
  (void)femu_sbuf_put_byte(&b, '"');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return femu_slice_from_cstr("\"\"");
  return out;
}

/* `xml_error`: the XML API's error document. */
static bool se_xml_error(se_ctx_t *c, uint16_t status, const char *code, const char *message, femu_slice_t details,
                         bool has_details) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, details.len, 1U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "<?xml version='1.0' encoding='UTF-8'?><Error><Code>");
  (void)femu_sbuf_puts(&b, code);
  (void)femu_sbuf_puts(&b, "</Code><Message>");
  (void)se_sbuf_slice(&b, femu_storage_xml_escape(femu_slice_from_cstr(message), c->arena));
  (void)femu_sbuf_puts(&b, "</Message>");
  if (has_details) {
    (void)femu_sbuf_puts(&b, "<Details>");
    (void)se_sbuf_slice(&b, femu_storage_xml_escape(details, c->arena));
    (void)femu_sbuf_puts(&b, "</Details>");
  }
  (void)femu_sbuf_puts(&b, "</Error>");
  femu_slice_t out = {0};
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, "application/xml; charset=UTF-8", out);
}

static bool se_xml_error_text(se_ctx_t *c, uint16_t status, const char *code, const char *message, const char *details) {
  return se_xml_error(c, status, code, message, femu_slice_from_cstr(details != NULL ? details : ""), details != NULL);
}

/* An XML error document with one more element before `</Error>`. */
static bool se_xml_error_with(se_ctx_t *c, uint16_t status, const char *code, const char *message, const char *details,
                              femu_slice_t extra) {
  (void)se_xml_error_text(c, status, code, message, details);
  femu_slice_t body = *c->body;
  size_t prefix;
  size_t needed = femu_storage_xml_extra(body.len, extra.len, SIZE_MAX, &prefix);
  if (needed == 0U) return body.len < 8U || se_oom(c);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, needed);
  (void)femu_sbuf_put(&b, body.ptr, prefix);
  (void)se_sbuf_slice(&b, extra);
  (void)femu_sbuf_puts(&b, "</Error>");
  femu_slice_t out = {0};
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  *c->body = out;
  return true;
}

/* `has_bearer_credential`: an `Authorization: Bearer <token>` whose token is not blank. */
static bool se_has_bearer_credential(const se_ctx_t *c) {
  femu_slice_t v;
  if (!se_fwd(c, "authorization", &v) || !femu_svc_prefix(v.ptr, v.len, (const uint8_t *)"Bearer ", 7U)) return false;
  return femu_svc_blank_end(v.ptr, 7U, v.len) < v.len;
}

/* `has_client_library_marker`: a Google client library's `x-goog-api-client`, not blank. */
static bool se_has_client_library_marker(const se_ctx_t *c) {
  femu_slice_t v;
  return se_fwd(c, "x-goog-api-client", &v) && femu_svc_blank_end(v.ptr, 0U, v.len) < v.len;
}

/* `refuse_conflicting_signing_parameter`. `false` after writing the refusal. */
static bool se_no_conflicting_signing_parameter(se_ctx_t *c, const femu_st_query_t *q) {
  if (!c->strict || !femu_storage_conflicting_signing_parameter(q)) return true;
  (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid argument.",
                          "A signed URL parameter is given more than once with different values.");
  return false;
}

_Static_assert(FEMU_ST_SIGNED_ABSENT == 0 && FEMU_ST_SIGNED_VALID == 1 && FEMU_ST_SIGNED_EXPIRED == 2 &&
               FEMU_ST_SIGNED_INVALID == 3, "Storage URL time decisions");
_Static_assert(FEMU_ST_VERDICT_NOT_V4 == 0 && FEMU_ST_VERDICT_VALID == 1, "Storage verifier outcomes");
_Static_assert(FEMU_ST_POLICY_OK == 0 && FEMU_ST_POLICY_UNSIGNED == 1 && FEMU_ST_POLICY_MALFORMED == 2 &&
               FEMU_ST_POLICY_EXPIRED == 3 && FEMU_ST_POLICY_CONDITION == 4 && FEMU_ST_POLICY_TOO_LARGE == 5 &&
               FEMU_ST_POLICY_TOO_SMALL == 6, "Storage form policy errors");

/* `judged_signed_url`: the verdict at the emulator clock, unless `daemon.callerTimes: clockOrWall` finds the URL valid
 * at wall time. A time-dependent refusal under `clockOrWall` carries a note naming both times. */
static femu_st_signed_url_t se_judged_signed_url(se_ctx_t *c, const femu_st_query_t *q, const char **details,
                                                 femu_slice_t *note) {
  *note = femu_slice_from_cstr("");
  femu_st_signed_url_t at_clock = femu_storage_check_signed_url(q, femu_storage_unix_seconds(c->now.hi, c->now.lo), details);
  if (!femu_storage_clock_recheck(false, at_clock, c->svc->profile.caller_times_clock)) return at_clock;
  int64_t wall_nanos = femu_storage_wall_nanos();
  uint32_t fraction;
  int64_t seconds = femu_storage_wall_parts(wall_nanos, &fraction);
  femu_i128_t wall = femu_i128_from_sec_nanos(seconds, fraction);
  const char *wall_details = NULL;
  bool valid = femu_storage_check_signed_url(q, femu_storage_unix_seconds(wall.hi, wall.lo), &wall_details) == FEMU_ST_SIGNED_VALID;
  bool expired = at_clock == FEMU_ST_SIGNED_EXPIRED;
  bool future = !valid && !expired && strcmp(*details, FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE) == 0;
  uint32_t result = femu_storage_clock_result(false, valid, expired, future);
  if (result == 1U) return FEMU_ST_SIGNED_VALID;
  char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
  if (result == 2U && femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
      femu_format_rfc3339(wall, false, wall_text, NULL) == FEMU_CLOCK_OK) {
    *note = se_fmt(c, " Fireemu: judged against the emulator clock (%s) and wall time (%s).", clock_text, wall_text);
  }
  return at_clock;
}

/* `with_note`: `details` followed by the clock note, when there is one. */
static femu_slice_t se_with_note(se_ctx_t *c, femu_slice_t details, femu_slice_t note) {
  if (note.len == 0U) return details;
  return se_fmt(c, "%.*s%.*s", (int)details.len, (const char *)details.ptr, (int)note.len, (const char *)note.ptr);
}

/* The time-based refusals every XML route shares (`ExpiredToken` with `expired`, `InvalidArgument` with the details).
 * `false` after writing one. */
static bool se_signed_url_refusal(se_ctx_t *c, femu_st_signed_url_t judged, const char *details, femu_slice_t note,
                                  femu_slice_t expired) {
  if (judged == FEMU_ST_SIGNED_EXPIRED) {
    (void)se_xml_error(c, 400U, "ExpiredToken", "Invalid argument.", se_with_note(c, expired, note), true);
    return false;
  }
  if (judged == FEMU_ST_SIGNED_INVALID) {
    (void)se_xml_error(c, 400U, "InvalidArgument", "Invalid argument.",
                       se_with_note(c, femu_slice_from_cstr(details), note), true);
    return false;
  }
  return true;
}

/* `verify_signed_url` (strict, with a key registered): 403 `SignatureDoesNotMatch` with the string to sign and the
 * canonical request the server calculated. `false` after writing it. */
static bool se_signature_verifies(se_ctx_t *c) {
  const femu_storage_settings_t *keys = c->svc->storage_settings;
  if (!femu_storage_xml_verify(c->strict, keys != NULL, c->strict && keys != NULL ? keys->key_count : 0U)) return true;
  femu_slice_t to_sign = femu_slice_from_cstr(""), canonical = femu_slice_from_cstr("");
  femu_st_verdict_t v = femu_storage_verify_v4(keys, c->head ? femu_slice_from_cstr("HEAD") : c->req->method, c->req->path_raw, c->req->query_raw,
                                               se_signed_header_value, c, c->arena, &to_sign, &canonical);
  bool body_matches = v == FEMU_ST_VERDICT_VALID && femu_storage_v4_body_matches(canonical, c->req->body);
  if (femu_storage_xml_verdict(v, body_matches)) return true;
  femu_slice_t s1 = femu_storage_xml_escape(to_sign, c->arena), s2 = femu_storage_xml_escape(canonical, c->arena);
  (void)se_xml_error_with(c, 403U, "SignatureDoesNotMatch", "Access denied.",
                          "The request signature we calculated does not match the signature you provided. Check your "
                          "Google secret key and signing method.",
                          se_fmt(c, "<StringToSign>%.*s</StringToSign><CanonicalRequest>%.*s</CanonicalRequest>",
                                 (int)s1.len, (const char *)s1.ptr, (int)s2.len, (const char *)s2.ptr));
  return false;
}

/* `malformed_header`. */
static bool se_malformed_header(se_ctx_t *c, const char *reason, femu_slice_t header) {
  femu_slice_t escaped = femu_storage_xml_escape(header, c->arena);
  return se_xml_error_with(c, 400U, "MalformedSecurityHeader", "Invalid argument.",
                           (const char *)se_fmt(c, "Your request has a malformed header. %s", reason).ptr,
                           se_fmt(c, "<ParameterName>%.*s</ParameterName>", (int)escaped.len, (const char *)escaped.ptr));
}

/* `check_signed_headers` (strict: every spelling of `X-Goog-SignedHeaders`, in the byte order of the spellings and
 * the query order within one). `false` after writing the refusal. */
static bool se_signed_headers_present(se_ctx_t *c, const femu_st_query_t *q, femu_slice_t *src_bucket,
                                      femu_slice_t *src_name, bool *replace) {
  /* Reject unsupported selectors before signature verification can treat them as missing headers. */
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_slice_t key = c->req->headers[i].name;
    const size_t prefix = sizeof("x-goog-copy-source-if-") - 1U;
    if (ascii_ieq_cstr(key, "x-goog-copy-source-generation") ||
        (key.len >= prefix && ascii_ieq_cstr(femu_slice_from_bytes(key.ptr, prefix), "x-goog-copy-source-if-"))) {
      (void)se_xml_error_text(c, 501U, "NotImplemented", "The requested copy condition is not supported.", NULL);
      return false;
    }
  }
  femu_slice_t source, directive;
  bool copy = se_hdr(c, "x-goog-copy-source", &source);
  if (copy) {
    /* XML copy has no separate source read authorization. */
    if (!c->owner) {
      (void)se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
      return false;
    }
    if (!se_fwd(c, "x-goog-copy-source", &source) || !femu_storage_header_safe(source.ptr, source.len)) goto invalid;
    if (source.len && (memchr(source.ptr, ' ', source.len) || memchr(source.ptr, '\t', source.len))) goto invalid;
    size_t first = femu_storage_xml_start(source.ptr, source.len), end;
    size_t next = femu_svc_split_next(source.ptr, first, source.len, '/', &end);
    if (!femu_storage_xml_source(first, end, next, source.len)) goto invalid;
    if (!femu_svc_percent_decode_ex(femu_slice_from_bytes(source.ptr + first, end - first), false, c->arena, src_bucket) ||
        !femu_svc_percent_decode_ex(femu_slice_from_bytes(source.ptr + next, source.len - next), false, c->arena, src_name))
      goto invalid;
    if (se_hdr(c, "x-goog-metadata-directive", &directive)) {
      if (!se_fwd(c, "x-goog-metadata-directive", &directive)) goto invalid;
      *replace = ascii_ieq_cstr(directive, "replace");
      if (!*replace && !ascii_ieq_cstr(directive, "copy")) goto invalid;
    }
  }
  size_t order[64];
  size_t lists = 0U;
  bool v4 = false;
  /* The emulator profile reads the one list `query_params` keeps: the last `X-Goog-SignedHeaders`, spelt exactly
   * (reference `canonical_signed_header_list`). Strict reads every spelling and repeat (`signed_header_lists`). */
  if (!c->strict) {
    for (size_t i = q->count; i > 0U; i--) {
      if (se_is(q->names[i - 1U], "X-Goog-SignedHeaders")) {
        order[0] = i - 1U;
        lists = 1U;
        break;
      }
    }
  }
  for (size_t i = 0U; c->strict && i < q->count && lists < 64U; i++) {
    femu_slice_t n = q->names[i];
    if (ascii_ieq_cstr(n, "x-goog-signature")) v4 = true;
    if (n.len != 20U || !ascii_ieq_cstr(n, "x-goog-signedheaders")) continue;
    size_t at = lists++;
    while (at > 0U && femu_slice_cmp(q->names[order[at - 1U]], n) > 0) {
      order[at] = order[at - 1U];
      at--;
    }
    order[at] = i;
  }
  bool range_unsigned = false, copy_unsigned = v4 && lists == 0U;
  for (size_t l = 0U; l < lists; l++) {
    femu_slice_t list = q->values[order[l]];
    bool names_range = false, names_copy = false;
    size_t st = 0U;
    for (bool more = true; more;) {
      size_t end;
      size_t next = femu_svc_split_next(list.ptr, st, list.len, 59U, &end);
      femu_slice_t header = femu_slice_from_bytes(list.ptr + st, end - st);
      more = end < list.len;
      st = next;
      if (header.len == 0U) {
        (void)se_xml_error_text(c, 400U, "InvalidArgument", "Missing signed header.", NULL);
        return false;
      }
      femu_slice_t lower = femu_slice_from_cstr(""), unused;
      uint8_t *small = (uint8_t *)femu_arena_alloc(c->arena, header.len);
      if (small != NULL) {
        femu_svc_lower_copy(header.ptr, header.len, small);
        lower = femu_slice_from_bytes(small, header.len);
      }
      names_copy = names_copy || se_is(lower, "x-goog-copy-source");
      names_range = names_range || se_is(lower, "x-goog-content-length-range");
      if (!se_is(header, "host") && !se_fwd_header(c, lower, &unused)) {
        (void)se_malformed_header(c, "Header was included in signedheaders, but not in the request.", lower);
        return false;
      }
    }
    copy_unsigned = copy_unsigned || !names_copy;
    range_unsigned = range_unsigned || !names_range;
  }
  femu_slice_t unused;
  /* The emulator profile keeps accepting an unsigned range header: a local run has no signature to protect. */
  if (c->strict && copy_unsigned && copy) {
    (void)se_malformed_header(c, "Header must be signed.", femu_slice_from_cstr("x-goog-copy-source"));
    return false;
  }
  if (c->strict && range_unsigned && se_is(c->req->method, "PUT") && se_fwd(c, "x-goog-content-length-range", &unused)) {
    (void)se_malformed_header(c, "Header must be signed.", femu_slice_from_cstr("x-goog-content-length-range"));
    return false;
  }
  return true;

invalid:
  if (c->arena->allocation_failed) (void)se_oom(c);
  else (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid argument.", NULL);
  return false;
}

/* `check_content_length_range`: production's Policy Document wording for a body outside the range. `false` after
 * writing the refusal. */
static bool se_content_length_in_range(se_ctx_t *c) {
  femu_slice_t range;
  if (!se_fwd(c, "x-goog-content-length-range", &range)) return true;
  uint64_t min = 0ULL, max = 0ULL, length = (uint64_t)c->req->body.len;
  size_t lo, hi, comma = femu_storage_list_item(range.ptr, 0U, range.len, &lo, &hi);
  bool parsed = comma < range.len && femu_storage_plus_decimal(range.ptr, lo, hi, UINT64_MAX, &min);
  if (parsed) {
    lo = femu_svc_blank_end(range.ptr, comma + 1U, range.len);
    hi = femu_svc_blank_start(range.ptr, lo, range.len);
    parsed = femu_storage_plus_decimal(range.ptr, lo, hi, UINT64_MAX, &max);
  }
  uint32_t verdict = femu_storage_length_verdict(parsed, min, max, length);
  if (verdict == 1U) {
    (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid content length range.", NULL);
    return false;
  }
  if (verdict == 2U) {
    (void)se_xml_error_text(c, 400U, "EntityTooLarge",
                            "Your proposed upload is larger than the maximum object size specified in your Policy "
                            "Document.",
                            "Content-length exceeds upper bound on range");
    return false;
  }
  if (verdict == 3U) {
    (void)se_xml_error_text(c, 400U, "EntityTooSmall",
                            "Your proposed upload is smaller than the minimum object size specified in your Policy "
                            "Document.",
                            "Content-length smaller than lower bound on range");
    return false;
  }
  return true;
}

/* `xml_read_admission` (strict). `false` after writing the refusal. */
static bool se_xml_read_admitted(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name,
                                 bool selected, uint64_t gen, bool *authenticated) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c) && false;
  if (!se_no_conflicting_signing_parameter(c, &q)) return false;
  const char *details = "";
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  *authenticated = judged == FEMU_ST_SIGNED_VALID;
  if (*authenticated) return se_signature_verifies(c);
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return false;
  bool bearer = se_has_bearer_credential(c);
  bool client = !bearer && se_has_client_library_marker(c);
  *authenticated = bearer;
  se_obj_meta_t live;
  bool found = false;
  bool public_object = !bearer && !client && se_load(c, selected, gen, bucket, name, &live, &found) && found && live.public_read;
  bool public_bucket = !bearer && !client && !public_object &&
                       femu_storage_settings_lists(c->svc->storage_settings, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, bucket);
  if (femu_storage_xml_access(true, bearer, client, public_object, public_bucket)) return true;
  femu_slice_t quoted = se_debug_quote(c, bucket);
  (void)se_xml_error(
      c, 403U, "AccessDenied", "Access denied.",
      se_fmt(c,
             "Anonymous caller does not have storage.objects.get access to the Google Cloud Storage object. "
             "Permission 'storage.objects.get' denied on resource (or it may not exist). Fireemu: make the object "
             "public (file.makePublic(), predefinedAcl=publicRead or an allUsers READER ACL entry) or list the bucket "
             "%.*s in storage.publicBuckets, which stands for a bucket whose IAM grants allUsers the object viewer "
             "role.",
             (int)quoted.len, (const char *)quoted.ptr),
      true);
  return false;
}

/* `GET /{bucket}/{object}`: the official emulator serves any such path as that object's bytes; strict first admits
 * the caller as production would. */
static bool se_xml_style_get(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  /* `alt=media` types a missing object's answer as the JSON API's media read does (reference `xml_style_get`). */
  femu_slice_t alt = femu_slice_from_cstr("");
  bool media = femu_svc_get_qparam(c->qp, "alt", &alt) && se_is(alt, "media");
  bool selected = false, authenticated = false;
  uint64_t gen = 0U;
  if (c->strict) {
    /* A name Cloud Storage cannot hold is not found before any permission check (reference `xml_style_get`). */
    bool invalid_bucket = femu_storage_bucket_violation(bucket) != NULL;
    if (femu_storage_name_fault(invalid_bucket, true, !invalid_bucket && se_object_name_violation(name) != NULL) != 0U) {
      return se_gcs_no_such_object(c, bucket, name, media);
    }
    if (!se_generation_param(c, &selected, &gen) || !se_xml_read_admitted(c, bucket, name, selected, gen, &authenticated)) return true;
  }
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, selected, gen, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, media);
  se_pre_t pre;
  if (!se_preconditions(c, NULL, &pre)) return true;
  if (se_pre_check(&pre, &m) != SE_PRE_OK)
    return se_xml_error_text(c, 412U, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", NULL);
  bool exact_disposition = false;
  if (authenticated) {
    femu_slice_t value;
    if (femu_svc_get_qparam(c->qp, "response-content-type", &value) &&
        femu_storage_content_type_fits(true, value.len) && femu_storage_header_safe(value.ptr, value.len))
      m.content_type = value;
    if (femu_svc_get_qparam(c->qp, "response-content-disposition", &value) &&
        femu_storage_header_safe(value.ptr, value.len)) {
      m.content_disposition = value;
      exact_disposition = true;
    }
  }
  return se_send_media_as(c, &m, SE_MEDIA_XML, exact_disposition);
}

#include "femu_storage_mpu.h"

/* Strict uploads admit signed URLs and Bearer credentials. */
static bool se_xml_upload(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c);
  if (!se_no_conflicting_signing_parameter(c, &q)) return true;
  const char *details = "";
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  bool missing = judged == FEMU_ST_SIGNED_ABSENT && c->strict && femu_storage_v4_signature_missing(&q);
  bool bearer = se_has_bearer_credential(c);
  if (c->strict && judged == FEMU_ST_SIGNED_ABSENT && !missing && bearer) {
    femu_slice_t header;
    bearer = se_fwd(c, "authorization", &header);
    c->owner = false;
    if (bearer && !se_resolve_principal(c, true, header)) return true;
    bearer = bearer && (c->owner || c->auth.present);
  }
  uint32_t refusal = femu_storage_xml_upload_status(judged, c->strict, missing, bearer);
  if (refusal == 1U) {
    femu_slice_t expired = femu_storage_v4_expiry_details(&q, c->arena);
    if (expired.len == 0U) expired = femu_slice_from_cstr("The provided token has expired.");
    (void)se_signed_url_refusal(c, judged, details, note, expired);
    return true;
  }
  if (refusal == 2U) {
    (void)se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr(""));
    return true;
  }
  if (refusal == 3U || refusal == 4U) {
    if (refusal == 3U) {
      return se_xml_error_text(c, 400U, "MissingSecurityHeader", "Invalid argument.",
                               "Your request was missing a required header. Missing headers: x-goog-signature");
    }
    return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
  }
  femu_slice_t src_bucket = {0}, src_name = {0};
  bool replace = false;
  if (!se_signed_headers_present(c, &q, &src_bucket, &src_name, &replace) ||
      !se_signature_verifies(c) || (se_is(c->req->method, "PUT") && !se_content_length_in_range(c))) return true;
  bool copy = src_bucket.len != 0U;
  se_list_query_t params = {q.names, q.values, q.count};
  femu_slice_t ignored;
  bool id = se_list_param(&params, "uploadId", &ignored);
  bool part = !id && se_list_param(&params, "partNumber", &ignored);
  bool uploads = !id && !part && se_list_param(&params, "uploads", &ignored);
  uint32_t transfer = femu_storage_xml_transfer(id, part, uploads, se_is(c->req->method, "PUT"));
  if (transfer != 2U) return mpu_dispatch(c, bucket, name, &params, transfer, copy);
  if (!se_upload_name_ok(c, bucket, name, false)) return true;
  if ((uint64_t)c->req->body.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  se_obj_meta_t m = {0};
  femu_slice_t bytes = c->req->body;
  if (copy) {
    if (se_copy_crosses_projects_refused(c, src_bucket, bucket)) return true;
    bool found = false;
    if (!se_load(c, false, 0ULL, src_bucket, src_name, &m, &found)) return se_oom(c);
    if (!found) return se_xml_error_text(c, 404U, "NoSuchKey", "The specified key does not exist.", NULL);
    if (m.size > femu_storage_object_limit(&c->svc->profile))
      return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
    /* Materialize before replacing the destination, including a copy onto itself. */
    if (!se_object_bytes(c, &m, &bytes)) return se_oom(c);
    m.bucket = bucket;
    m.name = name;
    m.temporary_hold = 0U;
    m.event_hold = 0U;
    m.public_read = false;
    m.mpu_tag = femu_slice_from_cstr("");
    m.download_tokens = femu_slice_from_cstr("");
  }
  if (!copy || replace) {
    uint64_t components = m.component_count;
    se_new_meta(&m, bucket, name);
    m.component_count = components;
    femu_slice_t content_type;
    /* The header's value becomes the object's type as sent, an empty one included (`req.header("content-type")`). */
    if (se_fwd(c, "content-type", &content_type) && femu_storage_content_type_fits(true, content_type.len) &&
        femu_storage_header_safe(content_type.ptr, content_type.len)) {
      m.content_type = content_type;
    }
    m.custom_defined = true;
    const char *storage_class = mpu_storage_class(c);
    if (!storage_class || !se_xml_metadata(c, &m))
      return c->arena->allocation_failed ? se_oom(c) : mpu_bad(c, "InvalidArgument");
    if (se_metadata_budget_size(&m) > SE_MAX_CUSTOM_METADATA_BYTES) return mpu_bad(c, "MetadataTooLarge");
    m.storage_class = femu_slice_from_cstr(storage_class);
  }
  se_pre_t pre;
  if (!se_read_preconditions(c, NULL, &pre)) return true;
  if (pre.has_gen_match || pre.has_meta_match || pre.has_gen_not_match || pre.has_meta_not_match) {
    se_obj_meta_t live;
    bool found = false;
    if (!se_load(c, false, 0ULL, bucket, name, &live, &found)) return se_oom(c);
    if (se_pre_check(&pre, found ? &live : NULL) != SE_PRE_OK)
      return se_xml_error_text(c, 412U, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", NULL);
  }
  if (c->strict) {
    se_hashes_t declared;
    femu_slice_t error = {0};
    if (!se_declared_hashes(c, NULL, &declared, &error)) {
      if (c->arena->allocation_failed) return se_oom(c);
      return se_xml_error_text(c, 400U, "BadDigest", "Invalid checksum.", NULL);
    }
    if (declared.has_md5 || declared.has_crc) {
      uint8_t md5[16], crc[4];
      se_digests(c->req->body, md5, crc);
      if (femu_storage_checksum_fault(declared.has_md5, declared.md5, md5, declared.has_crc, declared.crc, crc))
        return se_xml_error_text(c, 400U, "BadDigest", "The provided checksum did not match the uploaded data.", NULL);
    }
  }
  if (!se_finish_new(c, &m, bytes)) return se_oom(c);
  if (!se_put(c, &m, SE_EV_FINALIZE, NULL)) return true;
  /* What production sent with the 200 (recorded 2026-11-03). */
  femu_slice_t etag = se_media_etag(c, &m, SE_MEDIA_FIREBASE);
  se_hdr_made(c, "etag", etag);
  se_hdr_out(c, "x-goog-generation", se_fmt(c, "%llu", (unsigned long long)m.generation));
  se_hdr_out(c, "x-goog-metageneration", se_fmt(c, "%llu", (unsigned long long)m.metageneration));
  se_media_hash(c, &m, true);
  se_hdr_out(c, "x-goog-stored-content-encoding",
             m.content_encoding.len > 0U ? m.content_encoding : femu_slice_from_cstr("identity"));
  se_hdr_out(c, "x-goog-stored-content-length", se_fmt(c, "%llu", (unsigned long long)m.size));
  if (copy && etag.ptr) {
    femu_slice_t result = se_fmt(c, "<CopyObjectResult><LastModified>%.*s</LastModified><ETag>%.*s</ETag></CopyObjectResult>",
                                 (int)m.time_created.len, (const char *)m.time_created.ptr, (int)etag.len, (const char *)etag.ptr);
    if (!result.len) return se_oom(c);
    return se_reply(c, 200U, "application/xml; charset=UTF-8", result);
  }
  return se_reply(c, 200U, "text/html; charset=UTF-8", femu_slice_from_bytes(NULL, 0U));
}

/* `xml_style_delete` (strict): 204 with `Content-Length: 0`, or `404 NoSuchKey`. */
static bool se_xml_style_delete(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c);
  if (!se_no_conflicting_signing_parameter(c, &q)) return true;
  const char *details = "";
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_VALID && !se_signature_verifies(c)) return true;
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return true;
  if (judged == FEMU_ST_SIGNED_ABSENT) {
    bool bearer = se_has_bearer_credential(c);
    if (!femu_storage_xml_access(false, bearer, !bearer && se_has_client_library_marker(c), false, false)) {
      return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
    }
  }
  bool selected = false;
  uint64_t gen = 0U;
  if (c->strict && !se_generation_param(c, &selected, &gen)) return true;
  se_obj_meta_t m;
  bool found = false;
  if (femu_storage_bucket_violation(bucket) == NULL && se_object_name_violation(name) == NULL &&
      !se_load(c, selected, gen, bucket, name, &m, &found)) {
    return se_oom(c);
  }
  if (!found) {
    return se_xml_error(c, 404U, "NoSuchKey", "The specified key does not exist.",
                        se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                               (int)name.len, (const char *)name.ptr),
                        true);
  }
  se_pre_t pre;
  if (!se_preconditions(c, NULL, &pre)) return true;
  if (se_pre_check(&pre, &m) != SE_PRE_OK)
    return se_xml_error_text(c, 412U, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", NULL);
  if (!se_remove(c, &m, m.time_deleted.len != 0U, selected, c->strict)) return true;
  se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

/* --- `POST /{bucket}`: the form upload (reference `form_upload`, both profiles) ---
 *
 * A `key` field names the object, the file part carries the bytes and its Content-Type, and header-named fields set
 * the metadata (`x-goog-meta-*` the custom map). Rules never run; the answer is a bare 204. Under strict the form must
 * carry a signed policy that holds (`judged_post_policy`) and the name follows the JSON API's upload refusals. */

/* `post_policy_refusal_with_note`. */
static bool se_post_policy_refusal(se_ctx_t *c, femu_st_policy_t fault, femu_slice_t detail, femu_slice_t note) {
  uint16_t status = femu_storage_policy_status(fault);
  switch (fault) {
    case FEMU_ST_POLICY_UNSIGNED:
      return se_xml_error_text(c, status, "AccessDenied", "Access denied.",
                               "Anonymous caller does not have storage.objects.create access to the Google Cloud Storage "
                               "object. Permission 'storage.objects.create' denied on resource (or it may not exist).");
    case FEMU_ST_POLICY_MALFORMED:
      return se_xml_error(c, status, "InvalidPolicyDocument", "The policy document is not valid.", detail, true);
    case FEMU_ST_POLICY_EXPIRED:
      return se_xml_error(c, status, "ExpiredToken", "Invalid argument.",
                          se_with_note(c, femu_slice_from_cstr("Policy expired."), note), true);
    case FEMU_ST_POLICY_CONDITION:
      return se_xml_error(c, status, "InvalidPolicyDocument",
                          "The content of the form does not meet the conditions specified in the policy document.",
                          se_fmt(c, "Policy Condition failed: %.*s", (int)detail.len, (const char *)detail.ptr), true);
    case FEMU_ST_POLICY_TOO_LARGE:
      return se_xml_error(c, status, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.",
                          femu_slice_from_cstr(""), false);
    case FEMU_ST_POLICY_TOO_SMALL:
      return se_xml_error(c, status, "EntityTooSmall",
                          "Your proposed upload is smaller than the minimum allowed object size.",
                          femu_slice_from_cstr(""), false);
    default:
      return se_oom(c);
  }
}

/* `judged_post_policy`: the verdict at the emulator clock; an expired policy stands unless `clockOrWall` finds it
 * valid at wall time. `false` after writing the refusal. */
static bool se_judged_post_policy(se_ctx_t *c, const femu_slice_t *names, const femu_slice_t *values, size_t count,
                                  femu_slice_t bucket, uint64_t file_len) {
  femu_slice_t detail;
  femu_st_policy_t at_clock = femu_storage_check_post_policy(names, values, count, bucket, file_len,
                                                             femu_storage_unix_seconds(c->now.hi, c->now.lo), c->arena, &detail);
  if (at_clock == FEMU_ST_POLICY_OK) return true;
  femu_slice_t note = femu_slice_from_cstr("");
  if (femu_storage_clock_recheck(true, at_clock, c->svc->profile.caller_times_clock)) {
    int64_t wall_nanos = femu_storage_wall_nanos();
    uint32_t fraction;
    int64_t seconds = femu_storage_wall_parts(wall_nanos, &fraction);
    femu_i128_t wall = femu_i128_from_sec_nanos(seconds, fraction);
    femu_slice_t wall_detail;
    bool valid = femu_storage_check_post_policy(names, values, count, bucket, file_len,
                                                femu_storage_unix_seconds(wall.hi, wall.lo), c->arena, &wall_detail) == FEMU_ST_POLICY_OK;
    if (femu_storage_clock_result(true, valid, true, false) == 1U) return true;
    char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
        femu_format_rfc3339(wall, false, wall_text, NULL) == FEMU_CLOCK_OK) {
      note = se_fmt(c, " Fireemu: judged against the emulator clock (%s) and wall time (%s).", clock_text, wall_text);
    }
  }
  (void)se_post_policy_refusal(c, at_clock, detail, note);
  return false;
}

static bool se_form_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  static const char k_form[] = "multipart/form-data";
  if (!femu_svc_prefix(content_type.ptr, content_type.len, (const uint8_t *)k_form, sizeof(k_form) - 1U)) {
    return se_html_text(c, 400U, femu_slice_from_cstr("Content-Type must be multipart/form-data"));
  }
  if (!se_names_ok(c, bucket, NULL)) return true;
  femu_st_form_t form;
  femu_slice_t error;
  femu_st_form_result_t parsed = femu_storage_parse_form_data(content_type, c->req->body, c->arena, &form, &error);
  if (parsed == FEMU_ST_FORM_OOM) return se_oom(c);
  if (parsed == FEMU_ST_FORM_REFUSED) return se_html_text(c, 400U, error);
  const femu_st_form_part_t *key = NULL, *file = NULL;
  size_t field_count = 0U;
  for (size_t i = 0U; i < form.count; i++) {
    const femu_st_form_part_t *part = &form.parts[i];
    uint32_t kind = femu_storage_form_part(part->file, !part->file && se_is(part->name, "key"));
    if (kind == 1U) file = part;
    else if (kind == 2U) key = part;
    else field_count++;
  }
  size_t slots;
  uint32_t space = femu_storage_form_space(key != NULL, file != NULL, field_count, SIZE_MAX / sizeof(femu_slice_t), &slots);
  if (space == 1U) return se_html_text(c, 400U, femu_slice_from_cstr("Missing 'key' or file."));
  if (space == 2U) return se_oom(c);
  /* The other fields in form order, and under strict the key last (`form.push(("key", key))`). */
  femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(c->arena, slots * sizeof(femu_slice_t));
  femu_slice_t *values = (femu_slice_t *)femu_arena_alloc(c->arena, slots * sizeof(femu_slice_t));
  if (names == NULL || values == NULL) return se_oom(c);
  size_t n = 0U;
  for (size_t i = 0U; i < form.count; i++) {
    const femu_st_form_part_t *part = &form.parts[i];
    if (femu_storage_form_part(part->file, !part->file && se_is(part->name, "key")) != 0U) continue;
    names[n] = part->name;
    values[n] = part->value;
    n++;
  }
  femu_slice_t name = key->value;
  if (c->strict) {
    names[n] = femu_slice_from_cstr("key");
    values[n] = name;
    if (!se_judged_post_policy(c, names, values, n + 1U, bucket, (uint64_t)file->value.len)) return true;
    if (!se_upload_name_ok(c, bucket, name, false)) return true;
  } else if (!se_names_ok(c, bucket, &name)) {
    return true;
  }
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  bool has_type = file->has_content_type;
  if (has_type) m.content_type = file->content_type;
  m.custom_defined = true;
  bool has[5] = {false, false, false, false, false};
  for (size_t i = 0U; i < n; i++) {
    uint8_t *buf = (uint8_t *)femu_arena_alloc(c->arena, names[i].len == 0U ? 1U : names[i].len);
    if (names[i].len > 0U && buf == NULL) return se_oom(c);
    if (names[i].len != 0U) femu_svc_lower_copy(names[i].ptr, names[i].len, buf);
    femu_slice_t lower = femu_slice_from_bytes(buf, names[i].len);
    static const char k_meta[] = "x-goog-meta-";
    if (femu_svc_prefix(lower.ptr, lower.len, (const uint8_t *)k_meta, sizeof(k_meta) - 1U)) {
      femu_slice_t k = femu_slice_from_bytes(lower.ptr + sizeof(k_meta) - 1U, lower.len - (sizeof(k_meta) - 1U));
      /* A `BTreeMap`: sorted by key, a repeated key keeping the last value. */
      size_t at = 0U;
      while (at < m.custom_count && femu_slice_cmp(m.custom[at].key, k) < 0) at++;
      size_t tail;
      bool equal = at < m.custom_count && femu_slice_eq(m.custom[at].key, k);
      uint32_t action = femu_storage_form_insert(at, m.custom_count, equal, &tail);
      if (action == 0U) return se_oom(c);
      if (action == 1U) {
        m.custom[at].val = values[i];
        continue;
      }
      if (!se_custom_reserve(c->arena, &m, 1U)) return se_oom(c);
      memmove(&m.custom[at + 1U], &m.custom[at], tail * sizeof(se_kv_t));
      m.custom[at].key = k;
      m.custom[at].val = values[i];
      m.custom_count++;
      continue;
    }
    femu_slice_t trimmed = femu_storage_form_trim(values[i]);
    uint32_t header = femu_storage_form_header(se_is(lower, "content-type"), se_is(lower, "cache-control"),
                                              se_is(lower, "content-disposition"), se_is(lower, "content-encoding"),
                                              se_is(lower, "content-language"));
    if (header == 1U) {
      m.content_type = trimmed;
      has_type = true;
    } else if (header == 5U) {
      m.cache_control = trimmed;
      m.gcs_empty_cache_control = trimmed.len == 0U;
      has[4] = true;
    } else if (header == 2U) {
      m.content_disposition = trimmed;
      m.empty_content_disposition = trimmed.len == 0U;
      has[1] = true;
    } else if (header == 3U) {
      m.content_encoding = trimmed;
      m.has_content_encoding = true;
      has[2] = true;
    } else if (header == 4U) {
      m.content_language = trimmed;
      m.has_content_language = true;
      has[3] = true;
    }
  }
  has[0] = has_type;
  const femu_slice_t checked[5] = {m.content_type, m.content_disposition, m.content_encoding, m.content_language,
                                   m.cache_control};
  static const char *const k_fields[5] = {"contentType", "contentDisposition", "contentEncoding", "contentLanguage",
                                          "cacheControl"};
  for (size_t i = 0U; i < 5U; i++) {
    if (has[i] && femu_utf8_has_control_char(checked[i])) {
      return se_html_text(c, 400U, se_fmt(c, "%s contains a control character", k_fields[i]));
    }
  }
  for (size_t i = 0U; i < m.custom_count; i++) {
    femu_slice_t k = m.custom[i].key;
    if (femu_utf8_has_control_char(k)) {
      femu_slice_t quoted = se_debug_quote(c, k);
      return se_html_text(c, 400U, se_fmt(c, "metadata key %.*s contains a control character", (int)quoted.len,
                                          (const char *)quoted.ptr));
    }
    if (femu_utf8_has_control_char(m.custom[i].val)) {
      return se_html_text(c, 400U, se_fmt(c, "metadata.%.*s contains a control character", (int)k.len,
                                          (const char *)k.ptr));
    }
  }
  femu_slice_t bytes = file->value;
  uint64_t maximum = femu_storage_object_limit(&c->svc->profile);
  uint16_t refusal = femu_storage_form_limit((uint64_t)bytes.len, maximum,
                                            (uint64_t)bytes.len <= maximum ? se_metadata_budget_size(&m) : 0U);
  if (refusal == 413U) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  if (refusal == 400U) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("custom metadata too large"), "invalid");
  }
  if (!se_finish_new(c, &m, bytes)) return *c->status == 503U || se_oom(c);
  if (!se_put(c, &m, SE_EV_FINALIZE, NULL)) return true;
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}
