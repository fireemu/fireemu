/* --- JSON API Dialect --- */

static bool se_gcs_commit(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes, femu_storage_upload_t *u, femu_slice_t token) {
  femu_slice_t reply = {0};
  bool finished = u == NULL ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u);
  uint32_t next = femu_storage_commit_finish(finished, false, 0U, finished ? 0U : *c->status);
  if (next < 2U) return next == 1U || se_oom(c);
  m->idempotency_token = token;
  if (!se_gcs_json(m, c->host, c->arena, &reply)) return se_oom(c);
  c->gcs_upload_event = true;
  if (!se_put(c, m, SE_EV_FINALIZE, NULL)) return true;
  return se_reply_json(c, 200U, reply);
}

/* Replaces the request with a copy that has `method` and `body`. False: out of memory, and the answer is written. */
static bool se_replace_request(se_ctx_t *c, femu_slice_t method, femu_slice_t body) {
  femu_http1_req_t *copy = (femu_http1_req_t *)femu_arena_alloc(c->arena, sizeof(*copy));
  if (copy == NULL) {
    (void)se_oom(c);
    return false;
  }
  *copy = *c->req;
  copy->method = method;
  copy->body = body;
  c->req = copy;
  return true;
}

/* Expands the body of a JSON API request sent under `Content-Encoding: gzip` (`storage_request_body`): the Java client
 * compresses its metadata documents and uploads. Called once the caller is admitted. False: the refusal is written. */
static bool se_gcs_expand(se_ctx_t *c) {
  const char *why;
  femu_slice_t whole;
  uint16_t status = storage_request_body(c->req, femu_storage_object_limit(&c->svc->profile), c->arena, &whole, &why);
  if (status == 200U) return whole.ptr == c->req->body.ptr || se_replace_request(c, c->req->method, whole);
  if (status == 500U) (void)se_oom(c);
  else (void)se_gcs_err(c, status, femu_slice_from_cstr(why), status == 413U ? "uploadTooLarge" : "invalid");
  return false;
}

/* The JSON API's answer to a metadata body that is not JSON on the object and bucket routes (reference
 * `gcs_parse_error`): production's parser words the one recorded body, `{` (stage 3 v9, both profiles); other malformed bodies use serde_json diagnostics. */
static bool se_gcs_parse_error(se_ctx_t *c, bool object_or_bucket) {
  if (object_or_bucket && se_is(trim_ascii_ws(c->req->body), "{")) {
    femu_slice_t message = {0};
    if (!femu_json_esf_render_storage_eof((femu_slice_t){0}, c->arena, &message)) return se_oom(c);
    return se_prod_gcs_err(c, 400U, message, "invalid", NULL, NULL);
  }
  return se_prod_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid", NULL, NULL);
}

/* GCS object PATCH and PUT report the EOF position of a blank document, even beyond the JSON allocation limit. */
static bool se_gcs_object_document(se_ctx_t *c, bool patch, const femu_json_val_t **doc) {
  femu_slice_t body = c->req->body;
  uint32_t line, column;
  if (body.len < UINT32_MAX &&
      femu_storage_patch_blank_position(body.ptr, (uint32_t)body.len, &line, &column)) {
    femu_serde_diag_t diag = {FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, line, column, body.len, NULL};
    char message[FEMU_SERDE_MESSAGE_SIZE + sizeof("metadata JSON: ")] = "metadata JSON: ";
    const size_t prefix = sizeof("metadata JSON: ") - 1U;
    femu_json_render_serde(&diag, message + prefix, sizeof message - prefix);
    (void)se_prod_gcs_err(c, 400U, femu_slice_from_cstr(message), "invalid", NULL, NULL);
    return false;
  }
  if (se_parse_metadata_json(c, body, patch, doc)) return true;
  (void)se_gcs_parse_error(c, true);
  return false;
}

/* --- Multipart refusals (strict) --- */

/* The delimiter line at or after `from` that starts a line: the delimiter followed by a line break or the end, or by
 * `--`, optional blanks and a line break or the end (reference `find_delimiter`). */
static bool se_find_delimiter(femu_slice_t body, size_t from, const uint8_t *delim, size_t dlen, size_t *out_pos) {
  if (from > body.len) return false;
  for (size_t pos = from; pos <= body.len && dlen <= body.len - pos; pos++) {
    if (!femu_storage_delim_candidate(body.ptr, body.len, pos, delim, dlen)) continue;
    if (femu_storage_delim_tail(body.ptr, body.len, pos + dlen)) {
      *out_pos = pos;
      return true;
    }
  }
  return false;
}

/* How many parts a multipart body has before its closing delimiter; 0 when the delimiters do not split it (reference
 * `split_multipart_parts`, whose failure `parse_multipart` reports as zero parts). */
static size_t se_multipart_part_count(femu_slice_t body, femu_slice_t boundary) {
  uint8_t delim[80];
  if (boundary.len > sizeof(delim) - 2U) return 0U;
  delim[0] = '-';
  delim[1] = '-';
  memcpy(delim + 2U, boundary.ptr, boundary.len);
  size_t dlen = 2U + boundary.len, cursor = 0U, count = 0U;
  if (!se_find_delimiter(body, 0U, delim, dlen, &cursor)) return 0U;
  for (;;) {
    size_t after = cursor + dlen;
    if (femu_storage_closing_delimiter(body.ptr, after, body.len)) return count;
    if (!se_find_delimiter(body, after, delim, dlen, &cursor)) return 0U;
    count++;
  }
}

/* The text after the brace when a metadata part is `{` and one bare word (reference `bare_word_after_brace`). */
static bool se_bare_word_after_brace(femu_slice_t text, femu_slice_t *out_word) {
  text = trim_ascii_ws(text);
  if (text.len < 2U || text.ptr[0] != '{' || !femu_storage_bare_word(text.ptr, 1U, text.len)) return false;
  *out_word = femu_slice_from_bytes(text.ptr + 1U, text.len - 1U);
  return true;
}

/* --- JSON API Preconditions (strict) ---
 *
 * The write and read guards of a JSON API request as production reads them (reference `precondition_named`,
 * `parse_guard_long`, `Precondition::check`). The official emulator reads none of them, so the emulator profile parses
 * nothing and every check passes. */

typedef struct {
  bool has_gen_match, has_meta_match, has_gen_not_match, has_meta_not_match;
  uint64_t gen_match, meta_match, gen_not_match, meta_not_match;
} se_pre_t;

typedef enum { SE_PRE_OK, SE_PRE_NOT_MODIFIED, SE_PRE_FAILED } se_pre_outcome_t;

_Static_assert(SE_PRE_OK == 0 && SE_PRE_NOT_MODIFIED == 1 && SE_PRE_FAILED == 2, "Storage guard outcomes");

/* One guard: `false` after writing the 400. A negative match guard never holds (`NEVER_A_GENERATION`); a negative
 * not-match guard names no generation and is dropped. */
static bool se_guard(se_ctx_t *c, const char *key, bool not_match, bool *has, uint64_t *value) {
  femu_slice_t raw = {0};
  bool supplied = key[0] == 'x' ? se_fwd(c, key, &raw) : femu_svc_get_qparam(c->qp, key, &raw);
  int64_t number = 0;
  bool parsed = supplied && femu_svc_decimal_i64(raw.ptr, 0U, raw.len, &number);
  uint64_t bound;
  uint32_t action = femu_storage_guard_kind(supplied, parsed, number, not_match, &bound);
  *has = action == 2U;
  if (action == 1U) {
    femu_slice_t msg = se_fmt(c, "Invalid long value: '%.*s'.", (int)raw.len, (const char *)raw.ptr);
    (void)se_prod_gcs_err(c, 400U, msg, "invalidParameter", "parameter", key);
    return false;
  }
  if (*has) *value = bound;
  return true;
}

/* The guards named `{prefix}GenerationMatch` and so on; `false` after writing the refusal. */
static bool se_read_preconditions(se_ctx_t *c, const char *prefix, se_pre_t *out) {
  memset(out, 0, sizeof(*out));
  if (prefix == NULL) {
    return se_guard(c, "x-goog-if-generation-match", false, &out->has_gen_match, &out->gen_match) &&
           se_guard(c, "x-goog-if-metageneration-match", false, &out->has_meta_match, &out->meta_match);
  }
  char k1[48], k2[48], k3[48], k4[48];
  (void)snprintf(k1, sizeof(k1), "%sGenerationMatch", prefix);
  (void)snprintf(k2, sizeof(k2), "%sMetagenerationMatch", prefix);
  (void)snprintf(k3, sizeof(k3), "%sGenerationNotMatch", prefix);
  (void)snprintf(k4, sizeof(k4), "%sMetagenerationNotMatch", prefix);
  if (!se_guard(c, k1, false, &out->has_gen_match, &out->gen_match) ||
      !se_guard(c, k2, false, &out->has_meta_match, &out->meta_match) ||
      !se_guard(c, k3, true, &out->has_gen_not_match, &out->gen_not_match) ||
      !se_guard(c, k4, true, &out->has_meta_not_match, &out->meta_not_match)) {
    return false;
  }
  if (femu_storage_guards_conflict(out->has_gen_match, out->has_gen_not_match, out->has_meta_match, out->has_meta_not_match)) {
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "%s...Match and %s...NotMatch on the same field are mutually exclusive", prefix, prefix),
                     "invalid");
    return false;
  }
  return true;
}

/* The same for an operation of the official emulator, whose profile reads no guard. */
static bool se_preconditions(se_ctx_t *c, const char *prefix, se_pre_t *out) {
  if (c->strict) return se_read_preconditions(c, prefix, out);
  memset(out, 0, sizeof(*out));
  return true;
}

/* `Precondition::check` against the live object, or `NULL` when there is none. */
static se_pre_outcome_t se_pre_check(const se_pre_t *p, const se_obj_meta_t *m) {
  return (se_pre_outcome_t)femu_storage_precondition(
      m != NULL, m != NULL ? m->generation : 0U, m != NULL ? m->metageneration : 0U, p->has_gen_match, p->gen_match,
      p->has_meta_match, p->meta_match, p->has_gen_not_match, p->gen_not_match, p->has_meta_not_match, p->meta_not_match);
}

/* Writes the answer of a guard that did not let the request through (`gcs_core_err`; a media read answers the 304
 * as octet-stream and the 412 as an HTML sentence). */
static bool se_pre_refuse(se_ctx_t *c, se_pre_outcome_t outcome, bool media) {
  uint32_t reply = femu_storage_guard_reply(outcome, media);
  if (reply <= 2U) {
    return se_reply(c, 304U, reply == 1U ? "application/octet-stream" : "application/json", femu_slice_from_bytes(NULL, 0U));
  }
  static const char k_msg[] = "At least one of the pre-conditions you specified did not hold.";
  if (reply == 3U) return se_html_text(c, 412U, femu_slice_from_cstr(k_msg));
  return se_prod_gcs_err(c, 412U, femu_slice_from_cstr(k_msg), "conditionNotMet", "header", "If-Match");
}

/* The GCS `generation` selector. */
static bool se_generation_param(se_ctx_t *c, bool *has, uint64_t *gen) {
  femu_slice_t raw;
  *has = femu_svc_get_qparam(c->qp, "generation", &raw);
  if (!*has || femu_storage_plus_decimal(raw.ptr, 0U, raw.len, UINT64_MAX, gen)) return true;
  (void)se_gcs_err(c, 400U, se_fmt(c, "invalid generation: \"%.*s\"", (int)raw.len, (const char *)raw.ptr), "invalid");
  return false;
}

/* `is_recorded_text_plain`: `text/plain` exactly (any case, spaces around), with no parameter or one `charset=utf-8`. */
static bool se_is_recorded_text_plain(femu_slice_t v) {
  size_t semi = femu_svc_find(v.ptr, 0U, v.len, ';');
  if (!ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr, semi)), "text/plain")) return false;
  if (semi == v.len) return true;
  /* One parameter: no second `;`, and `charset` = `utf-8` around its `=`. */
  if (femu_svc_find(v.ptr, semi + 1U, v.len, ';') != v.len) return false;
  size_t eq = femu_svc_find(v.ptr, semi + 1U, v.len, '=');
  if (eq == v.len) return false;
  return ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr + semi + 1U, eq - semi - 1U)), "charset") &&
         ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr + eq + 1U, v.len - eq - 1U)), "utf-8");
}

static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out);

/* --- Object ACLs and the public bit (strict; reference `gcs_acl`, `gcs_acl_entry_delete`, `apply_acl_request`,
 * `apply_predefined_acl`, `valid_acl_entity`) ---
 *
 * The one ACL entry the emulator acts on is `allUsers` `READER`: it makes the live generation of the object readable
 * by an anonymous caller of the XML API (the public URL). The bit lives in the stored object, so a new generation
 * (an overwrite, a copy) starts private, as the reference keys it by generation. The official emulator keeps no ACL,
 * so the emulator profile neither reads nor writes the bit. */

/* What a request says about the ACL of the object it writes: `param` names the predefined-ACL query parameter
 * (`publicRead` grants, any other value ends the grant; absent, it means `private` when `absent_private`), and the
 * `acl` array of `resource`, when it has one, decides instead (public iff it holds an `allUsers` `READER` entry). A
 * request that says neither leaves the bit. */
static void se_acl_request(se_ctx_t *c, se_obj_meta_t *m, const char *param, bool absent_private,
                           const femu_json_val_t *resource) {
  if (!c->strict) return;
  femu_slice_t value = {0};
  bool supplied = param != NULL && femu_svc_get_qparam(c->qp, param, &value);
  bool grants = false;
  const femu_json_val_t *acl =
      resource != NULL && resource->kind == FEMU_JSON_OBJECT ? femu_json_object_get(resource, femu_slice_from_cstr("acl"))
                                                             : NULL;
  bool array = acl != NULL && acl->kind == FEMU_JSON_ARRAY && (!supplied || acl->u.array_val.count != 0U);
  if (array) {
    for (size_t i = 0U; i < acl->u.array_val.count; i++) {
      const femu_json_val_t *entry = &acl->u.array_val.items[i];
      if (entry->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *entity = femu_json_object_get(entry, femu_slice_from_cstr("entity"));
      const femu_json_val_t *role = femu_json_object_get(entry, femu_slice_from_cstr("role"));
      if (entity != NULL && entity->kind == FEMU_JSON_STRING && se_is(entity->u.str_val, "allUsers") && role != NULL &&
          role->kind == FEMU_JSON_STRING && se_is(role->u.str_val, "READER")) {
        grants = true;
      }
    }
  }
  m->public_read = femu_storage_acl_public(m->public_read, supplied, supplied && se_is(value, "publicRead"), absent_private, array, grants);
}

/* `valid_acl_entity`: `allUsers`, `allAuthenticatedUsers`, `user-`, `group-` or `domain-` and a name, or
 * `project-{owners|editors|viewers}-` and a project. */
static bool se_valid_acl_entity(femu_slice_t e) {
  if (se_is(e, "allUsers") || se_is(e, "allAuthenticatedUsers")) return true;
  static const char *const k_prefixes[] = {"project-owners-", "project-editors-", "project-viewers-", "user-",
                                           "group-", "domain-"};
  for (size_t i = 0U; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
    size_t n = strlen(k_prefixes[i]);
    if (e.len > n && femu_svc_prefix(e.ptr, e.len, (const uint8_t *)k_prefixes[i], n)) return true;
  }
  return false;
}

/* Whether the bucket enforces uniform bucket-level access (its `iamConfiguration`). */
static bool se_uniform_access(se_ctx_t *c, femu_slice_t bucket) {
  femu_st_bucket_conf_t conf;
  return se_bucket_conf(c, bucket, &conf) && conf.uniform_access > 0;
}

/* An ACL insert counts as an object metadata update. The Rust emulator profile echoes the submitted values. */
static bool se_gcs_acl(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const femu_slice_t *target) {
  bool get = se_is(c->req->method, "GET");
  bool del = se_is(c->req->method, "DELETE");
  if (c->strict && se_uniform_access(c, bucket)) {
    return se_gcs_err(c, 400U,
                      femu_slice_from_cstr("Cannot get legacy ACL for an object when uniform bucket-level access is "
                                           "enabled. Read more at https://cloud.google.com/storage/docs/"
                                           "uniform-bucket-level-access"),
                      "invalid");
  }
  if (!se_names_ok(c, bucket, &name)) return true;
  const femu_json_val_t *doc = NULL;
  static const femu_json_val_t k_empty = {.kind = FEMU_JSON_OBJECT};
  if (!get && !del && (!se_parse_body_json(c, c->req->body, &doc) || doc->kind != FEMU_JSON_OBJECT)) doc = &k_empty;
  se_obj_meta_t m;
  bool found = false;
  bool selected = false;
  uint64_t requested_gen = 0ULL;
  if (c->strict && !se_generation_param(c, &selected, &requested_gen)) return true;
  if (!se_load(c, selected, requested_gen, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  if (get) {
    if (target == NULL) {
      return se_reply_json(c, 200U, femu_slice_from_cstr(m.public_read
          ? "{\"kind\":\"storage#objectAccessControls\",\"items\":[{\"entity\":\"allUsers\",\"role\":\"READER\"}]}"
          : "{\"kind\":\"storage#objectAccessControls\",\"items\":[]}"));
    }
    if (!m.public_read || !se_is(*target, "allUsers")) {
      return se_gcs_err(c, 404U, femu_slice_from_cstr("No such access control"), "notFound");
    }
    return se_reply_json(c, 200U, femu_slice_from_cstr(
        "{\"kind\":\"storage#objectAccessControl\",\"entity\":\"allUsers\",\"role\":\"READER\"}"));
  }
  if (del && target != NULL) {
    if (femu_storage_acl_mutation(true, se_is(*target, "allUsers"), m.public_read, false, &m.public_read) &&
        !se_put(c, &m, SE_EV_NONE, NULL)) return true;
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const femu_json_val_t *entity = femu_json_object_get(doc, femu_slice_from_cstr("entity"));
  const femu_json_val_t *role = femu_json_object_get(doc, femu_slice_from_cstr("role"));
  femu_json_val_t path_entity = {.kind = FEMU_JSON_STRING};
  if (target != NULL) {
    if (!se_is(*target, "allUsers") || (entity != NULL &&
        (entity->kind != FEMU_JSON_STRING || !femu_slice_eq(entity->u.str_val, *target)))) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument"), "invalid");
    }
    path_entity.u.str_val = *target;
    entity = &path_entity;
  }
  bool text_entity = entity != NULL && entity->kind == FEMU_JSON_STRING;
  bool text_role = role != NULL && role->kind == FEMU_JSON_STRING;
  femu_slice_t e = text_entity ? entity->u.str_val : femu_slice_from_cstr("allUsers");
  bool everyone = se_is(e, "allUsers");
  uint32_t verdict = femu_storage_acl_verdict(c->strict || target != NULL, text_entity, text_role,
                                              text_entity && text_role && se_valid_acl_entity(e),
                                              text_role && se_is(role->u.str_val, "OWNER"),
                                              text_role && se_is(role->u.str_val, "READER"), everyone);
  if (verdict == 1U) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
  if (verdict == 2U) return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument"), "invalid");
  bool grant = text_entity && everyone && text_role && se_is(role->u.str_val, "READER");
  if (c->strict) (void)femu_storage_acl_mutation(false, everyone, m.public_read, grant, &m.public_read);
  static const femu_json_val_t k_null = {.kind = FEMU_JSON_NULL};
  femu_slice_t entity_json, role_json;
  if (femu_json_write(entity != NULL ? entity : &k_null, c->arena, &entity_json) != FEMU_JSON_OK ||
      femu_json_write(role != NULL ? role : &k_null, c->arena, &role_json) != FEMU_JSON_OK) return se_oom(c);
  m.metageneration++;
  m.updated = se_now_rfc3339(c);
  if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  femu_slice_t enc;
  if (!femu_svc_percent_encode(m.name, c->arena, &enc)) return se_oom(c);
  femu_sbuf_t b;
  char gen[24];
  (void)snprintf(gen, sizeof(gen), "%" PRIu64, m.generation);
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, m.name.len, 4U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "{\"bucket\":");
  (void)femu_sbuf_put_json_str(&b, m.bucket);
  (void)femu_sbuf_puts(&b, ",\"entity\":");
  (void)femu_sbuf_put(&b, entity_json.ptr, entity_json.len);
  se_put_field(&b, "etag", femu_slice_from_cstr("someEtag"));
  se_put_field(&b, "generation", femu_slice_from_cstr(gen));
  se_put_field(&b, "id", se_fmt(c, "%.*s/%.*s/%s/%.*s", (int)m.bucket.len, (const char *)m.bucket.ptr, (int)m.name.len,
                                (const char *)m.name.ptr, gen, (int)e.len, (const char *)e.ptr));
  se_put_field(&b, "kind", femu_slice_from_cstr("storage#objectAccessControl"));
  se_put_field(&b, "object", m.name);
  (void)femu_sbuf_puts(&b, ",\"role\":");
  (void)femu_sbuf_put(&b, role_json.ptr, role_json.len);
  se_put_field(&b, "selfLink", se_fmt(c, "http://%.*s/storage/v1/b/%.*s/o/%.*s/acl/%.*s", (int)c->host.len,
                                      (const char *)c->host.ptr, (int)m.bucket.len, (const char *)m.bucket.ptr,
                                      (int)enc.len, (const char *)enc.ptr, (int)e.len, (const char *)e.ptr));
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- Declared checksums of an upload (strict; reference `declared_hashes`, `verify_hashes`) --- */

/* Rust's lenient `base64_decode`: both alphabets, stopping at the first `=`; `false` for any other byte. */
static bool se_b64_lenient(se_ctx_t *c, femu_slice_t text, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(c->arena, text.len + 1U);
  if (buf == NULL) return false;
  size_t end = femu_storage_loose_end(text.ptr, text.len);
  if (end < text.len && text.ptr[end] != '=') return false;
  *out = femu_slice_from_bytes(buf, femu_storage_loose_decode(text.ptr, end, buf));
  return true;
}

/* The checksums the client declared for the whole object: `X-Goog-Hash`, `Content-MD5`, then the `md5Hash` and
 * `crc32c` fields of `meta` (NULL for none). A malformed value is `false` with production's message in `*refusal`. */
static bool se_declared_hashes(se_ctx_t *c, const femu_json_val_t *meta, se_hashes_t *out, femu_slice_t *refusal) {
  memset(out, 0, sizeof(*out));
  femu_slice_t md5 = femu_slice_from_bytes(NULL, 0U), crc = femu_slice_from_bytes(NULL, 0U), h;
  bool has_md5 = false, has_crc = false;
  for (size_t i = 0U; i < c->req->header_count; i++) {
    if (!ascii_ieq_cstr(c->req->headers[i].name, "x-goog-hash")) continue;
    h = c->req->headers[i].value;
    size_t p = 0U;
    while (p <= h.len) {
      size_t st = p;
      p = femu_svc_find(h.ptr, st, h.len, ',');
      femu_slice_t item = trim_ascii_ws(femu_slice_from_bytes(h.ptr + st, p - st));
      p++;
      size_t eq = femu_svc_find(item.ptr, 0U, item.len, '=');
      if (eq == item.len) continue;
      femu_slice_t key = trim_ascii_ws(femu_slice_from_bytes(item.ptr, eq));
      femu_slice_t value = trim_ascii_ws(femu_slice_from_bytes(item.ptr + eq + 1U, item.len - eq - 1U));
      uint32_t digest = femu_storage_hash_name(key.ptr, key.len);
      if (digest == 1U) {
        md5 = value;
        has_md5 = true;
      } else if (digest == 2U) {
        crc = value;
        has_crc = true;
      }
    }
  }
  if (se_fwd(c, "content-md5", &h)) {
    md5 = trim_ascii_ws(h);
    has_md5 = true;
  }
  if (meta != NULL && meta->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *v = femu_json_object_get(meta, femu_slice_from_cstr("md5Hash"));
    if (v != NULL && v->kind == FEMU_JSON_STRING) {
      md5 = v->u.str_val;
      has_md5 = true;
    }
    v = femu_json_object_get(meta, femu_slice_from_cstr("crc32c"));
    if (v != NULL && v->kind == FEMU_JSON_STRING) {
      crc = v->u.str_val;
      has_crc = true;
    }
  }
  femu_slice_t md5_raw = femu_slice_from_bytes(NULL, 0U), crc_raw = femu_slice_from_bytes(NULL, 0U);
  if (has_md5 && (!se_b64_lenient(c, md5, &md5_raw) || md5_raw.len != 16U)) {
    *refusal = se_fmt(c, "Provided value (%.*s) is not a base64-encoded 128-bit MD5 hash.", (int)md5.len,
                      (const char *)md5.ptr);
    return false;
  }
  if (has_crc && (!se_b64_lenient(c, crc, &crc_raw) || crc_raw.len != 4U)) {
    *refusal = femu_slice_from_cstr("Invalid argument.");
    return false;
  }
  out->has_md5 = has_md5;
  out->has_crc = has_crc;
  if (has_md5) memcpy(out->md5, md5_raw.ptr, 16U);
  if (has_crc) memcpy(out->crc, crc_raw.ptr, 4U);
  return true;
}

/* The MD5 and big-endian CRC32C of `bytes`. */
static void se_digests(femu_slice_t bytes, uint8_t md5[16], uint8_t crc[4]) {
  femu_md5_digest(bytes.ptr, bytes.len, md5);
  femu_storage_be32_put(femu_crc32c(bytes), crc);
}

/* The MD5 and big-endian CRC32C of the bytes a session holds (reference `upload_running_hashes`, `PendingUpload`'s
 * digests). The session keeps the MD5 state of the whole blocks and the CRC32C it has already folded, so each byte
 * is hashed once however many chunks and status queries there are; the result equals `se_digests` of the bytes.
 * A session's bytes only grow while it lives, and a reused slot starts zeroed, so the folded lengths never exceed
 * `received`. */
static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]) {
  if (u->spill == NULL) {
    if (u->run_md5_len == 0U) st_md5_init(u->run_md5);
    size_t blocks, tail;
    size_t end = femu_storage_digest_progress(u->run_md5_len, u->received, &blocks, &tail);
    if (blocks > 0U) femu_md5_blocks(u->run_md5, u->buf + u->run_md5_len, blocks);
    u->run_md5_len = end;
    femu_md5_finish(u->run_md5, u->buf, end, tail, (uint64_t)u->received, md5);
    if (u->received > u->run_crc_len) {
      u->run_crc32c = femu_crc32c_update(u->run_crc32c, u->buf + u->run_crc_len, u->received - u->run_crc_len);
      u->run_crc_len = u->received;
    }
  } else {
    femu_md5_finish(u->run_md5, u->run_md5_tail, 0U, u->received % 64U, (uint64_t)u->received, md5);
  }
  femu_storage_be32_put(u->run_crc32c, crc);
}

/* The declared checksums (see `se_declared_hashes`) held against `bytes` (reference `verify_hashes`). `false` after
 * the 400 production answers. */
static bool se_hashes_verified(se_ctx_t *c, const femu_json_val_t *meta, femu_slice_t bytes) {
  if (!c->strict) return true;
  se_hashes_t d;
  if (!se_session_declared(c, meta, true, &d)) return false;
  /* The commit computes both resource hashes even when the client supplied neither. */
  if (!d.has_md5 && !d.has_crc) return true;
  femu_slice_t md5_raw = femu_slice_from_bytes(d.md5, 16U), crc_raw = femu_slice_from_bytes(d.crc, 4U);
  uint8_t digest[16], sum_be[4];
  se_digests(bytes, digest, sum_be);
  femu_slice_t declared, calculated;
  uint32_t fault = femu_storage_checksum_fault(d.has_md5, d.md5, digest, d.has_crc, d.crc, sum_be);
  if (fault == 1U) {
    if (femu_base64_std_encode(md5_raw, c->arena, &declared) != FEMU_CRYPTO_OK ||
        femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), c->arena, &calculated) != FEMU_CRYPTO_OK) {
      return se_oom(c) && false;
    }
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "Provided MD5 hash \"%.*s\" doesn't match calculated MD5 hash \"%.*s\".",
                            (int)declared.len, (const char *)declared.ptr, (int)calculated.len,
                            (const char *)calculated.ptr),
                     "invalid");
    return false;
  }
  if (fault == 2U) {
    if (femu_base64_std_encode(crc_raw, c->arena, &declared) != FEMU_CRYPTO_OK ||
        femu_base64_std_encode(femu_slice_from_bytes(sum_be, 4U), c->arena, &calculated) != FEMU_CRYPTO_OK) {
      return se_oom(c) && false;
    }
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "Provided CRC32C \"%.*s\" doesn't match calculated CRC32C \"%.*s\".", (int)declared.len,
                            (const char *)declared.ptr, (int)calculated.len, (const char *)calculated.ptr),
                     "invalid");
    return false;
  }
  return true;
}

/* Writes a refusal in the dialect's error shape. */
static bool se_dialect_err(se_ctx_t *c, bool gcs, femu_slice_t message) {
  return gcs ? se_gcs_err(c, 400U, message, "invalid") : se_fb_err(c, 400U, message);
}

/* The field a metadata document names that holds a control character (`char::is_control`: C0, DEL, C1 and the tab),
 * as the reference's `checked_custom`, `new_metadata_from_json` and `patch_from_json` find it: the custom entries
 * first, in key order (serde_json's map is a `BTreeMap`; a repeated key keeps its last value), the key before its
 * value, then the five header strings in declaration order. `fallback` is the content type a header supplies when
 * the document names none. Empty when every string is clean; `*oom` when the name could not be written. */
static femu_slice_t se_metadata_control_field(se_ctx_t *c, const femu_json_val_t *doc, femu_slice_t fallback,
                                              bool *oom) {
  *oom = false;
  const femu_json_val_t *custom = doc != NULL ? femu_json_object_get(doc, femu_slice_from_cstr("metadata")) : NULL;
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT) {
    const femu_json_member_t *first = NULL;
    bool key_fault = false;
    size_t count = custom->u.object_val.count;
    size_t *slots = NULL;
    size_t mask = 0U;
    uint64_t base = 0U;
    if (count > 16U) {
      size_t nslots = 1U;
      while (nslots < count || (nslots / 2U) < count) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) {
          *oom = true;
          return femu_slice_from_cstr("");
        }
        nslots *= 2U;
      }
      slots = (size_t *)femu_arena_alloc(c->arena, nslots * sizeof(size_t));
      if (slots == NULL) {
        *oom = true;
        return femu_slice_from_cstr("");
      }
      memset(slots, 0, nslots * sizeof(size_t));
      uint8_t seed[8];
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      mask = nslots - 1U;
    }
    for (size_t i = count; i-- > 0U;) {
      const femu_json_member_t *mem = &custom->u.object_val.members[i];
      if (slots != NULL) {
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(custom->u.object_val.members[slots[at] - 1U].key, mem->key)) {
          at = (at + 1U) & mask;
        }
        if (slots[at] != 0U) continue;
        slots[at] = i + 1U;
      } else {
        bool later = false;
        for (size_t j = i + 1U; j < count && !later; j++) {
          later = femu_slice_eq(custom->u.object_val.members[j].key, mem->key);
        }
        if (later) continue;
      }
      bool bad_key = femu_utf8_has_control_char(mem->key);
      bool bad_value = false;
      if (!bad_key && mem->value->kind != FEMU_JSON_NULL) {
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) {
          *oom = true;
          return femu_slice_from_cstr("");
        }
        bad_value = femu_utf8_has_control_char(text);
      }
      int order = first != NULL && (bad_key || bad_value) ? femu_slice_cmp(mem->key, first->key) : 0;
      if (femu_storage_bad_custom_key(bad_key, bad_value, first != NULL, order)) {
        first = mem;
        key_fault = bad_key;
      }
    }
    if (first != NULL) {
      femu_slice_t field;
      if (key_fault) {
        femu_slice_t quoted = se_debug_quote(c, first->key);
        field = se_fmt(c, "metadata key %.*s", (int)quoted.len, (const char *)quoted.ptr);
      } else {
        field = se_fmt(c, "metadata.%.*s", (int)first->key.len, (const char *)first->key.ptr);
      }
      *oom = field.len == 0U;
      return field;
    }
  }
  static const char *const headers[] = {"contentType", "contentDisposition", "contentEncoding", "contentLanguage",
                                        "cacheControl"};
  for (size_t i = 0U; i < sizeof(headers) / sizeof(headers[0]); i++) {
    femu_slice_t key = femu_slice_from_cstr(headers[i]);
    const femu_json_val_t *v = doc != NULL ? femu_json_object_get(doc, key) : NULL;
    uint32_t source = femu_storage_header_source(i, v != NULL, v != NULL ? v->kind : 0U);
    femu_slice_t text = source == 1U ? v->u.str_val : source == 2U ? fallback : femu_slice_from_cstr("");
    if (femu_utf8_has_control_char(text)) return key;
  }
  return femu_slice_from_cstr("");
}

/* Both dialects check JSON metadata before issuing a resumable URL. */
static bool se_session_metadata_ok(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, femu_slice_t fallback) {
  bool oom = false;
  femu_slice_t field = se_metadata_control_field(c, doc, fallback, &oom);
  uint32_t fault = femu_storage_metadata_failure(oom, field.len);
  if (fault == 1U) return se_oom(c) && false;
  if (fault == 0U) {
    se_obj_meta_t preview;
    se_new_meta(&preview, femu_slice_from_cstr(""), femu_slice_from_cstr(""));
    const char *refusal = se_apply_patch(c, &preview, doc, SE_PATCH_UPLOAD);
    if (refusal == NULL) return true;
    if (strcmp(refusal, "out of memory") == 0) return se_oom(c) && false;
    return se_dialect_err(c, gcs, femu_slice_from_cstr(refusal)) && false;
  }
  femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
  if (message.len == 0U) (void)se_oom(c);
  else (void)se_dialect_err(c, gcs, message);
  return false;
}

/* Strict: the checksums a resumable start declares (its headers and metadata `doc`), which the session is held to
 * (reference `resumable_declared_hashes`). `false` after the 400 that refuses a malformed declaration; the emulator
 * profile declares nothing. Called before the session is opened, so a refusal opens none. */
static bool se_session_declared(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, se_hashes_t *out) {
  memset(out, 0, sizeof(*out));
  if (!c->strict) return true;
  femu_slice_t refusal = femu_slice_from_cstr("");
  if (!se_declared_hashes(c, doc, out, &refusal)) return se_dialect_err(c, gcs, refusal) && false;
  return true;
}

static void se_session_expect(femu_storage_upload_t *u, const se_hashes_t *h) {
  if (h->has_md5) {
    u->has_expected_md5 = true;
    femu_storage_checkpoint_bytes(u->expected_md5, h->md5, 16U);
  }
  if (h->has_crc) {
    u->has_expected_crc32c = true;
    femu_storage_checkpoint_bytes(u->expected_crc32c, h->crc, 4U);
  }
}

/* Strict: the finalizing request's declared checksums join the session's, then the received bytes are held to them
 * (reference `finalize_resumable`, `commit_upload`). A malformed declaration is refused and leaves the session as it
 * was; a mismatch ends the session (the client has to start a new one). `false` after the 400. */
static bool se_session_hashes_hold(se_ctx_t *c, femu_storage_upload_t *u, bool gcs) {
  if (!c->strict) return true;
  se_hashes_t declared;
  femu_slice_t refusal = femu_slice_from_cstr("");
  if (!se_declared_hashes(c, NULL, &declared, &refusal)) {
    return se_dialect_err(c, gcs, se_fmt(c, "checksum mismatch: %.*s", (int)refusal.len, (const char *)refusal.ptr)) &&
           false;
  }
  se_session_expect(u, &declared);
  uint8_t md5[16], crc[4];
  se_session_digests(u, md5, crc);
  const char *kind = NULL;
  femu_slice_t want = femu_slice_from_bytes(NULL, 0U), got = femu_slice_from_bytes(NULL, 0U);
  uint32_t fault = femu_storage_checksum_fault(u->has_expected_md5, u->expected_md5, md5, u->has_expected_crc32c,
                                               u->expected_crc32c, crc);
  if (fault == 1U) {
    kind = "md5";
    want = femu_slice_from_bytes(u->expected_md5, 16U);
    got = femu_slice_from_bytes(md5, 16U);
  } else if (fault == 2U) {
    kind = "crc32c";
    want = femu_slice_from_bytes(u->expected_crc32c, 4U);
    got = femu_slice_from_bytes(crc, 4U);
  }
  if (kind == NULL) return true;
  femu_slice_t want_text, got_text;
  if (femu_base64_std_encode(want, c->arena, &want_text) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(got, c->arena, &got_text) != FEMU_CRYPTO_OK) {
    return se_oom(c) && false;
  }
  se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
  return se_dialect_err(c, gcs,
                        se_fmt(c, "checksum mismatch: %s %.*s declared, %.*s received", kind, (int)want_text.len,
                               (const char *)want_text.ptr, (int)got_text.len, (const char *)got_text.ptr)) &&
         false;
}

static bool se_save_gcs_metadata(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc, bool patch, se_pre_outcome_t outcome) {
  bool archived = m->time_deleted.len > 0U;
  const char *refusal = se_apply_patch(c, m, doc, patch ? SE_PATCH_GCS : SE_PATCH_REPLACE);
  size_t size = refusal == NULL && outcome == SE_PRE_OK && patch ? se_metadata_budget_size(m) : 0U;
  uint32_t action = femu_storage_patch_outcome(refusal != NULL, outcome, patch, size);
  if (action == 1U) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  if (action == 2U) return se_pre_refuse(c, outcome, false);
  if (action == 3U) return se_gcs_err(c, 400U, femu_slice_from_cstr("custom metadata too large"), "invalid");
  bool acl;
  m->metageneration = femu_storage_patch_next(m->metageneration, c->strict, archived, &acl);
  m->updated = se_now_rfc3339(c);
  if (acl) se_acl_request(c, m, "predefinedAcl", false, doc);
  if (!se_put(c, m, SE_EV_METADATA, NULL)) return true;
  /* Only the update response omits the archive timestamp. */
  m->time_deleted = femu_slice_from_cstr("");
  return se_reply_gcs_object(c, m);
}

static bool se_gcs_object_strict(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool media) {
  femu_slice_t method = c->req->method;
  se_obj_meta_t m;
  bool found = false, has_gen = false;
  uint64_t gen = 0ULL;
  se_pre_t pre;
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  uint32_t operation = femu_storage_object_method(verb, c->strict, verb == 1U && femu_storage_unreadable_name(name.ptr, name.len));
  bool get = operation == 1U, del = operation == 2U, patch = operation == 3U;
  if (operation == 0U) return se_gcs_no_such_object(c, bucket, name, media);
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  const femu_json_val_t *doc = NULL;
  if (!get && !del && !se_gcs_object_document(c, patch, &doc)) return true;
  if (get) {
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    /* A generation by number may be a noncurrent one of a versioned bucket (reference `gcs_object` GET). */
    has_gen = has_gen && femu_storage_select_generation(c->strict, gen);
    if (has_gen && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
    femu_slice_t soft;
    if (c->req->query_raw.len != 0U) {
      femu_st_query_t all;
      if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &all)) return se_oom(c);
      se_list_query_t query = {all.names, all.values, all.count};
      if (se_list_param(&query, "softDeleted", &soft) && ascii_ieq_cstr(soft, "true")) found = false;
    }
    uint32_t reply = femu_storage_object_reply(found, get, media, c->strict);
    if (reply == 1U || reply == 2U) return se_gcs_no_such_object(c, bucket, name, reply == 2U);
    if (!se_preconditions(c, "if", &pre)) return true;
    se_pre_outcome_t outcome = se_pre_check(&pre, &m);
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, media);
    femu_slice_t validators;
    for (unsigned pass = 0U; pass < 2U; pass++) {
      bool required = pass == 0U;
      if (!se_hdr(c, required ? "if-match" : "if-none-match", &validators)) continue;
      bool matched = false;
      char encoded[40];
      size_t n = femu_storage_production_etag(m.generation, m.metageneration, encoded, sizeof(encoded));
      femu_slice_t tag = femu_slice_from_bytes((const uint8_t *)encoded, n);
      if (media && m.mpu_tag.len) {
        tag = se_media_etag(c, &m, SE_MEDIA_GCS);
        if (!tag.ptr) return se_oom(c);
      }
      size_t prefix = femu_storage_validator_prefix(tag.ptr, tag.len);
      femu_slice_t opaque = femu_slice_from_bytes(tag.ptr + prefix, tag.len - prefix - (prefix != 0U));
      for (size_t at = 0U; at < validators.len;) {
        size_t lo, hi;
        size_t end = femu_storage_list_item(validators.ptr, at, validators.len, &lo, &hi);
        femu_slice_t item = femu_slice_from_bytes(validators.ptr + lo, hi - lo);
        size_t skip = femu_storage_validator_prefix(item.ptr, item.len);
        femu_slice_t value = femu_slice_from_bytes(item.ptr + skip, item.len - skip - (skip != 0U));
        if (femu_storage_tag_matches(required, prefix, skip, se_is(item, "*"), femu_slice_eq(value, opaque))) {
          matched = true;
          if (required) break;
          se_hdr_made(c, "etag", femu_svc_arena_dup(c->arena, tag));
          return se_pre_refuse(c, SE_PRE_NOT_MODIFIED, media);
        }
        if (!femu_storage_delimiter_next(end, validators.len, &at)) break;
      }
      if (required && !matched) return se_pre_refuse(c, SE_PRE_FAILED, media);
    }
    return reply == 5U ? se_send_media_as(c, &m, SE_MEDIA_GCS, false) : se_reply_gcs_object(c, &m);
  }
  if (!se_preconditions(c, "if", &pre)) return true;
  if (!se_generation_param(c, &has_gen, &gen)) return true;
  /* A generation names one version, live or noncurrent (`patch_target`, the DELETE selector); an unknown one is not
   * found. */
  has_gen = has_gen && femu_storage_select_generation(c->strict, gen);
  if (has_gen && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  se_pre_outcome_t outcome = se_pre_check(&pre, &m);
  if (del) {
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
    if (!se_remove(c, &m, m.time_deleted.len != 0U, has_gen, true)) return true;
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  return se_save_gcs_metadata(c, &m, doc, patch, outcome);
}

/* An upload's guards against the live object it would replace; `false` after writing the refusal or replay. */
static bool se_upload_guard(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const se_pre_t *pre, femu_slice_t *token) {
  se_obj_meta_t live;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &live, &found)) {
    (void)se_oom(c);
    return false;
  }
  bool create_only = token && pre->has_gen_match && pre->gen_match == 0U;
  if (create_only) (void)se_hdr(c, "x-goog-gcs-idempotency-token", token);
  if (found && token && femu_storage_token_retry(create_only, token->len, femu_slice_eq(*token, live.idempotency_token))) {
    se_pre_t remaining = *pre;
    remaining.has_gen_match = false;
    se_pre_outcome_t check = se_pre_check(&remaining, &live);
    if (check != SE_PRE_OK) {
      (void)se_pre_refuse(c, check, false);
      return false;
    }
    femu_slice_t reply;
    if (se_gcs_json(&live, c->host, c->arena, &reply)) (void)se_reply_json(c, 200U, reply);
    else (void)se_oom(c);
    return false;
  }
  se_pre_outcome_t outcome = se_pre_check(pre, found ? &live : NULL);
  if (outcome == SE_PRE_OK) return true;
  (void)se_pre_refuse(c, outcome, false);
  return false;
}

static bool se_gcs_object(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  /* Both /storage and /download select media only with alt=media. */
  bool media = c->shape.media;
  if (c->strict) return se_gcs_object_strict(c, bucket, name, media);
  femu_slice_t method = c->req->method;
  se_obj_meta_t m;
  bool found = false;
  uint64_t gen = 0ULL;
  uint32_t operation = femu_storage_object_method(femu_storage_method_code(method.ptr, method.len), c->strict, false);
  bool get = operation == 1U;
  if (get || operation == 2U) {
    bool has_gen = false;
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    bool loaded = se_load(c, has_gen, gen, bucket, name, &m, &found);
    if (!loaded) return se_oom(c);
    uint32_t reply = femu_storage_object_reply(found, get, media, c->strict);
    if (reply == 1U || reply == 2U) return se_gcs_no_such_object(c, bucket, name, reply == 2U);
    if (reply == 3U) return se_reply_gcs_object(c, &m);
    if (reply == 4U) return se_send_media_as(c, &m, SE_MEDIA_EMULATOR, false);
    if (!se_remove(c, &m, m.time_deleted.len != 0U, has_gen, true)) return true;
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const femu_json_val_t *doc = NULL;
  bool patch = operation == 3U;
  if (!se_gcs_object_document(c, patch, &doc)) return true;
  bool selected = false;
  if (!se_generation_param(c, &selected, &gen)) return true;
  if (selected && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
  if ((!selected || femu_storage_retry_live(c->strict, selected, found)) &&
      !se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  femu_slice_t marker;
  se_pre_outcome_t outcome = SE_PRE_OK;
  if (femu_storage_ui_guard(patch, se_hdr(c, "x-fireemu-ui-storage-patch", &marker) && se_is(marker, "1"))) {
    se_pre_t pre;
    if (!se_read_preconditions(c, "if", &pre)) return true;
    outcome = se_pre_check(&pre, &m);
  }
  return se_save_gcs_metadata(c, &m, doc, patch, outcome);
}
