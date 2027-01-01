/* --- Listing under strict (reference `gcs_list`, `strict_list_options`, `list_matching_production`, `glob_page`,
 * `list_versions_page`) --- */

/* One name the strict listing found: a live object, or a noncurrent generation of a versions listing. */
typedef struct {
  femu_slice_t name;
  uint64_t generation; /* Versions listing: the generation; 0 for a live object until it is loaded */
  bool noncurrent;
} se_found_t;

typedef struct {
  se_found_t *items;
  size_t count, cap;
} se_found_list_t;

static bool se_found_push(femu_arena_t *arena, se_found_list_t *l, se_found_t f) {
  if (l->count == l->cap) {
    size_t ncap = femu_fs_next_capacity(l->cap, SIZE_MAX / sizeof(se_found_t));
    if (ncap == l->cap) return false;
    se_found_t *n = (se_found_t *)femu_arena_alloc(arena, ncap * sizeof(se_found_t));
    if (n == NULL) return false;
    if (l->count > 0U) memcpy(n, l->items, l->count * sizeof(se_found_t));
    l->items = n;
    l->cap = ncap;
  }
  l->items[l->count++] = f;
  return true;
}

/* The filters of a strict listing: the prefix, the offsets (`startOffset` inclusive, `endOffset` exclusive) and the
 * glob, which may also match a folded prefix. */
typedef struct {
  femu_slice_t prefix;
  bool has_start, has_end;
  femu_slice_t start, end;
  femu_slice_t delimiter;
  femu_st_glob_t *glob;
} se_list_filter_t;

static bool se_list_filter_accepts(se_list_filter_t *f, femu_slice_t name) {
  if (!femu_svc_prefix(name.ptr, name.len, f->prefix.ptr, f->prefix.len)) return false;
  if (!femu_storage_in_offsets(f->has_start, f->has_start ? femu_slice_cmp(name, f->start) : 0, f->has_end,
                               f->has_end ? femu_slice_cmp(name, f->end) : 0)) {
    return false;
  }
  if (f->glob == NULL) return true;
  femu_slice_t folded = se_fold(name, f->prefix, f->delimiter);
  return femu_st_glob_matches(f->glob, folded.ptr != NULL ? folded : name);
}

typedef struct {
  se_ctx_t *c;
  femu_slice_t bucket;
  se_list_filter_t *filter;
  se_found_list_t *out;
  bool versions; /* The keys are `ver/` keys */
  bool oom;
} se_found_scan_t;

static bool se_found_scan_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  se_found_scan_t *s = (se_found_scan_t *)raw;
  se_found_t f = {femu_slice_from_cstr(""), 0ULL, s->versions};
  if (s->versions) {
    if (!femu_st_version_key_split(key, s->bucket, &f.name, &f.generation)) return true;
  } else {
    size_t head = femu_storage_live_head(key.len, s->bucket.len);
    if (head == 0U) return true;
    f.name = femu_slice_from_bytes(key.ptr + head, key.len - head);
  }
  if (!se_list_filter_accepts(s->filter, f.name)) return true;
  f.name = femu_svc_arena_dup(s->c->arena, f.name);
  if (f.name.ptr == NULL || !se_found_push(s->c->arena, s->out, f)) {
    s->oom = true;
    return false;
  }
  return true;
}

/* The names under `kind/{bucket}/` the filter accepts, in key order. */
static bool se_found_scan(se_ctx_t *c, femu_slice_t bucket, bool versions, se_list_filter_t *filter,
                          se_found_list_t *out) {
  femu_slice_t lo, hi;
  if (versions) {
    if (!femu_st_version_range(bucket, c->arena, &lo, &hi)) return false;
  } else {
    lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
    hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
    if (lo.len == 0U || hi.len == 0U) return false;
  }
  se_found_scan_t s = {c, bucket, filter, out, versions, false};
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 0U, se_found_scan_cb, &s);
  return !s.oom;
}

/* One scanned list entry: an object (a generation of one in a versions listing) or a folded prefix. */
typedef struct {
  femu_slice_t key;
  bool is_prefix;
  bool trailing_item; /* `includeTrailingDelimiter`: an object named like the prefix stands for it too */
  uint64_t generation;
  bool noncurrent;
} se_gcs_scan_entry_t;

/* `includeTrailingDelimiter` and `matchGlob` (`strict_list_options`): `false` after the 400. */
static bool se_strict_list_options(se_ctx_t *c, const se_list_query_t *q, femu_slice_t delimiter,
                                   bool *trailing, femu_slice_t *glob) {
  femu_slice_t raw = femu_slice_from_cstr("");
  bool supplied = se_list_param(q, "includeTrailingDelimiter", &raw);
  uint32_t mode = femu_storage_trailing_mode(supplied, ascii_ieq_cstr(raw, "true"), ascii_ieq_cstr(raw, "false"), delimiter.len);
  *trailing = false;
  if (mode != 0U) {
    if (mode == 1U) {
      (void)se_gcs_err(c, 400U, femu_slice_from_cstr("unsupported JSON API list parameter: includeTrailingDelimiter"),
                       "invalid");
      return false;
    }
    if (mode == 2U) {
      (void)se_gcs_err(c, 400U,
                       femu_slice_from_cstr("delimiter field required if include_trailing_delimiter field is set to true"),
                       "required");
      return false;
    }
    *trailing = true;
  }
  *glob = femu_slice_from_bytes(NULL, 0U);
  if (se_list_param(q, "matchGlob", &raw) && raw.len > 0U) {
    char msg[160];
    if (femu_st_glob_refusal(raw, msg, sizeof(msg))) {
      (void)se_gcs_err(c, 400U, femu_slice_from_cstr(msg), "invalid");
      return false;
    }
    *glob = raw;
  }
  return true;
}

/* A versions listing in either profile orders entries by name then generation and uses typed cursor tokens.
 * Strict checks offsets on names and the glob on names and common prefixes. A trailing delimiter marker shares the first slot with its prefix. */
static bool se_gcs_list_scan(se_ctx_t *c, femu_slice_t bucket, bool versions, const se_list_query_t *q) {
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token = femu_slice_from_cstr(""), pattern;
  (void)se_list_param(q, "prefix", &prefix);
  (void)se_list_param(q, "delimiter", &delimiter);
  bool trailing = false;
  pattern = femu_slice_from_bytes(NULL, 0U);
  if (c->strict && !se_strict_list_options(c, q, delimiter, &trailing, &pattern)) return true;
  femu_slice_t option;
  bool folders = se_list_param(q, "includeFoldersAsPrefixes", &option) && ascii_ieq_cstr(option, "true");
  if (c->strict && femu_storage_bad_folders(folders, se_is(delimiter, "/")))
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument."), "invalid");
  bool soft = se_list_param(q, "softDeleted", &option) && ascii_ieq_cstr(option, "true");
  if (c->strict && soft && versions) return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument."), "invalid");
  uint64_t max = se_page_size(q);
  /* Production's `maxResults=0`: the bare kind. */
  if ((soft || max == 0ULL) && c->strict) {
    if (c->fields.len) return se_reply_json(c, 200U, femu_slice_from_cstr("{\"kind\":\"storage#objects\"}"));
    return se_reply(c, 200U, SE_CT_JSON_GOOGLE, femu_slice_from_cstr("{\n  \"kind\": \"storage#objects\"\n}\n"));
  }
  bool has_token = se_list_param(q, "pageToken", &token) && token.len > 0U;
  femu_st_version_cursor_t cursor;
  uint32_t token_kind = femu_storage_cursor_kind(has_token, true, c->strict, versions, max);
  if (token_kind == 3U && !femu_st_version_cursor_parse(token, &cursor)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid pageToken"), "invalid");
  }
  se_list_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.prefix = prefix;
  filter.delimiter = delimiter;
  filter.has_start = c->strict && se_list_param(q, "startOffset", &filter.start) && filter.start.len > 0U;
  filter.has_end = c->strict && se_list_param(q, "endOffset", &filter.end) && filter.end.len > 0U;
  femu_st_glob_t glob;
  if (pattern.len > 0U) {
    if (!femu_st_glob_compile(pattern, c->arena, &glob)) return se_oom(c);
    filter.glob = &glob;
  }
  se_found_list_t live, old;
  memset(&live, 0, sizeof(live));
  memset(&old, 0, sizeof(old));
  if (!se_found_scan(c, bucket, false, &filter, &live)) return se_oom(c);
  if (versions && !se_found_scan(c, bucket, true, &filter, &old)) return se_oom(c);
  /* Merge by name; the live generation of a name is newer than every noncurrent one of it. */
  size_t slots = femu_storage_custom_capacity(live.count, old.count, SIZE_MAX / sizeof(se_gcs_scan_entry_t));
  if (slots == 0U) return se_oom(c);
  se_gcs_scan_entry_t *entries = (se_gcs_scan_entry_t *)femu_arena_alloc(c->arena, slots * sizeof(*entries));
  if (entries == NULL) return se_oom(c);
  size_t count = 0U, li = 0U, oi = 0U;
  femu_slice_t last_prefix = femu_slice_from_bytes(NULL, 0U);
  if (token_kind == 3U && femu_storage_marker_resume(trailing, cursor.prefix, cursor.name.len, prefix.len) &&
      femu_utf8_step(cursor.name.ptr, cursor.name.len, prefix.len) != 0U) {
    last_prefix = se_fold(cursor.name, prefix, delimiter);
  }
  while (li < live.count || oi < old.count) {
    se_found_t f;
    int order = oi < old.count && li < live.count ? femu_slice_cmp(old.items[oi].name, live.items[li].name) : 0;
    if (femu_storage_merge_source(li < live.count, oi < old.count, order) == 2U) {
      f = old.items[oi++];
    } else {
      f = live.items[li++];
      if (versions) {
        se_obj_meta_t m;
        bool found = false;
        if (!se_load(c, false, 0ULL, bucket, f.name, &m, &found)) return se_oom(c);
        if (!found) continue;
        f.generation = m.generation;
      }
    }
    if (token_kind == 3U &&
        femu_storage_before_cursor(femu_slice_cmp(f.name, cursor.name), cursor.prefix, f.generation, cursor.generation)) {
      continue;
    }
    femu_slice_t folded = se_fold(f.name, prefix, delimiter);
    /* Rust prepends the current request prefix to the folded cursor suffix. All candidates already carry this prefix. */
    size_t n = femu_storage_marker_span(last_prefix.len, folded.len, prefix.len);
    bool seen = n != 0U && memcmp(last_prefix.ptr + prefix.len, folded.ptr + prefix.len, n) == 0;
    bool emit_prefix, marker;
    if (!femu_storage_marker_slot(folded.ptr != NULL, trailing, f.name.len == folded.len, seen, &emit_prefix, &marker)) continue;
    se_gcs_scan_entry_t e = {folded.ptr != NULL ? folded : f.name, emit_prefix, marker, f.generation, f.noncurrent};
    if (femu_storage_skip_key(versions, has_token, femu_slice_cmp(e.key, token))) continue;
    last_prefix = folded;
    entries[count++] = e;
    if ((uint64_t)count > max) break;
  }
  size_t shown = (uint64_t)count > max ? (size_t)max : count;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#objects\"");
  if (count > shown) {
    const se_gcs_scan_entry_t *next = &entries[shown];
    femu_slice_t t = entries[femu_storage_listing_cursor(versions, shown)].key;
    femu_st_version_cursor_t nc = {next->is_prefix, next->key, next->generation};
    if (versions && !femu_st_version_cursor_format(&nc, c->arena, &t)) return se_oom(c);
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, t);
  }
  size_t emitted = 0U;
  for (size_t i = 0U; i < shown; i++) {
    if (!entries[i].is_prefix) continue;
    (void)femu_sbuf_puts(&b, emitted++ == 0U ? ",\"prefixes\":[" : ",");
    (void)femu_sbuf_put_json_str(&b, entries[i].key);
  }
  if (emitted > 0U) (void)femu_sbuf_put_byte(&b, ']');
  emitted = 0U;
  for (size_t i = 0U; i < shown; i++) {
    if (entries[i].is_prefix && !entries[i].trailing_item) continue;
    bool found = false;
    femu_slice_t json;
    /* A listed generation may have disappeared before this read. */
    const se_gcs_scan_entry_t *e = &entries[i];
    se_obj_meta_t m;
    bool ok = se_load(c, versions, e->generation, bucket, e->key, &m, &found);
    if (!ok || (found && !se_gcs_json(&m, c->host, c->arena, &json))) {
      femu_sbuf_free(&b);
      return se_oom(c);
    }
    if (!found) continue;
    (void)femu_sbuf_puts(&b, emitted++ == 0U ? ",\"items\":[" : ",");
    (void)femu_sbuf_put(&b, json.ptr, json.len);
  }
  if (emitted > 0U) (void)femu_sbuf_put_byte(&b, ']');
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

static bool se_gcs_list(se_ctx_t *c, femu_slice_t bucket) {
  se_list_query_t query;
  if (!se_list_query(c, &query)) return se_oom(c);
  femu_slice_t raw = femu_slice_from_cstr("");
  bool versions = se_list_param(&query, "versions", &raw) && ascii_ieq_cstr(raw, "true");
  if (c->strict || versions) return se_gcs_list_scan(c, bucket, versions, &query);
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token;
  (void)se_list_param(&query, "prefix", &prefix);
  (void)se_list_param(&query, "delimiter", &delimiter);
  se_listing_t l;
  if (!se_collect_listing(c, bucket, prefix, delimiter, false, &l)) return se_oom(c);
  uint64_t max = se_page_size(&query);
  bool zero_page = max == 0U;
  size_t from = 0U;
  if (se_list_param(&query, "pageToken", &token) && token.len > 0U) {
    while (from < l.count && femu_slice_cmp(l.entries[from], token) < 0) from++;
    /* A zero-size page accepts an object cursor. A positive page also accepts a folded prefix. */
    bool exact = from < l.count && femu_slice_eq(l.entries[from], token);
    from = femu_storage_page_restart(l.count, from, exact, zero_page, exact && l.is_prefix[from]);
  }
  size_t prefix_from, prefix_to;
  size_t to = femu_storage_page_window(l.count, from, (size_t)max, &prefix_from, &prefix_to);
  size_t next = to;
  if (zero_page && l.is_prefix != NULL) next = femu_storage_first_unfolded_index(l.is_prefix, l.count, next);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#objects\"");
  if (next < l.count) {
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[next]);
  }
  /* A zero-size page includes common prefixes from the entire listing. */
  size_t prefix_count = 0U;
  for (size_t i = prefix_from; i < prefix_to; i++) prefix_count += l.is_prefix[i] ? 1U : 0U;
  if (prefix_count > 0U) {
    (void)femu_sbuf_puts(&b, ",\"prefixes\":[");
    se_put_json_string_list(&b, &l, prefix_from, prefix_to, true);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  if (to - from > prefix_count) {
    (void)femu_sbuf_puts(&b, ",\"items\":[");
    size_t emitted = 0U;
    for (size_t i = from; i < to; i++) {
      if (l.is_prefix[i]) continue;
      se_obj_meta_t m;
      bool found = false;
      femu_slice_t json;
      if (!se_load(c, false, 0ULL, bucket, l.entries[i], &m, &found)) {
        femu_sbuf_free(&b);
        return se_oom(c);
      }
      if (!found) continue;
      if (!se_gcs_json(&m, c->host, c->arena, &json)) {
        femu_sbuf_free(&b);
        return se_oom(c);
      }
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put(&b, json.ptr, json.len);
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- Firebase Dialect: Objects --- */

static bool se_reply_firebase_object(se_ctx_t *c, const se_obj_meta_t *m, bool with_headers) {
  femu_slice_t json = {0};
  if (!se_firebase_json(m, c->arena, &json)) return se_oom(c);
  if (with_headers) se_object_headers(c, m);
  return se_reply_json(c, 200U, json);
}

static bool se_reply_gcs_object(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_slice_t json = {0};
  if (!se_gcs_json(m, c->host, c->arena, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}

_Static_assert(SE_MAX_DOWNLOAD_TOKENS == 32U, "Storage download token limit");

static bool se_mint_token(se_ctx_t *c, se_obj_meta_t *m) {
  femu_slice_t tok = {0};
  if (!femu_services_mint_uuid_v4(c->arena, &tok)) return false;
  femu_slice_t old = m->download_tokens;
  uint64_t count = old.len == 0U ? 0ULL : femu_storage_csv_count(old.ptr, old.len);
  uint32_t action = femu_storage_token_add(old.len, count, c->strict);
  if (action == 0U) return true;
  if (action == 1U) {
    m->download_tokens = tok;
    return true;
  }
  /* Production lists the newest token first (reference add_download_token with production_order). */
  femu_slice_t first = action == 2U ? tok : old;
  femu_slice_t second = action == 2U ? old : tok;
  m->download_tokens = se_fmt(c, "%.*s,%.*s", (int)first.len, (const char *)first.ptr, (int)second.len,
                              (const char *)second.ptr);
  return m->download_tokens.len > 0U;
}

static bool se_fb_get(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  bool unreadable = femu_storage_unreadable_name(name.ptr, name.len);
  uint32_t path = femu_storage_fb_read_path(unreadable, !unreadable && femu_storage_empty_segment(name.ptr, name.len));
  if (path == 404U) return se_prod_err(c, 404U, k_storage_not_found);
  if (path == 400U) return se_prod_err(c, 400U, k_storage_empty_segment);
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  femu_slice_t token = femu_slice_from_cstr("");
  bool by_token = found && femu_svc_get_qparam(c->qp, "token", &token) && se_csv_contains(m.download_tokens, token, true);
  if (!by_token &&
      !se_authorize(c, FEMU_CEL_METHOD_GET, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  femu_slice_t alt = {0};
  bool media = found && femu_svc_get_qparam(c->qp, "alt", &alt) && se_is(alt, "media");
  uint32_t reply = femu_storage_fb_read_reply(found, media, c->strict, found ? m.download_tokens.len : 0U);
  if (reply == 0U) return se_prod_err(c, 404U, k_storage_not_found);
  if (reply == 1U || reply == 2U) return se_send_media_as(c, &m, reply == 2U ? SE_MEDIA_FIREBASE : SE_MEDIA_EMULATOR, false);
  if (reply == 3U) {
    /* Minting a token on the first metadata read publishes the same update as an explicit change. */
    if (!femu_storage_next_metageneration(m.metageneration, &m.metageneration)) return se_oom(c);
    m.updated = se_now_rfc3339(c);
    if (m.updated.ptr == NULL || !se_mint_token(c, &m)) return se_oom(c);
    if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  }
  return se_reply_firebase_object(c, &m, false);
}

static bool se_fb_patch(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  const femu_json_val_t *doc = NULL;
  if (!se_parse_metadata_json(c, c->req->body, false, &doc)) return se_prod_err(c, 400U, "Parser Error");
  se_obj_meta_t existing, patched;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &existing, &found)) return se_oom(c);
  uint32_t map = femu_storage_fb_patch_map(found, found ? existing.custom_count : 0U, SIZE_MAX / sizeof(se_kv_t));
  if (map == 0U) return c->strict ? se_fb_denied(c, FEMU_CEL_METHOD_UPDATE) : se_prod_err(c, 404U, k_storage_not_found);
  if (map == 3U) return se_oom(c);
  patched = existing;
  if (map == 2U) {
    patched.custom = NULL;
    patched.custom_count = 0U;
    if (!se_custom_reserve(c->arena, &patched, existing.custom_count)) return se_oom(c);
    memcpy(patched.custom, existing.custom, existing.custom_count * sizeof(se_kv_t));
    patched.custom_count = existing.custom_count;
  }
  const char *refusal = se_apply_patch(c, &patched, doc, SE_PATCH_MERGE);
  if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
  bool unused_acl;
  patched.metageneration = femu_storage_patch_next(existing.metageneration, false, false, &unused_acl);
  patched.updated = se_now_rfc3339(c);
  if (!se_authorize(c, FEMU_CEL_METHOD_UPDATE, bucket, name, &existing, &patched, femu_slice_from_cstr(""))) {
    return true;
  }
  if (!se_put(c, &patched, SE_EV_METADATA, NULL)) return true;
  return se_reply_firebase_object(c, &patched, true);
}

static bool se_fb_delete(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!se_authorize(c, FEMU_CEL_METHOD_DELETE, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  uint32_t reply = femu_storage_fb_delete_reply(found, c->strict);
  if (reply == 0U) return se_prod_err(c, 404U, k_storage_not_found);
  if (!se_remove(c, &m, false, false, true)) return true;
  /* Production frames the 204 with `Content-Length: 0` (recorded STORAGE-STRICTNESS-OBS ss-48adbd8e, F2; reference
   * storage.rs:10266); the official emulator sends none. */
  if (reply == 2U) se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

typedef enum { SE_COMMIT_OK, SE_COMMIT_DENIED, SE_COMMIT_FAILED } se_commit_t;

/* Publishes an uploaded object through the Firebase dialect: mints the download token, asks the
 * rules with the incoming object as `request.resource`, then stores it. */
static se_commit_t se_fb_commit(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes,
                                femu_storage_upload_t *u) {
  uint32_t place = femu_storage_commit_place(u != NULL, bytes.len, u != NULL ? u->received : 0U,
                                             femu_storage_object_limit(&c->svc->profile));
  if (place == 0U) {
    (void)se_fb_err(c, 413U, femu_slice_from_cstr("object too large"));
    return SE_COMMIT_FAILED;
  }
  bool finished = place == 1U ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u);
  uint32_t next = femu_storage_commit_finish(finished, true, m->download_tokens.len, finished ? 0U : *c->status);
  if (next == 2U && !se_mint_token(c, m)) next = femu_storage_commit_finish(false, true, 0U, *c->status);
  if (next < 2U) {
    if (next == 0U) (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  se_obj_meta_t existing;
  bool found = false;
  if (!se_load(c, false, 0ULL, m->bucket, m->name, &existing, &found)) {
    (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  bool allowed = se_authorize(c, FEMU_CEL_METHOD_CREATE, m->bucket, m->name, found ? &existing : NULL, m,
                              femu_slice_from_cstr(""));
  uint32_t permission = femu_storage_commit_permission(allowed, allowed ? 0U : *c->status);
  if (permission != 0U) {
    if (permission == 1U) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return permission == 1U ? SE_COMMIT_DENIED : SE_COMMIT_FAILED;
  }
  if (femu_storage_event_default_disposition(m->empty_content_disposition, m->content_disposition.len)) {
    m->content_disposition = femu_storage_default_disposition(c->arena, m->name);
    if (m->content_disposition.len == 0U) {
      (void)se_oom(c);
      return SE_COMMIT_FAILED;
    }
  }
  if (!se_put(c, m, SE_EV_FINALIZE, found ? &existing : NULL)) return SE_COMMIT_FAILED;
  (void)se_reply_firebase_object(c, m, false);
  return SE_COMMIT_OK;
}

static bool se_fb_token_command(se_ctx_t *c, femu_slice_t bucket, bool has_name, femu_slice_t name) {
  femu_slice_t create = femu_slice_from_cstr(""), remove = femu_slice_from_cstr("");
  bool creating = femu_svc_get_qparam(c->qp, "create_token", &create);
  (void)femu_svc_get_qparam(c->qp, "delete_token", &remove);
  if (!has_name) return se_plain_status(c, 400U);
  if (!c->owner) return se_fb_err(c, 403U, femu_slice_from_cstr("Missing admin credentials."));
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_plain_status(c, 404U);
  bool requested = creating && se_is(create, "true");
  uint64_t count = requested && c->strict ? femu_storage_csv_count(m.download_tokens.ptr, m.download_tokens.len) : 0ULL;
  uint32_t action = femu_storage_token_request(creating, requested, c->strict, count);
  if (action == 1U) return se_plain_status(c, 400U);
  if (action == 2U) return se_fb_err(c, 400U, femu_slice_from_cstr("custom metadata too large"));
  size_t kept_count = 0U;
  if (action == 0U) {
    femu_sbuf_t kept;
    femu_sbuf_init(&kept, c->arena, femu_storage_wire_size(1U, m.download_tokens.len, 1U, SIZE_MAX));
    size_t p = 0U;
    for (bool more = m.download_tokens.len > 0U; more;) {
      size_t st = p, end;
      p = femu_svc_split_next(m.download_tokens.ptr, st, m.download_tokens.len, 44U, &end);
      more = end < m.download_tokens.len;
      femu_slice_t tok = femu_slice_from_bytes(m.download_tokens.ptr + st, end - st);
      if (femu_slice_eq(tok, remove)) continue;
      if (kept_count++ > 0U) (void)femu_sbuf_put_byte(&kept, ',');
      (void)femu_sbuf_put(&kept, tok.ptr, tok.len);
    }
    if (!femu_sbuf_finish_arena(&kept, &m.download_tokens)) return se_oom(c);
  }
  /* An object served through Firebase always keeps one token. */
  bool mint;
  m.metageneration = femu_storage_token_change(m.metageneration, creating, kept_count, &mint);
  if (mint && !se_mint_token(c, &m)) return se_oom(c);
  if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  return se_reply_firebase_object(c, &m, true);
}

/* --- Resumable Sessions --- */

static bool se_slot_set_text(char *dst, size_t cap, size_t *out_len, femu_slice_t src) {
  if (!femu_svc_copy_text((uint8_t *)dst, cap, src.ptr, src.len)) return false;
  *out_len = src.len;
  return true;
}

/* Checksums declared for a whole object (reference `declared_hashes`). */
typedef struct {
  bool has_md5, has_crc;
  uint8_t md5[16];
  uint8_t crc[4];
} se_hashes_t;

static femu_slice_t se_debug_quote(se_ctx_t *c, femu_slice_t s);
static bool se_session_metadata_ok(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, femu_slice_t fallback);
static bool se_session_declared(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, se_hashes_t *out);
static void se_session_expect(femu_storage_upload_t *u, const se_hashes_t *h);
static bool se_session_hashes_hold(se_ctx_t *c, femu_storage_upload_t *u, bool gcs);
static size_t se_multipart_part_count(femu_slice_t body, femu_slice_t boundary);

/* Opens a session holding the target, the metadata document and the starter's credentials. */
static femu_storage_upload_t *se_open_session(se_ctx_t *c,
                                              bool gcs,
                                              femu_slice_t bucket,
                                              femu_slice_t name,
                                              femu_slice_t content_type,
                                              femu_slice_t meta_json) {
  femu_services_t *svc = c->svc;
  if (femu_storage_start_budget(meta_json.len, svc->retained_upload_bytes, (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES,
                                (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES) != 0U) {
    return NULL;
  }
  femu_storage_upload_t *u = alloc_upload_slot(svc, gcs, c->now);
  if (u == NULL) return NULL;
  /* The session records the app App Check admitted its start for (none when privileged or not enforced). */
  if (femu_storage_session_credential(c->ac.bound, c->ac.privileged)) {
    u->ac_bound = true;
    memcpy(u->ac_app_id, c->ac.app_id, sizeof(u->ac_app_id));
    memcpy(u->ac_epoch, c->ac.epoch, sizeof(u->ac_epoch));
  }
  femu_slice_t auth = femu_slice_from_cstr("");
  bool has_auth = se_hdr(c, "authorization", &auth);
  bool ok = se_slot_set_text(u->bucket, sizeof(u->bucket), &u->bucket_len, bucket) &&
            se_slot_set_text(u->obj_name, sizeof(u->obj_name), &u->obj_name_len, name) &&
            se_slot_set_text(u->content_type, sizeof(u->content_type), &u->content_type_len, content_type);
  if (ok && meta_json.len > 0U) {
    u->meta_json = (char *)malloc(meta_json.len);
    ok = u->meta_json != NULL;
    if (ok) {
      memcpy(u->meta_json, meta_json.ptr, meta_json.len);
      u->meta_json_len = meta_json.len;
      svc->retained_upload_bytes += meta_json.len;
    }
  }
  size_t starter_bytes = femu_storage_starter_bytes(ok, has_auth, auth.len);
  if (starter_bytes != 0U) {
    u->starter_auth_hdr = (char *)malloc(starter_bytes);
    ok = u->starter_auth_hdr != NULL;
    if (ok) {
      memcpy(u->starter_auth_hdr, auth.ptr, auth.len);
      u->starter_auth_hdr[auth.len] = '\0';
      u->starter_auth_hdr_len = auth.len;
    }
  }
  u->starter_admin_bypass = c->owner;
  if (!ok) {
    storage_free_upload_slot(svc, u);
    return NULL;
  }
  return u;
}

/* Rebuilds the object a session describes from its stored metadata document. */
static bool se_session_meta(se_ctx_t *c, const femu_storage_upload_t *u, se_obj_meta_t *m) {
  _Static_assert(sizeof(u->bucket) == 224U && sizeof(u->obj_name) == 1025U && sizeof(u->content_type) == 256U,
                 "Storage upload slot dimensions");
  if (!femu_storage_session_fields(u->bucket_len, u->obj_name_len, u->content_type_len, u->meta_json_len,
                                   u->meta_json != NULL)) return false;
  femu_slice_t bucket = femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len));
  femu_slice_t name =
      femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len));
  femu_slice_t ct =
      femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->content_type, u->content_type_len));
  if (bucket.ptr == NULL || name.ptr == NULL || ct.ptr == NULL) return false;
  se_new_meta(m, bucket, name);
  const femu_json_val_t *doc = NULL;
  if (u->meta_json_len > 0U &&
      (!se_parse_body_json(c, femu_slice_from_bytes((const uint8_t *)u->meta_json, u->meta_json_len), &doc) ||
       se_apply_patch(c, m, doc, SE_PATCH_UPLOAD) != NULL)) {
    return false;
  }
  if (ct.len > 0U) m->content_type = ct;
  return true;
}

static void se_close_session(se_ctx_t *c, femu_storage_upload_t *u, femu_st_upload_state_t state) {
  storage_release_upload_buf(c->svc, u);
  u->state = state;
}

static void se_session_digest_append(femu_storage_upload_t *u, size_t previous, femu_slice_t chunk) {
  if (previous == 0U) st_md5_init(u->run_md5);
  u->run_crc32c = femu_crc32c_update(u->run_crc32c, chunk.ptr, chunk.len);
  size_t tail = previous % 64U;
  size_t offset = 0U;
  if (tail != 0U) {
    size_t fill = (size_t)femu_storage_replay_prefix(64U, (uint64_t)tail, (uint64_t)chunk.len);
    memcpy(u->run_md5_tail + tail, chunk.ptr, fill);
    if (fill != 64U - tail) return;
    femu_md5_block(u->run_md5, u->run_md5_tail);
    offset = fill;
  }
  size_t blocks, remaining;
  size_t end = femu_storage_digest_progress(offset, chunk.len, &blocks, &remaining);
  femu_md5_blocks(u->run_md5, chunk.ptr + offset, blocks);
  if (remaining > 0U) memcpy(u->run_md5_tail, chunk.ptr + end, remaining);
}

static upload_append_result_t se_session_append(se_ctx_t *c, femu_storage_upload_t *u, femu_slice_t chunk,
                                                se_session_mark_t *mark) {
  if (chunk.len == 0U) return UPLOAD_APPENDED;
  femu_services_t *svc = c->svc;
  size_t previous = u->received;
  uint64_t next;
  if (FemuStorageAuthSpec_st_resumable_chunk_step((uint64_t)previous, (uint64_t)previous, (uint64_t)chunk.len,
                                                 femu_storage_object_limit(&svc->profile), &next) != 0U) {
    return UPLOAD_TOO_LARGE;
  }
  uint64_t additional;
  uint32_t place = femu_storage_append_place(u->spill != NULL, svc->profile.storage_spill_object_bytes,
                                             (uint64_t)chunk.len, next, &additional);
  if (place == 0U) return upload_append_bytes(svc, u, chunk, femu_storage_object_limit(&svc->profile));
  if (!femu_storage_spill_budget_admits(svc->retained_upload_spill_bytes, additional)) return UPLOAD_BUDGET_EXHAUSTED;
  if (place == 2U) {
    if (!se_blob_append(u->spill, chunk)) return UPLOAD_SPILL_FAILED;
  } else {
    se_blob_t *blob = se_blob_open();
    if (blob == NULL) return UPLOAD_SPILL_FAILED;
    if (!se_blob_append(blob, femu_slice_from_bytes(u->buf, previous)) || !se_blob_append(blob, chunk)) {
      se_blob_release(&blob->attachment);
      return UPLOAD_SPILL_FAILED;
    }
    u->spill = blob;
    u->run_crc32c = 0U;
    if (previous > 0U) se_session_digest_append(u, 0U, femu_slice_from_bytes(u->buf, previous));
    else st_md5_init(u->run_md5);
    /* A quota rollback keeps the file and the checkpoint needs its streaming digests. */
    se_session_mark_t spill_mark = se_session_mark(u);
    spill_mark.has_declared_total = mark->has_declared_total;
    spill_mark.declared_total = mark->declared_total;
    *mark = spill_mark;
    svc->retained_upload_bytes -= u->cap;
    free(u->buf);
    u->buf = NULL;
    u->cap = 0U;
  }
  svc->retained_upload_spill_bytes += additional;
  u->received = (size_t)next;
  se_session_digest_append(u, previous, chunk);
  return UPLOAD_APPENDED;
}

static bool se_append_refusal(se_ctx_t *c, femu_storage_upload_t *u, upload_append_result_t result) {
  uint32_t status = femu_storage_append_status(result);
  if (status == 500U) return se_oom(c);
  if (status == 503U) return se_spill_refusal(c);
  if (status == 429U) {
    femu_slice_t message = femu_slice_from_cstr("resumable upload byte budget exhausted");
    return c->fb_dialect ? se_fb_err(c, 429U, message) : se_gcs_err(c, 429U, message, "rateLimitExceeded");
  }
  /* Actual object-size overflow is terminal. The cancelled query retains the ID, not its bytes. */
  se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
  u->received = 0U;
  femu_slice_t message = femu_slice_from_cstr("object too large");
  return c->fb_dialect ? se_fb_err(c, 413U, message) : se_gcs_err(c, 413U, message, "uploadTooLarge");
}

/* The 499 of a cancelled JSON API session, answered for the origin that started it (reference `gcs_upload`,
 * `gcs_resumable_put`: `upload_origin`; `storage_server::serve` keeps it though the request names none). */
static bool se_session_cancelled(se_ctx_t *c, const femu_storage_upload_t *u) {
  if (femu_storage_cancel_origin(c->strict, u->origin_len)) {
    c->session_origin = femu_slice_from_bytes((const uint8_t *)u->origin, u->origin_len);
  }
  return se_prod_gcs_err(c, 499U, femu_slice_from_cstr("clientClosedRequest"), "clientClosedRequest", NULL, NULL);
}

static bool se_has_command(femu_slice_t commands, const char *want) {
  size_t p = 0U;
  while (p <= commands.len) {
    size_t end = femu_svc_find(commands.ptr, p, commands.len, ',');
    if (ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(commands.ptr + p, end - p)), want)) return true;
    if (!femu_storage_delimiter_next(end, commands.len, &p)) break;
  }
  return false;
}

static femu_slice_t se_metadata_diagnostic(se_ctx_t *c) {
  char message[FEMU_SERDE_MESSAGE_SIZE];
  femu_serde_diag_t diag;
  if (femu_serde_json_validate(c->req->body, &diag))
    return femu_slice_from_cstr("metadata JSON: the body is not a JSON document");
  femu_json_render_serde(&diag, message, sizeof message);
  return se_fmt(c, "metadata JSON: %s", message);
}

static bool se_fb_resumable(se_ctx_t *c, femu_slice_t bucket, bool has_name, femu_slice_t name) {
  femu_slice_t command = femu_slice_from_cstr("");
  if (!se_hdr(c, "x-goog-upload-command", &command)) return se_plain_status(c, 400U);
  if (se_has_command(command, "start")) {
    if (!has_name) return se_plain_status(c, 400U);
    const femu_json_val_t *doc = NULL;
    if (!se_parse_metadata_json(c, c->req->body, false, &doc)) {
      return se_fb_err(c, 400U, se_metadata_diagnostic(c));
    }
    if (!se_upload_name_ok(c, bucket, name, true)) return true;
    femu_slice_t ct = femu_slice_from_cstr("");
    if (!se_session_metadata_ok(c, doc, false, ct)) return true;
    const femu_json_val_t *jct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    if (jct == NULL || jct->kind != FEMU_JSON_STRING) (void)se_fwd(c, "x-goog-upload-header-content-type", &ct);
    if (!femu_storage_header_safe(ct.ptr, ct.len) || ct.len > 255U) ct = femu_slice_from_cstr("");
    se_hashes_t declared;
    if (!se_session_declared(c, doc, false, &declared)) return true;
    femu_storage_upload_t *u = se_open_session(c, false, bucket, name, ct, trim_ascii_ws(c->req->body));
    if (u == NULL) return se_fb_err(c, 429U, femu_slice_from_cstr("too many uploads in progress"));
    se_session_expect(u, &declared);
    femu_slice_t id = femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len));
    femu_sbuf_t url;
    femu_sbuf_init(&url, c->arena, femu_storage_link_size(128U, c->host.len, bucket.len, name.len, SIZE_MAX));
    (void)femu_sbuf_puts(&url, "http://");
    (void)femu_sbuf_put(&url, c->host.ptr, c->host.len);
    (void)femu_sbuf_puts(&url, "/v0/b/");
    (void)femu_sbuf_put(&url, bucket.ptr, bucket.len);
    (void)femu_sbuf_puts(&url, "/o?name=");
    st_sbuf_put_pct_enc(&url, name);
    (void)femu_sbuf_puts(&url, "&upload_id=");
    (void)femu_sbuf_put(&url, id.ptr, id.len);
    (void)femu_sbuf_puts(&url, "&upload_protocol=resumable");
    femu_slice_t url_sl;
    if (id.ptr == NULL || !femu_sbuf_finish_arena(&url, &url_sl)) return se_oom(c);
    if (c->strict) {
      /* Production's start (recorded, lean-v5; reference `fb_upload`): the granularity is 262144, the control URL
       * repeats the session URL and there is no `x-gupload-uploadid`. */
      se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
      se_hdr_out(c, "x-goog-upload-control-url", url_sl);
      se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
      se_hdr_out(c, "x-goog-upload-url", url_sl);
      return se_plain_text(c, 200U, "");
    }
    se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("10000"));
    se_hdr_out(c, "x-goog-upload-control-url", femu_slice_from_cstr(""));
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
    se_hdr_out(c, "x-gupload-uploadid", id);
    se_hdr_out(c, "x-goog-upload-url", url_sl);
    return se_plain_text(c, 200U, "");
  }

  /* A command names its session by `upload_id` alone (reference `fb_upload`); one that names none of this bucket is
   * not found. */
  femu_slice_t id = femu_slice_from_cstr("");
  if (!femu_svc_get_qparam(c->qp, "upload_id", &id)) return se_plain_status(c, 400U);
  femu_storage_upload_t *u = se_find_session(c, false, id, bucket);
  if (u == NULL) return se_plain_status(c, 404U);
  if (!se_ac_may_continue(c, u, false)) return true;

  if (se_has_command(command, "query")) {
    bool granularity, size;
    uint32_t phase = femu_storage_query_headers(u->state, c->strict, &granularity, &size);
    static const char *const labels[] = {"active", "cancelled", "final"};
    if (granularity) se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
    if (size) se_hdr_out(c, "x-goog-upload-size-received", se_fmt(c, "%zu", u->received));
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr(labels[phase]));
    return c->strict ? se_plain_text(c, 200U, "") : se_plain_status(c, 200U);
  }
  if (se_has_command(command, "cancel")) {
    /* A session that finished, one the rules refused included, says so (recorded, stage 3 v9; reference
     * `cancel_upload`); a cancelled one cancels again. */
    if (femu_storage_cancel_step(u->state) == 0U) {
      return se_plain_text(c, 400U, "Upload has already been finalized.");
    }
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    if (c->strict) {
      se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("cancelled"));
      return se_plain_text(c, 200U, "");
    }
    return se_plain_status(c, 200U);
  }
  bool uploading = se_has_command(command, "upload");
  bool finalizing = se_has_command(command, "finalize");
  uint32_t replay = femu_storage_fb_resume(u->state, uploading, finalizing);
  if (replay != 0U) {
    if (replay != 400U) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return se_plain_status(c, (uint16_t)replay);
  }
  se_session_mark_t mark = se_session_mark(u);
  if (uploading) {
    femu_slice_t raw_offset = femu_slice_from_cstr("0");
    uint64_t offset = 0ULL;
    if (se_hdr(c, "x-goog-upload-offset", &raw_offset) &&
        !femu_svc_parse_u64_strict(trim_ascii_ws(raw_offset), &offset)) {
      return se_fb_err(c, 400U, femu_slice_from_cstr("invalid X-Goog-Upload-Offset header"));
    }
    /* A chunk into a session that has ended is the bare 400, however it ended and whether or not the request also
     * finalizes, in both profiles (reference `append_upload_owned`: `UploadFinalized`; the official emulator's
     * `continueResumableUpload` throws `UploadNotActiveError` for a refused session too). */
    uint32_t refusal = femu_storage_fb_chunk(u->state, offset, u->received);
    if (refusal == 1U) return se_plain_status(c, 400U);
    if (refusal == 2U) {
      /* Production (recorded, lean-v5) answers a chunk at the wrong offset with this text. */
      if (c->strict) {
        return se_reply(c, 400U, SE_CT_PLAIN,
                        se_fmt(c, "Client uploaded to the wrong offset (%llu instead of %zu).",
                               (unsigned long long)offset, u->received));
      }
      return se_fb_err(c, 400U, se_fmt(c, "upload offset mismatch, expected %zu", u->received));
    }
    /* Batch 23: even a granularity error acknowledges complete blocks. */
    femu_slice_t chunk = c->req->body;
    chunk.len = femu_storage_chunk_prefix(c->strict, finalizing, chunk.len);
    upload_append_result_t appended = se_session_append(c, u, chunk, &mark);
    if (appended != UPLOAD_APPENDED) return se_append_refusal(c, u, appended);
    if (femu_storage_v0_bad_chunk(c->strict, finalizing, c->req->body.len))
      return se_reply(c, 400U, SE_CT_PLAIN, se_fmt(c, "The client sent %zu bytes, which is not a multiple of the 262144 byte chunk granularity.", c->req->body.len));
  }
  if (!finalizing) {
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
    /* Strict: production's empty text answer without the upload ID (reference `fb_resumable`). */
    if (c->strict) return se_plain_text(c, 200U, "");
    se_hdr_out(c, "x-gupload-uploadid", id);
    return se_plain_status(c, 200U);
  }
  /* The rules judge the upload as the caller who opened the session. */
  se_obj_meta_t m;
  if (!se_resolve_principal(c, u->starter_auth_hdr != NULL,
                            femu_slice_from_bytes((const uint8_t *)u->starter_auth_hdr, u->starter_auth_hdr_len))) {
    return true;
  }
  if (!se_session_meta(c, u, &m)) return se_oom(c);
  if (!se_session_hashes_hold(c, u, false)) return true;
  se_commit_t outcome = se_fb_commit(c, &m, femu_slice_from_bytes(NULL, 0U), u);
  if (outcome == SE_COMMIT_FAILED) {
    se_session_rollback(c, u, &mark);
    return true;
  }
  se_close_session(c, u, outcome == SE_COMMIT_OK ? FEMU_ST_UPLOAD_FINAL : FEMU_ST_UPLOAD_DENIED);
  if (outcome == SE_COMMIT_OK) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
  return true;
}

/* --- Firebase Dialect: Uploads --- */

static bool se_fb_post(se_ctx_t *c, femu_slice_t bucket, bool path_name, femu_slice_t name) {
  bool has_name = path_name;
  if (!has_name) has_name = femu_svc_get_qparam(c->qp, "name", &name) && name.len > 0U;
  femu_slice_t ignored;
  bool token = femu_svc_get_qparam(c->qp, "create_token", &ignored) || femu_svc_get_qparam(c->qp, "delete_token", &ignored);
  femu_slice_t protocol = femu_slice_from_cstr(""), command;
  if (!token) (void)se_hdr(c, "x-goog-upload-protocol", &protocol);
  bool resumable = !token && se_is(protocol, "resumable");
  bool supplied = !token && !resumable && se_hdr(c, "x-goog-upload-command", &command);
  uint32_t route = femu_storage_fb_post_route(token, resumable, supplied, has_name, se_is(protocol, "multipart"));
  if (route == 1U) return se_fb_token_command(c, bucket, has_name, name);
  if (route == 2U) return se_fb_resumable(c, bucket, has_name, name);
  if (route == 0U) return se_plain_status(c, 400U);
  if (!se_upload_name_ok(c, bucket, name, true)) return true;
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  femu_slice_t bytes = c->req->body;
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  femu_slice_t declared = content_type.len == 0U ? m.content_type : content_type;
  if (route == 3U) {
    femu_slice_t boundary, meta_part, media_ct;
    if (!extract_multipart_boundary(content_type, &boundary)) {
      return se_html_text(c, 400U, se_fmt(c, "Bad content type. %.*s", (int)(content_type.len > 200U ? 200U : content_type.len),
                                          (const char *)content_type.ptr));
    }
    const femu_json_val_t *doc = NULL;
    bool typed = false;
    femu_slice_t whole;
    const char *why;
    uint16_t expanded = storage_request_body(c->req, femu_storage_object_limit(&c->svc->profile), c->arena, &whole, &why);
    if (expanded == 500U) return se_oom(c);
    if (expanded != 200U) return se_fb_err(c, expanded, femu_slice_from_cstr(why));
    bool split = parse_multipart_two_parts(whole, boundary, &meta_part, &media_ct, &bytes, false, &typed, NULL);
    bool valid = split && typed && meta_part.len > 0U && se_parse_metadata_json(c, meta_part, false, &doc);
    size_t count = !split && c->strict ? se_multipart_part_count(whole, boundary) : 0U;
    uint32_t fault = femu_storage_fb_multipart(split, typed, valid, c->strict, count);
    if (fault == 1U) return se_html_text(c, 400U, femu_slice_from_cstr(k_storage_missing_part_type));
    /* Production distinguishes a wrong part count from invalid metadata (recorded, lean-v5, reference fb_upload). */
    if (fault == 2U) return se_plain_text(c, 400U, "Multipart body does not contain 2 or 3 parts.");
    if (fault == 3U) return se_fb_err(c, 400U, femu_slice_from_cstr("Invalid metadata input."));
    if (fault == 4U) return se_html_text(c, 400U, femu_slice_from_cstr("Unexpected number of parts in request body"));
    const char *refusal = se_apply_patch(c, &m, doc, SE_PATCH_UPLOAD);
    if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
    /* Production types the object by its data part when the metadata names no type (recorded, lean-v5). */
    const femu_json_val_t *named = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    uint32_t type = femu_storage_fb_type_source(true, named != NULL && named->kind == FEMU_JSON_STRING, c->strict,
                                                media_ct.len);
    declared = type == 1U ? named->u.str_val : media_ct;
    if (type == 2U && femu_storage_header_safe(media_ct.ptr, media_ct.len)) m.content_type = media_ct;
  } else if (femu_storage_fb_type_source(false, false, c->strict, content_type.len) == 2U &&
             femu_storage_header_safe(content_type.ptr, content_type.len)) {
    m.content_type = content_type;
  }
  /* Resolve the one-shot upload's type before rules and finalization see the incoming object. */
  if (c->strict && se_is(declared, "application/octet-stream")) {
    size_t end = femu_storage_upload_name_end(name.ptr, name.len);
    if (femu_storage_upload_txt(name.ptr, end)) m.content_type = femu_slice_from_cstr("text/plain");
  }
  (void)se_fb_commit(c, &m, bytes, NULL);
  return true;
}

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

/* A copy into a bucket of another project crosses a tenancy boundary only with the owner credential, in both
 * profiles (reference `dispatch` 4168-4179: `json_api_authenticated`). A repeated `Authorization` reads as none. */
static bool se_copy_crosses_projects_refused(se_ctx_t *c, femu_slice_t src_bucket, femu_slice_t dst_bucket) {
  bool same = femu_slice_eq(se_owner_project(c, &src_bucket), se_owner_project(c, &dst_bucket));
  size_t auth_count = 0U;
  if (!same) {
    for (size_t i = 0U; i < c->req->header_count; i++) {
      if (ascii_ieq_cstr(c->req->headers[i].name, "authorization")) auth_count++;
    }
  }
  femu_slice_t presented = femu_slice_from_cstr("");
  bool owner = auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner");
  if (femu_storage_copy_access(same, auth_count, owner)) return false;
  if (c->gate_surface == SE_SURFACE_XML)
    (void)se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
  else
    (void)se_gcs_err(c, 403U, femu_slice_from_cstr("the destination bucket belongs to another project"), "forbidden");
  return true;
}

/* Rust collects form-decoded pairs into a map, so the last occurrence wins in both profiles. */
static const femu_slice_t *se_copy_source_value(const femu_st_query_t *query) {
  for (size_t i = query->count; i > 0U; i--) {
    if (se_is(query->names[i - 1U], "sourceGeneration")) return &query->values[i - 1U];
  }
  return NULL;
}

static bool se_copy_source_generation(se_ctx_t *c, const femu_st_query_t *query, bool *has, uint64_t *generation) {
  *has = false;
  const femu_slice_t *value = se_copy_source_value(query);
  if (value == NULL) return true;
  *has = true;
  if (femu_storage_plus_decimal(value->ptr, 0U, value->len, UINT64_MAX, generation)) return true;
  femu_slice_t quoted = se_debug_quote(c, *value);
  femu_slice_t message = se_fmt(c, "invalid sourceGeneration: %.*s", (int)quoted.len, (const char *)quoted.ptr);
  (void)se_gcs_err(c, 400U, message, "invalid");
  return false;
}

#include "femu_storage_compose_rules.h"

/* Keep the destination and all requested removals in one store snapshot and event batch. */
static bool se_compose_store(se_ctx_t *c, se_obj_meta_t *dst, se_obj_meta_t *sources, size_t n,
                             const se_obj_meta_t *live, bool remove, const femu_st_bucket_conf_t *conf) {
  /* Check every destructive operation before committing a generation or staging events. */
  uint64_t seconds = 0;
  if (conf->retention_period.len && !femu_svc_parse_u64_strict(conf->retention_period, &seconds)) {
    (void)se_oom(c);
    return false;
  }
  bool erase[32] = {false};
  for (size_t i = remove ? 0U : n; i < n + (live ? 1U : 0U); i++) {
    const se_obj_meta_t *victim = i == n ? live : &sources[i];
    if (i < n) {
      bool overwritten = live && victim->generation == live->generation && femu_slice_eq(victim->name, dst->name);
      bool duplicate = false;
      for (size_t j = 0; j < i; j++)
        duplicate |= victim->generation == sources[j].generation && femu_slice_eq(victim->name, sources[j].name);
      erase[i] = compose_delete(overwritten, duplicate);
      if (!erase[i]) continue;
    }
    if (se_hold_refused(c, victim)) return false;
    if (seconds && (i < n || conf->versioning <= 0)) {
      femu_i128_t created, expiry;
      int64_t period = seconds > INT64_MAX ? INT64_MAX : (int64_t)seconds;
      femu_slice_t start = victim->event_hold_released.len ? victim->event_hold_released : victim->time_created;
      if (femu_parse_rfc3339(start, &created, NULL) != FEMU_CLOCK_OK ||
          !femu_i128_checked_add(created, femu_i128_from_sec_nanos(period, 0U), &expiry) ||
          compose_retained(seconds, femu_i128_cmp(c->now, expiry))) {
        (void)se_gcs_err(c, 403U, femu_slice_from_cstr("Object is under an active retention policy."), "retentionPolicyNotMet");
        return false;
      }
    }
  }
  if (!remove) return se_put(c, dst, SE_EV_FINALIZE, NULL);
  femu_services_t *svc = c->svc;
  femu_cow_btree_t before;
  femu_btree_fork_view(&svc->storage_store, &before);
  uint64_t next = svc->next_storage_gen;
  c->hold_events = true;
  bool ok = se_put(c, dst, SE_EV_FINALIZE, NULL);
  for (size_t i = 0; ok && i < n; i++) {
    se_obj_meta_t *src = &sources[i];
    if (erase[i]) ok = se_remove(c, src, src->time_deleted.len != 0U, true, true);
  }
  c->hold_events = false;
  if (ok) {
    femu_btree_destroy(&before);
    if (svc->on_trigger_batch_commit) svc->on_trigger_batch_commit(svc->trigger_ctx);
  } else {
    if (svc->on_trigger_batch_abort) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_adopt_fork(&svc->storage_store, &before);
    svc->next_storage_gen = next;
  }
  return ok;
}

static bool se_gcs_compose(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  if (!se_names_ok(c, bucket, &name)) return true;
  const femu_json_val_t *doc = NULL;
  if (c->req->body.len && !se_parse_body_json(c, c->req->body, &doc))
    return c->arena->allocation_failed ? se_oom(c) : se_gcs_parse_error(c, false);
  const femu_json_val_t *list = doc ? femu_json_object_get(doc, femu_slice_from_cstr("sourceObjects")) : NULL;
  size_t n = list && list->kind == FEMU_JSON_ARRAY ? list->u.array_val.count : 0;
  uint32_t fault = compose_count(n);
  if (fault == 1U) return se_gcs_err(c, 400U, femu_slice_from_cstr("You must provide at least one source component."), "required");
  if (fault == 2U) return se_gcs_err(c, 400U, se_fmt(c, "The number of source components provided (%zu) exceeds the maximum (32)", n), "invalid");
  se_pre_t pre;
  if (!se_read_preconditions(c, "if", &pre)) return true;
  se_obj_meta_t live;
  bool exists;
  if (!se_load(c, false, 0ULL, bucket, name, &live, &exists)) return se_oom(c);
  se_pre_outcome_t outcome = se_pre_check(&pre, exists ? &live : NULL);
  if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
  const femu_json_val_t *meta = femu_json_object_get(doc, femu_slice_from_cstr("destination"));
  se_obj_meta_t dst;
  se_new_meta(&dst, bucket, name);
  dst.gcs_unset_content_type = true;
  const char *refusal = se_apply_patch(c, &dst, meta, SE_PATCH_COPY);
  if (refusal) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf)) return se_oom(c);
  femu_slice_t acl;
  if (conf.uniform_access > 0 && femu_svc_get_qparam(c->qp, "destinationPredefinedAcl", &acl))
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Cannot set a predefined ACL with uniform bucket-level access."), "invalid");
  if (conf.uniform_access > 0 && meta && femu_json_object_get(meta, femu_slice_from_cstr("acl")))
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Cannot set an object ACL with uniform bucket-level access."), "invalid");
  se_acl_request(c, &dst, "destinationPredefinedAcl", true, meta);
  femu_slice_t source_default = femu_slice_from_cstr("STANDARD");
  se_obj_meta_t *sources = femu_arena_alloc(c->arena, n * sizeof(*sources));
  if (!sources) return se_oom(c);
  size_t total = 0;
  uint64_t limit = femu_storage_object_limit(&c->svc->profile);
  if (limit > SIZE_MAX) limit = SIZE_MAX;
  for (size_t i = 0; i < n; i++) {
    const femu_json_val_t *item = &list->u.array_val.items[i];
    femu_slice_t key;
    if (item->kind != FEMU_JSON_OBJECT || !st_str_member(item, "name", &key) || !key.len)
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Missing source object name."), "required");
    se_obj_meta_t *src = &sources[i];
    bool found;
    const femu_json_val_t *guard = femu_json_object_get(item, femu_slice_from_cstr("objectPreconditions"));
    if (guard && guard->kind != FEMU_JSON_NULL && guard->kind != FEMU_JSON_OBJECT)
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid objectPreconditions."), "invalid");
    const femu_json_val_t *checks[] = {femu_json_object_get(item, femu_slice_from_cstr("generation")),
        guard ? femu_json_object_get(guard, femu_slice_from_cstr("ifGenerationMatch")) : NULL};
    uint64_t values[2] = {0};
    for (size_t j = 0; j < 2; j++) {
      const femu_json_val_t *v = checks[j];
      if (!v || v->kind == FEMU_JSON_NULL) {
        checks[j] = NULL;
        continue;
      }
      uint64_t want;
      if (v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0) want = (uint64_t)v->u.int64_val;
      else if (v->kind != FEMU_JSON_STRING || !femu_svc_parse_u64_strict(v->u.str_val, &want) || want > INT64_MAX)
        return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid generation."), "invalid");
      values[j] = want;
    }
    if (!se_load(c, checks[0] != NULL, values[0], bucket, key, src, &found)) return se_oom(c);
    if (!found) return se_gcs_no_such_object(c, bucket, key, false);
    if (checks[1] && !compose_matches(values[1], src->generation))
      return se_prod_gcs_err(c, 412U, se_fmt(c, "Generation %" PRIu64 " required for component object (%.*s/%.*s), but actual generation is %" PRIu64 ".",
          values[1], (int)bucket.len, (const char *)bucket.ptr, (int)key.len, (const char *)key.ptr, src->generation), "conditionNotMet", "header", "If-Match");
    if (i && !femu_slice_eq(se_storage_class(sources[0].storage_class, source_default), se_storage_class(src->storage_class, source_default)))
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Source objects must have the same storage class."), "invalid");
    dst.component_count = compose_add(dst.component_count, src->component_count);
    if (!compose_fits(total, src->size, limit)) return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
    total += (size_t)src->size;
  }
  /* Snapshot all source bytes, including the old destination, before replacing any object. */
  uint8_t *data = femu_arena_alloc(c->arena, total ? total : 1U);
  if (!data) return se_oom(c);
  size_t offset = 0;
  for (size_t i = 0; i < n; i++) {
    femu_slice_t bytes;
    if (!se_object_bytes(c, &sources[i], &bytes) || bytes.len != sources[i].size) return se_oom(c);
    if (bytes.len) memcpy(data + offset, bytes.ptr, bytes.len);
    offset += bytes.len;
  }
  femu_slice_t json;
  if (!se_finish_new(c, &dst, femu_slice_from_bytes(data, total)) || !se_gcs_json(&dst, c->host, c->arena, &json)) return se_oom(c);
  c->gcs_upload_event = true;
  bool ok = se_compose_store(c, &dst, sources, n, exists ? &live : NULL, se_load_flag(doc, "deleteSourceObjects"), &conf);
  return ok ? se_reply_json(c, 200U, json) : true;
}

static bool se_gcs_copy(se_ctx_t *c,
                        femu_slice_t src_bucket,
                        femu_slice_t src_name,
                        femu_slice_t dst_bucket,
                        femu_slice_t dst_name,
                        bool rewrite) {
  if (se_copy_crosses_projects_refused(c, src_bucket, dst_bucket)) return true;
  femu_st_query_t all = {0};
  if (c->req->query_raw.len && !femu_storage_query_occurrences(c->req->query_raw, c->arena, &all)) return se_oom(c);
  if (c->strict && rewrite) {
    se_list_query_t query = {all.names, all.values, all.count};
    femu_slice_t raw;
    uint64_t limit = 0U;
    /* Single-call rewrites never issue continuation tokens. */
    bool token = se_list_param(&query, "rewriteToken", &raw);
    bool supplied = se_list_param(&query, "maxBytesRewrittenPerCall", &raw);
    bool parsed = supplied && femu_svc_parse_u64_strict(raw, &limit);
    if (femu_storage_bad_rewrite(token, supplied, parsed, femu_storage_rewrite_limit(limit)))
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument."), "invalid");
  }
  se_obj_meta_t src, dst;
  bool found = false, has_source_gen = false;
  uint64_t source_gen = 0ULL;
  femu_slice_t ct;
  /* Production answers a copyTo with no body and the recorded `text/plain` type 400 `Parse Error` (reference
   * `gcs_copy`, V4-MD-copy); the official emulator copies. */
  if (femu_storage_copy_empty(c->strict, rewrite, c->req->body.len) && se_fwd(c, "content-type", &ct) && se_is_recorded_text_plain(ct)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Parse Error"), "parseError");
  }
  /* Under strict the source's `ifSource*` guards and the destination's `if*` guards are read before the source
   * (reference `gcs_copy`: `precondition_named(.., "ifSource")`, `precondition`); the official emulator reads none. */
  se_pre_t source_pre, dst_pre;
  if (!se_preconditions(c, "ifSource", &source_pre) || !se_preconditions(c, "if", &dst_pre)) return true;
  if (!se_copy_source_generation(c, &all, &has_source_gen, &source_gen)) return true;
  /* The source may be a noncurrent generation: restoring an old generation is a copy of it over the live name. */
  has_source_gen = has_source_gen && femu_storage_select_generation(c->strict, source_gen);
  if (!se_load(c, has_source_gen, source_gen, src_bucket, src_name, &src, &found)) {
    return se_oom(c);
  }
  if (!found) return se_gcs_no_such_object(c, src_bucket, src_name, false);
  se_pre_outcome_t source_outcome = se_pre_check(&source_pre, &src);
  if (source_outcome != SE_PRE_OK) return se_pre_refuse(c, source_outcome, false);
  src.time_deleted = femu_slice_from_cstr("");
  if (!se_names_ok(c, dst_bucket, &dst_name)) return true;
  const femu_json_val_t *doc = NULL;
  /* gcs_copy ignores malformed optional metadata. Preserve failures for valid documents
   * that could not be materialized within the request budget. */
  bool parsed = se_parse_body_json(c, c->req->body, &doc);
  femu_serde_diag_t diagnostic;
  bool valid = !parsed && !c->arena->allocation_failed && femu_serde_json_validate(c->req->body, &diagnostic);
  uint32_t metadata = femu_storage_copy_metadata(parsed, c->arena->allocation_failed, valid);
  if (metadata == 1U) return se_oom(c);
  if (metadata == 2U) return se_gcs_parse_error(c, false);
  if (metadata == 3U) doc = NULL;
  dst = src;
  dst.bucket = dst_bucket;
  dst.name = dst_name;
  dst.temporary_hold = 0U;
  dst.event_hold = 0U;
  /* An empty resource preserves the source. A supplied resource replaces all writable metadata. */
  if (doc != NULL && femu_storage_copy_reset(doc->kind, doc->kind == FEMU_JSON_OBJECT ? doc->u.object_val.count : 0U)) {
    se_new_meta(&dst, dst_bucket, dst_name);
    dst.gcs_unset_content_type = c->strict;
  }
  const char *refusal = se_apply_patch(c, &dst, doc, SE_PATCH_COPY);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  dst.component_count = src.component_count;
  dst.public_read = false;
  se_acl_request(c, &dst, "destinationPredefinedAcl", true, doc);
  femu_slice_t bytes;
  if (!se_object_bytes(c, &src, &bytes)) return se_oom(c);
  if (!se_upload_guard(c, dst_bucket, dst.name, &dst_pre, NULL)) return true;
  if (!se_finish_new(c, &dst, bytes)) return se_oom(c);
  if (!se_put(c, &dst, SE_EV_FINALIZE, NULL)) return true;
  femu_slice_t json;
  if (!se_gcs_json(&dst, c->host, c->arena, &json)) return se_oom(c);
  /* Production names the owner of an object it copied (`copy_response`); the official emulator has no such member. */
  size_t prefix;
  uint32_t reply = femu_storage_copy_reply(c->strict, rewrite, json.len, INT_MAX, &prefix);
  if (reply == 0U) return se_oom(c);
  if (reply == 2U || reply == 4U) {
    json = se_fmt(c, "%.*s,\"owner\":{\"entity\":\"user-fireemu\"}}", (int)prefix, (const char *)json.ptr);
    if (json.len == 0U) return se_oom(c);
  }
  if (reply == 1U || reply == 2U) return se_reply_json(c, 200U, json);
  if (json.len > INT_MAX) return se_oom(c);
  femu_slice_t out = se_fmt(c,
                            "{\"kind\":\"storage#rewriteResponse\",\"totalBytesRewritten\":\"%" PRIu64
                            "\",\"objectSize\":\"%" PRIu64 "\",\"done\":true,\"resource\":%.*s}",
                            dst.size, dst.size, (int)json.len, (const char *)json.ptr);
  if (out.len == 0U) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* Takes the source out and writes the moved object as one change: both are visible together and their events are one
 * batch, or neither happened. `false` after writing the failure. */
static bool se_move_stored(se_ctx_t *c, const se_obj_meta_t *src, const se_obj_meta_t *moved) {
  femu_services_t *svc = c->svc;
  femu_cow_btree_t before;
  femu_btree_fork_view(&svc->storage_store, &before);
  /* The source goes first, so `storage.maxStoredBytes` does not count the bytes twice. */
  c->hold_events = true;
  bool removed = se_remove(c, src, false, false, true);
  c->hold_events = false;
  if (removed && se_put(c, moved, SE_EV_FINALIZE, NULL)) {
    femu_btree_destroy(&before);
    return true;
  }
  if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
  femu_btree_adopt_fork(&svc->storage_store, &before);
  return false;
}

/* `POST .../o/{from}/moveTo/o/{to}` (`objects.move`): a rename within a bucket. The official emulator has no such
 * operation, so both profiles hold the guards. The object keeps its data and metadata under a new generation; public
 * access is not carried over, as in a copy. */
static bool se_gcs_move(se_ctx_t *c, femu_slice_t bucket, femu_slice_t from, femu_slice_t to) {
  se_pre_t source_pre, pre;
  if (!se_read_preconditions(c, "ifSource", &source_pre) || !se_read_preconditions(c, "if", &pre)) return true;
  if (!se_names_ok(c, bucket, &to)) return true;
  /* Moving an object onto itself would remove it. */
  if (femu_slice_eq(from, to)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("The source and destination objects must be different."), "invalid");
  }
  se_obj_meta_t src;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, from, &src, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, from, false);
  se_pre_outcome_t outcome = se_pre_check(&source_pre, &src);
  if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
  if (!se_upload_guard(c, bucket, to, &pre, NULL)) return true;
  femu_slice_t bytes, json;
  if (!se_object_bytes(c, &src, &bytes)) return se_oom(c);
  se_obj_meta_t moved = src;
  moved.name = to;
  moved.public_read = false;
  if (!se_finish_new(c, &moved, bytes) || !se_gcs_json(&moved, c->host, c->arena, &json)) return se_oom(c);
  if (!se_move_stored(c, &src, &moved)) return true;
  return se_reply_json(c, 200U, json);
}

/* Strict single-bucket IAM fields use creation time when no separate enablement time was recorded. */
static void se_put_bucket_members(femu_sbuf_t *b, bool uniform, const femu_st_bucket_conf_t *conf,
                                  femu_i128_t creation) {
  femu_i128_t base = creation, lock;
  char stamp[FEMU_RFC3339_MAX_BYTES];
  bool locked = uniform && (!conf->has_ubla_enabled_at_ms || femu_i128_from_millis_checked(conf->ubla_enabled_at_ms, &base)) &&
                femu_i128_checked_add(base, femu_i128_from_sec_nanos(90 * 86400, 0U), &lock) &&
                femu_format_rfc3339(lock, true, stamp, NULL) == FEMU_CLOCK_OK;
  const char *ubla = uniform ? "true" : "false";
  (void)femu_sbuf_puts(b, ",\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  if (locked) se_put_time_field(b, "lockedTime", femu_slice_from_cstr(stamp));
  (void)femu_sbuf_puts(b, "},\"bucketPolicyOnly\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  if (locked) se_put_time_field(b, "lockedTime", femu_slice_from_cstr(stamp));
  (void)femu_sbuf_put_byte(b, '}');
  se_put_field(b, "publicAccessPrevention", conf->public_access_prevention.len ? conf->public_access_prevention
                                                                            : femu_slice_from_cstr("inherited"));
  (void)femu_sbuf_put_byte(b, '}');
}

static const char k_bucket_epoch[] = "1970-01-01T00:00:00.000Z";

/* The list stub and the detailed JSON API response have a common member order. A list entry reads its
 * configuration from the store. A single-bucket response uses the configuration already loaded by the request. */
static bool se_put_bucket_resource(se_ctx_t *c, femu_sbuf_t *b, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                   bool detailed) {
  femu_st_bucket_conf_t local;
  bool single = conf != NULL;
  if (conf == NULL) {
    if (!se_bucket_conf(c, bucket, &local)) return false;
    conf = &local;
  }
  bool uniform;
  uint64_t revision;
  uint32_t version = femu_storage_bucket_config(detailed, conf->versioning, conf->uniform_access, conf->metageneration,
                                               &uniform, &revision);
  uint32_t labels = femu_storage_bucket_labels(single, conf->label_count, conf->label_cap, conf->label_keys != NULL,
                                              conf->label_values != NULL);
  if (labels == 2U) return false;
  char etag[24], num[32];
  if (detailed) (void)femu_st_bucket_etag(revision, etag, sizeof(etag));
  (void)femu_sbuf_puts(b, "{\"kind\":\"storage#bucket\",\"name\":");
  (void)femu_sbuf_put_json_str(b, bucket);
  se_put_field(b, "id", bucket);
  se_put_field(b, "selfLink", se_fmt(c, "http://%.*s/v1/b/%.*s", (int)c->host.len, (const char *)c->host.ptr,
                                      (int)bucket.len, (const char *)bucket.ptr));
  femu_slice_t created = conf->created.len ? conf->created : femu_slice_from_cstr(k_bucket_epoch);
  se_put_field(b, "timeCreated", created);
  se_put_field(b, "updated", conf->updated.len ? conf->updated : created);
  if (conf->created.len)
    (void)femu_sbuf_puts(b, conf->default_hold ? ",\"defaultEventBasedHold\":true" : ",\"defaultEventBasedHold\":false");
  if (conf->retention_period.len) {
    (void)femu_sbuf_puts(b, ",\"retentionPolicy\":{\"retentionPeriod\":");
    (void)femu_sbuf_put_json_str(b, conf->retention_period);
    se_put_field(b, "effectiveTime", conf->retention_time);
    (void)femu_sbuf_put_byte(b, '}');
  }
  const femu_json_val_t *objects[] = {conf->lifecycle, conf->website};
  for (size_t i = 0; i < 2; ++i) {
    if (!objects[i]) continue;
    femu_slice_t json;
    if (femu_json_write(objects[i], c->arena, &json) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(b, i ? ",\"website\":" : ",\"lifecycle\":");
    (void)femu_sbuf_put(b, json.ptr, json.len);
  }
  se_put_field(b, "projectNumber", femu_slice_from_cstr("000000000000"));
  if (detailed) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, revision);
    se_put_field(b, "metageneration", femu_slice_from_cstr(num));
  } else {
    se_put_field(b, "metageneration", femu_slice_from_cstr("1"));
  }
  if (conf->cors != NULL) {
    femu_slice_t rules;
    if (femu_json_write(conf->cors, c->arena, &rules) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(b, ",\"cors\":");
    (void)femu_sbuf_put(b, rules.ptr, rules.len);
  }
  static const char *const k_types[] = {"region", "multi-region", "dual-region"};
  femu_slice_t location = conf->location.len > 0U ? conf->location : femu_slice_from_cstr("US");
  se_put_field(b, "location", location);
  se_put_field(b, "storageClass", conf->storage_class.len > 0U ? conf->storage_class : femu_slice_from_cstr("STANDARD"));
  se_put_field(b, "etag", femu_slice_from_cstr(detailed ? etag : "===="));
  se_put_field(b, "locationType", femu_slice_from_cstr(k_types[femu_storage_location_type(location.ptr, location.len)]));
  if (version > 0U) {
    (void)femu_sbuf_puts(b, version == 2U ? ",\"versioning\":{\"enabled\":true}" : ",\"versioning\":{\"enabled\":false}");
  }
  if (single) {
    femu_i128_t creation;
    if (femu_parse_rfc3339(created, &creation, NULL) != FEMU_CLOCK_OK) {
      creation = femu_i128_from_sec_nanos(1767225600LL, 0U);
    }
    if (detailed) se_put_bucket_members(b, uniform, conf, creation);
    uint64_t generation = femu_storage_bucket_generation(creation.hi, creation.lo);
    if (generation == 0U) generation = 1767225600000000000ULL;
    (void)snprintf(num, sizeof(num), "%" PRIu64, generation);
    se_put_field(b, "generation", femu_slice_from_cstr(num));
  }
  if (detailed) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, conf->retention_seconds);
    (void)femu_sbuf_puts(b, ",\"softDeletePolicy\":{\"retentionDurationSeconds\":");
    (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(num));
    if (conf->retention_seconds)
      se_put_field(b, "effectiveTime", conf->soft_time.len ? conf->soft_time : created);
    (void)femu_sbuf_puts(b, "},\"satisfiesPZI\":true");
  } else if (conf->public_access_prevention.len) {
    (void)femu_sbuf_puts(b, ",\"iamConfiguration\":{\"publicAccessPrevention\":");
    (void)femu_sbuf_put_json_str(b, conf->public_access_prevention);
    (void)femu_sbuf_put_byte(b, '}');
  }
  if (labels == 1U) {
    (void)femu_sbuf_puts(b, ",\"labels\":{");
    for (size_t i = 0U; i < conf->label_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(b, ',');
      (void)femu_sbuf_put_json_str(b, conf->label_keys[i]);
      (void)femu_sbuf_put_byte(b, ':');
      (void)femu_sbuf_put_json_str(b, conf->label_values[i]);
    }
    (void)femu_sbuf_put_byte(b, '}');
  }
  (void)femu_sbuf_put_byte(b, '}');
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *names;
  size_t count, cap;
  bool failed;
} se_bucket_scan_t;

static bool se_collect_bucket(se_bucket_scan_t *scan, femu_slice_t bucket) {
  if (scan->names != NULL && femu_slice_eq(scan->names[scan->count - 1U], bucket)) return true;
  if (scan->count == scan->cap) {
    size_t cap = femu_storage_listing_growth(scan->cap, 16U, SIZE_MAX / sizeof(*scan->names));
    if (cap == 0U) {
      scan->failed = true;
      return false;
    }
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(scan->arena, cap * sizeof(*scan->names));
    if (names == NULL) {
      scan->failed = true;
      return false;
    }
    if (scan->names != NULL) memcpy(names, scan->names, scan->count * sizeof(*names));
    scan->names = names;
    scan->cap = cap;
  }
  /* These are slices of the store's keys, which remain live throughout this read-only request. */
  scan->names[scan->count++] = bucket;
  return true;
}

static bool se_bucket_object_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  if (key.len < 5U || !femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"obj/", 4U)) return true;
  size_t end = femu_svc_find(key.ptr, 4U, key.len, '/');
  return se_collect_bucket((se_bucket_scan_t *)raw, femu_slice_from_bytes(key.ptr + 4U, end - 4U));
}

static bool se_bucket_config_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  se_bucket_scan_t *scan = (se_bucket_scan_t *)raw;
  femu_st_bucket_conf_t conf;
  if (!femu_st_bucket_conf_parse(val, scan->arena, &conf)) {
    scan->failed = true;
    return false;
  }
  /* The `bkt/` range supplies the name. Both true and false establish bucket presence. */
  return (conf.uniform_access < 0 && !conf.public_access_prevention.len) ||
         se_collect_bucket(scan, femu_slice_from_bytes(key.ptr + 4U, key.len - 4U));
}

static int se_cmp_bucket_names(const void *lhs, const void *rhs) {
  return femu_slice_cmp(*(const femu_slice_t *)lhs, *(const femu_slice_t *)rhs);
}

/* `gcs_list_buckets`: the default bucket, followed by the name-sorted union of live-object buckets and buckets
 * with an IAM setting configured. Under strict, configured declarations follow those store names. */
static bool se_gcs_buckets(se_ctx_t *c) {
  const femu_storage_settings_t *settings = c->svc->storage_settings;
  femu_slice_t def = se_fmt(c, "%.*s.%s", (int)c->project.len, (const char *)c->project.ptr,
                            femu_storage_default_suffix(settings));
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#buckets\",\"items\":[");
  if (!se_put_bucket_resource(c, &b, def, NULL, false)) return se_oom(c);
  se_bucket_scan_t scan = {.arena = c->arena};
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("obj/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("obj0")}, false, 0U, 0U,
                              se_bucket_object_cb, &scan);
  if (scan.failed) return se_oom(c);
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("bkt/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("bkt0")}, false, 0U, 0U,
                              se_bucket_config_cb, &scan);
  if (scan.failed) return se_oom(c);
  if (scan.names != NULL) qsort(scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names);
  femu_slice_t previous = def;
  for (size_t i = 0U; i < scan.count; i++) {
    femu_slice_t name = scan.names[i];
    if (femu_slice_eq(name, def) || femu_slice_eq(name, previous)) continue;
    previous = name;
    (void)femu_sbuf_put_byte(&b, ',');
    if (!se_put_bucket_resource(c, &b, name, NULL, false)) return se_oom(c);
  }
  if (c->strict && settings != NULL) {
    /* `declared_config_buckets`: both lists merged in name order, each name once. */
    femu_slice_t last = femu_slice_from_bytes(NULL, 0U);
    for (;;) {
      femu_slice_t next = femu_slice_from_bytes(NULL, 0U);
      const femu_storage_names_t *lists[2] = {&settings->buckets, &settings->public_buckets};
      for (size_t l = 0U; l < 2U; l++) {
        for (size_t i = 0U; i < lists[l]->count; i++) {
          femu_slice_t name = lists[l]->items[i];
          if (femu_storage_declared_next(last.ptr != NULL, last.ptr != NULL ? femu_slice_cmp(name, last) : 0,
                                          next.ptr != NULL, next.ptr != NULL ? femu_slice_cmp(name, next) : 0)) next = name;
        }
      }
      if (next.ptr == NULL) break;
      last = next;
      if (femu_slice_eq(next, def) ||
          (scan.names != NULL && bsearch(&next, scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names) != NULL)) {
        continue;
      }
      (void)femu_sbuf_put_byte(&b, ',');
      if (!se_put_bucket_resource(c, &b, next, NULL, false)) return se_oom(c);
    }
  }
  (void)femu_sbuf_puts(&b, "]}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- JSON API Dialect: the Bucket Resource (reference `gcs_bucket`, `bucket_resource`,
 * `add_recorded_bucket_members`, `gcs_bucket_delete`) --- */

/* The bucket resource: the listing stub plus generation and the strict members production adds (the
 * metageneration and its etag, `softDeletePolicy`, `iamConfiguration`, `satisfiesPZI`), the versioning state when it
 * was configured, and the labels. The framing orders the members as production writes them. */
static bool se_bucket_resource_json(se_ctx_t *c, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                    femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(c->strict ? 768U : 512U, bucket.len, 2U, SIZE_MAX));
  if (!se_put_bucket_resource(c, &b, bucket, conf, c->strict)) {
    femu_sbuf_free(&b);
    return false;
  }
  return femu_sbuf_finish_arena(&b, out);
}

/* `parse_label_changes`: string values set a label and, in a patch, `null` removes one. `false` for any other
 * shape (the caller answers 400). */
static bool se_label_changes(se_ctx_t *c, const femu_json_val_t *v, bool patch, femu_st_bucket_conf_t *conf) {
  if (v->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    if (!femu_storage_label_kind_ok((uint32_t)v->u.object_val.members[i].value->kind, patch)) return false;
  }
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_member_t *m = &v->u.object_val.members[i];
    bool remove = m->value->kind == FEMU_JSON_NULL;
    if (!femu_st_bucket_conf_label(conf, m->key, remove ? femu_slice_from_cstr("") : m->value->u.str_val, remove,
                                   c->arena)) {
      return false;
    }
  }
  return true;
}

/* Zero disables soft deletion. Otherwise keep the requested duration in seconds. */
static bool se_soft_delete(femu_slice_t key, const femu_json_val_t *v, femu_st_bucket_conf_t *conf) {
  if (!se_is(key, "softDeletePolicy")) return false;
  if (v->kind != FEMU_JSON_OBJECT || v->u.object_val.count != 1U) return false;
  const femu_json_val_t *r = femu_json_object_get(v, femu_slice_from_cstr("retentionDurationSeconds"));
  if (r == NULL) return false;
  femu_slice_t text = r->kind == FEMU_JSON_STRING ? r->u.str_val : femu_slice_from_cstr("");
  uint64_t n = 0U;
  if (!femu_storage_zero_retention((uint32_t)r->kind, r->kind == FEMU_JSON_INT64 ? r->u.int64_val : 1, text.ptr, text.len)) {
    if (r->kind == FEMU_JSON_INT64 && r->u.int64_val > 0) n = (uint64_t)r->u.int64_val;
    else if (!femu_svc_parse_u64_strict(text, &n)) return false;
    if (!femu_storage_retention_period(n)) return false;
  }
  conf->retention_seconds = n;
  conf->soft_time = conf->updated;
  return true;
}

/* Preserve millisecond ordering even when the virtual clock is frozen. */
static bool se_bucket_timestamp(se_ctx_t *c, femu_st_bucket_conf_t *conf, bool create) {
  if (!create && !conf->created.len) conf->created = femu_slice_from_cstr(k_bucket_epoch);
  if (!conf->updated.len) conf->updated = conf->created;
  char stamp[40];
  se_time_ms(se_now_rfc3339(c), stamp);
  femu_i128_t previous, next;
  if (conf->updated.len && femu_parse_rfc3339(conf->updated, &previous, NULL) == FEMU_CLOCK_OK &&
      femu_i128_checked_add(previous, femu_i128_from_sec_nanos(0, 1000000U), &next) && femu_i128_cmp(next, c->now) > 0) {
    char full[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(next, true, full, NULL) != FEMU_CLOCK_OK) return false;
    se_time_ms(femu_slice_from_cstr(full), stamp);
  }
  conf->updated = femu_svc_arena_dup(c->arena, femu_slice_from_cstr(stamp));
  if (!conf->updated.ptr) return false;
  if (!conf->created.len) conf->created = conf->updated;
  if (!conf->soft_time.len) conf->soft_time = conf->created;
  return true;
}

static bool se_bucket_placement(se_ctx_t *c, femu_slice_t key, const femu_json_val_t *value,
                                femu_st_bucket_conf_t *conf, bool create) {
  if (se_is(key, "defaultEventBasedHold")) {
    if (value->kind != FEMU_JSON_BOOL) return false;
    conf->default_hold = value->u.bool_val;
    return true;
  }
  if (se_is(key, "website")) {
    if (value->kind != FEMU_JSON_NULL && value->kind != FEMU_JSON_OBJECT)
      return false;
    conf->website = value->kind == FEMU_JSON_NULL ? NULL : value;
    return true;
  }
  if (se_is(key, "lifecycle") && value->kind == FEMU_JSON_NULL) {
    conf->lifecycle = NULL;
    return true;
  }
  if (se_is(key, "retentionPolicy")) {
    if (value->kind == FEMU_JSON_NULL) {
      conf->retention_time = conf->retention_period = (femu_slice_t){0};
      return true;
    }
    const femu_json_val_t *period = femu_json_object_get(value, femu_slice_from_cstr("retentionPeriod"));
    uint64_t seconds;
    if (period && period->kind == FEMU_JSON_INT64 && period->u.int64_val >= 0) seconds = (uint64_t)period->u.int64_val;
    else if (!period || period->kind != FEMU_JSON_STRING || !femu_svc_parse_u64_strict(period->u.str_val, &seconds))
      return false;
    conf->retention_period = se_fmt(c, "%" PRIu64, seconds);
    if (!conf->retention_period.len) return false;
    conf->retention_time = conf->updated;
    return true;
  }
  if (se_is(key, "lifecycle") && value->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *rules = femu_json_object_get(value, femu_slice_from_cstr("rule"));
    bool array = rules != NULL && rules->kind == FEMU_JSON_ARRAY;
    bool empty = femu_storage_empty_lifecycle(value->u.object_val.count, array, array ? rules->u.array_val.count : 0U);
    if (!empty) {
      if (!array || !rules->u.array_val.count) return false;
      for (size_t i = 0; i < rules->u.array_val.count; ++i) {
        const femu_json_val_t *rule = &rules->u.array_val.items[i];
        const femu_json_val_t *action = femu_json_object_get(rule, femu_slice_from_cstr("action"));
        const femu_json_val_t *type = femu_json_object_get(action, femu_slice_from_cstr("type"));
        const femu_json_val_t *condition = femu_json_object_get(rule, femu_slice_from_cstr("condition"));
        if (!femu_storage_lifecycle_rule(value->u.object_val.count, array, type && type->kind == FEMU_JSON_STRING,
                                         condition && condition->kind == FEMU_JSON_OBJECT)) return false;
      }
    }
    conf->lifecycle = empty ? NULL : value;
    return true;
  }
  if (!create && !se_is(key, "storageClass")) return false;
  if (value->kind != FEMU_JSON_STRING || !femu_storage_place_word(value->u.str_val.ptr, value->u.str_val.len)) return false;
  if (se_is(key, "locationType")) return true;
  femu_slice_t *slot = se_is(key, "location") ? &conf->location : se_is(key, "storageClass") ? &conf->storage_class : NULL;
  if (slot == NULL) return false;
  uint8_t *copy = (uint8_t *)femu_arena_alloc(c->arena, value->u.str_val.len);
  if (copy == NULL) return false;
  femu_storage_place_copy(value->u.str_val.ptr, value->u.str_val.len, copy);
  if (slot == &conf->location && femu_storage_location_type(copy, value->u.str_val.len) == 0U &&
      !femu_storage_region_form(copy, value->u.str_val.len)) return false;
  *slot = femu_slice_from_bytes(copy, value->u.str_val.len);
  if (slot == &conf->storage_class &&
      !femu_storage_bucket_class(se_is(*slot, "STANDARD"), se_is(*slot, "NEARLINE"), se_is(*slot, "COLDLINE"),
                                 se_is(*slot, "ARCHIVE"), se_is(*slot, "MULTI_REGIONAL"), se_is(*slot, "REGIONAL"),
                                 se_is(*slot, "DURABLE_REDUCED_AVAILABILITY"))) return false;
  return true;
}

/* Bucket collection POST and single-resource GET, PATCH, PUT and DELETE. */
static bool se_gcs_bucket(se_ctx_t *c, femu_slice_t bucket, bool create) {
  if (create) {
    const femu_json_val_t *doc = NULL;
    if (c->req->body.len == 0U || !se_parse_metadata_json(c, c->req->body, false, &doc)) return se_gcs_parse_error(c, true);
    const femu_json_val_t *name =
        doc->kind == FEMU_JSON_OBJECT ? femu_json_object_get(doc, femu_slice_from_cstr("name")) : NULL;
    if (name == NULL || name->kind != FEMU_JSON_STRING) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
    bucket = name->u.str_val;
  }
  femu_slice_t method = c->req->method;
  bool patch = se_is(method, "PATCH");
  if (!se_names_ok(c, bucket, NULL)) return true;
  uint32_t operation = femu_storage_bucket_operation(create, se_bucket_exists(c, bucket), se_is(method, "DELETE"), patch);
  if (operation == 4U) {
    return se_gcs_err(c, 409U, femu_slice_from_cstr("Your previous request to create the named bucket succeeded and you already own it."),
                      "conflict");
  }
  if (operation == 0U) {
    return se_gcs_err(c, 404U, femu_slice_from_cstr("The specified bucket does not exist."), "notFound");
  }
  if (operation == 1U) {
    /* Removing a configuration never hides a default or a declared bucket. */
    if (se_bucket_has_objects(c, bucket)) {
      return se_gcs_err(c, 409U, femu_slice_from_cstr("The bucket you tried to delete is not empty."), "conflict");
    }
    femu_slice_t key;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return se_oom(c);
    (void)femu_btree_remove(&c->svc->storage_store, key, NULL);
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf) || (operation == 2U && !se_bucket_timestamp(c, &conf, create))) return se_oom(c);
  if (operation == 2U) {
    const femu_json_val_t *doc = NULL;
    if (!se_parse_body_json(c, c->req->body, &doc)) return se_gcs_parse_error(c, true);
    if (doc->kind != FEMU_JSON_OBJECT) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid JSON payload"), "invalid");
    }
    const femu_json_val_t *iam = femu_json_object_get(doc, femu_slice_from_cstr("iamConfiguration"));
    const femu_json_val_t *pap = femu_json_object_get(iam, femu_slice_from_cstr("publicAccessPrevention"));
    if (pap) {
      if (pap->kind != FEMU_JSON_STRING || !femu_storage_pap_valid(pap->u.str_val.ptr, pap->u.str_val.len))
        return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid publicAccessPrevention"), "invalid");
      conf.public_access_prevention = pap->u.str_val;
    }
    int versioning = -1, uniform = create ? 0 : -1;
    for (size_t i = 0U; i < doc->u.object_val.count; i++) {
      femu_slice_t key = doc->u.object_val.members[i].key;
      const femu_json_val_t *value = doc->u.object_val.members[i].value;
      if (se_is(key, "cors")) {
        static const femu_json_val_t empty = {.kind = FEMU_JSON_ARRAY};
        conf.cors = value->kind == FEMU_JSON_NULL ? &empty : value;
        femu_storage_bucket_cors_t parsed = {0};
        char error[256];
        if (!femu_storage_parse_cors(c->arena, conf.cors, &parsed, error, sizeof(error))) {
          if (c->arena->allocation_failed) return se_oom(c);
          return se_gcs_err(c, 400U, se_fmt(c, "Invalid cors: %s", error), "invalid");
        }
        continue;
      }
      bool placement = se_bucket_placement(c, key, value, &conf, create);
      if (c->arena->allocation_failed) return se_oom(c);
      bool same = value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, bucket);
      bool retention = (create || c->strict) && se_soft_delete(key, value, &conf);
      uint32_t field = femu_storage_bucket_field(c->strict, create, se_is(key, "labels"), se_is(key, "iamConfiguration"),
                                                placement, retention, se_is(key, "name"), same, se_is(key, "versioning"));
      if (field == 1U) {
        if (!se_label_changes(c, value, patch, &conf)) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("labels must be an object of strings"), "invalid");
        }
        continue;
      }
      if (pap && value == iam && field != 2U && value->u.object_val.count == 1U) continue;
      if (field == 2U) {
        const femu_json_val_t *u = femu_json_object_get(value, femu_slice_from_cstr("uniformBucketLevelAccess"));
        const femu_json_val_t *bpo = femu_json_object_get(value, femu_slice_from_cstr("bucketPolicyOnly"));
        size_t known = (size_t)(pap != NULL) + (size_t)(u != NULL) + (size_t)(bpo != NULL);
        if (value->kind == FEMU_JSON_OBJECT && value->u.object_val.count != known)
          return se_gcs_err(c, 400U, femu_slice_from_cstr("Unsupported iamConfiguration field"), "invalid");
        if (pap && u == NULL) continue;
        const femu_json_val_t *e = femu_json_object_get(u, femu_slice_from_cstr("enabled"));
        bool boolean = e != NULL && e->kind == FEMU_JSON_BOOL;
        uniform = femu_storage_bucket_enabled(false, boolean, boolean && e->u.bool_val, 0U);
        if (uniform < 0) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("uniformBucketLevelAccess must have a boolean enabled"),
                            "invalid");
        }
        continue;
      }
      if (field == 3U) continue;
      if (field == 5U) {
        return se_gcs_err(c, 400U, se_fmt(c, "bucket name must be %.*s", (int)bucket.len, (const char *)bucket.ptr), "invalid");
      }
      if (field == 0U) {
        if (create && value->kind == FEMU_JSON_NULL && !se_is(key, "location") && !se_is(key, "locationType") &&
            !se_is(key, "storageClass") && !se_is(key, "softDeletePolicy")) {
          continue;
        }
        FEMU_TRIAGE_NOTE(!c->strict && patch && se_is(key, "softDeletePolicy"), &c->svc->strict_divergences, storage_soft_delete, FEMU_NOTE_DELETE,
                         "note: storage: emulator refused PATCH softDeletePolicy (400). Use --profile strict.\n");
        return se_gcs_err(c, 400U, se_fmt(c, "unsupported bucket field: %.*s", (int)key.len, (const char *)key.ptr),
                          "invalid");
      }
      const femu_json_val_t *enabled =
          value->kind == FEMU_JSON_OBJECT ? femu_json_object_get(value, femu_slice_from_cstr("enabled")) : NULL;
      bool boolean = enabled != NULL && enabled->kind == FEMU_JSON_BOOL;
      versioning = femu_storage_bucket_enabled(true, boolean, boolean && enabled->u.bool_val,
                                              boolean ? value->u.object_val.count : 0U);
      if (versioning < 0) {
        return se_gcs_err(c, 400U, femu_slice_from_cstr("versioning must be an object with a boolean enabled"),
                          "invalid");
      }
    }
    bool was_uniform = conf.uniform_access > 0;
    conf.metageneration = femu_storage_bucket_patch(c->strict, patch, conf.metageneration, conf.versioning, conf.uniform_access,
                                                  versioning, uniform, &conf.versioning, &conf.uniform_access);
    conf.ubla_enabled_at_ms = femu_storage_ubla_time(was_uniform, conf.uniform_access > 0, conf.has_ubla_enabled_at_ms,
                                                    conf.ubla_enabled_at_ms, (int64_t)(femu_i128_to_native(c->now) / 1000000),
                                                    &conf.has_ubla_enabled_at_ms);
    femu_slice_t key, stored;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key) || !femu_st_bucket_conf_write(&conf, c->arena, &stored) ||
        femu_btree_upsert(&c->svc->storage_store, key, stored, NULL) != FEMU_STORE_OK) return se_oom(c);
  }
  femu_slice_t json;
  if (!se_bucket_resource_json(c, bucket, &conf, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}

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

/* --- `PUT /internal/setRules` --- */

static bool se_message(se_ctx_t *c, uint16_t status, const char *message) {
  return se_reply_json(c, status, se_fmt(c, "{\"message\":\"%s\"}", message));
}

static bool se_set_rules(se_ctx_t *c) {
  femu_slice_t body = c->req->body;
  femu_json_val_t root = {0};
  femu_slice_t copy = body.len <= SE_MAX_RULES_SOURCE_BYTES ? femu_svc_arena_dup(c->arena, body) : (femu_slice_t){0};
  bool parsed = body.len > 0U && copy.ptr != NULL && femu_json_parse(copy, c->arena, &root) == FEMU_JSON_OK;
  uint32_t error = femu_storage_rule_body(body.len, SE_MAX_RULES_SOURCE_BYTES, copy.ptr != NULL, parsed);
  if (error == 413U) return se_message(c, 413U, "Request body is too large");
  if (error == 400U) return se_message(c, 400U, "Request body must be valid JSON");
  const femu_json_val_t *rules = root.kind == FEMU_JSON_OBJECT ? femu_json_object_get(&root, femu_slice_from_cstr("rules")) : NULL;
  const femu_json_val_t *files =
      (rules != NULL && rules->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(rules, femu_slice_from_cstr("files")) : NULL;
  bool array = files != NULL && files->kind == FEMU_JSON_ARRAY;
  uint32_t shape = femu_storage_rule_files(array, array ? files->u.array_val.count : 0U);
  if (shape == 1U) return se_message(c, 400U, "Request body must include 'rules.files' array");
  if (shape == 2U) return se_message(c, 400U, "Request body must include exactly one rules file");
  const femu_json_val_t *file = &files->u.array_val.items[0];
  const femu_json_val_t *fname = file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("name")) : NULL;
  const femu_json_val_t *content =
      file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("content")) : NULL;
  bool name = fname != NULL && fname->kind == FEMU_JSON_STRING;
  bool supplied = content != NULL && content->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(name, supplied, supplied ? content->u.str_val.len : 0U);
  if (text == 1U) return se_message(c, 400U, "Each rules file must contain string 'name' and 'content' fields");
  if (text == 2U || femu_services_set_storage_rules(c->svc, content->u.str_val, NULL, NULL) != FEMU_CEL_OK) {
    return se_message(c, 400U, "There was an error updating rules, see logs for more details");
  }
  return se_message(c, 200U, "Rules updated successfully");
}

/* --- Routing --- */

#define SE_MAX_ROUTE_SEGMENTS 12U

typedef struct {
  femu_slice_t raw[SE_MAX_ROUTE_SEGMENTS]; /* Route literals match the original bytes. */
  femu_slice_t seg[SE_MAX_ROUTE_SEGMENTS];
  size_t count; /* Capped at SE_MAX_ROUTE_SEGMENTS + 1 when the path is longer */
  femu_slice_t rest_after_first; /* Decoded remainder of the path after the first segment */
} se_path_t;

static bool se_split_path(se_ctx_t *c, se_path_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t path = c->req->path_raw;
  size_t p = 0U;
  if (path.len > 0U && path.ptr[0] == '/') p = 1U;
  bool first = true;
  while (p < path.len) {
    size_t st = p, end;
    p = femu_svc_split_next(path.ptr, st, path.len, '/', &end);
    femu_slice_t raw = femu_slice_from_bytes(path.ptr + st, end - st);
    if (out->count < SE_MAX_ROUTE_SEGMENTS) {
      out->raw[out->count] = raw;
      if (!femu_svc_percent_decode_ex(raw, false, c->arena, &out->seg[out->count])) return false;
      out->count++;
    } else {
      out->count = SE_MAX_ROUTE_SEGMENTS + 1U;
    }
    if (first) {
      first = false;
      femu_slice_t rest = femu_slice_from_bytes(path.ptr + p, path.len - p);
      if (!femu_svc_percent_decode_ex(rest, false, c->arena, &out->rest_after_first)) return false;
    }
  }
  return true;
}

static bool se_seg_is(const se_path_t *p, size_t i, const char *lit) {
  return i < p->count && i < SE_MAX_ROUTE_SEGMENTS && se_is(p->raw[i], lit);
}

/* The catch-all: paths under the emulator's own prefixes are unimplemented surface, anything else
 * shaped `/{bucket}/{object}` is the XML-style read. */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read);

/* `fallback_route`'s reserved prefixes: a PUT or DELETE whose path, as sent (not percent-decoded) and with its leading
 * slashes trimmed, starts with `internal`, `v0`, `storage/v1` or `upload/storage/v1` (and, for DELETE,
 * `download/storage/v1`) is the 501 catch-all, never the XML API. */
static bool se_raw_reserved(femu_slice_t path_raw, bool del) {
  const uint8_t *s = path_raw.ptr;
  size_t len = path_raw.len;
  size_t i = femu_storage_slashes_end(s, 0U, len);
  femu_slice_t seg[3] = {femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U)};
  size_t n = 0U;
  while (n < 3U) {
    size_t end = femu_storage_segment_end(s, i, len);
    seg[n++] = femu_slice_from_bytes(s + i, end - i);
    if (end == len || s[end] != '/') break;
    i = end + 1U;
  }
  bool storage_v1 = se_is(seg[1], "storage") && se_is(seg[2], "v1");
  bool internal = se_is(seg[0], "internal") || se_is(seg[0], "v0");
  bool storage = se_is(seg[0], "storage") && se_is(seg[1], "v1");
  return femu_storage_reserved_prefix(n, internal, storage, storage_v1, se_is(seg[0], "upload"), se_is(seg[0], "download"), del);
}

static bool se_fallthrough(se_ctx_t *c, const se_path_t *p) {
  femu_slice_t method = c->req->method;
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool reserved = (verb == 5U || verb == 3U) && se_raw_reserved(c->req->path_raw, verb == 3U);
  if (verb == 5U && p->count == 2U && se_seg_is(p, 0U, "b")) reserved = true;
  uint32_t phase = femu_storage_fallback_kind(verb, p->count, c->req->query_raw.len, reserved);
  if (phase == 1U) {
    if (!se_ac_gate(c)) return true;
    return se_not_implemented(c);
  }
  /* Multipart requests must never fall through to an ordinary object operation. */
  if (phase == 2U) {
    se_list_query_t params;
    femu_slice_t ignored;
    if (!se_list_query(c, &params)) return se_oom(c);
    if (se_list_param(&params, "uploadId", &ignored) || se_list_param(&params, "uploads", &ignored) ||
        se_list_param(&params, "partNumber", &ignored)) {
      se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), verb != 1U);
      if (!se_principal(c, true)) return true;
      return se_xml_upload(c, p->seg[0], p->count > 1U ? p->rest_after_first : femu_slice_from_cstr(""));
    }
  }
  /* Only the form route ignores trailing empty segments. */
  size_t segments = p->count;
  if (verb == 4U) {
    while (segments > 0U && segments <= SE_MAX_ROUTE_SEGMENTS && p->seg[segments - 1U].len == 0U) segments--;
  }
  femu_slice_t resumable;
  bool start = !reserved && se_hdr(c, "x-goog-resumable", &resumable) && ascii_ieq_cstr(resumable, "start");
  uint32_t target = femu_storage_xml_target(verb, c->strict, p->count, p->rest_after_first.len, segments, start);
  if (target != 0U) {
    if (target == 3U) se_shape(c, FEMU_ST_WIRE_XML, false, false);
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), target == 2U || target == 4U);
    if (!se_principal(c, true)) return true;
    if (target == 1U) return se_xml_style_get(c, p->seg[0], p->rest_after_first);
    if (target == 2U) return se_xml_upload(c, p->seg[0], p->rest_after_first);
    if (target == 3U) return se_xml_style_delete(c, p->seg[0], p->rest_after_first);
    return se_form_upload(c, p->seg[0]);
  }
  /* The catch-all is an ordinary request for App Check (`Route::NotImplemented`). */
  if (!se_ac_gate(c)) return true;
  return se_not_implemented(c);
}

/* Records the request shape the strict framing covers (`production_shape`): the wire, and whether it is a listing or
 * a read of one object (a media read when it asks `alt=media`). */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read) {
  femu_slice_t alt = femu_slice_from_cstr(""), token, authorization = femu_slice_from_cstr("");
  c->shape.wire = wire;
  c->shape.list = list;
  c->shape.object_read = object_read;
  bool has_alt = object_read && femu_svc_get_qparam(c->qp, "alt", &alt);
  bool has_auth = se_hdr(c, "authorization", &authorization);
  bool firebase = wire == FEMU_ST_WIRE_FIREBASE;
  bool has_token = object_read && firebase && femu_svc_get_qparam(c->qp, "token", &token);
  bool user_header = object_read && firebase && !has_token && has_auth && femu_storage_end_user(authorization.ptr, authorization.len);
  c->shape.media = femu_storage_request_shape(object_read, has_alt, se_is(alt, "media"), firebase,
                                              has_token, user_header, &c->shape.end_user_read);
}

/* Resolve the complete query before a write. On failure the response is already set. */
static bool se_gcs_fields(se_ctx_t *c) {
  if (!c->req->query_raw.len) return true;
  se_list_query_t query;
  if (!se_list_query(c, &query)) {
    (void)se_oom(c);
    return false;
  }
  if (!se_list_param(&query, "fields", &c->fields) || !c->fields.len) return true;
  uint8_t parents[64] = {0};
  size_t stop, open;
  uint32_t token;
  if (femu_storage_fields_valid(c->fields.ptr, c->fields.len, parents, &stop, &open, &token)) return true;
  (void)se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid fields selector"), "invalid");
  return false;
}

static bool se_route_object(se_ctx_t *c, const se_path_t *p, size_t base) {
  /* `base` indexes the `b` segment: b / {bucket} / o / {object} [/ ...] */
  femu_slice_t method = c->req->method, bucket = p->seg[base + 1U], name = p->seg[base + 3U];
  size_t extra = p->count - (base + 4U);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool copying = extra == 5U && se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o") &&
                 (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo"));
  bool moving = extra == 3U && se_seg_is(p, base + 4U, "moveTo") && se_seg_is(p, base + 5U, "o");
  bool acl = (c->strict || verb == 4U) && se_seg_is(p, base + 4U, "acl");
  uint32_t action = femu_storage_object_route(verb, extra, copying, moving, acl);
  bool object_route = action == 1U, copy_route = action == 2U;
  if (action == 3U || action == 4U) {
    se_shape(c, verb == 1U ? FEMU_ST_WIRE_GCS : FEMU_ST_WIRE_NONE, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
    if (!se_principal(c, true) || !se_gcs_fields(c) || !se_gcs_expand(c)) return true;
    return se_gcs_acl(c, bucket, name, action == 3U ? NULL : &p->seg[base + 5U]);
  }
  bool compose = verb == 4U && extra == 1U && se_seg_is(p, base + 4U, "compose");
  if (compose || action == 5U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), true);
    if (!se_principal(c, true) || !se_gcs_fields(c) || (compose && !se_gcs_expand(c))) return true;
    if (compose) return se_gcs_compose(c, bucket, name);
    return se_gcs_move(c, bucket, name, p->seg[base + 6U]);
  }
  if (object_route || copy_route) se_shape(c, FEMU_ST_WIRE_GCS, false, object_route && verb == 1U);
  if (object_route) se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
  if (copy_route) se_gate(c, SE_SURFACE_JSON, bucket, p->seg[base + 6U], true);
  if (!se_principal(c, true)) return true;
  if (object_route && (se_is(method, "GET") || se_is(method, "DELETE")) && !se_no_control_name(c, bucket, name)) return true;
  if ((object_route || copy_route) && (!se_gcs_fields(c) || !se_gcs_expand(c))) return true;
  if (object_route) return se_gcs_object(c, bucket, name);
  if (copy_route) {
    return se_gcs_copy(c, bucket, name, p->seg[base + 6U], p->seg[base + 8U], se_seg_is(p, base + 4U, "rewriteTo"));
  }
  return se_fallthrough(c, p);
}

/* The reference's routes, as App Check reads them (`route`, `fallback_route`, `fallthrough`, the strict remappings of
 * `handle_request`, `is_json_api_route`, the operation labels and the dialect). */
typedef enum {
  SE_AC_NOT_IMPLEMENTED = 0,
  SE_AC_FB_ROOT,
  SE_AC_FB_BUCKET = FEMU_STORAGE_AC_FB_BUCKET,
  SE_AC_FB_OBJECT = FEMU_STORAGE_AC_FB_OBJECT,
  SE_AC_LIST_BUCKETS = FEMU_STORAGE_AC_LIST_BUCKETS,
  SE_AC_LIST = FEMU_STORAGE_AC_LIST,
  SE_AC_BUCKET,
  SE_AC_BUCKET_SHORT,
  SE_AC_OBJECT = FEMU_STORAGE_AC_OBJECT,
  SE_AC_ACL,
  SE_AC_ACL_ENTRY,
  SE_AC_COPY = FEMU_STORAGE_AC_COPY,
  SE_AC_UPLOAD = FEMU_STORAGE_AC_UPLOAD,
  SE_AC_XML = FEMU_STORAGE_AC_XML,
  SE_AC_FORM = FEMU_STORAGE_AC_FORM
} se_ac_route_t;
_Static_assert(SE_AC_FB_ROOT == 1 && SE_AC_FB_BUCKET == 2 && SE_AC_FB_OBJECT == 3 && SE_AC_BUCKET == 6 &&
               SE_AC_BUCKET_SHORT == 7 && SE_AC_XML == 13, "Storage App Check routes");

static se_ac_route_t se_ac_route_of(se_ctx_t *c, const se_path_t *p) {
  uint32_t m = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  size_t n = p->count;
  bool long_b = se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b");
  bool short_b = se_seg_is(p, 0U, "b");
  size_t base = long_b ? 2U : 0U, k = n - base;
  bool object = k >= 3U && se_seg_is(p, base + 2U, "o");
  bool acl = object && se_seg_is(p, base + 4U, "acl");
  uint32_t r = 0U;
  if (se_seg_is(p, 0U, "v0")) {
    r = femu_storage_ac_firebase(m, n, se_seg_is(p, 1U, "b") && se_seg_is(p, 3U, "o"));
  } else if (long_b || short_b) {
    bool copy = object && (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo")) &&
                se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o");
    bool move = se_seg_is(p, base + 4U, "moveTo") && se_seg_is(p, base + 5U, "o");
    if (object && m == 4U && k == 5U && se_seg_is(p, base + 4U, "compose")) r = SE_AC_COPY;
    else r = femu_storage_ac_resource(m, k, long_b, object, acl ? 1U : copy ? 2U : move ? 3U : 0U);
  }
  if (r == 0U && m == 1U && n == 7U && se_seg_is(p, 0U, "download") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_OBJECT;
  }
  if (r == 0U && m >= 3U && n == 6U && se_seg_is(p, 0U, "upload") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_UPLOAD;
  }
  bool reserved_put = (m == 5U && n == 2U && se_seg_is(p, 0U, "b"));
  if (r == 0U && !reserved_put) r = femu_storage_ac_xml(m, n, (m == 3U || m == 5U) && se_raw_reserved(c->req->path_raw, m == 3U));
  r = femu_storage_ac_profile(c->strict, m, r, long_b || short_b, k);
  return (se_ac_route_t)r;
}

/* Records the App Check classification of the request (`se_ac_gate` reads it). */
static void se_ac_classify(se_ctx_t *c, const se_path_t *p) {
  se_ac_route_t r = se_ac_route_of(c, p);
  c->ac_json_route = femu_storage_ac_json((uint32_t)r);
  /* The short bucket spelling is the bucket resource under strict and the official emulator's catch-all otherwise
   * (an object read for GET); the label follows what it became. */
  uint32_t method = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  r = (se_ac_route_t)femu_storage_app_route(r, c->strict, method, &c->ac_gcs, &c->ac_fb_object);
  static const char *const k_operations[] = {"storage.request", "storage.read", "storage.delete", "storage.upload",
                                             "storage.list"};
  c->ac_operation = k_operations[femu_storage_ac_operation((uint32_t)r, method == 1U, method == 4U || method == 5U, method == 3U)];
  if (c->ac_fb_object) {
    c->ac_bucket = p->seg[2];
    c->ac_name = p->seg[4];
  }
}

/* Headers an answer has room for before the array grows: more than any answer without custom metadata carries, so a write
 * that succeeded never fails for its headers. */
#define SE_HEADER_ROOM 48U
_Static_assert(SE_HEADER_ROOM >= 2U * FEMU_ST_FRAME_MAX_HEADERS, "Storage answer headers");

/* A POST to a JSON API bucket or object that names its real method in `X-HTTP-Method-Override`, as the Java client sends
 * `storage.update`: from here on, App Check and authorization included, it is a request with that method. */
static bool se_override_method(se_ctx_t *c, const se_path_t *p) {
  size_t base;
  size_t k = femu_storage_resource_base(p->count, se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b"),
                                        se_seg_is(p, 0U, "b"), &base);
  /* Keep HEAD for V4 verification. The transport emits the GET length without the payload. */
  if (se_is(c->req->method, "HEAD")) {
    if (!femu_storage_head_object(p->count, k, se_seg_is(p, base + 2U, "o"), se_seg_is(p, 0U, "v0"))) return true;
    c->head = true;
    if (!se_replace_request(c, femu_slice_from_cstr("GET"), c->req->body)) return false;
    c->shape.method = c->req->method;
    return true;
  }
  uint32_t verb = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  femu_slice_t named;
  if (!femu_storage_override_route(verb, k, k == 4U && se_seg_is(p, base + 2U, "o")) ||
      !se_hdr(c, "x-http-method-override", &named)) return true;
  static const char *const k_methods[] = {NULL, NULL, "PATCH", "DELETE", NULL, "PUT"};
  const char *method = k_methods[femu_storage_override_code(named.ptr, named.len)];
  if (method == NULL) return true;
  if (!se_replace_request(c, femu_slice_from_cstr(method), c->req->body)) return false;
  c->shape.method = c->req->method;
  return true;
}

/* The leading slashes of `path` to drop (femu_storage_surplus_slashes): 0 unless a JSON API path follows them. */
static size_t se_surplus_slashes(femu_slice_t path) {
  static const char *const k_roots[] = {"storage/v1/", "upload/storage/v1/", "download/storage/v1/", "batch/storage/v1"};
  size_t slashes = femu_storage_slashes_end(path.ptr, 0U, path.len);
  bool api = false;
  for (size_t i = 0U; i < sizeof(k_roots) / sizeof(k_roots[0]) && !api; i++) {
    api = femu_svc_prefix(path.ptr + slashes, path.len - slashes, (const uint8_t *)k_roots[i], strlen(k_roots[i]));
  }
  return femu_storage_surplus_slashes(slashes, api);
}

/* --- JSON API Batch (`POST /batch/storage/v1`) --- */

/* The next header line of `head` from `*at`: false at its end. A line without a colon has an empty name. */
static bool se_batch_header(femu_slice_t head, size_t *at, femu_slice_t *name, femu_slice_t *value) {
  while (*at < head.len) {
    size_t start = *at, end = femu_svc_find(head.ptr, start, head.len, '\n');
    *at = end < head.len ? end + 1U : end;
    femu_slice_t line = femu_text_trim(femu_slice_from_bytes(head.ptr + start, end - start));
    if (line.len == 0U) continue;
    size_t colon = femu_svc_find(line.ptr, 0U, line.len, ':');
    *name = femu_slice_from_bytes(line.ptr, colon < line.len ? colon : 0U);
    *value = colon < line.len ? trim_ascii_ws(femu_slice_from_bytes(line.ptr + colon + 1U, line.len - colon - 1U)) : line;
    return true;
  }
  return false;
}

/* Splits a part, or the request in it, at its first blank line. Without one the text is all headers. */
static void se_batch_split(femu_slice_t text, femu_slice_t *head, femu_slice_t *rest) {
  uint8_t bare = femu_storage_part_bare(text.ptr, 0U, text.len);
  size_t end = bare != 0U ? 0U : femu_storage_blank_line(text.ptr, 0U, text.len);
  size_t skip = bare != 0U ? (bare == 1U ? 2U : 1U) : end == text.len ? 0U : text.ptr[end] == '\r' ? 4U : 2U;
  *head = femu_slice_from_bytes(text.ptr, end);
  *rest = femu_slice_from_bytes(text.ptr + end + skip, text.len - end - skip);
}

/* A header that describes the batch request itself and not its calls. They take the others, `Authorization` and the App
 * Check headers among them. */
static bool se_batch_own_header(femu_slice_t name) {
  return (name.len >= 8U && femu_svc_ieq(name.ptr, 8U, (const uint8_t *)"content-", 8U)) ||
         ascii_ieq_cstr(name, "x-http-method-override");
}

/* A header that says who sent the batch. App Check tells a browser from a server by these (ac_storage_server_side_shape),
 * so a call always has the batch's and never its own. */
static bool se_batch_sender_header(femu_slice_t name) {
  static const char *const k_sender[] = {"host", "origin", "referer", "cookie"};
  if (name.len >= 4U && femu_svc_ieq(name.ptr, 4U, (const uint8_t *)"sec-", 4U)) return true;
  for (size_t i = 0U; i < sizeof(k_sender) / sizeof(k_sender[0]); i++) {
    if (ascii_ieq_cstr(name, k_sender[i])) return true;
  }
  return false;
}

/* The headers of a call: its own, then those of the batch request it does not name itself. False when one is malformed or
 * they are too many. */
static bool se_batch_headers(const se_ctx_t *c, femu_slice_t head, femu_http1_req_t *out) {
  size_t at = 0U;
  femu_slice_t name, value;
  out->header_count = 0U;
  while (se_batch_header(head, &at, &name, &value)) {
    if (!femu_storage_batch_target_text(name.ptr, name.len) || name.len == 0U || !femu_storage_header_safe(value.ptr, value.len) ||
        out->header_count == FEMU_HTTP1_MAX_HEADERS) return false;
    if (!se_batch_sender_header(name)) out->headers[out->header_count++] = (femu_http_header_t){name, value};
  }
  const size_t own = out->header_count;
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_http_header_t h = c->req->headers[i];
    bool skip = se_batch_own_header(h.name);
    for (size_t j = 0U; j < own && !skip; j++) {
      skip = femu_svc_ieq(h.name.ptr, h.name.len, out->headers[j].name.ptr, out->headers[j].name.len);
    }
    if (skip) continue;
    if (out->header_count == FEMU_HTTP1_MAX_HEADERS) return false;
    out->headers[out->header_count++] = h;
  }
  return true;
}

/* Reads the `application/http` text of one part into a request; false when it is not a call a batch may hold. */
static bool se_batch_request(se_ctx_t *c, femu_slice_t text, femu_http1_req_t *out) {
  femu_slice_t head, body;
  se_batch_split(text, &head, &body);
  size_t end = femu_svc_find(head.ptr, 0U, head.len, '\n');
  femu_slice_t line = femu_text_trim(femu_slice_from_bytes(head.ptr, end));
  size_t m = femu_svc_find(line.ptr, 0U, line.len, ' ');
  if (m == line.len) return false;
  size_t t = femu_svc_find(line.ptr, m + 1U, line.len, ' ');
  if (t < line.len && !femu_svc_prefix(line.ptr + t, line.len - t, (const uint8_t *)" HTTP/1.", 8U)) return false;
  femu_slice_t target = femu_slice_from_bytes(line.ptr + m + 1U, t - m - 1U);
  size_t path = femu_storage_batch_path(target.ptr, target.len);
  target = femu_slice_from_bytes(target.ptr + path, target.len - path);
  path = se_surplus_slashes(target);
  target = femu_slice_from_bytes(target.ptr + path, target.len - path);
  size_t q = femu_svc_find(target.ptr, 0U, target.len, '?');
  *out = *c->req;
  out->method = femu_slice_from_bytes(line.ptr, m);
  out->target = target;
  out->path_raw = femu_slice_from_bytes(target.ptr, q);
  out->query_raw = q < target.len ? femu_slice_from_bytes(target.ptr + q + 1U, target.len - q - 1U) : femu_slice_from_cstr("");
  femu_qparams_t query;
  femu_slice_t alt = femu_slice_from_cstr("");
  femu_svc_parse_qparams(out->query_raw, c->arena, &query);
  bool media = femu_svc_get_qparam(&query, "alt", &alt) && se_is(alt, "media");
  static const char k_api[] = "/storage/v1/";
  if (!femu_storage_batch_call(femu_storage_method_code(out->method.ptr, m), femu_storage_batch_target_text(target.ptr, target.len),
                               femu_svc_prefix(out->path_raw.ptr, q, (const uint8_t *)k_api, sizeof(k_api) - 1U), media)) {
    return false;
  }
  size_t next = end < head.len ? end + 1U : end;
  if (!se_batch_headers(c, femu_slice_from_bytes(head.ptr + next, head.len - next), out)) return false;
  femu_slice_t length;
  uint64_t bytes = 0ULL;
  if (femu_http1_get_header(out, "content-length", &length)) {
    if (!femu_svc_parse_u64_strict(length, &bytes) || bytes > (uint64_t)body.len) return false;
    body.len = (size_t)bytes;
  }
  out->body = body;
  return true;
}

/* Answers one call through the listener's own entry point, so its App Check, credentials and bucket checks are those of a
 * request sent alone, and appends the answer. */
static void se_batch_call(se_ctx_t *c, femu_slice_t part, femu_http1_req_t *sub, femu_sbuf_t *b) {
  femu_slice_t head, text, name, value, id = femu_slice_from_cstr(""), body = femu_slice_from_bytes(NULL, 0U);
  se_batch_split(part, &head, &text);
  bool http = false, safe = true;
  for (size_t at = 0U; se_batch_header(head, &at, &name, &value);) {
    if (ascii_ieq_cstr(name, "content-type")) {
      size_t semi = femu_svc_find(value.ptr, 0U, value.len, ';');
      http = ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(value.ptr, semi)), "application/http");
    } else if (ascii_ieq_cstr(name, "content-id")) {
      safe = femu_storage_header_safe(value.ptr, value.len);
      if (safe) id = value;
    }
  }
  uint16_t status = 500U;
  const char *reason = "Internal Server Error", *ct = NULL;
  const femu_http_header_t *headers = NULL;
  size_t count = 0U;
  if (http && safe && se_batch_request(c, text, sub)) {
    (void)femu_storage_serve_http1(c->svc, sub, c->project, c->now, c->arena, &status, &reason, &ct, &headers, &count, &body, c->emu);
  } else {
    (void)se_gcs_err(c, 400U, femu_slice_from_cstr("A batch part must be an application/http request to /storage/v1/ without media."),
                     "badRequest");
    status = *c->status;
    reason = *c->reason;
    ct = *c->ct;
    body = *c->body;
  }
  (void)femu_sbuf_puts(b, "Content-Type: application/http\r\n");
  if (id.len > 0U) {
    bool angled = id.ptr[0] == '<';
    (void)femu_sbuf_puts(b, angled ? "Content-ID: <response-" : "Content-ID: response-");
    (void)femu_sbuf_put(b, id.ptr + (angled ? 1U : 0U), id.len - (angled ? 1U : 0U));
    (void)femu_sbuf_puts(b, "\r\n");
  }
  char line[96];
  int n = snprintf(line, sizeof(line), "\r\nHTTP/1.1 %u %s\r\n", (unsigned)status, reason);
  (void)femu_sbuf_put(b, line, femu_storage_format_length(n, sizeof(line)));
  for (size_t i = 0U; i < count; i++) {
    if (ascii_ieq_cstr(headers[i].name, "content-length")) continue;
    (void)femu_sbuf_put(b, headers[i].name.ptr, headers[i].name.len);
    (void)femu_sbuf_puts(b, ": ");
    (void)femu_sbuf_put(b, headers[i].value.ptr, headers[i].value.len);
    (void)femu_sbuf_puts(b, "\r\n");
  }
  if (ct != NULL) {
    (void)femu_sbuf_puts(b, "Content-Type: ");
    (void)femu_sbuf_puts(b, ct);
    (void)femu_sbuf_puts(b, "\r\n");
  }
  n = snprintf(line, sizeof(line), "Content-Length: %zu\r\n\r\n", body.len);
  (void)femu_sbuf_put(b, line, femu_storage_format_length(n, sizeof(line)));
  (void)femu_sbuf_put(b, body.ptr, body.len);
}

/* Up to 100 JSON API calls in one `multipart/mixed` request, answered in their order. Each stands alone: one that fails
 * leaves the others done, as in production. */
static bool se_batch(se_ctx_t *c) {
  femu_slice_t type = femu_slice_from_cstr(""), boundary;
  if (!se_gcs_expand(c)) return true;
  if (!se_hdr(c, "content-type", &type) || !extract_multipart_boundary(type, &boundary)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("A batch request must be multipart/mixed with a boundary."), "badRequest");
  }
  femu_slice_t body = c->req->body;
  uint32_t status = femu_storage_batch_status(body.len, 1U);
  if (status == 200U) status = femu_storage_batch_status(body.len, se_multipart_part_count(body, boundary));
  if (status == 413U) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("The batch request is larger than 10 MiB."), "uploadTooLarge");
  }
  if (status != 200U) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("A batch request must hold 1 to 100 complete parts."), "badRequest");
  }
  femu_http1_req_t *sub = (femu_http1_req_t *)femu_arena_alloc(c->arena, sizeof(*sub));
  femu_slice_t mark = se_fmt(c, "batch_%" PRIu64, c->svc->next_storage_gen);
  femu_slice_t answer_type = se_fmt(c, "multipart/mixed; boundary=%.*s", (int)mark.len, (const char *)mark.ptr);
  if (sub == NULL || mark.len == 0U || answer_type.len == 0U) return se_oom(c);
  uint8_t delim[80] = {'-', '-'};
  memcpy(delim + 2U, boundary.ptr, boundary.len); /* At most 70 bytes (femu_storage_boundary_value) */
  size_t dlen = 2U + boundary.len, at = 0U;
  femu_sbuf_t b;
  femu_sbuf_init_heap(&b, c->arena, 4096U);
  (void)se_find_delimiter(body, 0U, delim, dlen, &at);
  while (!femu_storage_closing_delimiter(body.ptr, at + dlen, body.len)) {
    size_t start = femu_svc_find(body.ptr, at + dlen, body.len, '\n'), next = 0U;
    if (start == body.len || !se_find_delimiter(body, start + 1U, delim, dlen, &next)) break;
    start++;
    size_t end = femu_storage_part_content_end(body.ptr, start, next, SIZE_MAX);
    if (end == SIZE_MAX) end = start; /* Two delimiters in a row: an empty part */
    (void)femu_sbuf_puts(&b, "--");
    (void)femu_sbuf_put(&b, mark.ptr, mark.len);
    (void)femu_sbuf_puts(&b, "\r\n");
    /* The output buffer owns a heap copy of each response before the part scratch is released. */
    const uint32_t checkpoint = 0x53424154U; /* SBAT */
    bool saved = femu_arena_checkpoint(c->arena, checkpoint);
    se_batch_call(c, femu_slice_from_bytes(body.ptr + start, end - start), sub, &b);
    if (saved) (void)femu_arena_restore(c->arena, checkpoint);
    (void)femu_sbuf_puts(&b, "\r\n");
    at = next;
  }
  (void)femu_sbuf_puts(&b, "--");
  (void)femu_sbuf_put(&b, mark.ptr, mark.len);
  (void)femu_sbuf_puts(&b, "--\r\n");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, 200U, (const char *)answer_type.ptr, out);
}

static bool se_route(se_ctx_t *c) {
  se_path_t p;
  if (!se_split_path(c, &p)) return se_plain_status(c, 400U);
  if (!se_override_method(c, &p)) return true;
  femu_slice_t method = c->req->method;
  if (!se_hdr_reserve(c, SE_HEADER_ROOM)) return se_oom(c);
  se_ac_classify(c, &p);
  if (p.count > SE_MAX_ROUTE_SEGMENTS) return se_fallthrough(c, &p);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool get = verb == 1U, post = verb == 4U, put = verb == 5U;

  /* The rules route is matched on the raw path, as the listener's control-token and body-size checks match it:
   * a percent-encoded or slash-padded spelling must not reach the handler past those checks. */
  if (put && se_is(c->req->path_raw, "/internal/setRules")) return se_set_rules(c);
  /* The calls of a batch pass the gates one by one. */
  if (post && p.count == 3U && se_seg_is(&p, 0U, "batch") && se_seg_is(&p, 1U, "storage") && se_seg_is(&p, 2U, "v1")) {
    return se_batch(c);
  }

  if (se_seg_is(&p, 0U, "v0")) {
    c->fb_dialect = true;
    if (p.count == 1U && get) {
      if (!se_ac_gate(c)) return true;
      return se_reply_json(c, 200U, femu_slice_from_cstr("{\"emulator\":\"storage\"}"));
    }
    if (p.count >= 4U && p.count <= 5U && se_seg_is(&p, 1U, "b") && se_seg_is(&p, 3U, "o")) {
      femu_slice_t bucket = p.seg[2];
      bool has_name = p.count == 5U;
      femu_slice_t name = has_name ? p.seg[4] : femu_slice_from_cstr("");
      uint32_t action = femu_storage_fb_route(verb, has_name, false);
      if (action != 0U) {
        se_shape(c, FEMU_ST_WIRE_FIREBASE, !has_name && get, has_name && get);
        se_gate(c, SE_SURFACE_FIREBASE, bucket, femu_slice_from_cstr(""), post || put);
        /* A resumable continuation belongs to a session whose start checked its bucket. */
        femu_slice_t command = femu_slice_from_cstr(""), id = femu_slice_from_cstr(""), unused;
        bool supplied = (post || put) && se_hdr(c, "x-goog-upload-command", &command);
        bool start = supplied && se_is(command, "start");
        bool create = supplied && !start && femu_svc_get_qparam(c->qp, "create_token", &unused);
        bool remove = supplied && !start && !create && femu_svc_get_qparam(c->qp, "delete_token", &unused);
        c->gate_continuation = femu_storage_continuation(verb, false, supplied, start, create, remove) &&
                               femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, false, id, bucket) != NULL;
        if (!se_principal(c, false)) return true;
        femu_slice_t query_name = femu_slice_from_cstr("");
        if (has_name && !get && femu_storage_empty_segment(name.ptr, name.len)) return se_prod_err(c, 400U, k_storage_empty_segment);
        if (!has_name && !get && femu_svc_get_qparam(c->qp, "name", &query_name) && femu_storage_empty_segment(query_name.ptr, query_name.len)) {
          return se_prod_err(c, 400U, k_storage_empty_segment);
        }
        if (femu_storage_bucket_violation(bucket) != NULL) {
          (void)se_names_ok(c, bucket, NULL);
          return true;
        }
        if (action == 1U) return se_fb_list(c, bucket);
        if (action == 2U) return se_fb_post(c, bucket, false, name);
        /* No stored object has such a name: the refusal names the fault, as an upload's does. */
        if ((action == 3U || action == 4U) && !se_no_control_name(c, bucket, name)) return true;
        if (action == 3U) return se_fb_get(c, bucket, name);
        if (action == 4U) return se_fb_delete(c, bucket, name);
        femu_slice_t override = femu_slice_from_cstr("");
        bool override_patch = put && se_hdr(c, "x-http-method-override", &override) && ascii_ieq_cstr(override, "patch");
        if (femu_storage_fb_route(verb, has_name, override_patch) == 5U) return se_fb_patch(c, bucket, name);
        return se_fb_post(c, bucket, true, name);
      }
    }
    return se_fallthrough(c, &p);
  }

  size_t base;
  bool canonical = se_seg_is(&p, 0U, "storage") && se_seg_is(&p, 1U, "v1") && se_seg_is(&p, 2U, "b");
  size_t n = femu_storage_resource_base(p.count, canonical, se_seg_is(&p, 0U, "b"), &base);
  if (n > 0U) {
    /* Both profiles list, create, read, patch and delete on the canonical spelling. Strict serves the whole resource on both. */
    uint32_t asked = femu_storage_bucket_request(c->strict, base == 2U, verb, n);
    if (asked == 1U) {
      /* Bucket collections retain their compact JSON framing. */
      se_shape(c, FEMU_ST_WIRE_NONE, false, false);
      if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
      return se_gcs_buckets(c);
    }
    if (asked != 0U) {
      se_shape(c, FEMU_ST_WIRE_GCS, false, get);
      if (!se_principal(c, true) || !se_gcs_fields(c) || !se_gcs_expand(c)) return true;
      return se_gcs_bucket(c, asked == 3U ? femu_slice_from_cstr("") : p.seg[base + 1U], asked == 3U);
    }
    if (n == 3U && get && se_seg_is(&p, base + 2U, "o")) {
      se_shape(c, FEMU_ST_WIRE_GCS, true, false);
      se_gate(c, SE_SURFACE_JSON, p.seg[base + 1U], femu_slice_from_cstr(""), false);
      if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
      if (!se_names_ok(c, p.seg[base + 1U], NULL)) return true;
      return se_gcs_list(c, p.seg[base + 1U]);
    }
    if (n >= 4U && se_seg_is(&p, base + 2U, "o")) return se_route_object(c, &p, base);
    return se_fallthrough(c, &p);
  }
  bool collection = se_seg_is(&p, 1U, "storage") && se_seg_is(&p, 2U, "v1") && se_seg_is(&p, 3U, "b") && se_seg_is(&p, 5U, "o");
  uint32_t transfer = femu_storage_transfer_route(verb, p.count, se_seg_is(&p, 0U, "download"), se_seg_is(&p, 0U, "upload"), collection);
  if (transfer == 1U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, true);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), false);
    if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
    if (!se_no_control_name(c, p.seg[4], p.seg[6])) return true;
    return se_gcs_object(c, p.seg[4], p.seg[6]);
  }
  if (transfer == 2U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), post || put);
    femu_slice_t id = femu_slice_from_cstr("");
    c->gate_continuation =
        femu_storage_continuation(verb, true, false, false, false, false) &&
        femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, true, id, p.seg[4]) != NULL;
    if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
    if (!se_names_ok(c, p.seg[4], NULL)) return true;
    return se_gcs_upload(c, p.seg[4]);
  }
  return se_fallthrough(c, &p);
}

/* --- Entry Point of the Storage Port --- */

#define SE_EXPOSED_HEADERS                                                                                   \
  "content-type,x-firebase-storage-version,X-Goog-Upload-Size-Received,x-goog-upload-url,x-goog-upload-command," \
  "x-gupload-uploadid,x-goog-upload-header-content-length,x-goog-upload-header-content-type,"                \
  "x-goog-upload-protocol,x-goog-upload-status,x-goog-upload-chunk-granularity,x-goog-upload-control-url"

/* --- Strict CORS (`storage_server.rs` `respond`, `bucket_cors_for`, `configured_preflight`, `with_bucket_cors`) --- */

/* `query_params(query).get(name)`: the last occurrence, form-decoded. */
static bool se_query_last_is(se_ctx_t *c, const char *name, const char *want) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return false;
  for (size_t i = q.count; i > 0U; i--) {
    if (se_is(q.names[i - 1U], name)) return se_is(q.values[i - 1U], want);
  }
  return false;
}

/* The bucket configuration with no rule: `unlisted_buckets_cors_none` stands for it on a bucket `storage.cors` does
 * not list. */
static const femu_storage_bucket_cors_t k_se_no_cors = {{NULL, 0U}, NULL, 0U};

/* `bucket_cors_for`: the configuration that decides an XML or Firebase media request's CORS under strict. */
static const femu_storage_bucket_cors_t *se_bucket_cors_for(se_ctx_t *c, const femu_storage_cors_route_t *r,
                                                              femu_storage_bucket_cors_t *dynamic) {
  bool media = r->firebase && se_query_last_is(c, "alt", "media");
  if (!femu_storage_bucket_cors_applies(c->strict, r->json_api_endpoint, r->json_api_route, r->has_bucket, r->firebase,
                                        media)) {
    return NULL;
  }
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, r->bucket, &conf)) return &k_se_no_cors;
  if (conf.cors != NULL) {
    char error[256];
    return femu_storage_parse_cors(c->arena, conf.cors, dynamic, error, sizeof(error)) ? dynamic : &k_se_no_cors;
  }
  const femu_storage_bucket_cors_t *cors = femu_storage_settings_cors(c->svc->storage_settings, r->bucket);
  if (cors == NULL && c->svc->profile.storage_cors_unlisted_none) return &k_se_no_cors;
  return cors;
}

/* Removes every answer header `drop` selects. */
static void se_drop_headers(se_ctx_t *c, uint32_t kind) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    bool drop = femu_storage_cors_header(c->hdrs[i].name.ptr, c->hdrs[i].name.len) == kind;
    size_t next = femu_storage_header_kept(kept, i, *c->hdr_cnt, drop);
    if (next != kept && kept != i) c->hdrs[kept] = c->hdrs[i];
    kept = next;
  }
  *c->hdr_cnt = kept;
}

/* `with_bucket_cors`: the answer's CORS headers replaced by `matched` (none when `count` is 0); a `Vary` already
 * naming `Origin` is not repeated. */
static void se_with_bucket_cors(se_ctx_t *c, const femu_storage_cors_headers_t *matched) {
  se_drop_headers(c, 1U);
  for (size_t i = 0U; matched != NULL && i < matched->count; i++) {
    bool repeated_vary = false;
    if (se_is(matched->name[i], "vary")) {
      for (size_t h = 0U; h < *c->hdr_cnt && !repeated_vary; h++) {
        if (!ascii_ieq_cstr(c->hdrs[h].name, "vary")) continue;
        femu_slice_t v = c->hdrs[h].value;
        for (size_t at = 0U; at <= v.len && !repeated_vary;) {
          size_t lo, hi;
          size_t end = femu_storage_list_item(v.ptr, at, v.len, &lo, &hi);
          repeated_vary = se_is(femu_slice_from_bytes(v.ptr + lo, hi - lo), "Origin");
          if (!femu_storage_delimiter_next(end, v.len, &at)) break;
        }
      }
    }
    if (repeated_vary) continue;
    se_hdr_put(c, matched->name[i], matched->value[i]);
  }
}

/* The JSON API's preflight answer (strict), whatever the bucket's configuration. */
static bool se_json_api_preflight(se_ctx_t *c, bool has_origin, femu_slice_t origin) {
  se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
  se_hdr_out(c, "access-control-allow-credentials", femu_slice_from_cstr("true"));
  se_hdr_out(c, "access-control-allow-methods", femu_slice_from_cstr("DELETE,GET,HEAD,PATCH,POST,PUT"));
  se_hdr_out(c, "access-control-max-age", femu_slice_from_cstr("3600"));
  if (has_origin) se_hdr_out(c, "access-control-allow-origin", origin);
  femu_slice_t requested;
  if (se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true)) {
    /* `split(',').map(str::trim).join(",")`. */
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, femu_storage_wire_size(1U, requested.len, 1U, SIZE_MAX));
    for (size_t at = 0U; at <= requested.len;) {
      size_t lo, hi;
      if (at > 0U) (void)femu_sbuf_put_byte(&b, ',');
      size_t end = femu_storage_list_item(requested.ptr, at, requested.len, &lo, &hi);
      (void)femu_sbuf_put(&b, requested.ptr + lo, hi - lo);
      if (!femu_storage_delimiter_next(end, requested.len, &at)) break;
    }
    femu_slice_t joined;
    if (!femu_sbuf_finish_arena(&b, &joined)) return se_oom(c);
    se_hdr_out(c, "access-control-allow-headers", joined);
  }
  return se_reply(c, 200U, "application/octet-stream", femu_slice_from_bytes(NULL, 0U));
}

/* `configured_preflight`: 200 with no body, the matching rule's headers, or only `Vary: Origin` when the bucket has
 * rules and none matches. The Firebase media route keeps reflecting the requested method and headers. */
static bool se_configured_preflight(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                    femu_slice_t origin, bool firebase) {
  se_hdr_out(c, "cache-control", femu_slice_from_cstr("private, max-age=0"));
  femu_slice_t method, requested = femu_slice_from_cstr("");
  bool has_method = se_hdr(c, "access-control-request-method", &method) && femu_storage_header_text(method.ptr, method.len, true);
  bool has_requested = se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true);
  if (has_origin && has_method) {
    femu_storage_cors_headers_t matched;
    if (femu_storage_cors_preflight(cors, origin, method, has_requested, requested, c->arena, &matched)) {
      for (size_t i = 0U; i < matched.count; i++) {
        bool methods = firebase && se_is(matched.name[i], "access-control-allow-methods");
        bool headers = firebase && se_is(matched.name[i], "access-control-allow-headers");
        bool names = headers && has_requested && femu_storage_names_any(requested.ptr, requested.len);
        uint32_t source = femu_storage_preflight_field(firebase, methods, headers, has_requested, names);
        if (source == 3U) continue;
        se_hdr_put(c, matched.name[i], source == 1U ? method : source == 2U ? requested : matched.value[i]);
      }
    } else if (cors->rule_count > 0U && !firebase) {
      se_hdr_out(c, "vary", femu_slice_from_cstr("Origin"));
    }
  }
  return se_reply(c, 200U, "text/html; charset=UTF-8", femu_slice_from_bytes(NULL, 0U));
}

/* Whether the answer's body is a JSON object with an `etag` member. */
static bool se_body_has_etag(se_ctx_t *c) {
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, *c->body);
  if (copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  return femu_json_object_get(&root, femu_slice_from_cstr("etag")) != NULL;
}

static bool se_answer_has(se_ctx_t *c, const char *name) {
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    if (ascii_ieq_cstr(c->hdrs[i].name, name)) return true;
  }
  return false;
}

/* The JSON API's CORS on an actual answer (strict): the origin, credentials, `Vary: Origin, X-Origin` and the headers
 * production exposes for this answer (recorded run-2: canonical spelling, alphabetical order). */
static void se_json_api_cors(se_ctx_t *c, femu_slice_t origin) {
  uint16_t status = *c->status;
  bool get = se_is(c->req->method, "GET");
  bool alt = get && status < 400U && se_query_last_is(c, "alt", "media");
  bool location = se_answer_has(c, "location");
  bool from_header = se_answer_has(c, "etag");
  bool from_body = !from_header && status == 200U && se_body_has_etag(c);
  bool media, etag, pragma;
  femu_slice_t exposed;
  if (femu_storage_exposure(get, status, alt, location, from_header, from_body, &media, &etag, &pragma)) {
    exposed = femu_slice_from_cstr("Cache-Control, Content-Type, Date, Expires, Pragma, Vary");
  } else {
    const struct {
      const char *name;
      bool present;
    } k_list[] = {{"Cache-Control", true},
                  {"Content-Disposition", media},
                  {"Content-Length", true},
                  {"Content-Type", true},
                  {"Date", true},
                  {"ETag", etag},
                  {"Expires", true},
                  {"Last-Modified", media},
                  {"Location", location},
                  {"Pragma", pragma},
                  {"Server", true},
                  {"Transfer-Encoding", true},
                  {"Vary", true},
                  {"X-GUploader-UploadID", true},
                  {"X-Goog-Gcs-Base-Ts", !location},
                  {"X-Goog-Generation", media},
                  {"X-Goog-Hash", media},
                  {"X-Goog-Metageneration", media},
                  {"X-Google-Trace", true}};
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 320U);
    bool first = true;
    for (size_t i = 0U; i < sizeof(k_list) / sizeof(k_list[0]); i++) {
      if (!k_list[i].present) continue;
      if (!first) (void)femu_sbuf_puts(&b, ", ");
      (void)femu_sbuf_puts(&b, k_list[i].name);
      first = false;
    }
    if (!femu_sbuf_finish_arena(&b, &exposed)) exposed = femu_slice_from_cstr("");
  }
  se_drop_headers(c, 2U);
  femu_storage_cors_headers_t h;
  memset(&h, 0, sizeof(h));
  h.name[0] = femu_slice_from_cstr("access-control-allow-origin");
  h.value[0] = origin;
  h.name[1] = femu_slice_from_cstr("access-control-allow-credentials");
  h.value[1] = femu_slice_from_cstr("true");
  h.name[2] = femu_slice_from_cstr("vary");
  h.value[2] = femu_slice_from_cstr("Origin, X-Origin");
  h.name[3] = femu_slice_from_cstr("access-control-expose-headers");
  h.value[3] = exposed;
  h.count = 4U;
  se_with_bucket_cors(c, &h);
}

/* A bucket configuration's CORS on an actual answer: the first rule matching the origin and method, else none. On the
 * XML API a wildcard expose list names the standard headers production adds (recorded C5). */
static void se_apply_bucket_cors(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                 femu_slice_t origin, bool firebase) {
  femu_storage_cors_headers_t matched;
  bool hit = has_origin && femu_storage_cors_actual(cors, origin, c->head ? femu_slice_from_cstr("HEAD") : c->req->method,
                                                     c->arena, &matched);
  uint32_t response = femu_storage_bucket_response(has_origin, hit, firebase);
  if (response == 2U) {
    for (size_t i = 0U; i < matched.count; i++) {
      if (se_is(matched.name[i], "access-control-expose-headers") && se_is(matched.value[i], "*")) {
        matched.value[i] = femu_slice_from_cstr(
            "*, Content-Length, Date, Server, Transfer-Encoding, X-GUploader-UploadID, X-Google-Trace");
      }
    }
  }
  se_with_bucket_cors(c, response == 0U ? NULL : &matched);
}

_Static_assert(ST_PATH_FB_V0 == 2 && ST_PATH_GCS_OBJ == 3 && ST_PATH_GCS_UPLOAD == 4 && ST_PATH_GCS_DOWNLOAD == 5, "path kinds");

/* Shared listeners must use the same bucket configuration and generation history. */
bool femu_storage_request_needs_storage_handler(const femu_services_t *svc, const femu_http1_req_t *req,
                                                femu_arena_t *arena) {
  uint32_t method = femu_storage_method_code(req->method.ptr, req->method.len);
  bool head = se_is(req->method, "HEAD");
  if (!head && method == 0U) return false;
  /* Match the bucket collection as well as individual resources. Let the handler
   * decode the object name once, including for copy and rewrite requests. */
  if (!head && (se_is(req->path_raw, "/storage/v1/b") ||
                femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/storage/v1/b/", 14U) ||
                femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/b/", 3U))) {
    return femu_storage_handler_kind(method, ST_PATH_GCS_OBJ, true, false) == 1U;
  }
  femu_slice_t bucket, name;
  st_path_kind_t path = classify_storage_path(req->path_raw, arena, &bucket, &name);
  if (head) return femu_storage_shared_head((uint32_t)path, name.len);
  bool selected = false;
  if (req->query_raw.len && (path == ST_PATH_GCS_UPLOAD || (name.len && path == ST_PATH_GCS_DOWNLOAD))) {
    femu_st_query_t query;
    if (!femu_storage_query_occurrences(req->query_raw, arena, &query)) return true;
    size_t at = femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("fields"));
    bool dl_alt_media = path == ST_PATH_GCS_DOWNLOAD &&
                        femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("alt")) < query.count;
    bool transfer = path == ST_PATH_GCS_DOWNLOAD ? (method == 1U && !dl_alt_media) : !name.len && method >= 3U && method <= 5U;
    if (transfer && at < query.count && query.values[at].len) return true;
    if (path == ST_PATH_GCS_DOWNLOAD) {
      selected = femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("generation")) != query.count;
    }
  }
  uint32_t kind = femu_storage_handler_kind(method, (uint32_t)path, name.len == 0U, selected);
  if (kind == 3U) {
    /* Preserve inline uploads on legacy buckets. A stored bucket configuration
     * can enable versioning, and percent-encoded bucket names must decode consistently. */
    if (svc->profile.storage_spill_object_bytes != 0U || req->body.len > FEMU_STORAGE_SHARED_BODY_BYTES ||
        memchr(bucket.ptr, '%', bucket.len) != NULL) return true;
    femu_slice_t config_key, config;
    return !femu_st_bucket_conf_key(bucket, arena, &config_key) || femu_btree_get(&svc->storage_store, config_key, &config);
  }
  if (kind != 2U) return kind == 1U;
  femu_slice_t key;
  femu_btree_attachment_t *attachment;
  const femu_cow_btree_t *store = &svc->storage_store;
  return build_storage_key(bucket, name, arena, &key) &&
         femu_btree_get_attached(store, key, NULL, &attachment) && attachment != NULL;
}

/* The request with one leading slash when a JSON API path has more: routing, credentials, App Check and CORS then all read
 * the same path. NULL: out of memory. */
static const femu_http1_req_t *se_one_slash(const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_slice_t path = req->path_raw;
  size_t surplus = se_surplus_slashes(path);
  if (surplus == 0U) return req;
  femu_http1_req_t *copy = (femu_http1_req_t *)femu_arena_alloc(arena, sizeof(*copy));
  if (copy == NULL) return NULL;
  *copy = *req;
  copy->path_raw = femu_slice_from_bytes(path.ptr + surplus, path.len - surplus);
  return copy;
}

/* Hands the answer's headers out, or a 500 when one of them had no memory. */
static bool se_finish_headers(se_ctx_t *c, const femu_http_header_t **out_headers) {
  if (c->hdr_oom) (void)se_oom(c);
  *out_headers = c->hdrs;
  return true;
}

bool femu_storage_serve_http1(femu_services_t *svc,
                              const femu_http1_req_t *req,
                              femu_slice_t default_project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              const femu_http_header_t **out_headers,
                              size_t *out_header_count,
                              femu_slice_t *out_body,
                              bool dedicated_storage_port) {
  femu_qparams_t qp;
  femu_svc_parse_qparams(req->query_raw, arena, &qp);
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.req = req;
  c.qp = &qp;
  c.project = default_project_id;
  c.now = now;
  c.arena = arena;
  c.emu = dedicated_storage_port;
  c.status = out_status;
  c.reason = out_reason;
  c.ct = out_content_type;
  c.hdr_cnt = out_header_count;
  c.body = out_body;
  *out_headers = NULL;
  *out_header_count = 0U;
  const femu_http1_req_t *canonical = se_one_slash(req, arena);
  if (canonical == NULL) return se_oom(&c);
  req = canonical;
  c.req = canonical;
  c.host = femu_slice_from_cstr("127.0.0.1");
  femu_slice_t host = {0};
  bool has_host = se_hdr(&c, "host", &host);
  bool safe_host = has_host && host.len > 0U && host.len <= 255U && femu_storage_header_safe(host.ptr, host.len);
  if (femu_storage_accept_host(has_host, host.len, safe_host)) c.host = host;

  femu_slice_t origin = femu_slice_from_cstr("");
  bool has_origin = se_hdr(&c, "origin", &origin);
  /* A browser origin is served only when it is a loopback one, by the reference's rule (`loopback.rs`
   * `origin_is_local`), the one the server's gate applies first. Several `Origin` headers are refused outright: judging
   * one of them would let the other through unjudged. */
  size_t origin_count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (ascii_ieq_cstr(req->headers[i].name, "origin")) origin_count++;
  }
  if (femu_storage_bad_origin(origin_count, has_origin, has_origin && origin_count <= 1U && femu_origin_is_loopback(origin))) {
    return se_plain_text(&c, 403U, "forbidden origin");
  }
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  /* Production Google Front End refuses Storage URLs longer than 16 KiB (> 16,384 bytes) with 400 Bad Request. */
  size_t target_len = req->target.len > 0U ? req->target.len
                                           : (req->path_raw.len + (req->query_raw.len > 0U ? 1U + req->query_raw.len : 0U));
  if (c.strict && target_len > 16384U) {
    return se_plain_text(&c, 400U, "Bad Request");
  }
  /* Under strict, the JSON API's own CORS policy or the bucket's `storage.cors` decides the CORS headers. */
  femu_storage_cors_route_t cors_route;
  memset(&cors_route, 0, sizeof(cors_route));
  femu_slice_t cors_method = se_is(req->method, "HEAD") ? femu_slice_from_cstr("GET") : req->method;
  if (c.strict && !femu_storage_cors_route(cors_method, req->path_raw, arena, &cors_route)) return se_oom(&c);
  femu_storage_bucket_cors_t dynamic = {0};
  const femu_storage_bucket_cors_t *bucket_cors = se_bucket_cors_for(&c, &cors_route, &dynamic);
  bool json_api_cors = c.strict && cors_route.json_api_endpoint;
  if (se_is(req->method, "OPTIONS")) {
    femu_slice_t requested;
    bool rules_route = se_is(req->path_raw, "/internal/setRules");
    uint32_t kind = femu_storage_preflight_kind(json_api_cors, bucket_cors != NULL, rules_route);
    if (kind == 1U || kind == 2U) {
      if (kind == 1U) (void)se_json_api_preflight(&c, has_origin, origin);
      else (void)se_configured_preflight(&c, bucket_cors, has_origin, origin, cors_route.firebase);
      return se_finish_headers(&c, out_headers);
    }
    se_hdr_out(&c, "access-control-allow-methods",
               femu_slice_from_cstr(kind == 3U ? "GET,HEAD,PATCH,POST,DELETE" : "GET,HEAD,PUT,PATCH,POST,DELETE"));
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin, Access-Control-Request-Headers"));
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    if (se_hdr(&c, "access-control-request-headers", &requested) && femu_storage_header_safe(requested.ptr, requested.len)) {
      se_hdr_out(&c, "access-control-allow-headers", requested);
    }
    (void)se_reply(&c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
    return se_finish_headers(&c, out_headers);
  }
  c.shape.method = req->method;
  c.shape.has_origin = has_origin;
  c.shape.origin = origin;
  c.shape.now_unix_seconds = (int64_t)(femu_i128_to_native(now) / (__int128)1000000000);
  storage_expire_uploads(svc, now);
  (void)se_route(&c);
  if (femu_storage_note_success(c.note_bucket.len, c.note_bucket.len == 0U ? 0U : *out_status)) se_note_undeclared_bucket(&c, c.note_bucket);
  bool framed = false;
  uint32_t frame = femu_storage_frame_policy(c.strict, se_is(req->path_raw, "/internal/setRules"), c.ac_denied, c.invalid_bucket_refused);
  if (frame != 0U) {
    /* `production_framing`, then `frame` for a request shape the recordings cover. */
    if (!se_hdr_reserve(&c, FEMU_ST_FRAME_MAX_HEADERS)) return se_finish_headers(&c, out_headers);
    femu_st_answer_t answer = {out_status, out_content_type, c.hdrs, out_header_count, c.hdr_cap, out_body};
    /* App Check and invalid bucket refusals return before production_framing but still pass through frame. */
    if (frame == 2U) femu_storage_production_charset(!c.fb_dialect, &answer, arena);
    framed = femu_storage_production_frame(&c.shape, &answer, arena);
  }
  /* Production ETags need the full object, including generation and metageneration. */
  if (c.project_json && *out_status < 300U && !femu_st_fields_project(*out_body, c.fields, arena, out_body))
    (void)se_oom(&c);
  /* The server's stamps on an answer not framed with production's header set (reference `storage_server::serve`,
   * `cors`). Strict stamps every such answer, `Origin` or not, with `nosniff` too; the emulator profile keeps its
   * stamps on a browser request only. */
  bool nosniff, fallback;
  uint32_t source = femu_storage_response_cors(framed, c.strict, has_origin, bucket_cors != NULL, json_api_cors,
                                              json_api_cors ? *out_status : 0U, c.session_origin.len, &nosniff, &fallback);
  if (nosniff) se_hdr_out(&c, "x-content-type-options", femu_slice_from_cstr("nosniff"));
  if (fallback) {
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin"));
  }
  /* A cancelled session's 499 is answered for the origin that started it, whatever this request names. */
  if (source == 2U) {
    se_json_api_cors(&c, c.session_origin);
  } else if (source == 1U) {
    se_json_api_cors(&c, origin);
  }
  if (bucket_cors != NULL) se_apply_bucket_cors(&c, bucket_cors, has_origin, origin, cors_route.firebase);
  return se_finish_headers(&c, out_headers);
}

/* --- Control Plane: Storage Ruleset --- */

static bool st_rules_route_reply(uint16_t status,
                                 femu_slice_t body,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  *out_status = status;
  *out_reason = k_se_reason_phrases[femu_storage_reason_index(femu_storage_rule_status(status))];
  *out_content_type = "application/json";
  *out_body = body;
  return true;
}

bool femu_storage_handle_rules_route(femu_services_t *svc,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
#define ST_RULES_REPLY(status, lit) \
  st_rules_route_reply((status), femu_slice_from_cstr(lit), out_status, out_reason, out_content_type, out_body)
  bool get = femu_slice_eq(method, femu_slice_from_cstr("GET"));
  bool remove = !get && femu_slice_eq(method, femu_slice_from_cstr("DELETE"));
  bool put = !get && !remove && femu_slice_eq(method, femu_slice_from_cstr("PUT"));
  bool targeted = get && svc->storage_targets != NULL;
  uint32_t action = femu_storage_rule_action(get, remove, put, targeted, get && !targeted && svc->storage_rules != NULL);
  if (action >= 1U && action <= 3U) {
    if (action == 1U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":true,\"source\":null,\"targeted\":true}");
    }
    if (action == 2U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":false,\"source\":null,\"targeted\":false}");
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, femu_storage_wire_size(64U, svc->storage_rules_source_len, 1U, SIZE_MAX));
    (void)femu_sbuf_puts(&b, "{\"loaded\":true,\"source\":");
    (void)femu_sbuf_put_json_str(
        &b, femu_slice_from_bytes((const uint8_t *)svc->storage_rules_source, svc->storage_rules_source_len));
    (void)femu_sbuf_puts(&b, ",\"targeted\":false}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return ST_RULES_REPLY(500U, "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return st_rules_route_reply(200U, out, out_status, out_reason, out_content_type, out_body);
  }
  if (action == 4U) {
    (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
    return ST_RULES_REPLY(200U, "{\"loaded\":false}");
  }
  if (action == 0U) {
    return ST_RULES_REPLY(404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
  }
  femu_json_val_t root;
  const femu_json_val_t *src = NULL;
  if (femu_json_parse(body, arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
    src = femu_json_object_get(&root, femu_slice_from_cstr("source"));
  }
  bool supplied = src != NULL && src->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(true, supplied, supplied ? src->u.str_val.len : 0U);
  if (text == 1U) {
    return ST_RULES_REPLY(400U, "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}");
  }
  /* An empty source is not a ruleset (DELETE unloads). */
  uint32_t line = 0U, col = 0U;
  femu_cel_err_t cerr = text == 2U
                            ? FEMU_CEL_ERR_SYNTAX
                            : femu_services_set_storage_rules(svc, src->u.str_val, &line, &col);
  if (cerr != FEMU_CEL_OK) {
    char msg[160];
    (void)snprintf(msg, sizeof(msg),
                   "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : rules do not parse: line %u, column %u\"}}", (unsigned)line,
                   (unsigned)col);
    return st_rules_route_reply(400U, femu_svc_arena_dup(arena, femu_slice_from_cstr(msg)), out_status, out_reason,
                                out_content_type, out_body);
  }
  return ST_RULES_REPLY(200U, "{\"loaded\":true}");
#undef ST_RULES_REPLY
}

static bool st_default_bucket_project(femu_slice_t bucket, femu_slice_t *out_proj) {
  static const char *const k_suffixes[] = {".appspot.com", ".firebasestorage.app"};
  for (size_t i = 0U; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); i++) {
    size_t n = strlen(k_suffixes[i]);
    if (!femu_fs_proper_suffix(bucket.ptr, bucket.len, (const uint8_t *)k_suffixes[i], n)) continue;
    *out_proj = femu_slice_from_bytes(bucket.ptr, bucket.len - n);
    return true;
  }
  return false;
}

bool femu_storage_managed_bucket_exists(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                        femu_arena_t *arena) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  uint32_t scope = femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project),
                                              def || femu_storage_bucket_violation(bucket) == NULL, true);
  if (scope != 2U) return scope == 1U;
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  return se_bucket_exists(&c, bucket);
}

/* Atomic CoW-forked managed Storage batch put: validates every object against object size limit and
 * cumulative `storage.maxStoredBytes`, archives replaced live generations when bucket versioning is enabled,
 * and adopts the forked B-tree only if every object succeeds so a mid-export failure never corrupts an existing
 * backup. */
static bool se_restore_metadata(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc) {
  /* An existing generation predates any later change to the bucket default. */
  m->event_hold = 0U;
  if (se_apply_patch(c, m, doc, SE_PATCH_RESTORE)) return false;
  const char *keys[] = {"generation", "metageneration", "size"};
  uint64_t *numbers[] = {&m->generation, &m->metageneration, &m->size};
  for (size_t i = 0; i < 3; ++i) {
    const femu_json_val_t *v = femu_json_object_get(doc, femu_slice_from_cstr(keys[i]));
    if (!v) continue;
    int64_t value = v->kind == FEMU_JSON_INT64 ? v->u.int64_val : 0;
    uint64_t n;
    if (!femu_storage_restore_number(v->kind, value, i == 2U, m->size, &n)) return false;
    *numbers[i] = n;
  }
  const femu_json_val_t *count = femu_json_object_get(doc, femu_slice_from_cstr("componentCount"));
  if (count) {
    if (count->kind != FEMU_JSON_INT64 || count->u.int64_val < 1 || count->u.int64_val > INT32_MAX) return false;
    m->component_count = (uint64_t)count->u.int64_val;
    m->md5_b64 = (femu_slice_t){0};
  }
  se_patch_text(doc, "eventHoldReleased", false, &m->event_hold_released);
  se_patch_text(doc, "timeCreated", false, &m->time_created);
  se_patch_text(doc, "updated", false, &m->updated);
  /* A saved class overrides the bucket default. Ignore unsafe legacy values. */
  const femu_json_val_t *class = femu_json_object_get(doc, femu_slice_from_cstr("storageClass"));
  if (class != NULL && class->kind == FEMU_JSON_STRING && femu_storage_class_token(class->u.str_val.ptr, class->u.str_val.len)) {
    m->storage_class = class->u.str_val;
  }
  const femu_json_val_t *tokens = femu_json_object_get(doc, femu_slice_from_cstr("downloadTokens"));
  if (!tokens) return true;
  if (tokens->kind != FEMU_JSON_ARRAY) return false;
  uint8_t *joined = femu_arena_alloc(c->arena, SE_MAX_CUSTOM_METADATA_BYTES);
  if (!joined) return false;
  size_t used = 0;
  for (size_t i = 0; i < tokens->u.array_val.count; ++i) {
    const femu_json_val_t *token = &tokens->u.array_val.items[i];
    if (token->kind != FEMU_JSON_STRING) return false;
    size_t at;
    size_t next = femu_storage_join_token(used, i != 0U, token->u.str_val.len, &at);
    if (next == 0U) return false;
    if (at != used) joined[used] = ',';
    femu_storage_restore_copy(joined, at, token->u.str_val.ptr, token->u.str_val.len);
    used = next;
  }
  m->download_tokens = femu_slice_from_bytes(joined, used);
  return true;
}

static bool se_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena, const femu_json_val_t *metadata) {
  if (femu_storage_bucket_violation(bucket) != NULL) return false;
  if (count == 0U) return true;
  uint64_t obj_limit = femu_storage_object_limit(&svc->profile);
  for (size_t i = 0U; i < count; i++) {
    uint32_t item = femu_storage_managed_item(se_object_name_violation(object_names[i]) == NULL, (uint64_t)bodies[i].len, obj_limit, i != 0U);
    if (item == 0U) return false;
    if (item == 1U) continue;
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(object_names[i], object_names[j])) return false;
    }
  }
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.now = now;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;

  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(&c, bucket, &conf)) return false;

  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_btree_fork_view(&svc->storage_store, &staged);
  uint64_t saved_gen = svc->next_storage_gen;
  uint64_t stored_limit = svc->profile.storage_max_stored_bytes;
  size_t written = 0U;
  for (; written < count; written++) {
    size_t i = written;
    se_obj_meta_t m;
    memset(&m, 0, sizeof(m));
    m.bucket = bucket;
    m.name = object_names[i];
    m.content_type = femu_slice_from_cstr("application/octet-stream");
    if (!se_finish_new(&c, &m, bodies[i]) || (metadata && !se_restore_metadata(&c, &m, metadata))) {
      break;
    }
    femu_slice_t key, stored;
    if (!build_storage_key(m.bucket, m.name, arena, &key) || !se_serialize_stored(&m, arena, &stored)) {
      break;
    }
    bool archive = false;
    se_obj_meta_t archived;
    femu_slice_t version_key = {0}, version_record = {0};
    femu_slice_t ref;
    femu_btree_attachment_t *attachment = NULL;
    if (femu_btree_get_attached(&staged, key, &ref, &attachment)) {
      femu_slice_t copy = femu_svc_arena_dup(arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
      se_obj_meta_t prev;
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, arena, root) != FEMU_JSON_OK ||
          !se_extract_stored_meta(m.bucket, m.name, root, arena, &prev)) {
        break;
      }
      prev.blob = (se_blob_t *)attachment;
      if (femu_storage_hold(prev.temporary_hold, prev.event_hold)) break;
      if (conf.versioning > 0 && prev.generation != m.generation) {
        if (!se_prepare_archive(&c, &prev, &archived, &version_key, &version_record)) {
          break;
        }
        archive = true;
      }
    }
    uint32_t quota = femu_storage_quota_mode(stored_limit, archive, true);
    if (quota != 0U) {
      uint64_t freed = quota == 1U ? femu_storage_quota_key_size(&staged, key) : 0U;
      if (!femu_storage_quota_admits(stored_limit, femu_storage_quota_stored_bytes(&staged), freed, m.size)) {
        break;
      }
    }
    if (m.spill_bytes.len > 0U) {
      m.blob = se_blob_write(m.spill_bytes);
      if (m.blob == NULL) {
        break;
      }
    }
    bool ok = se_put_with_archive(&staged, key, stored, m.blob, version_key, version_record,
                                  archive ? archived.blob : NULL, archive, true, false);
    if (m.blob != NULL) se_blob_release(&m.blob->attachment);
    if (!ok) {
      break;
    }
    svc->next_storage_gen = femu_storage_batch_generation(svc->next_storage_gen, m.generation);
  }

  bool adopt;
  svc->next_storage_gen = femu_storage_batch_finish(written, count, saved_gen, svc->next_storage_gen, &adopt);
  if (adopt) femu_btree_adopt_fork(&svc->storage_store, &staged);
  else femu_btree_destroy(&staged);
  return adopt;
}

bool femu_storage_managed_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  if (femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project), true, false) == 0U) return false;
  return se_put_batch(svc, project, bucket, object_names, bodies, count, now, arena, NULL);
}

bool femu_storage_restore_object(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                 femu_slice_t name, femu_slice_t body, const femu_json_val_t *metadata,
                                 femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t key, previous;
  return build_storage_key(bucket, name, arena, &key) && !femu_btree_get(&svc->storage_store, key, &previous) &&
         se_put_batch(svc, project, bucket, &name, &body, 1, now, arena, metadata);
}

bool femu_storage_managed_get(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket, femu_slice_t object_name,
                              uint64_t max_bytes, femu_arena_t *arena, femu_slice_t *out_bytes, bool *out_found,
                              bool *out_too_large) {
  *out_bytes = femu_slice_from_bytes(NULL, 0U);
  *out_found = false;
  if (out_too_large != NULL) *out_too_large = false;
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(&c, false, 0ULL, bucket, object_name, &m, &found)) return false;
  bool large;
  if (!femu_storage_managed_read(found, found ? m.size : 0ULL, max_bytes, &large)) {
    *out_found = found;
    if (out_too_large != NULL) *out_too_large = large;
    return true;
  }
  if (!se_object_bytes(&c, &m, out_bytes)) return false;
  *out_found = true;
  return true;
}
