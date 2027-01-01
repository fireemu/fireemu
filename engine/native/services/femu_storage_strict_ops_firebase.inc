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
