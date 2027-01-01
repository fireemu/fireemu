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
