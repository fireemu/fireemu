_Static_assert(FEMU_AGG_COUNT == 1 && FEMU_AGG_SUM == 2 && FEMU_AGG_AVG == 3, "Aggregate operand tags");

/* A projection with no paths keeps no field; `__name__` in a projection contributes none. */
static bool apply_query_projection(const femu_structured_query_t *q,
                                   uint32_t projection,
                                   const femu_value_t *src_map,
                                   femu_arena_t *arena,
                                   femu_value_t *out_map) {
  if (src_map->kind == FEMU_VAL_BYTES) {
    *out_map = *src_map;
    return true;
  }
  if (projection == 1U) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->kind = FEMU_VAL_MAP;
    return true;
  }
  return apply_projection_mask(src_map, &q->select_mask, arena, out_map);
}

/* PartitionQuery checks the same effective order and cursor arity before planning, even on an empty page. */
static femu_svc_err_t fs_prepare_query_order(femu_services_t *svc,
                                             femu_slice_t project,
                                             femu_slice_t database,
                                             const femu_structured_query_t *query,
                                             femu_arena_t *arena,
                                             femu_query_order_t **out_orders,
                                             size_t *out_count) {
  /* Build effective `orderBy` (`query.rs:782`):
   * 1. Explicit `query->order_by` clauses.
   * 2. Implicit distinct inequality fields (`<, <=, >, >=, !=, NOT_IN, IS_NOT_NULL, IS_NOT_NAN`)
   *    in canonical `FieldPath` order (excluding `__name__`), inheriting `last_desc`.
   * 3. Trailing `__name__` tiebreaker inheriting `last_desc` if not already present. */
  /* No bound on either count (the reference has none): the array holds them all. */
  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  size_t capacity = femu_fs_query_order_capacity(query->order_count, ineq_cnt, 1U, SIZE_MAX / sizeof(femu_query_order_t));
  if (capacity == 0U) return FEMU_SVC_ERR_OOM;
  femu_query_order_t *eff_orders =
      (femu_query_order_t *)femu_arena_alloc(arena, capacity * sizeof(femu_query_order_t));
  if (eff_orders == NULL) return FEMU_SVC_ERR_OOM;
  size_t eff_cnt = 0U;
  size_t first_name = SIZE_MAX;
  for (size_t i = 0U; i < query->order_count; i++) {
    eff_orders[eff_cnt++] = query->order_by[i];
    femu_slice_t path = query->order_by[i].field_path;
    if (first_name == SIZE_MAX && path.len != 0U && femu_fs_query_name(path.ptr, path.len)) first_name = i;
  }
  // tmt:ignore[comparison-boundary] eff_cnt >= 0 only reads before eff_orders when there is no explicit order
  bool last_desc = (eff_cnt > 0U) ? eff_orders[eff_cnt - 1U].descending : false;

  for (size_t i = 0U; i < ineq_cnt; i++) {
    if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
    bool already = false;
    for (size_t k = 0U; k < query->order_count; k++) {
      if (cmp_field_path_canonical(query->order_by[k].field_path, ineq_fps[i]) == 0) {
        already = true;
        break;
      }
    }
    if (!already) {
      eff_orders[eff_cnt].field_path = ineq_fps[i];
      eff_orders[eff_cnt].descending = last_desc;
      eff_cnt++;
    }
  }

  uint32_t key_position = femu_fs_query_key_position(first_name, eff_cnt);
  if (key_position == 1U) {
    eff_orders[eff_cnt].field_path = femu_slice_from_cstr("__name__");
    eff_orders[eff_cnt].descending = last_desc;
    eff_cnt++;
  } else if (key_position == 2U && !query->fields_after_key) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
  }

  {
    /* Production positions a cursor against the explicit order only; the emulator profile counts the implied order
     * as well (reference `query.rs` canonicalize). */
    const char *foreign = fs_cursor_key_refusal(query, eff_orders, eff_cnt, project, database);
    if (foreign) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, foreign);
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    size_t arity = strict ? query->order_count : eff_cnt;
    if (!femu_fs_aggregate_cursor_fits(arity, query->start_at.present ? query->start_at.value_count : 0U,
                                      query->end_at.present ? query->end_at.value_count : 0U)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
    }
    if (strict) {
      const femu_query_cursor_t *const cursors[] = {&query->start_at, &query->end_at};
      for (size_t c = 0U; c < sizeof(cursors) / sizeof(cursors[0]); c++) {
        const femu_query_cursor_t *cursor = cursors[c];
        if (!cursor->present) continue;
        for (size_t i = 0U; i < cursor->value_count; i++) {
          if (!femu_slice_eq(eff_orders[i].field_path, femu_slice_from_cstr("__name__"))) continue;
          const char *refusal = fs_cursor_document_refusal(&cursor->values[i], arena);
          if (refusal) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, refusal);
        }
      }
    }
  }

  *out_orders = eff_orders;
  *out_count = eff_cnt;
  return FEMU_SVC_OK;
}

static bool fs_raw_map(const uint8_t *b, size_t at, size_t end, uint32_t depth, femu_arena_t *arena);

/* Whether decoding the stored value in [first, last) and encoding it again gives the same bytes. */
static bool fs_raw_value(const uint8_t *b, size_t first, size_t last, uint32_t depth, femu_arena_t *arena) {
  size_t body, start;
  uint32_t form = femu_fs_raw_form(b, first, last, &body);
  if (form <= 1U) return form == 1U;
  if (form == 2U) return femu_fs_raw_integer(b, body, last);
  if (femu_fs_raw_span(b, body, last, &start) != last) return false;
  if (form == 3U || (form == 4U && b[first] == 42U)) {
    return start == last || femu_utf8_validate(b + start, last - start);
  }
  if (form == 4U) return true;
  if (form == 5U) {
    /* A timestamp or a point is short, and its ranges and omitted zeros are the codec's to judge. */
    femu_value_t value = {0};
    if (fs_decode_pb_value(femu_slice_from_bytes(b + first, last - first), arena, &value) != FEMU_CODEC_OK) return false;
    svc_buf_t again;
    sbuf_init(&again, arena, 32U);
    bool same = encode_pb_value_mode(&again, &value, depth, false) && !again.oom && again.len == last - first &&
                memcmp(again.buf, b + first, again.len) == 0;
    sbuf_free(&again);
    return same;
  }
  if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
  if (form == 7U) return fs_raw_map(b, start, last, depth, arena);
  while (start < last) {
    size_t item, item_end;
    if (b[start] != 10U || (item_end = femu_fs_raw_span(b, start + 1U, last, &item)) == 0U ||
        !fs_raw_value(b, item, item_end, depth + 1U, arena)) return false;
    start = item_end;
  }
  return true;
}

/* The entries of a nested map: ascending keys that a stored document may hold, or the two entries of a vector. */
static bool fs_raw_map(const uint8_t *b, size_t at, size_t end, uint32_t depth, femu_arena_t *arena) {
  static const uint8_t type[] = "\x0a\x19\x0a\x08__type__\x12\x0d\x8a\x01\x0a__vector__";
  size_t key, key_end, value, last;
  if (end - at > sizeof(type) - 1U && memcmp(b + at, type, sizeof(type) - 1U) == 0) {
    at += sizeof(type) - 1U;
    last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value);
    size_t body, items;
    return last == end && key_end - key == 5U && memcmp(b + key, "value", 5U) == 0 &&
           femu_fs_raw_form(b, value, last, &body) == 6U && femu_fs_raw_span(b, body, last, &items) == last &&
           femu_fs_raw_doubles(b, items, last);
  }
  femu_slice_t before = {0};
  while (at < end) {
    if ((last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value)) == 0U) return false;
    femu_slice_t name = femu_slice_from_bytes(b + key, key_end - key);
    if ((before.ptr && femu_slice_cmp(before, name) >= 0) || (name.len && !femu_utf8_validate(name.ptr, name.len)) ||
        femu_fs_map_key_classify(name, value < last && b[value] == 16U) != 0U ||
        !fs_raw_value(b, value, last, depth + 1U, arena)) return false;
    before = name;
    at = last;
  }
  return true;
}

static bool fs_raw_wanted(femu_slice_t name, const femu_slice_t *mask, size_t count) {
  if (!mask) return true;
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(mask[i], name)) return true;
  }
  return false;
}

/* The stored entries of a row, or those the mask names, for `femu_fs_doc_to_pb` to copy. False leaves the row to the
 * decoder: its bytes are not the ones an encoder writes, or there is no memory for the selected ones. */
static bool fs_raw_row(femu_slice_t entries, bool validate_all, const femu_slice_t *mask, size_t mask_count, femu_arena_t *arena,
                       femu_value_t *out) {
  const uint8_t *b = entries.ptr;
  size_t kept = 0U, first = 0U, end = 0U, hits = 0U;
  femu_slice_t selected[8];
  size_t key, key_end, value, last;
  femu_slice_t before = {0};
  for (size_t at = 0U; at < entries.len; at = last) {
    if ((last = femu_fs_raw_entry(b, at, entries.len, &key, &key_end, &value)) == 0U) return false;
    femu_slice_t name = femu_slice_from_bytes(b + key, key_end - key);
    if (before.ptr && femu_slice_cmp(before, name) >= 0) return false;
    before = name;
    /* Stop mask lookups after all hits, but still reject duplicate or malformed suffixes. */
    bool wanted = !mask || (hits < mask_count && fs_raw_wanted(name, mask, mask_count));
    if ((wanted || validate_all) && !fs_raw_value(b, value, last, 0U, arena)) return false;
    if (!wanted) continue;
    if (mask) {
      if (hits < sizeof(selected) / sizeof(selected[0])) selected[hits] = femu_slice_from_bytes(b + at, last - at);
      hits++;
    }
    if (!kept) first = at;
    end = last;
    kept += last - at;
  }
  /* A contiguous projection borrows a single span, even if it starts after skipped fields. */
  if (end - first == kept) {
    if (first) b += first;
  } else {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, kept + 1U);
    if (!copy) return false;
    size_t size = 0U;
    if (hits <= sizeof(selected) / sizeof(selected[0])) {
      for (size_t i = 0U; i < hits; i++) {
        memcpy(copy + size, selected[i].ptr, selected[i].len);
        size += selected[i].len;
      }
    } else {
      for (size_t at = first; at < end; at = last) {
        last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value);
        if (!fs_raw_wanted(femu_slice_from_bytes(b + key, key_end - key), mask, mask_count)) continue;
        memcpy(copy + size, b + at, last - at);
        size += last - at;
      }
    }
    b = copy;
  }
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_VAL_BYTES;
  out->u.slice_val = femu_slice_from_bytes(b, kept);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  s_fs_query_raw_rows++;
#endif
  return true;
}

static void fs_prepare_scan(query_scan_ctx_t *ctx, bool fold, uint32_t prefix, bool borrow_rows, fs_fold_t *state, femu_arena_t *cache) {
  const femu_structured_query_t *query = ctx->q;
  size_t eff_cnt = ctx->eff_order_count;
  uint32_t mode = femu_fs_fold_mode(fold, query->start_at.present, query->end_at.present, prefix);
  ctx->existence_only = mode != 0U;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (!s_fs_query_reference)
#endif
  {
    /* Optional keys must never consume the request budget or set its sticky OOM flag. */
    if (query->where && femu_fs_default_budget(ctx->arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U) &&
        femu_arena_init_bounded(cache, 4096U, 64U * 1024U)) {
      fs_prepare_lists(query->where, cache, &ctx->lists);
    }
    if (mode == 2U) ctx->stream = state;
  }
  /* Aggregate normalization has already inserted every SUM/AVG operand into the effective order. */
  const femu_query_filter_t *filters = query->where;
  size_t filter_count = filters ? 1U : 0U;
  if (filters && (filters->kind == FEMU_FILTER_AND || filters->kind == FEMU_FILTER_OR)) {
    filter_count = filters->sub_count;
    filters = filters->subfilters;
  }
  size_t capacity = sizeof(ctx->wanted) / sizeof(ctx->wanted[0]);
  ctx->selective = !query->find_nearest.present && eff_cnt <= capacity && filter_count <= capacity - eff_cnt &&
                   (ctx->aggregate || borrow_rows || query->has_limit || query->offset || query->where ||
                    query->start_at.present || query->end_at.present);
  for (size_t i = 0U; ctx->selective && i < eff_cnt + filter_count; i++) {
    if (i >= eff_cnt && filters[i - eff_cnt].kind != FEMU_FILTER_FIELD && filters[i - eff_cnt].kind != FEMU_FILTER_UNARY) {
      ctx->selective = false;
      break;
    }
    femu_slice_t path = i < eff_cnt ? ctx->eff_orders[i].field_path : filters[i - eff_cnt].field_path;
    if (!path.len || memchr(path.ptr, '.', path.len) || memchr(path.ptr, '`', path.len)) ctx->selective = false;
    else if (!femu_fs_query_name(path.ptr, path.len)) ctx->wanted[ctx->wanted_count++] = path;
  }
  bool count_only = ctx->stream != NULL;
  for (size_t i = 0U; count_only && i < ctx->stream->count; i++) {
    if (ctx->stream->aggs[i].op != FEMU_AGG_COUNT) count_only = false;
  }
  ctx->count_without_fields = count_only && !query->where && !ctx->wanted_count && ctx->selective;
}

static femu_svc_err_t fs_consume_query(femu_services_t *svc,
                                       femu_slice_t project_id,
                                       femu_slice_t database_id,
                                       const femu_structured_query_t *query,
                                       const femu_cow_btree_t *read_tree_override,
                                       bool apply_select,
                                       const femu_cel_auth_t *auth,
                                       bool bypass_rules,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t **out_docs,
                                       size_t *out_count,
                                       size_t *out_skipped,
                                       bool aggregate,
                                       size_t explicit_order_count,
                                       bool skip_limits, bool borrow_rows, fs_fold_t *state) {
  if (svc == NULL || query == NULL || arena == NULL || out_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (out_docs != NULL) *out_docs = NULL;
  *out_count = 0U;
  if (out_skipped != NULL) *out_skipped = 0U;

  femu_svc_err_t shape_err = validate_structured_query_shape(svc, arena, query, project_id, database_id);
  if (shape_err != FEMU_SVC_OK) return shape_err;

  femu_svc_err_t fn_err = validate_find_nearest_clause(svc, query);
  if (fn_err != FEMU_SVC_OK) return fn_err;

  femu_query_order_t *eff_orders = NULL;
  size_t eff_cnt = 0U;
  femu_svc_err_t order_err = fs_prepare_query_order(svc, project_id, database_id, query, arena, &eff_orders, &eff_cnt);
  if (order_err != FEMU_SVC_OK) return order_err;

  if (!skip_limits) {
    uint8_t saved_warn_cnt = svc->observed_limit_warning_count;
    femu_svc_err_t lim_err = validate_structured_query_limits(svc, arena, query, explicit_order_count);
    if (lim_err != FEMU_SVC_OK) return lim_err;
    if (aggregate) svc->observed_limit_warning_count = saved_warn_cnt;
  }

  /* Authorize `list` from query constraints first (`rules.rs:1278`), independent of stored data or `offset`/`limit`! */
  femu_svc_err_t qauth_err = authorize_query_from_constraints(
      svc, project_id, database_id, query, read_tree_override, auth, bypass_rules, now, arena, false);
  if (qauth_err != FEMU_SVC_OK) {
    return qauth_err;
  }

  femu_slice_t start_key = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t end_key = femu_slice_from_bytes(NULL, 0U);
  if (query->start_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders, NULL,
                                   eff_cnt,
                                   NULL,
                                   query->start_at.values,
                                   query->start_at.value_count,
                                   arena,
                                   &start_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  if (query->end_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders, NULL,
                                   eff_cnt,
                                   NULL,
                                   query->end_at.values,
                                   query->end_at.value_count,
                                   arena,
                                   &end_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }

  /* A zero-capped aggregation needs the same validation and authorization, without reading documents. */
  if (out_docs == NULL) return FEMU_SVC_OK;

  /* Tight B+Tree prefix scan bounds over `"projects/{p}/databases/{db}/documents/..."`, in the arena: a parent path
   * and a collection id of up to 1500 bytes each fit. */
  const char *pfx;
  uint32_t prefix = femu_fs_query_scan_prefix(query->all_descendants, query->collection_id.len, query->parent_doc.len);
  if (prefix != 0U) {
    if (prefix == 2U) {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->parent_doc.len, (const char *)query->parent_doc.ptr, (int)query->collection_id.len,
                   (const char *)query->collection_id.ptr);
    } else {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->collection_id.len, (const char *)query->collection_id.ptr);
    }
  } else {
    pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/", (int)project_id.len, (const char *)project_id.ptr,
                 (int)database_id.len, (const char *)database_id.ptr);
  }
  if (pfx == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = strlen(pfx);
  if (n == 0U || n == SIZE_MAX) return FEMU_SVC_ERR_OOM;
  char *pfx_hi = (char *)femu_arena_alloc(arena, n + 1U);
  if (pfx_hi == NULL) return FEMU_SVC_ERR_OOM;
  memcpy(pfx_hi, pfx, n + 1U);
  pfx_hi[n - 1U] = '0'; /* `'/' + 1` */

  query_scan_ctx_t sctx;
  memset(&sctx, 0, sizeof(sctx));
  sctx.arena = arena;
  sctx.parent_rel = query->parent_doc;
  sctx.collection_id = query->collection_id;
  sctx.all_descendants = query->all_descendants;
  sctx.q = query;
  sctx.start_key = start_key;
  sctx.end_key = end_key;
  sctx.eff_orders = eff_orders;
  sctx.eff_order_count = eff_cnt;

  const femu_cow_btree_t *scan_tree =
      read_tree_override != NULL ? read_tree_override : svc->firestore_store;
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_hi, n)};
  bool fold = femu_fs_fold_scan_order(aggregate, query->find_nearest.present, query->has_limit, query->offset);
  sctx.prefix_len = prefix ? n : 0U;
  sctx.aggregate = aggregate;
  bool by_name = prefix && eff_cnt == 1U && femu_fs_query_name(eff_orders[0].field_path.ptr, eff_orders[0].field_path.len);
  /* Byte-order limits and cursor bounds are safe only if the collection has no numeric ID candidates. */
  if (by_name) {
    const char *first = fs_fmt(arena, "%s__id", pfx);
    const char *after = fs_fmt(arena, "%s__ie", pfx);
    if (!first || !after) return FEMU_SVC_ERR_OOM;
    femu_range_bound_t begin = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(first)};
    femu_range_bound_t end = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(after)};
    by_name = femu_btree_range_scan(scan_tree, begin, end, false, 0U, 1U, NULL, NULL) == 0U;
  }
#ifdef FEMU_TEST_ALLOC_COUNTERS
  by_name = by_name && !s_fs_query_reference;
#endif
  sctx.start_in_tree = !query->start_at.present;
  sctx.end_in_tree = !query->end_at.present;
  if (by_name) {
    bool *translated[] = {&sctx.start_in_tree, &sctx.end_in_tree};
    const femu_query_cursor_t *bounds[] = {&query->start_at, &query->end_at};
    for (size_t i = 0U; i < 2U; i++) {
      const femu_query_cursor_t *cur = bounds[i];
      if (!cur->present || cur->value_count != 1U || cur->values[0].kind != FEMU_VAL_REFERENCE) continue;
      femu_slice_t ref = cur->values[0].u.slice_val;
      if (ref.len <= n || memcmp(ref.ptr, pfx, n) || memchr(ref.ptr + n, '/', ref.len - n)) continue;
      /* Numeric IDs come before every string ID and in the order of their numbers, not in the order of the stored keys. */
      uint64_t number;
      if (femu_ok_numeric_id(ref.ptr + n, ref.len - n, &number)) continue;
      uint32_t endpoint = femu_fs_query_endpoint(i == 0U, cur->before, eff_orders[0].descending);
      femu_range_bound_t bound = {(endpoint & 2U) ? FEMU_BOUND_INCLUDED : FEMU_BOUND_EXCLUDED, ref};
      if (endpoint & 1U) lo = bound;
      else hi = bound;
      *translated[i] = true;
    }
  }
  sctx.natural = by_name && sctx.start_in_tree && sctx.end_in_tree;
  sctx.window = femu_fs_topk_window(query->offset, query->limit);
  sctx.bounded = femu_fs_topk_bounded(query->has_limit, fold, sctx.natural);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  sctx.bounded = sctx.bounded && !s_fs_query_reference;
#endif
  femu_arena_t cache = {0};
  fs_prepare_scan(&sctx, fold, prefix, borrow_rows, state, &cache);
  (void)femu_btree_range_scan(scan_tree, lo, hi, sctx.natural && eff_orders[0].descending, 0U, 0U, query_scan_visit_cb, &sctx);
  femu_arena_destroy(&cache);
  if (sctx.oom) {
    return FEMU_SVC_ERR_OOM;
  }

  if (sctx.stream) return FEMU_SVC_OK;
  uint32_t sort = femu_fs_query_sort(sctx.count, fold || sctx.natural, prefix);
  if (sort == 1U) {
    qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_cand);
  } else if (sort == 2U) {
    /* Different parents can sort differently as path components and as slash-delimited keys. */
    qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_path);
  }

  femu_fs_doc_t *stage_arr = NULL;
  if (sctx.count > 0U) {
    if (!femu_fs_query_array_fits(sctx.count, 0U, SIZE_MAX / sizeof(*stage_arr))) {
      return FEMU_SVC_ERR_OOM;
    }
    stage_arr = (femu_fs_doc_t *)femu_arena_alloc(arena, sctx.count * sizeof(femu_fs_doc_t));
    if (stage_arr == NULL) {
      return FEMU_SVC_ERR_OOM;
    }
  }

  /* The synchronous gRPC encoder consumes these slices before releasing the read tree. */
  const femu_slice_t *mask = NULL;
  if (borrow_rows && apply_select && query->select_mask.count) {
    mask = query->select_mask.field_paths;
    for (size_t i = 0U; i < query->select_mask.count; i++) {
      if (!mask[i].len || memchr(mask[i].ptr, '.', mask[i].len) || memchr(mask[i].ptr, '`', mask[i].len)) {
        mask = NULL;
        break;
      }
    }
  }
  /* Rows that go straight to that encoder keep their stored bytes, unless a later stage needs their fields. */
  uint32_t projection = apply_select ? femu_fs_query_projection(query->select_present, query->select_mask.count) : 0U;
  bool raw_rows = borrow_rows && !query->find_nearest.present && (projection == 0U || mask != NULL);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  raw_rows = raw_rows && !s_fs_query_reference;
#endif
  size_t skipped = 0U;
  size_t staged_cnt = 0U;
  for (size_t i = 0U; i < sctx.count; i++) {
    uint32_t window = femu_fs_query_window(skipped, query->offset, staged_cnt, query->has_limit,
                                           query->has_limit ? query->limit : 0U);
    if (window == 1U) {
      skipped++;
      continue;
    }
    if (window == 2U) break;
    query_cand_t *cand = &sctx.cands[i];
    if (cand->raw.len && borrow_rows) {
      femu_slice_t raw = cand->raw;
      femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&cand->doc.create_time.seconds, (uint8_t *)&cand->doc.create_time.nanos);
      femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&cand->doc.update_time.seconds, (uint8_t *)&cand->doc.update_time.nanos);
      femu_slice_t entries = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
      if ((!raw_rows || !fs_raw_row(entries, false, mask, query->select_mask.count, arena, &cand->doc.fields_map)) &&
          !decode_pb_doc_entries(entries, 1U, false, arena, NULL,
                                 &cand->doc.fields_map, NULL, mask, query->select_mask.count, true)) {
        return FEMU_SVC_ERR_OOM;
      }
    } else if (cand->raw.len && !decode_stored_doc_bytes_ex(cand->doc.name, cand->raw, arena, &cand->doc, NULL)) {
      return FEMU_SVC_ERR_OOM;
    }
    stage_arr[staged_cnt++] = cand->doc;
  }
  if (out_skipped != NULL) *out_skipped = skipped;

  /* Optional `findNearest` vector search stage (`store.rs:5998-6120`):
   * Evaluates distances over `stage_arr`, skips missing / non-vector / mismatched-dimension /
   * zero-norm-cosine rows, filters by `distance_threshold`, orders by distance + `__name__ ASC`,
   * truncates to `find_nearest.limit`, and injects `distanceResultField` prior to `select`. */
  if (query->find_nearest.present) {
    const femu_find_nearest_t *fn = &query->find_nearest;
    if (fn->measure == FEMU_DIST_COSINE && svc->profile.kind == FEMU_PROFILE_STRICT) {
      size_t d = fn->query_dim_count;
      while (d && fn->query_dims[d - 1] == 0.0) --d;
      if (!d) return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kCosineZero);
    }
    nearest_cand_t *ncands = NULL;
    size_t ncnt = 0U;
    if (staged_cnt > 0U) {
      if (!femu_fs_query_array_fits(staged_cnt, 0U, SIZE_MAX / sizeof(*ncands))) return FEMU_SVC_ERR_OOM;
      ncands = femu_arena_alloc_aligned(arena, staged_cnt * sizeof(*ncands), _Alignof(nearest_cand_t));
      if (ncands == NULL) return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < staged_cnt; i++) {
      const femu_value_t *vf = lookup_field_path(&stage_arr[i].fields_map, fn->vector_field);
      if (vf == NULL || !femu_fs_query_vector_matches(vf->kind, vf->kind == FEMU_VAL_VECTOR ? vf->u.vector_val.count : 0U,
                                                       fn->query_dim_count)) {
        continue;
      }
      const double *vd = vf->u.vector_val.dims;
      double dist = 0.0;
      bool zero = fn->measure == FEMU_DIST_COSINE;
      for (size_t d = 0U; zero && d < fn->query_dim_count; d++) zero = vd[d] == 0.0;
      uint32_t action = femu_fs_query_vector_action(fn->measure, zero, svc->profile.kind == FEMU_PROFILE_STRICT);
      if (action == 0U) continue;
      if (action == 4U) {
        return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kCosineZero);
      }
      if (action == 2U) {
        if (!femu_vector_cosine(vd, fn->query_dims, fn->query_dim_count, &dist)) continue;
      } else if (action == 1U) {
        if (!femu_vector_euclidean(vd, fn->query_dims, fn->query_dim_count, &dist)) continue;
      } else if (!femu_vector_dot(vd, fn->query_dims, fn->query_dim_count, &dist)) {
        continue;
      }
      if (!femu_fs_query_distance_passes(fn->measure, fn->has_distance_threshold,
                                         fn->has_distance_threshold && dist >= fn->distance_threshold,
                                         fn->has_distance_threshold && dist <= fn->distance_threshold)) continue;

      femu_value_t nref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = stage_arr[i].name};
      femu_slice_t nkey;
      if (femu_encode_order_key(&nref, arena, &nkey) != FEMU_CODEC_OK) {
        return FEMU_SVC_ERR_OOM;
      }
      ncands[ncnt].doc = stage_arr[i];
      ncands[ncnt].distance = dist;
      ncands[ncnt].name_order_key = nkey;
      ncands[ncnt].descending_dist = (fn->measure == FEMU_DIST_DOT_PRODUCT);
      ncnt++;
    }

    if (ncnt > 1U) {
      qsort(ncands, ncnt, sizeof(nearest_cand_t), cmp_nearest_cand);
    }
    if (ncnt > (size_t)fn->limit) {
      ncnt = (size_t)fn->limit;
    }

    femu_slice_t dr_segs[32];

    uint8_t dr_segs_scratch[FS_PATH_SCRATCH];
    size_t dr_scnt = 0U;
    if (fn->distance_result_field.len > 0U) {
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        dr_segs[0] = fn->distance_result_field;
        dr_scnt = 1U;
      } else {
        dr_scnt = split_field_path(fn->distance_result_field, dr_segs, dr_segs_scratch);
      }
    }
    uint32_t distance = femu_fs_query_distance_projection(dr_scnt, projection);
    bool inject_dist = distance == 1U;
    if (distance == 2U) {
      /* `store.rs:5968-5976`: project first, then inject `distanceResultField` iff projection covers it */
      inject_dist = false;
      for (size_t m = 0U; m < query->select_mask.count; m++) {
        femu_slice_t msegs[32];
        uint8_t msegs_scratch[FS_PATH_SCRATCH];
        size_t msc = split_field_path(query->select_mask.field_paths[m], msegs, msegs_scratch);
        if (msc > 0U && msc <= dr_scnt) {
          bool pfx_match = true;
          for (size_t s = 0U; s < msc; s++) {
            if (!femu_slice_eq(msegs[s], dr_segs[s])) {
              pfx_match = false;
              break;
            }
          }
          if (pfx_match) {
            inject_dist = true;
            break;
          }
        }
      }
    }
    for (size_t i = 0U; i < ncnt; i++) {
      femu_fs_doc_t nd = ncands[i].doc;
      if (projection != 0U) {
        femu_value_t pmap;
        if (!apply_query_projection(query, projection, &nd.fields_map, arena, &pmap)) {
          return FEMU_SVC_ERR_OOM;
        }
        nd.fields_map = pmap;
      }
      if (inject_dist) {
        femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = ncands[i].distance};
        if (!map_set_path(&nd.fields_map, dr_segs, dr_scnt, &dv, arena)) {
          return FEMU_SVC_ERR_OOM;
        }
      }
      stage_arr[i] = nd;
    }
    staged_cnt = ncnt;
  } else if (projection != 0U) {
    for (size_t i = 0U; i < staged_cnt; i++) {
      femu_value_t pmap;
      if (!apply_query_projection(query, projection, &stage_arr[i].fields_map, arena, &pmap)) {
        return FEMU_SVC_ERR_OOM;
      }
      stage_arr[i].fields_map = pmap;
    }
  }

  *out_docs = stage_arr;
  *out_count = staged_cnt;
  return FEMU_SVC_OK;
}

static femu_svc_err_t femu_fs_run_query_ex(femu_services_t *svc,
                                           femu_slice_t project_id,
                                           femu_slice_t database_id,
                                           const femu_structured_query_t *query,
                                           const femu_cow_btree_t *read_tree_override,
                                           bool apply_select,
                                           const femu_cel_auth_t *auth,
                                           bool bypass_rules,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_fs_doc_t **out_docs,
                                           size_t *out_count,
                                           size_t *out_skipped) {
  return fs_consume_query(svc, project_id, database_id, query, read_tree_override, apply_select,
                          auth, bypass_rules, now, arena, out_docs, out_count, out_skipped, false,
                          query != NULL ? query->order_count : 0U, false, false, NULL);
}

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count) {
  if (out_docs == NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  return femu_fs_run_query_ex(
      svc, project_id, database_id, query, NULL, true, auth, bypass_rules, now, arena, out_docs, out_count, NULL);
}

static bool fs_all_counts_capped_at_zero(const femu_aggregation_t *aggs, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (!femu_agg_is_zero_count(aggs[i].op == FEMU_AGG_COUNT, aggs[i].has_up_to, aggs[i].up_to)) return false;
  }
  return true;
}

static femu_svc_err_t prepare_aggregation_query_plan(femu_services_t *svc,
                                                     const femu_structured_query_t *query,
                                                     const femu_aggregation_t *aggs,
                                                     size_t agg_count,
                                                     femu_arena_t *arena,
                                                     femu_structured_query_t *out_norm_q,
                                                     femu_slice_t out_aliases[5],
                                                     femu_slice_t out_req_fields[5],
                                                     size_t *out_req_field_cnt) {
  if (query == NULL || aggs == NULL || arena == NULL || out_norm_q == NULL ||
      out_req_field_cnt == NULL || agg_count == 0U || agg_count > 5U) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  size_t req_field_cnt = 0U;
  size_t unnamed_idx = 0U;
  femu_slice_t seen_aliases[5];
  for (size_t i = 0U; i < agg_count; i++) {
    bool count = aggs[i].op == FEMU_AGG_COUNT;
    bool field = aggs[i].op == FEMU_AGG_SUM || aggs[i].op == FEMU_AGG_AVG;
    bool capped = count && aggs[i].has_up_to;
    femu_slice_t path = field ? aggs[i].field_path : (femu_slice_t){0};
    uint32_t operand = femu_fs_query_aggregate_operand(aggs[i].op, capped, capped ? aggs[i].up_to : 0,
                                                       path.len, path.len > 0U && femu_fs_query_name(path.ptr, path.len));
    if (operand == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (operand == 3U) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Aggregations are not supported for the property: __key__");
    }
    if (operand == 2U) {
      bool seen_rf = false;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (cmp_field_path_canonical(out_req_fields[r], aggs[i].field_path) == 0) {
          seen_rf = true;
          break;
        }
      }
      if (!seen_rf) {
        out_req_fields[req_field_cnt++] = aggs[i].field_path;
      }
    }

    static const char *const generated[] = {"field_1", "field_2", "field_3", "field_4", "field_5"};
    femu_slice_t alias = aggs[i].alias;
    unnamed_idx = femu_fs_query_alias_ordinal(unnamed_idx, alias.len);
    if (alias.len == 0U) alias = femu_slice_from_cstr(generated[unnamed_idx - 1U]);
    int error = femu_fs_alias_error(alias.ptr, alias.len);
    if (error == 1) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The property.name is longer than 1500 bytes.");
    if (error == 2) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
        fs_fmt(arena, "The property.name \"%.*s\" is reserved.", (int)alias.len, (const char *)alias.ptr));
    seen_aliases[i] = alias;
    for (size_t prev = 0U; prev < i; prev++) {
      if (femu_slice_eq(seen_aliases[prev], alias)) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                               fs_fmt(arena, "Aggregation aliases contain duplicate alias: %.*s.", (int)alias.len,
                                      (const char *)alias.ptr));
      }
    }
    if (out_aliases != NULL) {
      out_aliases[i] = femu_svc_arena_dup(arena, alias);
      if (out_aliases[i].ptr == NULL) return FEMU_SVC_ERR_OOM;
    }
  }

  /* Validate cursor arity against explicit `order_by` BEFORE appending aggregation fields (`store.rs:387-395`) */
  if (!femu_fs_aggregate_cursor_fits(query->order_count,
                                     query->start_at.present ? query->start_at.value_count : 0U,
                                     query->end_at.present ? query->end_at.value_count : 0U)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
  }

  *out_norm_q = *query;
  if (req_field_cnt > 1U) {
    qsort(out_req_fields, req_field_cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  if (req_field_cnt > 0U) {
    femu_slice_t *ineq_fps = NULL;
    size_t ineq_cnt = 0U;
    if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
    size_t capacity = femu_fs_query_order_capacity(query->order_count, ineq_cnt, req_field_cnt, SIZE_MAX / sizeof(femu_query_order_t));
    if (capacity == 0U) return FEMU_SVC_ERR_OOM;
    femu_query_order_t *norm_orders = (femu_query_order_t *)femu_arena_alloc(arena, capacity * sizeof(femu_query_order_t));
    if (norm_orders == NULL) return FEMU_SVC_ERR_OOM;
    size_t n_ord = 0U;
    for (size_t i = 0U; i < query->order_count; i++) {
      norm_orders[n_ord++] = query->order_by[i];
    }
    bool last_desc = n_ord > 0U && norm_orders[n_ord - 1U].descending;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, ineq_fps[i]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = ineq_fps[i];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    size_t key = n_ord;
    for (size_t k = 0U; k < n_ord; k++) {
      if (!femu_slice_eq(norm_orders[k].field_path, femu_slice_from_cstr("__name__"))) continue;
      if (femu_fs_query_key_position(k, n_ord) == 2U) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
      }
      key = k;
    }
    size_t own_ord = n_ord;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      /* Skip synthetic `distanceResultField` injected by `findNearest` (`store.rs:5975`) */
      if (query->find_nearest.present && query->find_nearest.distance_result_field.len > 0U &&
          cmp_field_path_canonical(out_req_fields[r], query->find_nearest.distance_result_field) == 0) {
        continue;
      }
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, out_req_fields[r]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = out_req_fields[r];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    out_norm_q->fields_after_key = femu_fs_fields_after_key(key, own_ord, n_ord);
    out_norm_q->order_by = norm_orders;
    out_norm_q->order_count = n_ord;
  }
  *out_req_field_cnt = req_field_cnt;
  return FEMU_SVC_OK;
}
