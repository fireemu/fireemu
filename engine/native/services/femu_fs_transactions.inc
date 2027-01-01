/* --- MVCC Transaction Manager & Shared Atomic Write Batch Engine --- */

_Static_assert(FEMU_TX_TOKEN_BYTES == 32U && FEMU_TX_LIFETIME_SECS == 270LL && FEMU_TX_IDLE_SECS == 60LL, "Transaction token and time limits");
_Static_assert(FEMU_TX_SLOT_FREE == 0 && FEMU_TX_SLOT_ACTIVE_RW == 1 && FEMU_TX_SLOT_ACTIVE_RO == 2 &&
               FEMU_TX_SLOT_ROLLED_BACK == 3 && FEMU_TX_SLOT_TERMINATED == 4, "Transaction states");
_Static_assert(FEMU_VAL_STRING == 5 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7 && FEMU_VAL_ARRAY == 9 &&
               FEMU_VAL_VECTOR == 10 && FEMU_VAL_MAP == 11, "Value clone tags");
_Static_assert(FEMU_FILTER_FIELD == 0 && FEMU_FILTER_AND == 2 && FEMU_FILTER_OR == 3, "Filter clone tags");
_Static_assert(FEMU_CRYPTO_OK == 0 && FEMU_CRYPTO_ERR_OOM == 1, "Transaction decode status");
_Static_assert(sizeof(((femu_services_t *)0)->rolled_back_ids) / sizeof(uint64_t) == 256U, "Rollback history capacity");
_Static_assert(sizeof(((femu_tx_query_rec_t *)0)->req_fields) / sizeof(femu_slice_t) == 5U, "Required query fields");

/* An instant as Firestore writes it: whole microseconds, as a read time in a request must be. */
femu_i128_t femu_fs_micros_instant(femu_i128_t at) {
  femu_timestamp_t ts = femu_services_i128_to_ts(at);
  return femu_i128_from_sec_nanos(ts.seconds, femu_svc_align_micros(ts.nanos));
}

/* When a read of the timeline happens: `now` in whole microseconds, but never before the last commit. The clock is cut
 * first, so that a commit within the same microsecond is still seen. */
static femu_i128_t fs_timeline_read_instant(femu_fs_timeline_t *item, femu_i128_t now) {
  bool committed = item != NULL && item->has_commit;
  femu_i128_t aligned = femu_fs_micros_instant(now);
  if (!item) return aligned;
  aligned = fs_timeline_now(true, item->floor_ns, aligned);
  femu_i128_t read = fs_timeline_now(committed, committed ? item->commit_ns : aligned, aligned);
  item->high_ns = fs_timeline_now(true, item->high_ns, read);
  return read;
}

static femu_i128_t eff_firestore_now(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_i128_t now) {
  return fs_timeline_read_instant(fs_timeline_get(svc, proj, db), now);
}

static femu_svc_err_t lookup_read_time_snapshot(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree,
                                                femu_i128_t *out_commit_ns) {
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, proj, db);
  bool committed = item != NULL && item->has_commit;
  uint32_t source = femu_fs_history_source(committed, committed ? femu_i128_cmp(req_read_ns, item->commit_ns) : 0);
  if (source != 2U) {
    *out_tree = svc->firestore_store;
    if (out_commit_ns != NULL) *out_commit_ns = source == 0U ? femu_i128_from_i64(0) : item->commit_ns;
    return FEMU_SVC_OK;
  }
  const femu_tx_history_entry_t *best = NULL;
  if (item->history != NULL) {
    for (size_t i = 0U; i < item->history_count; i++) {
      const femu_tx_history_entry_t *entry = HISTORY_AT(item, i);
      int32_t order = entry->valid ? femu_i128_cmp(entry->commit_ns, req_read_ns) : 0;
      int32_t newer = entry->valid && order <= 0 && best != NULL ? femu_i128_cmp(entry->commit_ns, best->commit_ns) : 0;
      if (femu_fs_history_better(entry->valid, order, best != NULL, newer)) {
        best = entry;
      }
    }
  }
  if (best == NULL) {
    svc->fs_err_detail = "The requested 'read_time' is no longer retained by this database.";
    svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }
  svc->history_read_view = HISTORY_VIEW(best);
  *out_tree = &svc->history_read_view;
  if (out_commit_ns != NULL) *out_commit_ns = best->commit_ns;
  return FEMU_SVC_OK;
}

static femu_svc_err_t lookup_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                           femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree) {
  return lookup_read_time_snapshot(svc, proj, db, req_read_ns, out_tree, NULL);
}

/* The REST and gRPC selectors share the precision, creation and retention limits. */
static femu_svc_err_t fs_check_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns) {
  switch (femu_grpc_read_nanos_class(stamp.nanos)) {
    case 1U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "read_time: nanos out of range");
    case 2U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "timestamp cannot have more than microseconds precision");
    default: break;
  }
  femu_i128_t at = femu_i128_from_sec_nanos(stamp.seconds, stamp.nanos);
  int32_t current = femu_i128_cmp(at, eff_firestore_now(svc, proj, db, now));
  bool has_created = svc->has_grpc_fs_created_ns || svc->has_fs_created_ns;
  /* The first request's instant is compared as an answer shows it: its own read time is not before it. */
  int32_t creation = has_created
                         ? femu_i128_cmp(at, femu_fs_micros_instant(svc->has_grpc_fs_created_ns ? svc->grpc_fs_created_ns : svc->fs_created_ns))
                         : 0;
  femu_i128_t oldest;
  bool retained = femu_i128_checked_sub(now, femu_i128_from_sec_nanos(3600, 0U), &oldest);
  bool exact = svc->fs_created_configured || svc->profile.production_exact;
  uint32_t error = femu_fs_read_window(current, has_created, exact, creation, retained, retained ? femu_i128_cmp(at, oldest) : 0);
  if (error == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be in the future.");
  }
  if (error == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be before database creation time.");
  }
  if (error == 3U) {
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, "The requested 'read_time' is too old.");
  }
  *out_ns = at;
  return FEMU_SVC_OK;
}

static femu_svc_err_t resolve_timestamp_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns,
                                             const femu_cow_btree_t **out_tree) {
  femu_svc_err_t error = fs_check_read_time(svc, proj, db, stamp, now, out_ns);
  if (error != FEMU_SVC_OK) return error;
  return lookup_read_time_tree(svc, proj, db, *out_ns, out_tree);
}

static femu_svc_err_t resolve_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_i128_t req_read_ns, femu_i128_t now,
                                             const femu_cow_btree_t **out_tree) {
  femu_i128_t at;
  return resolve_timestamp_read_time(svc, proj, db, femu_services_i128_to_ts(req_read_ns), now, &at, out_tree);
}

static uint64_t tx_compute_db_hash64(femu_slice_t proj, femu_slice_t db) {
  uint8_t hdr[8];
  femu_tx_pack_u64_be(hdr, femu_fs_database_frame((uint32_t)proj.len, (uint32_t)db.len));
  size_t offset, tot;
  if (!femu_fs_bounded_growth(sizeof(hdr), proj.len, SIZE_MAX, &offset) ||
      !femu_fs_bounded_growth(offset, db.len, SIZE_MAX, &tot)) return 0ULL;
  uint8_t stack_buf[256];
  uint8_t *buf = tot <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(tot);
  if (buf == NULL) return 0ULL;
  memcpy(buf, hdr, 8U);
  if (proj.len > 0U) memcpy(buf + 8U, proj.ptr, proj.len);
  if (db.len > 0U) memcpy(buf + offset, db.ptr, db.len);
  uint8_t dig[32];
  femu_sha256(femu_slice_from_bytes(buf, tot), dig);
  if (buf != stack_buf) free(buf);
  return femu_tx_unpack_u64_be(dig);
}

static uint64_t tx_project_hash(femu_slice_t project) {
  uint8_t digest[32];
  femu_sha256(project, digest);
  return femu_tx_unpack_u64_be(digest);
}

static void tx_mint_token(const femu_services_t *svc,
                          uint64_t generation,
                          uint64_t tx_id,
                          uint64_t db_hash64,
                          uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  femu_tx_pack_u64_be(out_tok, tx_id);
  femu_tx_pack_u64_be(out_tok + 8U, db_hash64);
  femu_tx_pack_u64_be(out_tok + 16U, generation);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(out_tok, 24U), mac);
  memcpy(out_tok + 24U, mac, 8U);
}

static femu_tx_entry_t *tx_find_slot(femu_services_t *svc, uint64_t tx_id) {
  size_t hint = svc->tx_hints[femu_tx_hint(tx_id)];
  if (hint < svc->tx_capacity && femu_fs_tx_slot_matches(svc->txs[hint].state, svc->txs[hint].tx_id, tx_id))
    return &svc->txs[hint];
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    if (femu_fs_tx_slot_matches(svc->txs[i].state, svc->txs[i].tx_id, tx_id)) {
      return &svc->txs[i];
    }
  }
  return NULL;
}

static femu_svc_err_t tx_verify_token_header(femu_services_t *svc,
                                             femu_slice_t proj,
                                             femu_slice_t db,
                                             femu_slice_t tok,
                                             uint64_t *out_tx_id,
                                             const femu_i128_t *now) {
  if (!femu_fs_tx_token_kind(tok.len, tok.ptr != NULL)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(tok.ptr, 24U), mac);
  if (!femu_ct_slice_eq(femu_slice_from_bytes(tok.ptr + 24U, 8U), femu_slice_from_bytes(mac, 8U))) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint64_t tx_id = femu_tx_unpack_u64_be(tok.ptr);
  uint64_t tok_dbh = femu_tx_unpack_u64_be(tok.ptr + 8U);
  uint64_t tok_inc = femu_tx_unpack_u64_be(tok.ptr + 16U);
  uint64_t exp_dbh = tx_compute_db_hash64(proj, db);
  bool current = tx_id != 0ULL && tok_dbh == exp_dbh && femu_tx_incarnation_matches(tok_inc, fs_database_generation(svc, proj, db));
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    femu_tx_entry_t *entry = tx_find_slot(svc, tx_id);
    if (entry && now && femu_fs_deadline_reached(*now, entry->created_ns, 300000000000ULL))
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    if (tok_dbh != exp_dbh) {
      if (entry && entry->project_hash64 == tx_project_hash(proj))
        return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    }
  }
  uint32_t status = femu_fs_tx_identity(tx_id, tok_dbh, exp_dbh, current);
  if (status != FEMU_SVC_OK) return (femu_svc_err_t)status;
  *out_tx_id = tx_id;
  return FEMU_SVC_OK;
}

/* GetDocument and ListDocuments verify a token before opening the database. An absent database
 * cannot supply a matching live transaction, so there is no transaction to touch on this path. */
static femu_svc_err_t tx_refuse_missing_database_read(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                     femu_slice_t tok) {
  if (tok.len == 0U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "missing transaction");
  uint64_t tx_id;
  femu_svc_err_t err = tx_verify_token_header(svc, proj, db, tok, &tx_id, NULL);
  if (err == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_record_error(svc, err, "Invalid transaction.");
  return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
}

static bool clone_value_to_arena(const femu_value_t *src, femu_arena_t *dst_arena, femu_value_t *out) {
  *out = *src;
  uint32_t kind = femu_fs_clone_kind(src->kind);
  if (kind == 1U) {
    out->u.slice_val = femu_svc_arena_dup(dst_arena, src->u.slice_val);
    return src->u.slice_val.len == 0U || out->u.slice_val.ptr != NULL;
  }
  if (kind == 2U) {
    size_t cnt = src->u.vector_val.count;
    uint32_t copy = femu_fs_clone_count(true, cnt, SIZE_MAX / sizeof(double));
    if (copy != 1U) return copy == 0U;
    double *dims = (double *)femu_arena_alloc(dst_arena, cnt * sizeof(double));
    if (dims == NULL) return false;
    memcpy(dims, src->u.vector_val.dims, cnt * sizeof(double));
    out->u.vector_val.dims = dims;
    return true;
  }
  if (kind == 3U) {
    size_t cnt = src->u.array_val.count;
    uint32_t copy = femu_fs_clone_count(true, cnt, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 0U) {
      out->u.array_val.items = NULL;
      return true;
    }
    femu_value_t *items = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (items == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!clone_value_to_arena(&src->u.array_val.items[i], dst_arena, &items[i])) return false;
    }
    out->u.array_val.items = items;
    return true;
  }
  if (kind == 4U) {
    size_t cnt = src->u.map_val.count;
    uint32_t copy = femu_fs_parallel_extent(cnt, SIZE_MAX / sizeof(femu_map_entry_t), SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 0U) {
      out->u.map_val.entries = NULL;
      return true;
    }
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      ents[i].key = femu_svc_arena_dup(dst_arena, src->u.map_val.entries[i].key);
      if (src->u.map_val.entries[i].key.len > 0U && ents[i].key.ptr == NULL) return false;
      if (!clone_value_to_arena(src->u.map_val.entries[i].value, dst_arena, &vs[i])) return false;
      ents[i].value = &vs[i];
    }
    out->u.map_val.entries = ents;
    return true;
  }
  return true;
}

static bool clone_filter_to_arena(const femu_query_filter_t *src,
                                  femu_arena_t *dst_arena,
                                  femu_query_filter_t *out) {
  *out = *src;
  if (src->field_path.len > 0U) {
    out->field_path = femu_svc_arena_dup(dst_arena, src->field_path);
    if (out->field_path.ptr == NULL) return false;
  }
  bool composite = src->kind == FEMU_FILTER_AND || src->kind == FEMU_FILTER_OR;
  uint32_t kind = femu_fs_filter_clone(src->kind, composite ? src->sub_count : 0U, SIZE_MAX / sizeof(femu_query_filter_t));
  if (kind == 1U) return clone_value_to_arena(&src->value, dst_arena, &out->value);
  if (kind == 4U) return false;
  if (kind == 2U) {
    out->subfilters = NULL;
  } else if (kind == 3U) {
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(dst_arena, src->sub_count * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < src->sub_count; i++) {
      if (!clone_filter_to_arena(&src->subfilters[i], dst_arena, &subs[i])) return false;
    }
    out->subfilters = subs;
  }
  return true;
}

static bool clone_structured_query_to_arena(const femu_structured_query_t *src,
                                            femu_arena_t *dst_arena,
                                            femu_structured_query_t *out) {
  memset(out, 0, sizeof(*out));
  if (src->parent_doc.len > 0U) {
    out->parent_doc = femu_svc_arena_dup(dst_arena, src->parent_doc);
    if (out->parent_doc.ptr == NULL) return false;
  }
  if (src->collection_id.len > 0U) {
    out->collection_id = femu_svc_arena_dup(dst_arena, src->collection_id);
    if (out->collection_id.ptr == NULL) return false;
  }
  out->all_descendants = src->all_descendants;
  if (src->where != NULL) {
    femu_query_filter_t *wf =
        (femu_query_filter_t *)femu_arena_alloc(dst_arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !clone_filter_to_arena(src->where, dst_arena, wf)) return false;
    out->where = wf;
  }
  uint32_t orders = femu_fs_clone_count(true, src->order_count, SIZE_MAX / sizeof(femu_query_order_t));
  if (orders == 2U) return false;
  if (orders == 1U) {
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(
        dst_arena, src->order_count * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < src->order_count; i++) {
      ords[i].descending = src->order_by[i].descending;
      ords[i].field_path = femu_svc_arena_dup(dst_arena, src->order_by[i].field_path);
      if (src->order_by[i].field_path.len > 0U && ords[i].field_path.ptr == NULL) return false;
    }
    out->order_by = ords;
    out->order_count = src->order_count;
    out->fields_after_key = src->fields_after_key;
  }
  if (src->start_at.present) {
    out->start_at.present = true;
    out->start_at.before = src->start_at.before;
    out->start_at.value_count = src->start_at.value_count;
    uint32_t copy = femu_fs_clone_count(true, src->start_at.value_count, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 1U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->start_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->start_at.value_count; i++) {
        if (!clone_value_to_arena(&src->start_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->start_at.values = vs;
    }
  }
  if (src->end_at.present) {
    out->end_at.present = true;
    out->end_at.before = src->end_at.before;
    out->end_at.value_count = src->end_at.value_count;
    uint32_t copy = femu_fs_clone_count(true, src->end_at.value_count, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 1U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->end_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->end_at.value_count; i++) {
        if (!clone_value_to_arena(&src->end_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->end_at.values = vs;
    }
  }
  out->offset = src->offset;
  out->select_present = src->select_present;
  out->has_limit = src->has_limit;
  out->limit = src->limit;
  if (src->find_nearest.present) {
    out->find_nearest = src->find_nearest;
    out->find_nearest.vector_field = femu_svc_arena_dup(dst_arena, src->find_nearest.vector_field);
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] femu_svc_arena_dup gives NULL only when out of memory, so the length test matters only then
    if (src->find_nearest.vector_field.len > 0U && out->find_nearest.vector_field.ptr == NULL) {
      return false;
    }
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the commit digest hashes the stored bytes of the documents selected; the distance field's name is not in it
    if (src->find_nearest.distance_result_field.len > 0U) {
      out->find_nearest.distance_result_field =
          femu_svc_arena_dup(dst_arena, src->find_nearest.distance_result_field);
      if (out->find_nearest.distance_result_field.ptr == NULL) return false;
    }
    // tmt:ignore[comparison-boundary] a query vector is never empty here (validate_find_nearest_clause refuses it)
    uint32_t copy = femu_fs_clone_count(true, src->find_nearest.query_dim_count, SIZE_MAX / sizeof(double));
    if (copy == 2U) return false;
    if (copy == 1U) {
      double *qd = (double *)femu_arena_alloc(
          dst_arena, src->find_nearest.query_dim_count * sizeof(double));
      if (qd == NULL) return false;
      memcpy(qd, src->find_nearest.query_dims, src->find_nearest.query_dim_count * sizeof(double));
      out->find_nearest.query_dims = qd;
    }
  }
  return true;
}

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  bool nested_only; /* keep only ids that have something below them */
  femu_slice_t *ids;
  size_t count;
  size_t cap;
  bool oom;
} fs_child_scan_t;

static bool fs_scan_children(const femu_cow_btree_t *tree,
                             femu_slice_t proj,
                             femu_slice_t db,
                             femu_slice_t rel,
                             bool nested_only,
                             femu_arena_t *arena,
                             fs_child_scan_t *out,
                             femu_slice_t *out_prefix);

static femu_svc_err_t compute_query_tree_digest(femu_services_t *svc,
                                                femu_slice_t proj,
                                                femu_slice_t db,
                                                const femu_structured_query_t *sq,
                                                const femu_slice_t *req_fields,
                                                size_t req_field_cnt,
                                                const femu_cow_btree_t *tree,
                                                femu_i128_t now,
                                                femu_arena_t *scratch_arena,
                                                femu_slice_t missing_collection, uint8_t out_digest[32]) {
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  femu_svc_err_t qerr = fs_consume_query(
      svc, proj, db, sq, tree, false, NULL, true, now, scratch_arena, &docs, &dcnt, NULL, false, 0U, true, false, NULL);
  if (qerr != FEMU_SVC_OK) {
    return qerr;
  }
  size_t kept = 0U;
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (all_req) kept++;
  }
  svc_buf_t hb;
  sbuf_init(&hb, scratch_arena, 256U);
  uint8_t be8[8];
  femu_tx_pack_u64_be(be8, (uint64_t)kept);
  (void)sbuf_put(&hb, be8, 8U);
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (!all_req) continue;
    femu_tx_pack_u64_be(be8, (uint64_t)docs[i].name.len);
    (void)sbuf_put(&hb, be8, 8U);
    (void)sbuf_put(&hb, docs[i].name.ptr, docs[i].name.len);
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    (void)femu_btree_get(tree, docs[i].name, &raw);
    femu_tx_pack_u64_be(be8, (uint64_t)raw.len);
    (void)sbuf_put(&hb, be8, 8U);
    if (raw.len > 0U) (void)sbuf_put(&hb, raw.ptr, raw.len);
  }
  if (missing_collection.len) {
    fs_child_scan_t parents;
    femu_slice_t prefix;
    if (!fs_scan_children(tree, proj, db, missing_collection, true, scratch_arena, &parents, &prefix)) {
      sbuf_free(&hb);
      return FEMU_SVC_ERR_OOM;
    }
    /* Existing parents already contribute their full document above. */
    for (size_t i = 0U; i < parents.count; ++i) {
      svc_buf_t name;
      sbuf_init(&name, scratch_arena, 128U);
      (void)sbuf_put(&name, prefix.ptr, prefix.len);
      (void)sbuf_put(&name, parents.ids[i].ptr, parents.ids[i].len);
      femu_slice_t full, raw;
      if (!sbuf_finish_arena(&name, &full)) {
        free(parents.ids);
        sbuf_free(&hb);
        return FEMU_SVC_ERR_OOM;
      }
      if (femu_btree_get(tree, full, &raw)) continue;
      femu_tx_pack_u64_be(be8, (uint64_t)parents.ids[i].len);
      (void)sbuf_put(&hb, be8, 8U);
      (void)sbuf_put(&hb, parents.ids[i].ptr, parents.ids[i].len);
    }
    free(parents.ids);
  }
  if (hb.oom) {
    sbuf_free(&hb);
    return FEMU_SVC_ERR_OOM;
  }
  femu_sha256(femu_slice_from_bytes(hb.buf, hb.len), out_digest);
  sbuf_free(&hb);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_begin(femu_services_t *svc,
                               bool admin_bypass,
                               bool mode_read_only,
                               femu_slice_t proj,
                               femu_slice_t db,
                               uint32_t concurrency_mode,
                               bool is_read_only,
                               bool has_read_time,
                               femu_i128_t read_time_ns,
                               femu_slice_t retry_tok,
                               femu_i128_t now,
                               uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  /* Production refuses an end user, signed in or not, a read-write transaction with its usual denial whatever the
   * rules say, and opens a read-only one (reference `rules.rs` `check_new_transaction`; the strict profile). */
  if (!femu_fs_tx_access(mode_read_only, admin_bypass, svc->profile.end_user_transactions)) {
    static atomic_flag noted = ATOMIC_FLAG_INIT;
    if (svc->profile.kind == FEMU_PROFILE_STRICT && !atomic_flag_test_and_set(&noted))
      fputs("note: firestore: strict refuses read-write beginTransaction for end users and unauthenticated clients even when rules allow writes. Use a read-only transaction or an Admin SDK.\n", stderr);
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  if (retry_tok.len > 0U) {
    uint64_t retry_id = 0ULL;
    bool issued = tx_verify_token_header(svc, proj, db, retry_tok, &retry_id, &now) == FEMU_SVC_OK;
    femu_tx_entry_t *previous = issued ? tx_find_slot(svc, retry_id) : NULL;
    /* An expired attempt keeps answering as an expired one; the sweep below ends it. */
    bool live = previous && previous->state == FEMU_TX_SLOT_ACTIVE_RW &&
                !tx_entry_is_expired(now, previous->created_ns, previous->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT);
    uint32_t action = femu_fs_retry_action(issued, previous != NULL, previous != NULL && previous->read_only, live);
    if (action == 1U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    if (action == 2U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cannot retry a read-only transaction");
    if (action == 3U) {
      tx_slot_release_resources(svc, previous);
      previous->state = FEMU_TX_SLOT_ROLLED_BACK;
      svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, retry_id);
    }
  }

  femu_tx_entry_t *slot = NULL;
  /* Reclaim expired active transactions first, then free/terminal slots */
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    femu_tx_entry_t *e = &svc->txs[i];
    uint32_t state = femu_fs_tx_slot_kind(e->state);
    if (state == 3U && tx_entry_is_expired(now, e->created_ns, e->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
      e->expired = true;
      tx_slot_release_resources(svc, e);
      e->state = FEMU_TX_SLOT_TERMINATED;
    }
    if (slot == NULL && state == 1U) {
      slot = e;
    }
  }
  if (slot == NULL) {
    for (size_t i = 0U; i < svc->tx_capacity; i++) {
      if (femu_fs_tx_slot_kind(svc->txs[i].state) == 2U) {
        tx_slot_clear(svc, &svc->txs[i]);
        slot = &svc->txs[i];
        break;
      }
    }
  }
  if (slot == NULL && svc->tx_capacity < svc->max_active_tx) {
    size_t next = femu_capacity_next(svc->tx_capacity, svc->max_active_tx);
    if (next > SIZE_MAX / sizeof(*svc->txs)) return FEMU_SVC_ERR_OOM;
    uint64_t *active = realloc(svc->active_rw, next * sizeof(*active));
    if (active == NULL) return FEMU_SVC_ERR_OOM;
    svc->active_rw = active;
    femu_tx_entry_t *grown = (femu_tx_entry_t *)realloc(svc->txs, next * sizeof(*grown));
    if (grown == NULL) return FEMU_SVC_ERR_OOM;
    slot = grown + svc->tx_capacity;
    memset(slot, 0, (next - svc->tx_capacity) * sizeof(*slot));
    svc->txs = grown;
    svc->tx_capacity = next;
  }
  if (slot == NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, "too many active transactions");
  }

  const femu_cow_btree_t *ro_src = NULL;
  femu_i128_t ro_ns = eff_firestore_now(svc, proj, db, now);
  uint32_t pin = femu_fs_pin_policy(is_read_only && (has_read_time || svc->profile.kind != FEMU_PROFILE_STRICT), has_read_time);
  if (pin != 0U) {
    if (pin == 2U) {
      femu_svc_err_t rte = resolve_read_time_tree(svc, proj, db, read_time_ns, now, &ro_src);
      if (rte != FEMU_SVC_OK) return rte;
      ro_ns = read_time_ns;
    } else {
      /* Isolation comes from the forked B-tree snapshot (`slot->pinned_tree`); do not advance the commit floor. */
      ro_src = svc->firestore_store;
    }
  }

  const femu_fs_timeline_t *timeline = fs_timeline_get(svc, proj, db);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  tx_slot_clear(svc, slot);
  uint64_t tx_id = svc->next_tx_id++;
  uint64_t db_hash = tx_compute_db_hash64(proj, db);
  slot->state = is_read_only ? FEMU_TX_SLOT_ACTIVE_RO : FEMU_TX_SLOT_ACTIVE_RW;
  slot->read_only = is_read_only;
  slot->optimistic = femu_fs_tx_optimistic(concurrency_mode, femu_fs_admin_optimistic(svc, proj, db));
  slot->tx_id = tx_id;
  size_t index = (size_t)(slot - svc->txs);
  svc->tx_hints[femu_tx_hint(tx_id)] = index;
  if (!is_read_only) {
    slot->active_rw_pos = svc->active_rw_count;
    svc->active_rw_count = femu_tx_append(svc->active_rw, svc->active_rw_count, index);
  }
  slot->db_hash64 = db_hash;
  if (db.len < sizeof(slot->database)) {
    memcpy(slot->database, db.ptr, db.len);
    slot->database[db.len] = 0;
  }
  slot->project_hash64 = tx_project_hash(proj);
  slot->incarnation = timeline->generation;
  slot->created_ns = now;
  slot->last_used_ns = now;
  if (pin != 0U) {
    femu_btree_fork_view(ro_src, &slot->pinned_tree);
    slot->pinned_read_ns = ro_ns;
    slot->snapshot_pinned = true;
  }
  tx_mint_token(svc, slot->incarnation, tx_id, db_hash, out_tok);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_rollback(femu_services_t *svc,
                                  femu_slice_t proj,
                                  femu_slice_t db,
                                  femu_slice_t tok,
                                  femu_i128_t now) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, &now);
  if (ve != FEMU_SVC_OK) return ve;
  if (tx_was_rolled_back(svc->rolled_back_ids, tx_id)) {
    return FEMU_SVC_OK; /* Idempotent rollback even after 64-slot eviction */
  }
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  /* Production accepts rollback after idle expiry until the total lifetime ends. */
  bool idle_only = tx && svc->profile.kind == FEMU_PROFILE_STRICT &&
                   !femu_fs_deadline_reached(now, tx->created_ns, 270000000000ULL);
  uint32_t action = femu_fs_rollback_action(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                           tx && (tx->commit_refused || tx->deadlock_victim || (idle_only && tx->expired)));
  if (action == 1U) {
    /* A rollback of a transaction whose refused commit ended it answers OK (reference P02). */
    tx->commit_refused = false;
    tx->state = FEMU_TX_SLOT_ROLLED_BACK;
    svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
    return FEMU_SVC_OK;
  }
  if (action == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  if (action == 3U) {
    svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
    return FEMU_SVC_OK;
  }
  if (!idle_only && tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  tx_slot_release_resources(svc, tx);
  tx->state = FEMU_TX_SLOT_ROLLED_BACK;
  svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_touch_for_read(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        femu_slice_t tok,
                                        femu_i128_t now,
                                        femu_tx_entry_t **out_tx,
                                        const femu_cow_btree_t **out_tree,
                                        femu_i128_t *out_read_ns) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, &now);
  if (ve != FEMU_SVC_OK) return ve;
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  uint32_t error = femu_fs_read_tx_error(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                         tx != NULL && tx->commit_refused, tx != NULL && tx->deadlock_victim);
  if (error == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
  if (error == FEMU_SVC_ERR_ABORTED) return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  if (error != FEMU_SVC_OK) return (femu_svc_err_t)error;
  if (tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  if (tx->pipeline_writes)
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kReadAfterWrite);
  if (!tx->snapshot_pinned) {
    /* Pin the B-tree snapshot at the first read without raising the database's commit floor. */
    tx->pinned_read_ns = eff_firestore_now(svc, proj, db, now);
    femu_btree_fork_view(svc->firestore_store, &tx->pinned_tree);
    tx->snapshot_pinned = true;
  }
  tx->read_performed = true;
  tx->last_used_ns = now;
  if (out_tx != NULL) *out_tx = tx;
  *out_tree = &tx->pinned_tree;
  *out_read_ns = tx->pinned_read_ns;
  return FEMU_SVC_OK;
}

static bool tx_record_doc_read(femu_tx_entry_t *tx, femu_slice_t doc_name) {
  if (femu_fs_tx_record_mode(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE, 0U) == 0U) return true;
  for (size_t i = 0U; i < tx->read_key_count; i++) {
    if (tx->read_key_lens[i] == doc_name.len &&
        memcmp(tx->read_keys[i], doc_name.ptr, doc_name.len) == 0) {
      return true;
    }
  }
  if (tx->read_key_count >= tx->read_key_cap) {
    size_t width = sizeof(char *) > sizeof(size_t) ? sizeof(char *) : sizeof(size_t);
    size_t ncap = femu_fs_tx_read_capacity(tx->read_key_cap, 16U, SIZE_MAX / width);
    if (ncap <= tx->read_key_count) return false;
    char **nk = (char **)malloc(ncap * sizeof(char *));
    size_t *nl = (size_t *)malloc(ncap * sizeof(size_t));
    if (nk == NULL || nl == NULL) {
      free(nk);
      free(nl);
      return false;
    }
    if (tx->read_key_count > 0U) {
      memcpy(nk, tx->read_keys, tx->read_key_count * sizeof(char *));
      memcpy(nl, tx->read_key_lens, tx->read_key_count * sizeof(size_t));
    }
    free(tx->read_keys);
    free(tx->read_key_lens);
    tx->read_keys = nk;
    tx->read_key_lens = nl;
    tx->read_key_cap = ncap;
  }
  size_t bytes;
  if (!femu_fs_bounded_growth(doc_name.len, 1U, SIZE_MAX, &bytes)) return false;
  if (!tx->has_tx_arena) {
    if (!femu_arena_init(&tx->tx_arena, 4096U)) return false;
    tx->has_tx_arena = true;
  }
  char *copy = (char *)femu_arena_alloc(&tx->tx_arena, bytes);
  if (copy == NULL) return false;
  if (doc_name.len > 0U) memcpy(copy, doc_name.ptr, doc_name.len);
  copy[doc_name.len] = '\0';
  tx->read_keys[tx->read_key_count] = copy;
  tx->read_key_lens[tx->read_key_count] = doc_name.len;
  tx->read_key_count++;
  return true;
}

static bool tx_record_query_read_ex(femu_services_t *svc,
                                    femu_tx_entry_t *tx,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *sq,
                                    const femu_slice_t *req_fields,
                                    size_t req_field_cnt, femu_slice_t missing_collection,
                                    femu_i128_t now,
                                    femu_arena_t *scratch_arena) {
  uint32_t mode = femu_fs_tx_record_mode(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE, req_field_cnt);
  if (mode != 1U) return mode == 0U;
  if (!tx->has_tx_arena) {
    if (!femu_arena_init(&tx->tx_arena, 4096U)) return false;
    tx->has_tx_arena = true;
  }
  if (tx->query_count >= tx->query_cap) {
    size_t ncap = femu_fs_tx_read_capacity(tx->query_cap, 8U, SIZE_MAX / sizeof(femu_tx_query_rec_t));
    if (ncap <= tx->query_count) return false;
    femu_tx_query_rec_t *nq =
        (femu_tx_query_rec_t *)realloc(tx->queries, ncap * sizeof(femu_tx_query_rec_t));
    if (nq == NULL) return false;
    tx->queries = nq;
    tx->query_cap = ncap;
  }
  femu_tx_query_rec_t *rec = &tx->queries[tx->query_count];
  memset(rec, 0, sizeof(*rec));
  if (!clone_structured_query_to_arena(sq, &tx->tx_arena, &rec->sq)) return false;
  if (missing_collection.len) {
    rec->missing_collection = femu_svc_arena_dup(&tx->tx_arena, missing_collection);
    if (!rec->missing_collection.ptr) return false;
  }
  rec->req_field_count = req_field_cnt;
  for (size_t r = 0U; r < req_field_cnt; r++) {
    rec->req_fields[r] = femu_svc_arena_dup(&tx->tx_arena, req_fields[r]);
    if (req_fields[r].len > 0U && rec->req_fields[r].ptr == NULL) return false;
  }
  if (compute_query_tree_digest(svc,
                                proj,
                                db,
                                &rec->sq,
                                rec->req_fields,
                                rec->req_field_count,
                                &tx->pinned_tree,
                                now,
                                scratch_arena,
                                rec->missing_collection, rec->digest) != FEMU_SVC_OK) {
    return false;
  }
  tx->query_count++;
  return true;
}

static bool tx_record_query_read(femu_services_t *svc,
                                 femu_tx_entry_t *tx,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 const femu_structured_query_t *sq,
                                 femu_i128_t now,
                                 femu_arena_t *scratch_arena) {
  return tx_record_query_read_ex(svc, tx, proj, db, sq, NULL, 0U, (femu_slice_t){0}, now, scratch_arena);
}
