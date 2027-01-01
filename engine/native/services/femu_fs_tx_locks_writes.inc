/* --- Pessimistic read locks (reference `store.rs` check_contention, holder_locks_writes) ---
 *
 * Every document an active read-write transaction read, and the range of every query it ran, is
 * locked until the transaction ends. A write that touches a locked document is refused with
 * `FEMU_SVC_ERR_CONTENTION` and sets `svc->tx_wait_contended`, so the server can hold the request
 * and dispatch it again after a release, up to its wait bound (`verification/tla/FirestoreTxLocks.tla`).
 * A commit that runs into the locks of a holder whose own waiting commit collides with the
 * requester's locks closes a cycle: the younger of the two is aborted. */

/* One document a write would change: its name and the stored bytes it would leave. */
typedef struct {
  femu_slice_t name;
  bool has_after;
  femu_slice_t after;
  bool has_transform;
} tx_lock_change_t;

/* Whether stored `raw` of `name` passes `filter`; what cannot be decoded or evaluated passes, so a
 * lock is never narrower than the scan. */
static bool tx_lock_doc_passes(femu_slice_t name,
                               femu_slice_t raw,
                               const femu_query_filter_t *filter,
                               femu_arena_t *arena) {
  femu_fs_doc_t doc;
  bool oom = false;
  bool decoded = decode_stored_doc_bytes_ex(name, raw, arena, &doc, &oom);
  bool matched = decoded && eval_query_filter_checked(&doc, filter, arena, &oom, NULL);
  return femu_fs_lock_accepts(decoded, oom, matched);
}

/* Whether a query's lock covers a change (reference `range_covers_document`): the document is in
 * the query's scope and, under a filter, its stored version or the version the write leaves passes
 * it. Ordering, cursors, offset and limit are ignored; a transformed result is always covered. */
static bool tx_lock_query_covers(const femu_services_t *svc,
                                 const femu_tx_query_rec_t *rec,
                                 const tx_lock_change_t *ch,
                                 femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  bool parsed = femu_firestore_parse_document_path(ch->name, &vw) == FEMU_PATH_OK;
  bool in_scope = parsed && doc_matches_collection_scope(&vw, rec->sq.parent_doc, rec->sq.collection_id, rec->sq.all_descendants);
  if (parsed && rec->missing_collection.len &&
      femu_fs_query_has_child(vw.relative_path.ptr, vw.relative_path.len, rec->missing_collection.len) &&
      !memcmp(vw.relative_path.ptr, rec->missing_collection.ptr, rec->missing_collection.len)) in_scope = true;
  uint32_t scope = femu_fs_lock_scope(parsed, in_scope, rec->sq.where != NULL, ch->has_transform);
  if (scope != 2U) return scope == 1U;
  femu_slice_t before = femu_slice_from_bytes(NULL, 0U);
  if (femu_btree_get(svc->firestore_store, ch->name, &before) &&
      tx_lock_doc_passes(ch->name, before, rec->sq.where, arena)) {
    return true;
  }
  return ch->has_after && tx_lock_doc_passes(ch->name, ch->after, rec->sq.where, arena);
}

/* Whether the locks of `holder` cover any of `chs`. */
static bool tx_locks_cover(const femu_services_t *svc,
                           const femu_tx_entry_t *holder,
                           const tx_lock_change_t *chs,
                           size_t n,
                           femu_arena_t *arena) {
  for (size_t c = 0U; c < n; c++) {
    for (size_t k = 0U; k < holder->read_key_count; k++) {
      if (holder->read_key_lens[k] == chs[c].name.len &&
          (chs[c].name.len == 0U || femu_svc_prefix((const uint8_t *)holder->read_keys[k], holder->read_key_lens[k],
                                                    chs[c].name.ptr, chs[c].name.len))) {
        return true;
      }
    }
    for (size_t q = 0U; q < holder->query_count; q++) {
      if (tx_lock_query_covers(svc, &holder->queries[q], &chs[c], arena)) return true;
    }
  }
  return false;
}

/* Whether `holder` waits to commit writes that `requester`'s locks cover: the two would wait on
 * each other. */
static bool tx_wait_collides(const femu_services_t *svc,
                             const femu_tx_entry_t *holder,
                             const femu_tx_entry_t *requester,
                             femu_arena_t *arena) {
  if (!femu_fs_tx_wait_kind(holder->wait_owner, holder->wait_write_count, SIZE_MAX / sizeof(tx_lock_change_t))) return false;
  tx_lock_change_t *pend = (tx_lock_change_t *)femu_arena_alloc(arena, holder->wait_write_count * sizeof(*pend));
  if (pend == NULL) return false;
  for (size_t i = 0U; i < holder->wait_write_count; i++) {
    const femu_tx_wait_write_t *w = &holder->wait_writes[i];
    pend[i].name = femu_slice_from_bytes((const uint8_t *)w->name, w->name_len);
    pend[i].has_after = w->has_after;
    pend[i].after = femu_slice_from_bytes(w->after, w->after_len);
    pend[i].has_transform = w->has_transform;
  }
  return tx_locks_cover(svc, requester, pend, holder->wait_write_count, arena);
}

/* Records that a commit of `tx` waits, on behalf of request `owner`, to make `chs`. Without memory
 * the record is left out: the wait still ends by its bound, only a cycle goes undetected. */
static void tx_wait_record_set(femu_tx_entry_t *tx, uint64_t owner, const tx_lock_change_t *chs, size_t n) {
  tx_wait_record_clear(tx);
  femu_tx_wait_write_t *ws = (femu_tx_wait_write_t *)calloc(n, sizeof(*ws));
  if (ws == NULL) return;
  for (size_t i = 0U; i < n; i++) {
    size_t bytes;
    if (femu_fs_bounded_growth(chs[i].name.len, 1U, SIZE_MAX, &bytes)) ws[i].name = (char *)malloc(bytes);
    if (chs[i].has_after && femu_fs_bounded_growth(chs[i].after.len, 1U, SIZE_MAX, &bytes)) {
      ws[i].after = (uint8_t *)malloc(bytes);
    }
    if (!femu_fs_tx_wait_copy(ws[i].name != NULL, chs[i].has_after, ws[i].after != NULL)) {
      for (size_t j = 0U; j <= i; j++) {
        free(ws[j].name);
        free(ws[j].after);
      }
      free(ws);
      return;
    }
    if (chs[i].name.len > 0U) memcpy(ws[i].name, chs[i].name.ptr, chs[i].name.len);
    ws[i].name_len = chs[i].name.len;
    if (chs[i].has_after && chs[i].after.len > 0U) memcpy(ws[i].after, chs[i].after.ptr, chs[i].after.len);
    ws[i].after_len = chs[i].has_after ? chs[i].after.len : 0U;
    ws[i].has_after = chs[i].has_after;
    ws[i].has_transform = chs[i].has_transform;
  }
  tx->wait_writes = ws;
  tx->wait_write_count = n;
  tx->wait_owner = owner;
}

/* Ends `tx` as the victim of a lock cycle. */
static void tx_abort_as_deadlock_victim(femu_services_t *svc, femu_tx_entry_t *tx) {
  tx_slot_release_resources(svc, tx);
  tx->state = FEMU_TX_SLOT_TERMINATED;
  tx->deadlock_victim = true;
}

/* The lock check of a write of `chs` in database `db_hash` by transaction `own` (`NULL` outside a
 * transaction). `FEMU_SVC_OK` when no other active read-write transaction's locks cover it. */
static femu_svc_err_t tx_lock_check(femu_services_t *svc,
                                    femu_tx_entry_t *own,
                                    uint64_t db_hash,
                                    const tx_lock_change_t *chs,
                                    size_t n,
                                    femu_i128_t now,
                                    femu_arena_t *arena) {
  /* Each attempt states its wait anew. */
  if (own != NULL) tx_wait_record_clear(own);
  if (n == 0U || svc->active_rw_count == 0U) return FEMU_SVC_OK;
  femu_tx_entry_t **holders = NULL;
  uint8_t *relation = NULL;
  size_t hn = 0U;
  /* Expiry swaps in the tail, which has already been examined. */
  for (size_t i = svc->active_rw_count; i > 0U; i--) {
    femu_tx_entry_t *h = &svc->txs[svc->active_rw[i - 1U]];
    if (!femu_fs_tx_holder(h == own, h->optimistic, h->state, h->db_hash64, db_hash)) continue;
    if (tx_entry_is_expired(now, h->created_ns, h->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
      h->expired = true;
      /* A holder past its budget ends here and frees its locks (reference `prune_transactions`). */
      tx_slot_release_resources(svc, h);
      h->state = FEMU_TX_SLOT_TERMINATED;
      continue;
    }
    if (own == NULL && h->optimistic_batch_read && h->query_count == 0U) continue;
    if (!tx_locks_cover(svc, h, chs, n, arena)) continue;
    if (own == NULL) {
      hn++;
      continue;
    }
    if (holders == NULL) {
      holders = (femu_tx_entry_t **)femu_arena_alloc(arena, svc->active_rw_count * sizeof(*holders));
      relation = (uint8_t *)femu_arena_alloc(arena, svc->active_rw_count);
      if (holders == NULL || relation == NULL) return FEMU_SVC_ERR_OOM;
    }
    holders[hn] = h;
    relation[hn] = 0U;
    if (tx_wait_collides(svc, h, own, arena)) {
      int32_t order = femu_i128_cmp(h->created_ns, own->created_ns);
      relation[hn] = tx_is_older(order, h->tx_id, own->tx_id) ? 2U : 1U;
    }
    hn++;
  }
  if (hn == 0U) return FEMU_SVC_OK;
  if (own != NULL) {
    uint32_t resolution = femu_fs_lock_resolution(relation, hn);
    if (resolution == 2U) {
      tx_abort_as_deadlock_victim(svc, own);
      return FEMU_SVC_ERR_DEADLOCK;
    }
    for (size_t i = 0U; i < hn; i++) {
      if (relation[i] == 1U) tx_abort_as_deadlock_victim(svc, holders[i]);
    }
    if (resolution == 0U) return FEMU_SVC_OK;
    if (svc->tx_wait_owner != 0ULL) tx_wait_record_set(own, svc->tx_wait_owner, chs, n);
  }
  svc->tx_wait_contended = true;
  return FEMU_SVC_ERR_CONTENTION;
}

/* The lock check of a single-document write outside any transaction: `staged` is the tree the
 * write would leave. */
static femu_svc_err_t tx_lock_check_single(femu_services_t *svc,
                                           const femu_doc_path_view_t *vw,
                                           femu_slice_t doc_name,
                                           const femu_cow_btree_t *staged,
                                           femu_i128_t now,
                                           femu_arena_t *arena) {
  tx_lock_change_t ch;
  ch.name = doc_name;
  ch.after = femu_slice_from_bytes(NULL, 0U);
  ch.has_after = femu_btree_get(staged, doc_name, &ch.after);
  ch.has_transform = false;
  return tx_lock_check(svc, NULL, tx_compute_db_hash64(vw->project_id, vw->database_id), &ch, 1U, now, arena);
}

typedef struct {
  uint32_t concurrency_mode;
  bool is_read_only;
  bool mode_read_only; /* the options name the read-only mode themselves (not only by default) */
  bool has_read_time;
  femu_i128_t read_time_ns;
  femu_slice_t retry_tok;
} parsed_tx_opts_t;

static femu_svc_err_t fs_decode_rest_transaction(femu_services_t *svc, femu_slice_t encoded, femu_arena_t *arena,
                                                 femu_slice_t *out, const char *field) {
  femu_crypto_err_t decoded = fs_json_bytes_decode(encoded, arena, out);
  uint32_t outcome = femu_fs_tx_decode(decoded);
  if (outcome != FEMU_SVC_ERR_INVALID_ARGUMENT) return (femu_svc_err_t)outcome;
  svc_buf_t message;
  sbuf_init(&message, arena, 128U);
  fs_bytes_problem(&message, field, encoded);
  if (!sbuf_put_byte(&message, 0)) {
    sbuf_free(&message);
    return FEMU_SVC_ERR_OOM;
  }
  femu_slice_t text;
  if (!sbuf_finish_arena(&message, &text)) return FEMU_SVC_ERR_OOM;
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, (const char *)text.ptr);
}

static const fs_tc_enum_t kFsConcurrency;

/* Do not silently drop a selector when both ProtoJSON spellings are present. */
static bool fs_tx_field(const femu_json_val_t *object, const char *name, const char *alias, bool allow_null,
                        const femu_json_val_t **out) {
  const femu_json_val_t *a = femu_json_object_get(object, femu_slice_from_cstr(name));
  const femu_json_val_t *b = alias ? femu_json_object_get(object, femu_slice_from_cstr(alias)) : NULL;
  const femu_json_val_t *val = a ? a : b;
  bool is_null = val != NULL && val->kind == FEMU_JSON_NULL;
  if (!femu_fs_tx_field_valid(a != NULL, b != NULL, allow_null, is_null)) {
    *out = NULL;
    return false;
  }
  *out = is_null ? NULL : val;
  return true;
}

static bool parse_json_tx_options(femu_services_t *svc, const femu_json_val_t *jopt,
                                  bool default_read_only,
                                  femu_arena_t *arena,
                                  parsed_tx_opts_t *out) {
  memset(out, 0, sizeof(*out));
  out->is_read_only = default_read_only;
  if (jopt == NULL || jopt->kind == FEMU_JSON_NULL) return true;
  if (jopt->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jro, *jrw;
  if (!fs_tx_field(jopt, "readOnly", "read_only", true, &jro) ||
      !fs_tx_field(jopt, "readWrite", "read_write", true, &jrw)) return false;
  uint32_t mode = femu_fs_tx_options(jro != NULL, jro != NULL && jro->kind == FEMU_JSON_OBJECT,
                                     jrw != NULL, jrw != NULL && jrw->kind == FEMU_JSON_OBJECT);
  if (mode == 3U) return false;
  if (mode == 1U) {
    out->is_read_only = true;
    out->mode_read_only = true;
    const femu_json_val_t *jrt;
    if (!fs_tx_field(jro, "readTime", "read_time", true, &jrt)) return false;
    if (jrt != NULL) {
      if (jrt->kind != FEMU_JSON_STRING ||
          femu_parse_rfc3339(jrt->u.str_val, &out->read_time_ns, NULL) != FEMU_CLOCK_OK) {
        return false;
      }
      out->has_read_time = true;
    }
  } else if (mode == 2U) {
    out->is_read_only = false;
    const femu_json_val_t *jret, *concurrency;
    if (!fs_tx_field(jrw, "retryTransaction", "retry_transaction", true, &jret) ||
        !fs_tx_field(jrw, "concurrencyMode", "concurrency_mode", true, &concurrency)) return false;
    if (concurrency) {
      int64_t value = 0;
      if (concurrency->kind == FEMU_JSON_STRING) {
        const fs_tc_enum_value_t *entry = fs_tc_named_value(&kFsConcurrency, concurrency->u.str_val, true);
        if (!entry) return false;
        value = entry->number;
      } else if (!fs_tc_integer(concurrency, 0, 2, &value)) return false;
      if (!femu_fs_tx_mode_valid((uint64_t)value)) return false;
      out->concurrency_mode = (uint32_t)value;
    }
    bool text = jret != NULL && jret->kind == FEMU_JSON_STRING;
    uint32_t action = femu_fs_retry_token_action(jret != NULL, jret != NULL && jret->kind == FEMU_JSON_NULL, text,
                                                 text ? jret->u.str_val.len : 0U);
    if (action == 1U) return false;
    if (action == 2U && fs_decode_rest_transaction(svc, jret->u.str_val, arena, &out->retry_tok,
        default_read_only ? "new_transaction.read_write.retry_transaction" : "options.read_write.retry_transaction") != FEMU_SVC_OK) return false;
  }
  return true;
}

typedef enum { FS_READ_LATEST, FS_READ_TRANSACTION, FS_READ_NEW_TRANSACTION, FS_READ_TIME } fs_json_read_kind_t;
_Static_assert(FS_READ_LATEST == 0 && FS_READ_TRANSACTION == 1 && FS_READ_NEW_TRANSACTION == 2 && FS_READ_TIME == 3,
               "JSON read selector tags");

typedef struct {
  fs_json_read_kind_t kind;
  femu_slice_t transaction;
  parsed_tx_opts_t new_transaction;
  femu_i128_t read_time;
} fs_json_read_selector_t;

/* Returns true iff no non-null read consistency selector is present and all spellings are valid. */
static bool fs_json_agg_is_latest(const femu_json_val_t *jbody) {
  const femu_json_val_t *jtx = NULL, *jntx = NULL, *jrt = NULL;
  if (!fs_tx_field(jbody, "transaction", NULL, true, &jtx)) return false;
  if (!fs_tx_field(jbody, "newTransaction", "new_transaction", true, &jntx)) return false;
  if (!fs_tx_field(jbody, "readTime", "read_time", true, &jrt)) return false;
  return femu_fs_selector_case(jtx != NULL, jntx != NULL, jrt != NULL) == FS_READ_LATEST;
}

/* Decode the selector without acquiring a transaction or observing the read clock. */
static femu_svc_err_t fs_parse_json_read_selector(femu_services_t *svc, const femu_json_val_t *jbody,
                                                  femu_arena_t *arena, fs_json_read_selector_t *selector) {
  const femu_json_val_t *jtx, *jntx, *jrt;
  if (!fs_tx_field(jbody, "transaction", NULL, true, &jtx) ||
      !fs_tx_field(jbody, "newTransaction", "new_transaction", true, &jntx) ||
      !fs_tx_field(jbody, "readTime", "read_time", true, &jrt)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  uint32_t which = femu_fs_selector_case(jtx != NULL, jntx != NULL, jrt != NULL);
  if (which == 4U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  selector->kind = (fs_json_read_kind_t)which;
  if (which == FS_READ_TRANSACTION) {
    if (jtx->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    return fs_decode_rest_transaction(svc, jtx->u.str_val, arena, &selector->transaction, "transaction");
  }
  if (which == FS_READ_NEW_TRANSACTION) {
    return parse_json_tx_options(svc, jntx, true, arena, &selector->new_transaction) ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (which == FS_READ_TIME) {
    return jrt->kind == FEMU_JSON_STRING &&
           femu_parse_rfc3339(jrt->u.str_val, &selector->read_time, NULL) == FEMU_CLOCK_OK
        ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t parse_json_read_consistency(femu_services_t *svc,
                                                  bool admin_bypass,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_json_val_t *jbody,
                                                  bool database_missing,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  femu_tx_entry_t **out_tx,
                                                  const femu_cow_btree_t **out_tree,
                                                  femu_i128_t *out_read_ns,
                                                  femu_slice_t *out_new_tx_b64) {
  *out_tx = NULL;
  *out_tree = svc->firestore_store;
  *out_read_ns = eff_firestore_now(svc, proj, db, now);
  *out_new_tx_b64 = femu_slice_from_cstr("");

  fs_json_read_selector_t selector;
  femu_svc_err_t decoded = fs_parse_json_read_selector(svc, jbody, arena, &selector);
  if (decoded != FEMU_SVC_OK) return decoded;

  uint32_t route = femu_fs_read_route(selector.kind, database_missing);
  if (route == FS_READ_TIME) {
    femu_svc_err_t err = fs_check_read_time(svc, proj, db, femu_services_i128_to_ts(selector.read_time), now, out_read_ns);
    if (err != FEMU_SVC_OK) return err;
    if (database_missing) return FEMU_SVC_ERR_NOT_FOUND;
    return lookup_read_time_tree(svc, proj, db, *out_read_ns, out_tree);
  }
  if (route == 4U) return FEMU_SVC_ERR_NOT_FOUND;
  if (route == FS_READ_TRANSACTION) {
    return tx_touch_for_read(svc, proj, db, selector.transaction, now, out_tx, out_tree, out_read_ns);
  }
  if (route == FS_READ_NEW_TRANSACTION) {
    const parsed_tx_opts_t *opts = &selector.new_transaction;
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts->mode_read_only, proj, db, opts->concurrency_mode, opts->is_read_only,
                                opts->has_read_time, opts->read_time_ns, opts->retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) return be;
    if (svc->rest_handoff) *svc->rest_handoff = svc->next_tx_id - 1U;
    femu_svc_err_t te = tx_touch_for_read(
        svc, proj, db, femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), now, out_tx, out_tree, out_read_ns);
    if (te != FEMU_SVC_OK) return te;
    if (femu_base64_std_encode(femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), arena, out_new_tx_b64) !=
        FEMU_CRYPTO_OK) {
      if (*out_tx != NULL) {
        tx_slot_clear(svc, *out_tx);
        *out_tx = NULL;
      }
      return FEMU_SVC_ERR_OOM;
    }
    return FEMU_SVC_OK;
  }
  return FEMU_SVC_OK;
}

typedef enum {
  FEMU_WOP_NONE = 0,
  FEMU_WOP_UPDATE = 1,
  FEMU_WOP_DELETE = 2,
  FEMU_WOP_TRANSFORM = 3,
  FEMU_WOP_VERIFY = 4
} fs_wop_kind_t;

typedef struct fs_write_op {
  fs_wop_kind_t kind;
  femu_slice_t doc_name;
  femu_value_t update_fields;
  bool has_update_mask;
  bool empty_document_transforms;
  femu_fs_mask_t update_mask;
  bool has_precond;
  femu_fs_precond_t precond;
  const femu_field_transform_t *transforms;
  size_t transform_count;
} fs_write_op_t;

typedef struct {
  bool omit_update_time;
  femu_timestamp_t update_time;
  femu_value_t *transform_results;
  size_t transform_result_count;
  /* Internal staging fields */
  bool is_delete;
  bool is_verify;
  femu_cel_method_t rule_method;
  femu_doc_path_view_t vw;
  bool had_existing;
  femu_fs_doc_t before_doc;
  femu_fs_doc_t after_doc;
  femu_slice_t doc_name;
  bool changed; /* This write altered the stored document (drives trigger staging) */
  bool is_first_for_doc;
  bool any_changed_for_doc;
  bool is_first_changed;
  size_t last_non_verify_idx;
  uint64_t charge; /* The create charge of the document this write leaves (strict; 0 for a delete or a verify) */
} fs_staged_write_t;

typedef struct {
  femu_slice_t name;
  size_t idx;
} fs_doc_ord_t;

static int cmp_doc_ord(const void *a, const void *b) {
  const fs_doc_ord_t *oa = (const fs_doc_ord_t *)a;
  const fs_doc_ord_t *ob = (const fs_doc_ord_t *)b;
  int ord = (int)femu_tail_cmp_key_sign(femu_svc_key_order(oa->name.ptr, oa->name.len, ob->name.ptr, ob->name.len));
  if (ord != 0) return ord;
  return oa->idx < ob->idx ? -1 : 1;
}

_Static_assert(sizeof(double) == sizeof(uint64_t), "Stored floating-point representation");
_Static_assert(FEMU_WOP_NONE == 0 && FEMU_WOP_UPDATE == 1 && FEMU_WOP_DELETE == 2 &&
               FEMU_WOP_TRANSFORM == 3 && FEMU_WOP_VERIFY == 4, "Write operation tags");
_Static_assert(FEMU_FT_SERVER_VALUE_UNSPECIFIED == 0 && FEMU_FT_REQUEST_TIME == 1 && FEMU_FT_INCREMENT == 2 &&
               FEMU_FT_MAXIMUM == 3 && FEMU_FT_MINIMUM == 4 && FEMU_FT_APPEND_MISSING == 5 && FEMU_FT_REMOVE_ALL == 6,
               "Transform operation tags");
_Static_assert(FEMU_JSON_DOUBLE == 3, "Server value wire tag");

/* Exact stored-value equality (`store.rs:4860-4868`):
 * `Int(1)` NEVER equals `Double(1.0)`, `NaN == NaN`, and `+0.0` vs `-0.0` compare by exact bits. */
bool femu_fs_stored_equal(const femu_value_t *a, const femu_value_t *b) {
  uint32_t match = femu_fs_stored_case(a != NULL, b != NULL, a != NULL ? a->kind : FEMU_VAL_NULL, b != NULL ? b->kind : FEMU_VAL_NULL);
  if (match != 2U) return match == 1U;
  switch (a->kind) {
    case FEMU_VAL_NULL:
      return true;
    case FEMU_VAL_BOOL:
      return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64:
      return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: {
      uint64_t ba = 0ULL, bb = 0ULL;
      memcpy(&ba, &a->u.double_val, 8U);
      memcpy(&bb, &b->u.double_val, 8U);
      return femu_fs_stored_bits(isnan(a->u.double_val), isnan(b->u.double_val), ba, bb);
    }
    case FEMU_VAL_TIMESTAMP:
      return a->u.timestamp_val.seconds == b->u.timestamp_val.seconds &&
             a->u.timestamp_val.nanos == b->u.timestamp_val.nanos;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE:
      return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      /* Stored coordinates use numerical equality, including both signs of zero. */
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!femu_fs_stored_equal(&a->u.array_val.items[i], &b->u.array_val.items[i])) {
          return false;
        }
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        double da = a->u.vector_val.dims[i], db = b->u.vector_val.dims[i];
        uint64_t ba = 0ULL, bb = 0ULL;
        memcpy(&ba, &da, 8U);
        memcpy(&bb, &db, 8U);
        if (!femu_fs_stored_bits(isnan(da), isnan(db), ba, bb)) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        const femu_value_t *bv = NULL;
        for (size_t k = 0U; k < b->u.map_val.count; k++) {
          if (femu_slice_eq(b->u.map_val.entries[k].key, a->u.map_val.entries[i].key)) {
            bv = b->u.map_val.entries[k].value;
            break;
          }
        }
        if (bv == NULL || !femu_fs_stored_equal(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
  }
  return false;
}

/* A failed exists precondition names its target under strict and in REST BatchWrite row statuses. */
static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena) {
  uint32_t text = femu_fs_precondition_text(err);
  if (text == 1U)
    return fs_fmt(arena, "Document already exists: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  if (text == 2U)
    return fs_fmt(arena, "No document to update: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  return NULL;
}

static femu_svc_err_t fs_precond_refusal(femu_services_t *svc, femu_svc_err_t err, const fs_write_op_t *op,
                                         const fs_staged_write_t *write, femu_arena_t *arena, femu_slice_t *out_rest_precond_target) {
  femu_slice_t doc_name = op->doc_name;
  if (femu_fs_precondition_text(err) == 3U) {
    return fs_rest_write_precond_refusal(svc, err, doc_name, false,
        write->had_existing ? write->before_doc.update_time : (femu_timestamp_t){0}, op->precond.update_time, arena);
  }
  if (out_rest_precond_target) {
    *out_rest_precond_target = doc_name;
    return err;
  }
  const char *msg = fs_precond_message(err, doc_name, arena);
  return msg ? fs_fail(svc, err, msg) : err;
}

static size_t fs_pipeline_pending(const femu_tx_entry_t *tx) {
  return tx ? tx->pipeline_count : 0U;
}

static femu_svc_err_t fs_commit_input(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t tx_tok, femu_i128_t *now, femu_arena_t *arena, femu_tx_entry_t **entry,
    const fs_write_op_t **input, size_t *count) {
  const fs_write_op_t *ops = *input;
  size_t wcnt = *count;
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tx_tok, &tx_id, now);
  if (ve != FEMU_SVC_OK) return ve;
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  uint32_t error = femu_fs_read_tx_error(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                         tx != NULL && tx->commit_refused, tx != NULL && tx->deadlock_victim);
  if (error == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
  if (error == FEMU_SVC_ERR_DEADLOCK) return FEMU_SVC_ERR_DEADLOCK;
  if (error != FEMU_SVC_OK) return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  if (tx_entry_is_expired(*now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  /* Replay the buffered pipeline before explicit Commit writes. Diagnostics can
   * outlive a terminated transaction, so copy its paths to the request arena. */
  if (tx->pipeline_count) {
    size_t n = tx->pipeline_count;
    if (!femu_dml_fits(n, wcnt, SIZE_MAX / sizeof(*ops))) return FEMU_SVC_ERR_OOM;
    fs_write_op_t *all = femu_arena_calloc(arena, n + wcnt, sizeof(*all));
    if (!all) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0; i < n; ++i) {
      all[i] = tx->pipeline_writes[i];
      all[i].doc_name = femu_svc_arena_dup(arena, all[i].doc_name);
      if (!all[i].doc_name.ptr) return FEMU_SVC_ERR_OOM;
    }
    if (wcnt) memcpy(all + n, ops, wcnt * sizeof(*ops));
    wcnt += n;
    ops = all;
  }
  *entry = tx;
  *input = ops;
  *count = wcnt;
  return FEMU_SVC_OK;
}

/* `route` is the RPC the writes came through: production prices deletes per route and sums a commit's documents
 * (reference `index_usage.rs` `WriteRoute`). */
static femu_svc_err_t stage_write_batch(femu_services_t *svc,
                                        femu_fs_write_route_t route,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_write_op_t *ops,
                                        size_t wcnt,
                                        bool has_tx,
                                        femu_slice_t tx_tok,
                                        const femu_cel_auth_t *auth,
                                        bool admin_bypass,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        femu_cow_btree_t *out_final_tree,
                                        fs_staged_write_t **out_staged,
                                        femu_i128_t *out_commit_ns,
                                        bool *out_has_mutation,
                                        femu_tx_entry_t **out_tx,
                                        femu_slice_t *out_rest_precond_target,
                                        bool rest) {
  *out_staged = NULL;
  *out_has_mutation = false;
  *out_tx = NULL;

  femu_tx_entry_t *tx = NULL;
  if (has_tx) {
    femu_svc_err_t ve = fs_commit_input(svc, proj, db, tx_tok, &now, arena, &tx, &ops, &wcnt);
    if (ve != FEMU_SVC_OK) return ve;
    uint32_t mode = femu_fs_commit_tx_mode(tx->state, wcnt, svc->profile.kind == FEMU_PROFILE_STRICT, tx->snapshot_pinned);
    if (mode == 2U || mode == 3U) {
      /* Production ends the transaction it refused (reference `store.rs` `validate_transaction_commit`). */
      if (mode == 3U) {
        tx_slot_release_resources(svc, tx);
        tx->state = FEMU_TX_SLOT_TERMINATED;
        tx->commit_refused = true;
      }
      const char *detail = "Cannot modify entities in a read-only transaction.";
      return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail)
                  : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail);
    }
    if (mode == 1U) {
      for (size_t k = 0U; k < tx->read_key_count; k++) {
        femu_slice_t ks = femu_slice_from_bytes((const uint8_t *)tx->read_keys[k], tx->read_key_lens[k]);
        femu_slice_t p_raw = femu_slice_from_bytes(NULL, 0U);
        femu_slice_t c_raw = femu_slice_from_bytes(NULL, 0U);
        bool p_ok = femu_btree_get(&tx->pinned_tree, ks, &p_raw);
        bool c_ok = femu_btree_get(svc->firestore_store, ks, &c_raw);
        bool same = p_ok && c_ok && femu_slice_eq(p_raw, c_raw);
        if (femu_fs_snapshot_result(FEMU_SVC_OK, p_ok, c_ok, same) != FEMU_SVC_OK) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
      for (size_t q = 0U; q < tx->query_count; q++) {
        uint8_t cur_dig[32];
        femu_svc_err_t derr = compute_query_tree_digest(svc,
                                                        proj,
                                                        db,
                                                        &tx->queries[q].sq,
                                                        tx->queries[q].req_fields,
                                                        tx->queries[q].req_field_count,
                                                        svc->firestore_store,
                                                        now,
                                                        arena,
                                                        tx->queries[q].missing_collection, cur_dig);
        bool same = derr == FEMU_SVC_OK && memcmp(cur_dig, tx->queries[q].digest, sizeof(cur_dig)) == 0;
        uint32_t result = femu_fs_snapshot_result(derr, true, true, same);
        if (result == FEMU_SVC_ERR_OOM) return FEMU_SVC_ERR_OOM;
        if (result != FEMU_SVC_OK) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
    }
  }

  fs_staged_write_t *staged = NULL;
  uint32_t extent = femu_fs_parallel_extent(wcnt, SIZE_MAX / sizeof(fs_staged_write_t), SIZE_MAX / sizeof(tx_lock_change_t));
  if (extent == 2U) return FEMU_SVC_ERR_OOM;
  if (extent == 1U) {
    staged = (fs_staged_write_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_staged_write_t));
    if (staged == NULL) return FEMU_SVC_ERR_OOM;
  }

  /* Mask and transform field paths are decode-time errors in the reference (`decode.rs`): they
   * fail the whole commit before any write is looked at, and leave a transaction as it was. */
  for (size_t i = 0U; i < wcnt; i++) {
    if (fs_update_mask_refused(svc, arena, &ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!fs_mask_paths_are_valid(&ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!rest) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (femu_fs_transform_state(ops[i].transform_count) == 2U) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             "cannot have more than 500 field transforms on a single document");
    }
  }

  /* Every accepted commit consumes a monotonic commit time except an empty commit of a
   * transaction that has already read (`store.rs:4782-4789, 4920-4925`). */
  bool tx_empty_after_read = femu_fs_commit_keeps_clock(tx != NULL, wcnt, tx != NULL && tx->read_performed);
  femu_btree_fork_view(svc->firestore_store, out_final_tree);
  femu_i128_t commit_ns = tx_empty_after_read ? tx->pinned_read_ns : next_firestore_commit_ns(svc, proj, db, now);
  femu_timestamp_t commit_ts = femu_services_i128_to_ts(commit_ns);
  /* 復元で時計を戻しても、文書の版だけは巻き戻さない。 */
  const femu_fs_timeline_t *request_db = fs_timeline_lookup(svc, proj, db);
  femu_i128_t request_raw_ns = fs_restore_request_time(svc->profile.kind == FEMU_PROFILE_EMULATOR,
      request_db && request_db->restored_clock, femu_fs_micros_instant(now), commit_ns);
  femu_timestamp_t request_ts = femu_services_i128_to_ts(request_raw_ns);
  request_ts.nanos = (int32_t)femu_fs_request_time_nanos((uint32_t)request_ts.nanos);
  femu_i128_t request_ns = femu_i128_from_sec_nanos(request_ts.seconds, (uint32_t)request_ts.nanos);
  bool actual_mut = false;
  /* Under the strict profile a caller the rules judge is answered by the rules before any precondition (reference
   * adapter-grpc `rules.rs` `authorize_writes`: every write is judged against its preview, the precondition only
   * naming the method, and the store refuses a precondition that does not hold afterwards). The first failed
   * precondition waits here while the batch is staged as if it held; it is answered once every write passed the
   * rules, so a refused caller does not learn whether a document exists or when it changed. */
  bool judged = !admin_bypass && (femu_services_firestore_ruleset(svc, proj, db) != NULL || fs_unruled_refuses(svc, proj, db));
  uint32_t rules = femu_fs_rules_order(admin_bypass, judged, svc->profile.kind == FEMU_PROFILE_STRICT);
  femu_svc_err_t held_precond = FEMU_SVC_OK;
  size_t held_precond_index = 0U;
  bool saw_delete = false;

  for (size_t i = 0U; i < wcnt; i++) {
    const fs_write_op_t *op = &ops[i];
    memset(&staged[i], 0, sizeof(staged[i]));
    /* Validate operation shape & transaction requirement BEFORE reading document or checking preconditions */
    bool target = fs_parse_doc_name(arena, op->doc_name, &staged[i].vw) == FEMU_PATH_OK &&
                  femu_slice_eq(staged[i].vw.project_id, proj) && femu_slice_eq(staged[i].vw.database_id, db);
    uint32_t kind = femu_fs_stage_write_kind(target, op->kind, op->has_update_mask, rest, op->transform_count);
    if (kind == FEMU_WOP_NONE ||
        (kind == FEMU_WOP_UPDATE && (fs_fields_refused(svc, arena, op->doc_name, &op->update_fields, false) ||
                                     !validate_fields_map_write(&op->update_fields, svc->profile.firestore_enterprise)))) {
      goto invalid_write;
    }

    if (femu_fs_check_deleted(route == FEMU_FS_ROUTE_COMMIT, kind, saw_delete)) {
      for (size_t j = 0U; j < i; j++) {
        if (!femu_fs_deleted_target(ops[j].kind, femu_slice_eq(ops[j].doc_name, op->doc_name))) continue;
        (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cannot delete then update an entity in the same request.");
        goto invalid_write;
      }
    }
    saw_delete |= kind == FEMU_WOP_DELETE;

    staged[i].doc_name = op->doc_name;
    if (!load_stored_doc(
            out_final_tree, op->doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }

    const femu_fs_precond_t *pc_ptr = op->has_precond ? &op->precond : NULL;
    femu_svc_err_t perr = femu_svc_precondition(
        pc_ptr ? *pc_ptr : (femu_fs_precond_t){0}, staged[i].had_existing, staged[i].before_doc.update_time);
    /* updateDocでは両プロファイルとも、ルールで拒否した文書の不存在を明かさない。 */
    bool requires_existing = kind == FEMU_WOP_UPDATE && pc_ptr != NULL && pc_ptr->has_exists && pc_ptr->exists;
    bool rules_first = rules == 2U || (rules == 1U && requires_existing);
    uint32_t precondition = femu_fs_stage_precondition(perr, rules_first, held_precond != FEMU_SVC_OK);
    if (precondition == 1U) {
      held_precond = perr;
      held_precond_index = i;
    } else if (precondition == 3U) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) {
        tx_slot_release_resources(svc, tx);
        tx->state = FEMU_TX_SLOT_TERMINATED;
        tx->commit_refused = svc->profile.kind == FEMU_PROFILE_STRICT;
      }
      return fs_precond_refusal(svc, perr, op, &staged[i], arena, out_rest_precond_target);
    }

    uint32_t action = femu_fs_nonupdate_action(kind, op->transform_count, perr, staged[i].had_existing);
    if (action == 1U || action == 2U) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             action == 1U ? "a delete must not specify a update transform." : "transforms on a verify");
    }

    if (op->kind == FEMU_WOP_DELETE) {
      staged[i].is_delete = true;
      staged[i].omit_update_time = true;
      staged[i].rule_method = FEMU_CEL_METHOD_DELETE;
      /* A delete of what the batch holds is priced per route once its precondition holds (reference `store.rs`
       * `commit`: `delete_transaction_check` on the working copy). */
      femu_svc_err_t derr = action == 3U
                                ? fs_delete_charge(svc, op->doc_name, &staged[i].before_doc.fields_map, route, now, arena)
                                : FEMU_SVC_OK;
      if (derr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, derr)) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return derr;
      }
      if (staged[i].had_existing) {
        if (femu_btree_remove(out_final_tree, op->doc_name, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
        staged[i].changed = true;
      }
    } else if (op->kind == FEMU_WOP_VERIFY) {
      staged[i].is_verify = true;
      staged[i].rule_method = FEMU_CEL_METHOD_GET;
      staged[i].omit_update_time = !staged[i].had_existing;
      staged[i].update_time = staged[i].before_doc.update_time;
    } else {

      femu_value_t merged;
      if (op->kind == FEMU_WOP_TRANSFORM) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
      } else if (op->has_update_mask) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
        for (size_t m = 0U; m < op->update_mask.count; m++) {
          femu_slice_t fp = op->update_mask.field_paths[m];
          if (!femu_fs_fp_fits(fp.ptr, fp.len, FEMU_FS_MAX_PATH_BYTES)) {
            goto invalid_write;
          }
          femu_slice_t segs[32];
          uint8_t segs_scratch[FS_PATH_SCRATCH];
          uint8_t tail_scratch[FS_PATH_SCRATCH];
          size_t pos = 0U, scnt = 0U, srem = FS_PATH_SCRATCH;
          bool deep = false;
          while (pos < fp.len) {
            femu_slice_t seg;
            uint8_t *dst = segs_scratch + (FS_PATH_SCRATCH - srem);
            bool ok = scnt < 32U
                          ? fs_next_field_segment(fp, &pos, dst, srem, &seg, NULL)
                          : fs_next_field_segment(fp, &pos, tail_scratch, sizeof(tail_scratch), &seg, NULL);
            if (!ok || femu_firestore_validate_field_name(seg, false) != FEMU_PATH_OK) {
              goto invalid_write;
            }
            if (scnt < 32U) {
              segs[scnt++] = seg;
              if (seg.ptr == dst) srem -= seg.len;
            } else {
              deep = true;
            }
          }
          if (scnt == 0U) {
            goto invalid_write;
          }
          const femu_value_t *nv = lookup_field_path(&op->update_fields, fp);
          if (deep) {
            if (nv != NULL) {
              goto invalid_write;
            }
            continue;
          }
          if (!map_set_path(&merged, segs, scnt, nv, arena)) {
            femu_btree_destroy(out_final_tree);
            return FEMU_SVC_ERR_OOM;
          }
        }
      } else {
        merged = op->update_fields;
      }
      if (!fs_cut_to_micros(&merged, arena)) {
        femu_btree_destroy(out_final_tree);
        return FEMU_SVC_ERR_OOM;
      }

      bool tf_oom = false;
      const char *problem = NULL;
      if (!apply_field_transforms_ast(op->transforms,
                                      op->transform_count,
                                      femu_services_i128_to_ts(request_ns),
                                      &merged,
                                      arena,
                                      &staged[i].transform_results,
                                      &staged[i].transform_result_count,
                                      &tf_oom,
                                      &problem)) {
        femu_btree_destroy(out_final_tree);
        bool release;
        femu_svc_err_t refusal = (femu_svc_err_t)femu_fs_transform_refusal(tf_oom, problem != NULL, tx != NULL, &release);
        if (release) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return problem != NULL ? fs_record_error(svc, refusal, problem) : refusal;
      }
      if (fs_fields_refused(svc, arena, op->doc_name, &merged, true) || !validate_fields_map_write(&merged, svc->profile.firestore_enterprise) ||
          !femu_fs_document_fits(femu_fs_document_name_size(op->doc_name), fs_value_size(&merged, 0U), svc->profile.firestore_enterprise)) {
        goto invalid_write;
      }
      femu_svc_err_t cerr = fs_index_charge(svc, op->doc_name, &merged, now, arena, &staged[i].charge);
      if (cerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, cerr)) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return cerr;
      }

      bool has_exists = op->has_precond && op->precond.has_exists;
      bool update = femu_fs_rule_is_update(op->has_precond, has_exists, has_exists && op->precond.exists,
                                            op->has_precond && op->precond.has_update_time, staged[i].had_existing);
      staged[i].rule_method = update ? FEMU_CEL_METHOD_UPDATE : FEMU_CEL_METHOD_CREATE;
      staged[i].after_doc.name = op->doc_name;
      staged[i].after_doc.fields_map = merged;
      staged[i].after_doc.create_time = staged[i].had_existing ? staged[i].before_doc.create_time : commit_ts;
      bool unchanged = staged[i].had_existing &&
                       femu_fs_stored_equal(&staged[i].before_doc.fields_map, &merged);
      if (unchanged) {
        staged[i].after_doc.update_time = staged[i].before_doc.update_time;
        staged[i].update_time = staged[i].before_doc.update_time;
      } else {
        staged[i].after_doc.update_time = commit_ts;
        staged[i].update_time = commit_ts;
        staged[i].changed = true;
        if (!save_stored_doc(out_final_tree, &staged[i].after_doc, arena, svc->profile.firestore_enterprise)) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
      }
    }
  }

  /* Production prices a commit, not each document (reference `check_commit_charge`): the create charges of the
   * documents the batch leaves written, each counted once by its last write (a verify leaves it as it was). Every
   * route here sums (`sums_commit_charges`); the managed chunks it exempts are not staged through this function.
   * Group writes by document name in O(W log W) so commit charge, trigger staging, and history replacement stay linear. */
  if (wcnt > 0U) {
    fs_doc_ord_t *ord = (fs_doc_ord_t *)femu_arena_alloc(arena, wcnt * sizeof(*ord));
    if (ord == NULL) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < wcnt; i++) {
      ord[i].name = staged[i].doc_name;
      ord[i].idx = i;
    }
    if (wcnt > 1U) qsort(ord, wcnt, sizeof(*ord), cmp_doc_ord);
    uint64_t total = 0U;
    for (size_t g = 0U; g < wcnt;) {
      size_t end = g + 1U;
      while (end < wcnt && femu_slice_eq(ord[end].name, ord[g].name)) end++;
      size_t first = ord[g].idx;
      size_t last_nv = first;
      bool any_changed = false;
      for (size_t k = g; k < end; k++) {
        size_t idx = ord[k].idx;
        if (staged[idx].changed) {
          if (!any_changed) staged[idx].is_first_changed = true;
          any_changed = true;
        }
        if (!staged[idx].is_verify) last_nv = idx;
      }
      staged[first].is_first_for_doc = true;
      staged[first].any_changed_for_doc = any_changed;
      staged[first].last_non_verify_idx = last_nv;
      if (!staged[last_nv].is_verify) total = femu_fs_charge_add(total, staged[last_nv].charge);
      g = end;
    }
    if (femu_fs_commit_charge(total) != FEMU_FS_CHARGE_OK) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, FEMU_FS_TRANSACTION_TOO_BIG_TEXT);
    }
  }

  /* Evaluate Security Rules (`get()` = pre-batch store, `getAfter()` = `out_final_tree`) */
  if (rules != 0U && wcnt > 0U) {
    svc_read_budget_t commit_budget;
    memset(&commit_budget, 0, sizeof(commit_budget));
    for (size_t i = 0U; i < wcnt; i++) {
      uint32_t payload = femu_fs_rules_payload(staged[i].is_verify, staged[i].is_delete);
      bool inc_req = payload != 0U;
      const femu_value_t *req_f = payload == 2U ? &staged[i].after_doc.fields_map : NULL;
      femu_svc_err_t rerr = check_firestore_rules_query(
          svc,
          &staged[i].vw,
          staged[i].rule_method,
          auth,
          false,
          request_ns,
          staged[i].had_existing ? &staged[i].before_doc.fields_map : NULL,
          inc_req,
          req_f,
          false,
          0LL,
          false,
          0LL,
          NULL,
          out_final_tree,
          FEMU_CEL_DOC_READS_SINGLE,
          &commit_budget,
          false, NULL, NULL,
          arena);
      if (rerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, rerr)) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
        }
        return rerr;
      }
    }
  }
  if (held_precond != FEMU_SVC_OK) {
    femu_btree_destroy(out_final_tree);
    if (tx != NULL) {
      tx_slot_release_resources(svc, tx);
      tx->state = FEMU_TX_SLOT_TERMINATED;
      tx->commit_refused = svc->profile.kind == FEMU_PROFILE_STRICT;
    }
    return fs_precond_refusal(svc, held_precond, &ops[held_precond_index], &staged[held_precond_index],
                              arena, out_rest_precond_target);
  }

  /* Another active read-write transaction's locks: the write waits or is refused, and changes
   * nothing (a deadlock victim among the requester and the holders has ended already). */
  if (extent == 1U) {
    tx_lock_change_t *chs = (tx_lock_change_t *)femu_arena_alloc(arena, wcnt * sizeof(*chs));
    if (chs == NULL) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < wcnt; i++) {
      chs[i].name = staged[i].doc_name;
      chs[i].after = femu_slice_from_bytes(NULL, 0U);
      chs[i].has_after = femu_btree_get(out_final_tree, staged[i].doc_name, &chs[i].after);
      chs[i].has_transform = ops[i].transform_count > 0U;
    }
    femu_tx_entry_t *own = (tx != NULL && tx->state == FEMU_TX_SLOT_ACTIVE_RW) ? tx : NULL;
    femu_svc_err_t lerr = tx_lock_check(svc, own, tx_compute_db_hash64(proj, db), chs, wcnt, now, arena);
    if (lerr != FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      return lerr;
    }
  }

  *out_staged = staged;
  *out_commit_ns = commit_ns;
  *out_has_mutation = actual_mut;
  *out_tx = tx;
  return FEMU_SVC_OK;

invalid_write:
  femu_btree_destroy(out_final_tree);
  if (tx != NULL) {
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
  }
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

/* Two-phase atomic batch commit: pre-stages and reserves all matching Cloud Functions trigger
 * payloads BEFORE adopting `final_tree`. If outbox reservation fails, rolls back `final_tree`
 * and returns the corresponding error without mutating `svc->firestore_store`. */
static femu_svc_err_t try_commit_staged_write_batch(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_cow_btree_t *final_tree,
                                          const fs_staged_write_t *staged,
                                          size_t wcnt,
                                          const femu_cel_auth_t *auth,
                                          bool admin_bypass,
                                          bool has_mutation,
                                          femu_i128_t now,
                                          femu_i128_t commit_ns,
                                          femu_tx_entry_t *tx) {
  /* stage_write_batch included this prefix in the same fork and checked the sum. */
  if (tx) wcnt += tx->pipeline_count;
  if (has_mutation) {
    femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, proj, db, now);
    if (timeline == NULL) {
      femu_btree_destroy(final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    if (svc->on_fs_stage_mutated != NULL && staged != NULL) {
      /* One change per document, from its pre-commit state to its final state (`store.rs` stages writes in
       * a per-path map: `before` is read once, later writes to the same path see the working copy). */
      for (size_t i = 0U; i < wcnt; i++) {
        if (!staged[i].is_first_for_doc) continue;
        femu_slice_t name = staged[i].doc_name;
        bool changed = staged[i].any_changed_for_doc;
        size_t last = staged[i].last_non_verify_idx;
        const femu_fs_doc_t *before = staged[i].had_existing ? &staged[i].before_doc : NULL;
        uint32_t image = femu_fs_trigger_image(changed, before != NULL, staged[last].is_verify, staged[last].is_delete);
        if (image == 0U) continue;
        const femu_fs_doc_t *after = image == 1U ? before : image == 3U ? &staged[last].after_doc : NULL;
        if (!svc->on_fs_stage_mutated(svc->trigger_ctx, name, before, after, auth, admin_bypass, commit_ns)) {
          if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
          femu_btree_destroy(final_tree);
          /* A worker retrying a full reserve would hold the invocation needed to drain it. */
          return fs_record_error(svc, svc->worker_firestore ? FEMU_SVC_ERR_FAILED_PRECONDITION : FEMU_SVC_ERR_RESOURCE_EXHAUSTED,
                                 "Functions EventOutbox capacity exhausted");
        }
      }
    }
    if (!history_fits_live_budget(svc, final_tree, timeline->project, timeline->database)) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      femu_btree_destroy(final_tree);
      return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
    }
    for (size_t i = 0; staged && i < wcnt; i++) {
      if (staged[i].is_first_changed) history_replace(svc, timeline, staged[i].doc_name);
    }
    femu_btree_adopt_fork(svc->firestore_store, final_tree);
    record_firestore_commit(svc, timeline, commit_ns);
    /* Retain one scoped change. Lagging streams and larger batches use the full resync. */
    if (staged && wcnt == 1U && staged[0].doc_name.len < sizeof(svc->ui_change_path)) {
      memcpy(svc->ui_change_path, staged[0].doc_name.ptr, staged[0].doc_name.len);
      svc->ui_change_path[staged[0].doc_name.len] = 0;
      svc->ui_change_kind = staged[0].is_delete ? "deleted" : staged[0].had_existing ? "updated" : "created";
      svc->ui_change_seq = svc->mutation_seq;
    }
    if (svc->on_trigger_batch_commit != NULL) {
      svc->on_trigger_batch_commit(svc->trigger_ctx);
    }
  } else {
    /* A non-mutating commit still consumes its commit time unless it is an empty commit of a
     * transaction that already performed a read (`store.rs:4920-4925`). */
    if (!femu_fs_commit_keeps_clock(tx != NULL, wcnt, tx != NULL && tx->read_performed)) {
      femu_svc_err_t err = fs_advance_commit_clock(svc, proj, db, now, commit_ns);
      if (err != FEMU_SVC_OK) {
        femu_btree_destroy(final_tree);
        return err;
      }
    }
    femu_btree_destroy(final_tree);
  }
  if (tx != NULL) {
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
  }
  return FEMU_SVC_OK;
}

static bool parse_json_transforms_array(const femu_json_val_t *jarr,
                                        femu_arena_t *arena,
                                        const femu_field_transform_t **out_tfs,
                                        size_t *out_cnt,
                                        bool *out_oom,
                                        const char **out_problem,
                                        const char *bad_array_message, size_t row, const char *prefix) {
  *out_tfs = NULL;
  *out_cnt = 0U;
  if (jarr == NULL) return true;
  if (jarr->kind != FEMU_JSON_ARRAY) {
    *out_problem = bad_array_message;
    return false;
  }
  size_t cnt = jarr->u.array_val.count;
  if (cnt == 0U) return true;

  femu_field_transform_t *tfs =
      (femu_field_transform_t *)femu_arena_calloc(arena, cnt, sizeof(femu_field_transform_t));
  if (tfs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  for (size_t t = 0U; t < cnt; t++) {
    const femu_json_val_t *tf = &jarr->u.array_val.items[t];
    const femu_json_val_t *jfp = femu_json_object_get(tf, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) {
      *out_problem = "fieldTransform.fieldPath is required";
      return false;
    }
    tfs[t].field_path = jfp->u.str_val;

    const femu_json_val_t *jsv = fs_json_nonnull_field(tf, "setToServerValue");
    const femu_json_val_t *jinc = fs_json_nonnull_field(tf, "increment");
    const femu_json_val_t *jmax = fs_json_nonnull_field(tf, "maximum");
    const femu_json_val_t *jmin = fs_json_nonnull_field(tf, "minimum");
    const femu_json_val_t *japp = fs_json_nonnull_field(tf, "appendMissingElements");
    const femu_json_val_t *jrem = fs_json_nonnull_field(tf, "removeAllFromArray");
    const uint32_t operation_count = femu_fs_rest_oneof_count(jsv != NULL, jinc != NULL, jmax != NULL,
                                                            jmin != NULL, japp != NULL, jrem != NULL);
    uint32_t tag = femu_fs_transform_tag(operation_count, jsv != NULL, jinc != NULL, jmax != NULL, jmin != NULL, japp != NULL);
    if (tag == 0U || tag == 7U) {
      *out_problem = tag == 0U ? "fieldTransform without a transform" : kFsPayloadInvalid;
      return false;
    }

    const fs_json_value_path_t write = {.prefix = "writes", .index = row};
    const fs_json_value_path_t transform = {.parent = &write, .prefix = prefix, .index = t};
    fs_json_value_path_t path = {.parent = &transform, .index = SIZE_MAX};
    if (tag == FEMU_FT_REQUEST_TIME) {
      bool text = jsv->kind == FEMU_JSON_STRING;
      uint32_t value = femu_fs_server_value(jsv->kind, jsv->kind == FEMU_JSON_INT64 ? jsv->u.int64_val : 0LL,
                                            text && femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("REQUEST_TIME")),
                                            text && femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("SERVER_VALUE_UNSPECIFIED")));
      if (value > 1U) {
        *out_problem = value == 2U ? "unknown setToServerValue" : "setToServerValue must be a string or enum number";
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)value;
    } else if (tag <= FEMU_FT_MINIMUM) {
      const femu_json_val_t *jop = tag == FEMU_FT_INCREMENT ? jinc : tag == FEMU_FT_MAXIMUM ? jmax : jmin;
      if (!json_to_value_depth(jop, arena, 0U, &tfs[t].operand, out_oom, false)) {
        path.prefix = tag == FEMU_FT_INCREMENT ? "increment" : tag == FEMU_FT_MAXIMUM ? "maximum" : "minimum";
        if (!*out_oom) *out_problem = fs_json_value_problem_ex(jop, &path, arena, NULL, NULL);
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)tag;
    } else {
      const femu_json_val_t *jarr_op = tag == FEMU_FT_APPEND_MISSING ? japp : jrem;
      path.prefix = tag == FEMU_FT_APPEND_MISSING ? "append_missing_elements.values" : "remove_all_from_array.values";
      if (!parse_json_array_value_payload(jarr_op, arena, &tfs[t].operand, out_oom, out_problem, path)) {
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)tag;
    }
  }
  *out_tfs = tfs;
  *out_cnt = cnt;
  return true;
}

static bool parse_json_write_mask(const femu_json_val_t *mask, femu_arena_t *arena, fs_write_op_t *op,
                                  bool *out_oom, const char **out_problem) {
  if (mask == NULL) return true;
  static const char *const keys[] = {"fieldPaths"};
  if (mask->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(mask, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  /* The standalone transform supplies its own empty mask. JSON still validates a supplied mask. */
  op->has_update_mask = op->kind != FEMU_WOP_TRANSFORM;
  const femu_json_val_t *paths = fs_json_nonnull_field(mask, "fieldPaths");
  bool array = paths != NULL && paths->kind == FEMU_JSON_ARRAY;
  size_t count = array ? paths->u.array_val.count : 0U;
  uint32_t storage = femu_fs_mask_storage(op->kind, paths != NULL, array, count, SIZE_MAX / sizeof(femu_slice_t));
  if (storage == 1U) {
    *out_problem = "mask.fieldPaths must be an array";
    return false;
  }
  if (storage == 2U) {
    *out_oom = true;
    return false;
  }
  femu_slice_t *stored = NULL;
  if (storage == 3U) {
    stored = (femu_slice_t *)femu_arena_calloc(arena, count, sizeof(*stored));
    if (stored == NULL) {
      *out_oom = true;
      return false;
    }
    op->update_mask = (femu_fs_mask_t){.field_paths = stored, .count = count};
  }
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *path = &paths->u.array_val.items[i];
    if (path->kind != FEMU_JSON_STRING) {
      *out_problem = "field paths must be strings";
      return false;
    }
    if (stored != NULL) stored[i] = path->u.str_val;
  }
  return true;
}

static bool parse_json_write_payload(const femu_json_val_t *wi, size_t row,
                                     femu_arena_t *arena,
                                     fs_write_op_t *out_op,
                                     bool *out_oom,
                                     const char **out_problem) {
  if (out_oom != NULL) *out_oom = false;
  static const char *const keys[] = {"delete", "update", "transform", "verify", "updateMask", "updateTransforms",
                                    "currentDocument"};
  if (wi == NULL || wi->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(wi, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  memset(out_op, 0, sizeof(*out_op));

  const femu_json_val_t *jdel = fs_json_nonnull_field(wi, "delete");
  const femu_json_val_t *jupd = fs_json_nonnull_field(wi, "update");
  const femu_json_val_t *jtr = fs_json_nonnull_field(wi, "transform");
  const femu_json_val_t *jver = fs_json_nonnull_field(wi, "verify");

  const uint32_t operation_count = femu_fs_rest_oneof_count(jdel != NULL, jupd != NULL, jtr != NULL, jver != NULL,
                                                          false, false);
  uint32_t operation = femu_fs_write_selector(operation_count, jdel != NULL, jupd != NULL, jtr != NULL);
  if (operation == 5U) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  const femu_field_transform_t *document_transforms = NULL;
  size_t document_count = 0U;
  if (operation == FEMU_WOP_DELETE) {
    if (jdel->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_DELETE;
    out_op->doc_name = jdel->u.str_val;
  } else if (operation == FEMU_WOP_VERIFY) {
    if (jver->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_VERIFY;
    out_op->doc_name = jver->u.str_val;
  } else if (operation == FEMU_WOP_UPDATE) {
    if (jupd->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jn = femu_json_object_get(jupd, femu_slice_from_cstr("name"));
    if (jn == NULL || jn->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_UPDATE;
    out_op->doc_name = jn->u.str_val;
    /* Decoding stored root names happens after conversion of the request's JSON values. */
    if (!parse_doc_fields_object(jupd, arena, &out_op->update_fields, NULL, out_oom, false, NULL)) return false;
  } else if (operation == FEMU_WOP_TRANSFORM) {
    static const char *const transform_keys[] = {"document", "fieldTransforms"};
    if (jtr->kind != FEMU_JSON_OBJECT) {
      *out_problem = "transform must be an object";
      return false;
    }
    if (!fs_json_keys_within(jtr, transform_keys, sizeof(transform_keys) / sizeof(transform_keys[0]))) {
      *out_problem = kFsPayloadInvalid;
      return false;
    }
    const femu_json_val_t *jdn = femu_json_object_get(jtr, femu_slice_from_cstr("document"));
    out_op->kind = FEMU_WOP_TRANSFORM;
    out_op->doc_name = jdn != NULL && jdn->kind == FEMU_JSON_STRING ? jdn->u.str_val : femu_slice_from_cstr("");
    const femu_json_val_t *inner = fs_json_nonnull_field(jtr, "fieldTransforms");
    if (!parse_json_transforms_array(inner, arena, &document_transforms, &document_count, out_oom, out_problem,
                                     "fieldTransforms must be an array", row, "transform.field_transforms")) return false;
    out_op->empty_document_transforms = document_count == 0U;
  }

  if (!parse_json_write_mask(fs_json_nonnull_field(wi, "updateMask"), arena, out_op, out_oom, out_problem)) return false;
  if (!parse_json_transforms_array(fs_json_nonnull_field(wi, "updateTransforms"), arena, &out_op->transforms,
                                   &out_op->transform_count, out_oom, out_problem, "updateTransforms must be an array", row, "update_transforms")) {
    return false;
  }
  if (document_count == 0U) return true;
  if (out_op->transform_count == 0U) {
    out_op->transforms = document_transforms;
    out_op->transform_count = document_count;
    return true;
  }

  /* Decode and apply updateTransforms before the standalone operation's fieldTransforms. */
  uint64_t total = 0ULL;
  if (!femu_checked_add_u64(out_op->transform_count, document_count, SIZE_MAX / sizeof(*document_transforms), &total)) {
    *out_oom = true;
    return false;
  }
  femu_field_transform_t *combined = (femu_field_transform_t *)femu_arena_alloc(arena, (size_t)total * sizeof(*combined));
  if (combined == NULL) {
    *out_oom = true;
    return false;
  }
  memcpy(combined, out_op->transforms, out_op->transform_count * sizeof(*combined));
  memcpy(combined + out_op->transform_count, document_transforms, document_count * sizeof(*combined));
  out_op->transforms = combined;
  out_op->transform_count = (size_t)total;
  return true;
}

static bool parse_json_write_op(const femu_json_val_t *wi, size_t row, femu_arena_t *arena, fs_write_op_t *out_op,
                                bool *out_oom, const char **out_problem) {
  if (!parse_json_write_payload(wi, row, arena, out_op, out_oom, out_problem)) return false;
  const femu_json_val_t *condition = fs_json_nonnull_field(wi, "currentDocument");
  out_op->has_precond = condition != NULL;
  return condition == NULL || parse_json_precond(condition, &out_op->precond, out_problem);
}

/* A decoded write shape is checked only after the entire request converts from JSON. */
static const char *fs_rest_write_decode_problem(const fs_write_op_t *op, femu_arena_t *arena) {
  uint32_t issue = femu_fs_write_shape_issue(op->has_precond, op->has_precond && op->precond.has_exists,
                                              op->has_precond && op->precond.has_update_time, op->kind, op->empty_document_transforms);
  if (issue == 1U) {
    return "invalid query: precondition without condition_type";
  }
  for (size_t t = 0U; t < op->transform_count; t++) {
    const femu_slice_t path = op->transforms[t].field_path;
    fs_fp_fault_t fault;
    if (!fs_field_path_scan(path, &fault, false)) {
      if (fault.kind == FS_FP_EMPTY_SEGMENT) {
        return fs_fmt(arena, "invalid field path: field path segment %zu is empty", (size_t)fault.segment);
      }
      return fs_rest_mask_fault_message(arena, path, fault);
    }
    if (op->transforms[t].kind == FEMU_FT_SERVER_VALUE_UNSPECIFIED) {
      return "invalid query: set_to_server_value must be REQUEST_TIME";
    }
  }
  if (issue == 2U) return "empty write operation";
  if (issue == 3U) {
    return "invalid query: document transform without field transforms";
  }
  return NULL;
}

/* A delete or verify cannot carry an update mask, even when its list of paths is empty. */
static femu_svc_err_t fs_rest_write_mask_check(femu_services_t *svc, femu_arena_t *arena, const fs_write_op_t *op) {
  uint32_t action = femu_fs_mask_action(op->has_update_mask, op->kind);
  if (action == 0U) return FEMU_SVC_OK;
  if (action == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "invalid query: update_mask is only valid with an update operation");
  }
  return fs_rest_mask_check(svc, arena, &op->update_mask, false);
}

/* Commit decodes a root name as one stored segment, so dots in the spelling are literal. */
static const char *fs_rest_stored_root_refusal(const femu_json_val_t *write, femu_arena_t *arena) {
  const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
  const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
  if (!fields || fields->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; ++i) {
    femu_slice_t key = fields->u.object_val.members[i].key;
    switch (femu_firestore_validate_field_name(key, false)) {
      case FEMU_PATH_ERR_EMPTY_ID: return "The property.name is the empty string.";
      case FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED:
        return fs_fmt(arena, "field name %.*s is reserved", (int)key.len, (const char *)key.ptr);
      case FEMU_PATH_ERR_ID_TOO_LONG:
        return fs_fmt(arena, "invalid field path: segment 0 is %zu bytes, maximum is 1500", key.len);
      case FEMU_PATH_ERR_CONTROL_CHAR:
        for (size_t j = 0U; j < key.len; ++j) {
          if (femu_fs_fp_control_at(key.ptr, key.len, j)) return fs_fmt(arena, "invalid field path: control character at byte %zu", j);
        }
        break;
      default: break;
    }
  }
  return NULL;
}

static int fs_slice_qsort_cmp(const void *a, const void *b) {
  const femu_slice_t *left = (const femu_slice_t *)a;
  const femu_slice_t *right = (const femu_slice_t *)b;
  size_t prefix = left->len < right->len ? left->len : right->len;
  int order = prefix == 0U ? 0 : memcmp(left->ptr, right->ptr, prefix);
  return femu_fs_sort_order(order, left->len, right->len);
}

/* BatchGetDocuments answers the found documents first, in name order, then the missing names in
 * name order (reference `local.rs`). Reorders `names` in place; each name is returned once. */
static bool fs_batch_get_order(const femu_cow_btree_t *tree, femu_slice_t *names, size_t *name_count,
                               femu_arena_t *arena, femu_fs_doc_t **docs, size_t *found_count) {
  *docs = NULL;
  *found_count = 0U;
  size_t count = *name_count;
  uint32_t storage = femu_fs_clone_count(count != 0U, count, SIZE_MAX / sizeof(femu_slice_t));
  if (storage != 1U) return storage == 0U;
  qsort(names, count, sizeof(femu_slice_t), fs_slice_qsort_cmp);
  size_t unique = 1U;
  for (size_t i = 1U; i < count; i++) {
    if (!femu_slice_eq(names[unique - 1U], names[i])) names[unique++] = names[i];
  }
  *name_count = count = unique;
  /* Only the found prefix has documents. Missing names follow in sorted order. */
  if (count > SIZE_MAX / sizeof(femu_fs_doc_t)) return false;
  *docs = femu_arena_alloc(arena, count * sizeof(femu_fs_doc_t));
  femu_slice_t *missing = femu_arena_alloc(arena, count * sizeof(femu_slice_t));
  if (*docs == NULL || missing == NULL) return false;
  size_t found_cnt = 0U;
  for (size_t i = 0U; i < count; i++) {
    bool exists = false;
    if (!load_stored_doc(tree, names[i], arena, &exists, &(*docs)[found_cnt])) return false;
    size_t dest = femu_fs_partition_step(i, found_cnt, count, exists, &found_cnt);
    if (dest == count) return false;
    if (exists) names[dest] = names[i];
    else missing[dest] = names[i];
  }
  if (found_cnt < count) memcpy(names + found_cnt, missing, (count - found_cnt) * sizeof(femu_slice_t));
  *found_count = found_cnt;
  return true;
}

/* One `WriteResult` as JSON: `{}` when it has neither an update time nor transform results. */
static void fs_put_write_result_json(svc_buf_t *rb, const fs_staged_write_t *w) {
  (void)sbuf_put_byte(rb, '{');
  uint32_t parts = femu_fs_write_result_parts(w->omit_update_time, w->transform_result_count);
  if (parts == 1U || parts == 3U) {
    char wtime[FEMU_RFC3339_MAX_BYTES];
    femu_i128_t w_inst = femu_i128_from_sec_nanos(w->update_time.seconds, w->update_time.nanos);
    (void)femu_format_rfc3339(w_inst, true, wtime, NULL);
    (void)sbuf_puts(rb, "\"updateTime\":\"");
    (void)sbuf_puts(rb, wtime);
    (void)sbuf_put_byte(rb, '"');
  }
  if (parts >= 2U) {
    if (parts == 3U) (void)sbuf_put_byte(rb, ',');
    (void)sbuf_puts(rb, "\"transformResults\":[");
    for (size_t t = 0U; t < w->transform_result_count; t++) {
      if (t > 0U) (void)sbuf_put_byte(rb, ',');
      if (!write_value_json(rb, &w->transform_results[t])) rb->oom = true;
    }
    (void)sbuf_put_byte(rb, ']');
  }
  (void)sbuf_put_byte(rb, '}');
}
