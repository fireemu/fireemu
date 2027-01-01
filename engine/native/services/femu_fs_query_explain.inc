/* Explain options of a query: none, plan only (`analyze` false), or analyze. */
typedef enum { FS_EXPLAIN_NONE = 0, FS_EXPLAIN_PLAN = 1, FS_EXPLAIN_ANALYZE = 2 } fs_explain_t;

_Static_assert(FEMU_FS_INDEX_ASCENDING == 1 && FEMU_FS_INDEX_DESCENDING == 2 && FEMU_FS_INDEX_CONTAINS == 3 &&
               FEMU_FS_INDEX_VECTOR == 4, "Index fields use their declared mode tags");
_Static_assert(FEMU_FS_INDEX_POLICY_PRODUCTION == 0 && FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT == 1 &&
               FEMU_FS_INDEX_POLICY_EMULATOR == 2 && FEMU_FS_PLAN_MISSING == 2, "Planner policy and missing index tags");

/* `explainOptions` of a REST query body (`explain_options_from_json`: `analyze` is a boolean, absent means false). */
static fs_explain_t fs_json_explain(const femu_json_val_t *body) {
  const femu_json_val_t *o = femu_json_object_get(body, femu_slice_from_cstr("explainOptions"));
  bool present = o != NULL && o->kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *a = present ? femu_json_object_get(o, femu_slice_from_cstr("analyze")) : NULL;
  /* The transcoder also accepts true as a string. */
  bool flag = a != NULL && a->kind == FEMU_JSON_BOOL && a->u.bool_val;
  bool text = a != NULL && a->kind == FEMU_JSON_STRING && femu_slice_eq(a->u.str_val, femu_slice_from_cstr("true"));
  return (fs_explain_t)femu_fs_query_explain_mode(present, flag, text);
}

static void fs_index_mode_json(femu_sbuf_t *buf, const femu_fs_index_field_t *field) {
  static const char *const modes[] = {"\"order\":\"ASCENDING\"", "\"order\":\"DESCENDING\"", "\"arrayConfig\":\"CONTAINS\""};
  uint32_t mode = femu_fs_query_index_slot(field->mode);
  if (mode == 3U) {
    char text[96];
    int written = snprintf(text, sizeof(text), "\"vectorConfig\":{\"dimension\":%u,\"flat\":{}}", (unsigned)field->dimension);
    if (!femu_fs_query_formatted(written, sizeof(text))) {
      buf->oom = true;
      return;
    }
    (void)femu_sbuf_puts(buf, text);
  } else {
    (void)femu_sbuf_puts(buf, modes[mode]);
  }
}

static size_t fs_index_fragment(femu_sbuf_t *buf, const femu_fs_index_def_t *index) {
  const femu_fs_index_field_t *fields = index->fields;
  size_t offset = 0U;
  size_t count = index->field_count;
  bool candidate = index->collection_group_scope && count > 0U && count <= 2U;
  bool first_key = candidate && fields[0].mode != FEMU_FS_INDEX_VECTOR && strcmp(fields[0].path, "__name__") == 0;
  bool last_key = candidate && count == 2U && !first_key && fields[0].mode != FEMU_FS_INDEX_VECTOR && strcmp(fields[1].path, "__name__") == 0;
  bool single = femu_fs_query_single_index(index->collection_group_scope, count, candidate ? fields[0].mode : 0U,
                                            first_key, last_key ? fields[1].mode : 0U, last_key);
  (void)femu_sbuf_puts(buf, "{\"collectionGroup\":");
  (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(index->collection_group));
  if (single) {
    (void)femu_sbuf_puts(buf, ",\"fieldPath\":");
    (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(fields[0].path));
    (void)femu_sbuf_puts(buf, ",\"indexes\":[{\"queryScope\":\"COLLECTION\",\"order\":\"ASCENDING\"},"
                         "{\"queryScope\":\"COLLECTION\",\"order\":\"DESCENDING\"},{\"queryScope\":\"COLLECTION\",\"arrayConfig\":\"CONTAINS\"},");
    offset = buf->len;
    (void)femu_sbuf_puts(buf, "{\"queryScope\":\"COLLECTION_GROUP\",");
    fs_index_mode_json(buf, fields);
    (void)femu_sbuf_put_byte(buf, '}');
  } else {
    (void)femu_sbuf_puts(buf, index->collection_group_scope ? ",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[" :
                                                            ",\"queryScope\":\"COLLECTION\",\"fields\":[");
    for (size_t i = 0U; i < index->field_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(buf, ',');
      (void)femu_sbuf_puts(buf, "{\"fieldPath\":");
      (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(fields[i].path));
      (void)femu_sbuf_put_byte(buf, ',');
      fs_index_mode_json(buf, &fields[i]);
      (void)femu_sbuf_put_byte(buf, '}');
    }
  }
  (void)femu_sbuf_puts(buf, "]}");
  return offset;
}

/* The report ledger is independent of snapshots and document resets. A query counts at most once toward overflow. */
static void fs_report_missing(femu_services_t *svc, femu_slice_t project, femu_slice_t db, const femu_fs_plan_t *plan,
                              femu_arena_t *arena) {
  if (project.len > FEMU_MAX_PROJECT_DB_ID_BYTES || db.len > FEMU_MAX_PROJECT_DB_ID_BYTES) return;
  for (size_t i = 0U; i < plan->missing_count; i++) {
    femu_sbuf_t buf;
    femu_sbuf_init(&buf, arena, 256U);
    size_t override_offset = fs_index_fragment(&buf, &plan->missing[i]);
    if (!femu_sbuf_put_byte(&buf, 0U)) {
      femu_sbuf_free(&buf);
      return;
    }
    femu_missing_report_t **tail = &svc->missing_reports;
    size_t count = 0U;
    femu_missing_report_t *overflow = NULL;
    bool seen = false;
    while (*tail != NULL) {
      femu_missing_report_t *r = *tail;
      if (r->dropped == 0U) count++;
      if (femu_slice_eq(project, femu_slice_from_cstr(r->project))) {
        if (r->dropped > 0U) overflow = r;
        else if (femu_slice_eq(db, femu_slice_from_cstr(r->database)) && strcmp((char *)buf.buf, r->fragment) == 0)
          seen = true;
      }
      tail = &r->next;
    }
    uint32_t action = femu_fs_query_report_action(seen, count, overflow != NULL);
    if (action == 0U) {
      femu_sbuf_free(&buf);
      continue;
    }
    if (action == 3U) {
      overflow->dropped = femu_fs_sat_add_u64(overflow->dropped, 1U);
      femu_sbuf_free(&buf);
      return;
    }
    femu_missing_report_t *r = calloc(1U, sizeof(*r));
    if (r == NULL) {
      femu_sbuf_free(&buf);
      return;
    }
    memcpy(r->project, project.ptr, project.len);
    if (action == 2U) {
      r->dropped = 1U;
      *tail = r;
      femu_sbuf_free(&buf);
      return;
    }
    memcpy(r->database, db.ptr, db.len);
    r->override_offset = override_offset;
    const char *message = femu_fs_index_missing_message(project, db, &plan->missing[i], plan->multiple_inequalities, arena);
    size_t offset = buf.len;
    if (message == NULL || !femu_sbuf_put(&buf, message, strlen(message) + 1U)) {
      femu_sbuf_free(&buf);
      free(r);
      return;
    }
    /* The report survives the request arena. Only a new report needs an owned copy. */
    r->fragment = malloc(buf.len);
    if (r->fragment == NULL) {
      femu_sbuf_free(&buf);
      free(r);
      return;
    }
    memcpy(r->fragment, buf.buf, buf.len);
    femu_sbuf_free(&buf);
    r->message = r->fragment + offset;
    *tail = r;
  }
}

/* Production's refusal of an aggregation whose fields would follow `__name__` in the index: no such index exists. */
static const char *fs_key_index_message(const femu_structured_query_t *q, femu_arena_t *arena) {
  const char *fields = "";
  for (size_t i = q->order_count; i > 0U && !femu_slice_eq(q->order_by[i - 1U].field_path, femu_slice_from_cstr("__name__")); i--) {
    femu_slice_t path = q->order_by[i - 1U].field_path;
    fields = fs_fmt(arena, "%.*s%s%s", (int)path.len, (const char *)path.ptr, fields[0] == '\0' ? "" : ", ", fields);
    if (!fields) return NULL;
  }
  return fs_fmt(arena, "This query requires an index with fields [%s] after __name__ and Firestore does not currently support "
                       "such an index. Please try the query again with additional ordering on those fields.", fields);
}

/* The composite-index check of the strict profile (reference `gateway.rs` `validate_canonical_query` and `local.rs`
 * `index_rejection`): a query no index serves is refused with production's text, which names the index an Admin create
 * still builds, or one that was deleted. A query the other checks refuse is left to them (they run first in the
 * reference). `plan` (optional) receives the plan. */
static femu_svc_err_t fs_index_gate(femu_services_t *svc,
                                    bool assertion_session, bool worker,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *query,
                                    bool aggregation,
                                    const femu_aggregation_t *aggs,
                                    size_t agg_count,
                                    fs_explain_t explain,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    femu_fs_plan_t *plan) {
  femu_fs_plan_t local;
  femu_fs_plan_t *p = plan != NULL ? plan : &local;
  memset(p, 0, sizeof(*p));
  p->kind = FEMU_FS_PLAN_UNPLANNED;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  uint32_t choice = femu_fs_query_index_policy(strict, svc->profile.firestore_enterprise, explain != FS_EXPLAIN_NONE,
                                               svc->profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE);
  uint32_t assertion = femu_fs_assertion_index(assertion_session, worker,
                                               explain != FS_EXPLAIN_NONE, strict,
                                               svc->profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE);
  if (assertion == 3U) {
    FEMU_TRIAGE_COUNT_IF(svc, assertion_port_write, true);
    return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
  }
  if (choice == 3U && !assertion) return FEMU_SVC_OK;
  /* Only a query the other checks accept is planned; their refusal comes from the runner. */
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  uint8_t saved_warn_cnt = svc->observed_limit_warning_count;
  femu_svc_err_t shape = validate_structured_query(svc, arena, query, proj, db);
  /* Strict cursors bind only to explicit clauses. Let the runner report an invalid
   * cursor before a missing index can mask the structural error. */
  if (shape == FEMU_SVC_OK && strict && !aggregation &&
      !femu_fs_aggregate_cursor_fits(query->order_count,
                                     query->start_at.present ? query->start_at.value_count : 0U,
                                     query->end_at.present ? query->end_at.value_count : 0U)) {
    shape = FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool message_oom = false;
  const char *unindexable = NULL;
  if (shape == FEMU_SVC_OK && aggregation) {
    femu_structured_query_t norm_q;
    femu_slice_t req_fields[5];
    size_t req_cnt = 0U;
    shape = prepare_aggregation_query_plan(svc, query, aggs, agg_count, arena, &norm_q, NULL, req_fields, &req_cnt);
    if (shape == FEMU_SVC_OK && choice == FEMU_FS_INDEX_POLICY_PRODUCTION && norm_q.fields_after_key) {
      unindexable = fs_key_index_message(&norm_q, arena);
      message_oom = unindexable == NULL;
    }
  }
  if (shape == FEMU_SVC_OK) {
    shape = validate_find_nearest_clause(svc, query);
  }
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  svc->observed_limit_warning_count = saved_warn_cnt;
  if (shape != FEMU_SVC_OK) return FEMU_SVC_OK;
  if (message_oom) return FEMU_SVC_ERR_OOM;
  if (unindexable != NULL) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, unindexable);
  if (choice == 3U) return FEMU_SVC_OK;
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, proj, db, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_policy_t policy = (femu_fs_index_policy_t)choice;
  if (!femu_fs_index_plan(query, aggregation, aggs, agg_count, &set, policy, arena, p)) return FEMU_SVC_ERR_OOM;
  if (assertion == 2U && p->kind == FEMU_FS_PLAN_MISSING) p->kind = FEMU_FS_PLAN_ASSUMED;
  if (!assertion && policy != FEMU_FS_INDEX_POLICY_EMULATOR && p->missing_count > 0U)
    fs_report_missing(svc, proj, db, p, arena);
  uint32_t refusal = femu_fs_query_index_refusal(p->kind, explain);
  if (refusal == 0U) return FEMU_SVC_OK;
  ++svc->rejected_missing_indexes;
  femu_strict_divergences_t *div = FEMU_DIVERGENCES(svc);
  if (svc->strict_divergences.daemon) femu_triage_note(true, div, &div->world_missing_indexes, 0U, NULL);
  if (!(atomic_fetch_or(&div->noted, FEMU_NOTE_INDEX) & FEMU_NOTE_INDEX))
    fprintf(stderr, "note: FAILED_PRECONDITION: missing Firestore index; re-run with --write-missing-indexes to record missing indexes.%s%s For standalone fireemu exec use --firestore-assertion-port --firestore-assertion-env.\n",
            svc->profile.firestore_assertion_port
                ? " Add application indexes to firestore.indexes.json. For test-only queries use the assertion port (world.firestore.assertAddress)."
                : "",
            svc->profile.production_exact ? "" : " For test-only reads on the main port use world.firestore.assertHeaders.");
  if (refusal == 1U) return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, FEMU_FS_PLAN_ONLY_MISSING_INDEX);
  char id[16];
  const char *message;
  if (femu_fs_admin_building_index(svc, proj, db, &p->requirement, p->requirement_prefix, now, id)) {
    message = femu_fs_index_building_message(proj, db, id, &p->requirement, arena);
  } else if (femu_fs_admin_deleted_index(svc, proj, db, &p->requirement, p->requirement_prefix, id)) {
    message = femu_fs_index_deleted_message(proj, db, id, &p->requirement, arena);
  } else {
    message = femu_fs_index_missing_message(proj, db, &p->link, p->multiple_inequalities, arena);
  }
  return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, message);
}

/* --- Explain (reference `service/explain.rs`) --- */

/* What an analyzed query did (`ExplainExecution`). */
typedef struct {
  int64_t results_returned;
  uint64_t entries;
  bool has_index_entries;
  uint64_t index_entries;
  uint64_t duration_ns;
} fs_explain_exec_t;

/* At most this many plan entries are reported (`MAX_PLAN_ENTRIES`). */
#define FS_EXPLAIN_MAX_PLAN_ENTRIES 1024U
_Static_assert(FS_EXPLAIN_MAX_PLAN_ENTRIES == 1024U && FEMU_FS_PLAN_USE_INDEX == 0 && FEMU_FS_PLAN_MERGE == 1 &&
               FEMU_FS_PLAN_ASSUMED == 3, "Explain summary capacity and planned modes");

static uint64_t fs_monotonic_ns(void) {
  struct timespec ts = {0};
  bool ok = clock_gettime(CLOCK_MONOTONIC, &ts) == 0;
  return femu_fs_query_clock(ok, (uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

/* `zig_zag_entries`: the index entries a zig-zag join of the members reads; each list holds a member's entries as
 * ascending positions in the shared order. `needed` 0 runs to the end. */
static uint64_t fs_zig_zag_entries(uint64_t **lists, const size_t *lens, size_t members, uint64_t needed, femu_arena_t *arena) {
  if (members == 0U || !femu_fs_query_array_fits(members, 1U, SIZE_MAX / sizeof(size_t)) ||
      !femu_fs_query_array_fits(members, 1U, SIZE_MAX / sizeof(uint64_t))) return 0U;
  size_t *cursor = (size_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(size_t));
  uint64_t *current = (uint64_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(uint64_t));
  bool *has = (bool *)femu_arena_alloc(arena, (members + 1U) * sizeof(bool));
  if (cursor == NULL || current == NULL || has == NULL) return 0U;
  memset(cursor, 0, (members + 1U) * sizeof(size_t));
  memset(has, 0, (members + 1U) * sizeof(bool));
  uint64_t target = 0U;
  uint64_t entries = 0U, matches = 0U;
  for (;;) {
    bool aligned = true;
    for (size_t i = 0U; i < members; i++) {
      if (!has[i] || current[i] < target) {
        if (cursor[i] == lens[i]) return entries;
        cursor[i] = femu_fs_query_seek(lists[i], lens[i], cursor[i], target);
        if (cursor[i] >= lens[i]) return entries;
        current[i] = lists[i][cursor[i]];
        has[i] = true;
        entries++;
      }
      if (current[i] > target) {
        target = current[i];
        aligned = false;
      }
    }
    bool all = aligned;
    for (size_t i = 0U; all && i < members; i++) all = current[i] == target;
    if (!all) continue;
    matches++;
    if (needed > 0U && matches >= needed) return entries;
    for (size_t i = 0U; i < members; i++) {
      cursor[i]++;
      if (cursor[i] >= lens[i]) return entries;
      current[i] = lists[i][cursor[i]];
      entries++;
    }
    for (size_t i = 0U; i < members; i++) {
      if (current[i] > target) target = current[i];
    }
  }
}

/* `member_atom`: an atom a merge member serves with its prefix; `*contains` for `array-contains(-any)`. */
static bool fs_explain_member_atom(const femu_query_filter_t *f, bool *contains) {
  bool name = f->field_path.len > 0U && femu_fs_query_name(f->field_path.ptr, f->field_path.len);
  uint32_t op = f->kind == FEMU_FILTER_FIELD ? (uint32_t)f->fop : f->kind == FEMU_FILTER_UNARY ? (uint32_t)f->uop : 0U;
  uint32_t member = femu_fs_query_member(name, f->kind, op);
  if (member == 0U) return false;
  *contains = member == 2U;
  return true;
}

/* Whether a path is both a contains field of one member and an ordered field of another (`split_array_member_paths`). */
static bool fs_explain_split_path(const femu_fs_planned_scan_t *scan, femu_slice_t path) {
  uint32_t state = 0U;
  for (size_t m = 0U; m < scan->count; m++) {
    for (size_t k = 0U; k < scan->indexes[m].field_count; k++) {
      const femu_fs_index_field_t *f = &scan->indexes[m].fields[k];
      if (!femu_slice_eq(path, femu_slice_from_cstr(f->path))) continue;
      state = femu_fs_query_split_step(f->mode, state == 1U, state == 2U);
      if (state == 3U) return true;
    }
  }
  return false;
}

/* `member_filters`: the atoms member `m` (or, with `m` NULL, the shared order alone) satisfies. */
static size_t fs_explain_member_filters(const femu_fs_index_def_t *m,
                                        const femu_fs_disjunct_t *d,
                                        const femu_fs_planned_scan_t *scan,
                                        femu_query_filter_t *out) {
  size_t n = 0U;
  for (size_t i = 0U; i < d->count; i++) {
    bool contains = false;
    bool keep = true;
    if (fs_explain_member_atom(&d->atoms[i], &contains)) {
      keep = false;
      bool split = m != NULL && fs_explain_split_path(scan, d->atoms[i].field_path);
      for (size_t k = 0U; m != NULL && k < m->field_count; k++) {
        bool same = femu_slice_eq(d->atoms[i].field_path, femu_slice_from_cstr(m->fields[k].path));
        if (femu_fs_query_served(same, split, m->fields[k].mode, contains)) {
          keep = true;
        }
      }
    }
    if (keep) out[n++] = d->atoms[i];
  }
  return n;
}

/* `disjunct_query` run to the end: the documents of the query restricted to `atoms`, in its order. */
static femu_svc_err_t fs_explain_scan(femu_services_t *svc,
                                      femu_slice_t proj,
                                      femu_slice_t db,
                                      const femu_cow_btree_t *rtree,
                                      const femu_structured_query_t *q,
                                      femu_query_filter_t *atoms,
                                      size_t n,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_fs_doc_t **docs,
                                      size_t *count) {
  femu_structured_query_t sub = *q;
  femu_query_filter_t *and_f = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (and_f == NULL) return FEMU_SVC_ERR_OOM;
  memset(and_f, 0, sizeof(*and_f));
  and_f->kind = FEMU_FILTER_AND;
  and_f->subfilters = atoms;
  and_f->sub_count = n;
  sub.where = n == 0U ? NULL : (n == 1U ? &atoms[0] : and_f);
  sub.has_limit = false;
  sub.limit = 0U;
  sub.offset = 0U;
  sub.find_nearest.present = false;
  sub.select_present = false;
  size_t skipped = 0U;
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  femu_svc_err_t err = femu_fs_run_query_ex(svc, proj, db, &sub, rtree, false, NULL, true, now, arena, docs, count, &skipped);
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  return err;
}

/* `index_entries`: the index entries the plan's scans read. */
static femu_svc_err_t fs_explain_index_entries(femu_services_t *svc,
                                               femu_slice_t proj,
                                               femu_slice_t db,
                                               const femu_cow_btree_t *rtree,
                                               const femu_structured_query_t *q,
                                               bool aggregation,
                                               const femu_aggregation_t *aggs,
                                               size_t agg_count,
                                               const femu_fs_plan_t *plan,
                                               femu_i128_t now,
                                               femu_arena_t *arena,
                                               uint64_t *out) {
  *out = 0U;
  femu_fs_disjunct_t *dnf = NULL;
  size_t dn = 0U;
  if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return FEMU_SVC_ERR_OOM;
  bool capped = aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT && aggs[0].has_up_to;
  if (capped && aggs[0].up_to < 0) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  bool has_cap = q->has_limit || capped;
  uint64_t cap = femu_fs_query_entry_cap(q->has_limit, q->has_limit ? q->limit : 0U, q->offset,
                                         capped, capped ? aggs[0].up_to : 0);
  uint64_t total = 0U;
  for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
    const femu_fs_planned_scan_t *scan = &plan->scans[i];
    const femu_fs_disjunct_t *d = &dnf[i];
    uint64_t entries = 0U;
    if (!scan->merge) {
      femu_fs_doc_t *docs = NULL;
      size_t dc = 0U;
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, d->atoms, d->count, now, arena, &docs, &dc);
      if (err != FEMU_SVC_OK) return err;
      const femu_fs_index_field_t *vector = NULL;
      for (size_t k = 0U; scan->count > 0U && k < scan->indexes[0].field_count; k++) {
        if (scan->indexes[0].fields[k].mode == FEMU_FS_INDEX_VECTOR) vector = &scan->indexes[0].fields[k];
      }
      if (vector == NULL) {
        entries = dc;
      } else {
        for (size_t k = 0U; k < dc; k++) {
          const femu_value_t *v = lookup_field_path(&docs[k].fields_map, femu_slice_from_cstr(vector->path));
          if (v != NULL && femu_fs_query_vector_matches(v->kind, v->kind == FEMU_VAL_VECTOR ? v->u.vector_val.count : 0U,
                                                       vector->dimension)) entries++;
        }
      }
      entries = femu_fs_query_entries(entries, has_cap, cap, !aggregation);
    } else {
      if (!femu_fs_query_array_fits(d->count, 1U, SIZE_MAX / sizeof(femu_query_filter_t)) ||
          !femu_fs_query_array_fits(scan->count, 1U, SIZE_MAX / sizeof(uint64_t *)) ||
          !femu_fs_query_array_fits(scan->count, 1U, SIZE_MAX / sizeof(size_t))) return FEMU_SVC_ERR_OOM;
      femu_query_filter_t *buf = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
      uint64_t **lists = (uint64_t **)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(uint64_t *));
      size_t *lens = (size_t *)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(size_t));
      if (buf == NULL || lists == NULL || lens == NULL) return FEMU_SVC_ERR_OOM;
      femu_fs_doc_t *order = NULL;
      size_t on = 0U;
      size_t bn = fs_explain_member_filters(NULL, d, scan, buf);
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, buf, bn, now, arena, &order, &on);
      if (err != FEMU_SVC_OK) return err;
      for (size_t m = 0U; m < scan->count; m++) {
        femu_query_filter_t *mb = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
        if (mb == NULL) return FEMU_SVC_ERR_OOM;
        size_t mn = fs_explain_member_filters(&scan->indexes[m], d, scan, mb);
        femu_fs_doc_t *mdocs = NULL;
        size_t mc = 0U;
        err = fs_explain_scan(svc, proj, db, rtree, q, mb, mn, now, arena, &mdocs, &mc);
        if (err != FEMU_SVC_OK) return err;
        if (!femu_fs_query_array_fits(mc, 1U, SIZE_MAX / sizeof(uint64_t))) return FEMU_SVC_ERR_OOM;
        lists[m] = (uint64_t *)femu_arena_alloc(arena, (mc + 1U) * sizeof(uint64_t));
        if (lists[m] == NULL) return FEMU_SVC_ERR_OOM;
        lens[m] = 0U;
        /* Positions in the shared order; both lists are in the same order, so one forward walk maps them. */
        size_t p = 0U;
        for (size_t k = 0U; k < mc; k++) {
          size_t start = p;
          while (p < on && !femu_slice_eq(order[p].name, mdocs[k].name)) p++;
          if (p < on) {
            lists[m][lens[m]++] = p++;
          } else {
            p = start;
          }
        }
      }
      entries = fs_zig_zag_entries(lists, lens, scan->count, has_cap ? cap : 0U, arena);
    }
    total += entries;
  }
  *out = total;
  return FEMU_SVC_OK;
}

/* What an explain answers (`ExplainMetrics`), computed once and written as JSON or protobuf. */
typedef struct {
  const char *properties;
  bool group_scope;
} fs_explain_used_t;

typedef struct {
  fs_explain_used_t *used;
  size_t used_count;
  bool has_exec;
  int64_t results_returned;
  uint64_t duration_ns;
  uint64_t reads; /* 0: omitted */
  fs_explain_debug_t debug;
} fs_explain_metrics_t;

static bool fs_explain_add_used(fs_explain_metrics_t *m, const char *properties, bool group_scope) {
  if (!femu_fs_query_array_fits(m->used_count, 1U, FS_EXPLAIN_MAX_PLAN_ENTRIES)) return true;
  m->used[m->used_count].properties = properties != NULL ? properties : "()";
  m->used[m->used_count].group_scope = group_scope;
  m->used_count++;
  return true;
}

/* `explain_metrics`: `exec` NULL for a plan-only explain. */
static bool fs_explain_metrics(const femu_structured_query_t *q,
                               bool aggregation,
                               const femu_aggregation_t *aggs,
                               size_t agg_count,
                               const femu_fs_plan_t *plan,
                               const fs_explain_exec_t *exec,
                               femu_arena_t *arena,
                               fs_explain_metrics_t *m) {
  memset(m, 0, sizeof(*m));
  bool empty = q->has_limit && q->limit == 0U;
  uint32_t mode = femu_fs_query_plan_mode(plan->kind, aggregation, empty);
  if (exec != NULL) {
    m->has_exec = true;
    m->results_returned = exec->results_returned;
    m->duration_ns = exec->duration_ns;
  }
  if (mode != 0U) {
    femu_fs_disjunct_t *dnf = NULL;
    size_t dn = 0U;
    if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return false;
    size_t total = 0U;
    for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
      total = femu_fs_query_plan_count(total, dnf[i].scans, plan->scans[i].count);
    }
    m->used = (fs_explain_used_t *)femu_arena_alloc(arena, (total + 1U) * sizeof(fs_explain_used_t));
    if (m->used == NULL) return false;
    if (mode == 2U) {
      for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
        for (size_t s = 0U; s < dnf[i].scans; s++) {
          for (size_t k = 0U; k < plan->scans[i].count; k++) {
            const femu_fs_index_def_t *ix = &plan->scans[i].indexes[k];
            (void)fs_explain_add_used(m, femu_fs_index_properties(ix, arena), ix->collection_group_scope);
          }
        }
      }
    }
    if (exec != NULL) {
      uint64_t entries = exec->has_index_entries ? exec->index_entries : 0U;
      uint64_t scanned, documents, billable, reads, knn = 0U;
      bool has_knn = false;
      if (aggregation) {
        scanned = femu_fs_query_aggregate_scans(empty, entries, &billable);
        documents = 0U;
        reads = femu_fs_query_blocks(billable, false);
      } else if (q->find_nearest.present) {
        reads = femu_fs_query_vector_reads(exec->results_returned, entries, &documents);
        scanned = entries;
        billable = 0U;
        has_knn = true;
        knn = entries;
      } else if (empty) {
        scanned = documents = billable = reads = 0U;
      } else {
        scanned = entries;
        documents = exec->entries;
        billable = 0U;
        reads = exec->entries;
      }
      m->reads = femu_fs_query_bill(true, reads);
      fs_explain_set_debug(&m->debug, scanned, documents, billable, has_knn, knn, reads == 0U);
    }
    return true;
  }
  /* `unplanned_metrics`: only the unconstrained collection name scan is modeled. */
  m->used = (fs_explain_used_t *)femu_arena_alloc(arena, sizeof(fs_explain_used_t));
  if (m->used == NULL) return false;
  bool count_only = aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT;
  bool name_order = q->order_count == 1U && femu_slice_eq(q->order_by[0].field_path, femu_slice_from_cstr("__name__"));
  bool name_desc = q->order_count == 1U && q->order_by[0].descending;
  bool modeled = femu_fs_query_modeled(aggregation, count_only, q->all_descendants, q->where != NULL, q->find_nearest.present,
                                       q->start_at.present || q->end_at.present, q->order_count, name_order);
  if (modeled && (aggregation || !empty)) (void)fs_explain_add_used(m, name_desc ? "(__name__ DESC)" : "(__name__ ASC)", false);
  if (exec != NULL) {
    uint64_t entries = exec->entries;
    if (count_only && aggs[0].has_up_to) {
      if (aggs[0].up_to < 0) return false;
      uint64_t c = femu_fs_query_entry_cap(false, 0U, q->offset, true, aggs[0].up_to);
      entries = femu_fs_query_entries(entries, true, c, false);
    }
    uint64_t documents = aggregation ? 0U : entries;
    uint64_t billable = aggregation ? entries : 0U;
    uint64_t reads = aggregation ? femu_fs_query_blocks(entries, false) : entries;
    m->reads = femu_fs_query_bill(modeled, reads);
    if (modeled) {
      fs_explain_set_debug(&m->debug, aggregation ? (entries > 0U ? entries : 1U) : entries, documents, billable, false, 0U,
                           reads == 0U);
    }
  }
  return true;
}

static void fs_explain_put_u64(svc_buf_t *b, const char *key, uint64_t v, bool first) {
  char tmp[96];
  int n = snprintf(tmp, sizeof(tmp), "%s\"%s\":\"%" PRIu64 "\"", first ? "" : ",", key, v);
  if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
  else (void)sbuf_put(b, tmp, (size_t)n);
}

/* `"explainMetrics":{...}` */
static void fs_explain_put_json(svc_buf_t *b, const fs_explain_metrics_t *m) {
  (void)sbuf_puts(b, "\"explainMetrics\":{\"planSummary\":{");
  for (size_t i = 0U; i < m->used_count; i++) {
    (void)sbuf_puts(b, i == 0U ? "\"indexesUsed\":[{\"properties\":" : ",{\"properties\":");
    (void)sbuf_put_json_str(b, femu_slice_from_cstr(m->used[i].properties));
    (void)sbuf_puts(b, m->used[i].group_scope ? ",\"query_scope\":\"Collection group\"}"
                                              : ",\"query_scope\":\"Collection\"}");
  }
  if (m->used_count > 0U) (void)sbuf_put_byte(b, ']');
  (void)sbuf_put_byte(b, '}');
  if (m->has_exec) {
    char tmp[96];
    (void)sbuf_puts(b, ",\"executionStats\":{");
    if (m->results_returned != 0) {
      int n = snprintf(tmp, sizeof(tmp), "\"resultsReturned\":\"%" PRId64 "\",", m->results_returned);
      if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
      else (void)sbuf_put(b, tmp, (size_t)n);
    }
    uint64_t nanos;
    uint64_t secs = femu_fs_query_duration(m->duration_ns, &nanos);
    int n = snprintf(tmp, sizeof(tmp), "\"executionDuration\":\"%" PRIu64 ".%09" PRIu64 "s\"", secs, nanos);
    if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
    else (void)sbuf_put(b, tmp, (size_t)n);
    if (m->reads > 0U) fs_explain_put_u64(b, "readOperations", m->reads, false);
    if (m->debug.has_debug) {
      (void)sbuf_puts(b, ",\"debugStats\":{");
      fs_explain_put_u64(b, "index_entries_scanned", m->debug.scanned, true);
      fs_explain_put_u64(b, "documents_scanned", m->debug.documents, false);
      (void)sbuf_puts(b, ",\"billing_details\":{");
      fs_explain_put_u64(b, "index_entries_billable", m->debug.billable, true);
      fs_explain_put_u64(b, "documents_billable", m->debug.documents, false);
      fs_explain_put_u64(b, "min_query_cost", m->debug.min_query_cost ? 1U : 0U, false);
      fs_explain_put_u64(b, "small_ops", 0U, false);
      if (m->debug.has_knn) fs_explain_put_u64(b, "knn_vector_index_entries_billable", m->debug.knn, false);
      (void)sbuf_puts(b, "}}");
    }
    (void)sbuf_put_byte(b, '}');
  }
  (void)sbuf_put_byte(b, '}');
}

/* `inner` as the length-delimited field `field_no` of `b`; `inner` is freed. */
static void fs_pb_put_msg(svc_buf_t *b, uint32_t field_no, svc_buf_t *inner) {
  if (inner->oom) b->oom = true;
  (void)sbuf_put_tag_len(b, field_no, inner->len);
  (void)sbuf_put(b, inner->buf, inner->len);
  sbuf_free(inner);
}

static void fs_pb_put_str(svc_buf_t *b, uint32_t field_no, const char *s) {
  size_t n = strlen(s);
  (void)sbuf_put_tag_len(b, field_no, n);
  (void)sbuf_put(b, s, n);
}

/* One `google.protobuf.Struct` field (`1: map<string, Value>`) holding `value` (a `Value` message, freed). */
static void fs_pb_struct_field(svc_buf_t *st, const char *key, svc_buf_t *value) {
  svc_buf_t e;
  sbuf_init(&e, st->arena, 32U);
  fs_pb_put_str(&e, 1U, key);
  fs_pb_put_msg(&e, 2U, value);
  fs_pb_put_msg(st, 1U, &e);
}

/* A Struct field whose value is the decimal string of `v` (`Value { 3: string_value }`). */
static void fs_pb_struct_u64(svc_buf_t *st, const char *key, uint64_t v) {
  char tmp[32];
  int written = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
  if (!femu_fs_query_formatted(written, sizeof(tmp))) {
    st->oom = true;
    return;
  }
  svc_buf_t value;
  sbuf_init(&value, st->arena, 32U);
  fs_pb_put_str(&value, 3U, tmp);
  fs_pb_struct_field(st, key, &value);
}

/* A Struct field whose value is the Struct `inner` (`Value { 5: struct_value }`, freed). */
static void fs_pb_struct_struct(svc_buf_t *st, const char *key, svc_buf_t *inner) {
  svc_buf_t value;
  if (!femu_fs_query_array_fits(inner->len, 8U, SIZE_MAX)) {
    st->oom = true;
    sbuf_free(inner);
    return;
  }
  sbuf_init(&value, st->arena, inner->len + 8U);
  fs_pb_put_msg(&value, 5U, inner);
  fs_pb_struct_field(st, key, &value);
}

/* `ExplainMetrics { 1: PlanSummary { 1: repeated Struct indexes_used }, 2: ExecutionStats { 1: results_returned,
 * 3: Duration execution_duration, 4: read_operations, 5: Struct debug_stats } }` as field `field_no` of `b`. */
static void fs_explain_put_pb(svc_buf_t *b, uint32_t field_no, const fs_explain_metrics_t *m) {
  femu_arena_t *arena = b->arena;
  svc_buf_t metrics, summary;
  sbuf_init(&metrics, arena, 128U);
  sbuf_init(&summary, arena, 64U);
  for (size_t i = 0U; i < m->used_count; i++) {
    svc_buf_t used, value;
    sbuf_init(&used, arena, 64U);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].properties);
    fs_pb_struct_field(&used, "properties", &value);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].group_scope ? "Collection group" : "Collection");
    fs_pb_struct_field(&used, "query_scope", &value);
    fs_pb_put_msg(&summary, 1U, &used);
  }
  fs_pb_put_msg(&metrics, 1U, &summary);
  if (m->has_exec) {
    svc_buf_t stats;
    sbuf_init(&stats, arena, 128U);
    if (m->results_returned != 0) {
      (void)sbuf_put_byte(&stats, 0x08U);
      (void)sbuf_put_varint(&stats, (uint64_t)m->results_returned);
    }
    svc_buf_t duration;
    sbuf_init(&duration, arena, 16U);
    uint64_t nanos;
    uint64_t secs = femu_fs_query_duration(m->duration_ns, &nanos);
    if (secs > 0U) {
      (void)sbuf_put_byte(&duration, 0x08U);
      (void)sbuf_put_varint(&duration, secs);
    }
    if (nanos > 0U) {
      (void)sbuf_put_byte(&duration, 0x10U);
      (void)sbuf_put_varint(&duration, nanos);
    }
    fs_pb_put_msg(&stats, 3U, &duration);
    if (m->reads > 0U) {
      (void)sbuf_put_byte(&stats, 0x20U);
      (void)sbuf_put_varint(&stats, m->reads);
    }
    if (m->debug.has_debug) {
      svc_buf_t debug, billing;
      sbuf_init(&debug, arena, 128U);
      sbuf_init(&billing, arena, 128U);
      fs_pb_struct_u64(&debug, "index_entries_scanned", m->debug.scanned);
      fs_pb_struct_u64(&debug, "documents_scanned", m->debug.documents);
      fs_pb_struct_u64(&billing, "index_entries_billable", m->debug.billable);
      fs_pb_struct_u64(&billing, "documents_billable", m->debug.documents);
      fs_pb_struct_u64(&billing, "min_query_cost", m->debug.min_query_cost ? 1U : 0U);
      fs_pb_struct_u64(&billing, "small_ops", 0U);
      if (m->debug.has_knn) fs_pb_struct_u64(&billing, "knn_vector_index_entries_billable", m->debug.knn);
      fs_pb_struct_struct(&debug, "billing_details", &billing);
      fs_pb_put_msg(&stats, 5U, &debug);
    }
    fs_pb_put_msg(&metrics, 2U, &stats);
  }
  fs_pb_put_msg(b, field_no, &metrics);
}

/* `"explainMetrics":{...}` (`explain_metrics`): `exec` NULL for a plan-only explain. */
static bool fs_explain_put(svc_buf_t *b,
                           const femu_structured_query_t *q,
                           bool aggregation,
                           const femu_aggregation_t *aggs,
                           size_t agg_count,
                           const femu_fs_plan_t *plan,
                           const fs_explain_exec_t *exec,
                           femu_arena_t *arena) {
  fs_explain_metrics_t m;
  if (!fs_explain_metrics(q, aggregation, aggs, agg_count, plan, exec, arena, &m)) return false;
  fs_explain_put_json(b, &m);
  return true;
}

/* What an analyzed aggregation read: the documents the query matches (up to its limit and offset) and the index
 * entries of its plan. */
static femu_svc_err_t fs_explain_aggregation_exec(femu_services_t *svc,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_cow_btree_t *rtree,
                                                  const femu_structured_query_t *q,
                                                  const femu_aggregation_t *aggs,
                                                  size_t agg_count,
                                                  const femu_fs_plan_t *plan,
                                                  uint64_t started,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  fs_explain_exec_t *exec) {
  fs_explain_exec_t e = {1, 0U, false, 0U, 0U};
  femu_fs_doc_t *docs = NULL;
  size_t dc = 0U;
  femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, (femu_query_filter_t *)q->where, q->where != NULL ? 1U : 0U,
                                       now, arena, &docs, &dc);
  if (err != FEMU_SVC_OK) return err;
  uint64_t cap = femu_fs_query_entry_cap(q->has_limit, q->has_limit ? q->limit : 0U, q->offset, false, 0);
  e.entries = femu_fs_query_entries(dc, q->has_limit, cap, false);
  if (plan->scan_count > 0U) {
    err = fs_explain_index_entries(svc, proj, db, rtree, q, true, aggs, agg_count, plan, now, arena, &e.index_entries);
    if (err != FEMU_SVC_OK) return err;
    e.has_index_entries = true;
  }
  e.duration_ns = femu_fs_query_elapsed(started, fs_monotonic_ns());
  *exec = e;
  return FEMU_SVC_OK;
}

/* `ExplainOptions { 1: bool analyze }` of a gRPC request: present means at least a plan. */
static bool fs_pb_explain_options(femu_slice_t pb, fs_explain_t *out) {
  *out = FS_EXPLAIN_PLAN;
  if (pb.len > UINT32_MAX) return false;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) return false;
    uint32_t action = femu_fs_query_option_tag(pos, next, lim, fno, wt);
    if (action == 0U) return false;
    pos = next;
    if (action == 1U) {
      uint64_t v = 0U;
      uint32_t after = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &after) != 0U) return false;
      pos = after;
      *out = (fs_explain_t)femu_fs_query_explain_mode(true, v != 0U, false);
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) return false;
      pos = sn;
    }
  }
  return true;
}

/* The REST answer of an explained aggregation (`local.rs` `run_aggregation_query_with_stats`): the plan alone, or the
 * result with the metrics of what it read. */
static femu_svc_err_t fs_reply_aggregation_explain(femu_services_t *svc,
                                                   femu_slice_t proj,
                                                   femu_slice_t db,
                                                   const femu_cow_btree_t *rtree,
                                                   const femu_structured_query_t *q,
                                                   const femu_aggregation_t *aggs,
                                                   size_t agg_count,
                                                   const femu_fs_plan_t *plan,
                                                   fs_explain_t explain,
                                                   const femu_map_entry_t *ents,
                                                   size_t ent_count,
                                                   femu_i128_t read_ns,
                                                   femu_slice_t new_tx_b64,
                                                   uint64_t started,
                                                   femu_i128_t now,
                                                   femu_arena_t *arena,
                                                   femu_slice_t *out_body) {
  svc_buf_t rb;
  sbuf_init(&rb, arena, 512U);
  (void)sbuf_put_byte(&rb, '[');
  (void)sbuf_put_byte(&rb, '{');
  fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
  uint32_t layout = femu_fs_query_reply_layout(explain, new_tx_b64.len);
  if (layout >= 2U) {
    femu_svc_err_t err = fs_explain_aggregation_exec(svc, proj, db, rtree, q, aggs, agg_count, plan, started, now, arena,
                                                     &exec);
    if (err != FEMU_SVC_OK) {
      sbuf_free(&rb);
      return err;
    }
    char rtime[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
    (void)sbuf_puts(&rb, "\"result\":{\"aggregateFields\":{");
    for (size_t i = 0U; i < ent_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_put_json_str(&rb, ents[i].key);
      (void)sbuf_put_byte(&rb, ':');
      if (!write_value_json(&rb, ents[i].value)) rb.oom = true;
    }
    (void)sbuf_puts(&rb, "}},\"readTime\":\"");
    (void)sbuf_puts(&rb, rtime);
    (void)sbuf_puts(&rb, "\",");
  }
  if (layout == 1U || layout == 3U) {
    (void)sbuf_puts(&rb, "\"transaction\":\"");
    (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
    (void)sbuf_puts(&rb, "\",");
  }
  if (!fs_explain_put(&rb, q, true, aggs, agg_count, plan, layout >= 2U ? &exec : NULL, arena)) {
    rb.oom = true;
  }
  (void)sbuf_puts(&rb, "}]");
  return sbuf_finish_arena(&rb, out_body) ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

femu_svc_err_t femu_fs_run_aggregation_query(femu_services_t *svc,
                                             femu_slice_t project_id,
                                             femu_slice_t database_id,
                                             const femu_structured_query_t *query,
                                             const femu_aggregation_t *aggs,
                                             size_t agg_count,
                                             const femu_cow_btree_t *read_tree_override,
                                             const femu_cel_auth_t *auth,
                                             bool bypass_rules,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_map_entry_t **out_agg_entries,
                                             size_t *out_agg_count) {
  if (svc == NULL || query == NULL || aggs == NULL || arena == NULL ||
      out_agg_entries == NULL || out_agg_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  *out_agg_entries = NULL;
  *out_agg_count = 0U;

  femu_slice_t aliases[5];
  femu_slice_t req_fields[5];
  size_t req_field_cnt = 0U;
  femu_structured_query_t norm_q;
  femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
      query, aggs, agg_count, arena, &norm_q, aliases, req_fields, &req_field_cnt);
  if (perr != FEMU_SVC_OK) return perr;

  /* `findNearest` applies `select` projection before folding aggregations (`store.rs:5968, 6518`),
   * whereas ordinary queries fold unprojected documents (`store.rs:6531`)! */
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  fs_fold_t state = {.aggs = aggs, .count = agg_count};
  bool zero_count = fs_all_counts_capped_at_zero(aggs, agg_count);
  femu_svc_err_t qerr = fs_consume_query(
      svc, project_id, database_id, &norm_q, read_tree_override, norm_q.find_nearest.present, auth, bypass_rules,
      now, arena, zero_count ? NULL : &docs, &dcnt, NULL, true, query->order_count, false, false, &state);
  if (qerr != FEMU_SVC_OK) return qerr;

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_map_entry_t));
  femu_value_t *vals = (femu_value_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_value_t));
  if (ents == NULL || vals == NULL) return FEMU_SVC_ERR_OOM;

  /* Filter `docs` by `required_fields` index existence (`store.rs:6480-6534`):
   * Documents missing any `SUM`/`AVG` target field are excluded from ALL aggregations in the query! */
  for (size_t d = 0U; d < dcnt; d++) {
    if (!norm_q.find_nearest.present) {
      bool all_req_exist = true;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (lookup_field_path(&docs[d].fields_map, req_fields[r]) == NULL) {
          all_req_exist = false;
          break;
        }
      }
      if (!all_req_exist) continue;
    }
    fs_fold_row(&state, &docs[d].fields_map);
  }

  for (size_t i = 0U; i < agg_count; i++) {
    memset(&vals[i], 0, sizeof(vals[i]));
    bool fits = aggs[i].op == FEMU_AGG_SUM && !state.sum_is_double[i] && femu_fs_sum_fits_i64(state.sum_int[i].hi, state.sum_int[i].lo);
    vals[i].kind = (femu_val_kind_t)femu_fs_query_aggregate_result(aggs[i].op, state.sum_is_double[i], fits, state.avg_cnt[i],
                                                                       svc->profile.firestore_enterprise, state.matched_rows);
    if (aggs[i].op == FEMU_AGG_COUNT) {
      vals[i].u.int64_val = femu_agg_clamp_up_to(state.matched_rows, aggs[i].has_up_to, aggs[i].up_to);
    } else if (vals[i].kind == FEMU_VAL_INT64) {
      vals[i].u.int64_val = (int64_t)femu_i128_to_native(state.sum_int[i]);
    } else if (vals[i].kind == FEMU_VAL_DOUBLE) {
      double total = state.sum_is_double[i] ? state.sum_f64[i] : (double)femu_i128_to_native(state.sum_int[i]);
      vals[i].u.double_val = aggs[i].op == FEMU_AGG_SUM ? total : total / (double)state.avg_cnt[i];
    }
    ents[i].key = aliases[i];
    ents[i].value = &vals[i];
  }

  *out_agg_entries = ents;
  *out_agg_count = agg_count;
  return FEMU_SVC_OK;
}

#include "femu_fs_request_policy.h"
#include "femu_fs_query_policy.h"
#include "femu_fs_response_policy.h"
#include "femu_fs_transform_policy.h"
#include "femu_fs_tx_policy.h"
#include "femu_fs_staging_policy.h"
#include "femu_fs_timeline_policy.h"
#include "femu_fs_path_policy.h"
#include "femu_svc_ascii.h"
