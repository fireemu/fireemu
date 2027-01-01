#include "femu_calendar_zone.h"
#include "femu_dx.h"

/* --- Cross-Service Trigger Payload Builders (Firestore, Storage, Auth, Pub/Sub, Schedule) --- */

static void rt_pb_append_varint(fn_dynbuf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = 0U;
  do {
    tmp[n++] = femu_fn_rt_varint_byte(v, &v);
  } while (v != 0ULL);
  fn_db_append(b, (const char *)tmp, n);
}

static void rt_pb_append_bytes_field(fn_dynbuf_t *b, uint32_t field_no, const uint8_t *data, size_t len) {
  rt_pb_append_varint(b, ((uint64_t)field_no << 3U) | 2ULL);
  rt_pb_append_varint(b, (uint64_t)len);
  if (len > 0U) fn_db_append(b, (const char *)data, len);
}

static int rt_mask_order(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* A stored key is one segment even when it contains a dot. Sorting happens after quoting. */
static bool rt_collect_update_mask_paths(const femu_fs_doc_t *before, const femu_fs_doc_t *after,
                                         femu_arena_t *arena, femu_slice_t **paths, size_t *count) {
  *paths = NULL;
  *count = 0U;
  if (!before || !after || before->fields_map.kind != FEMU_VAL_MAP ||
      after->fields_map.kind != FEMU_VAL_MAP) return true;
  const femu_map_entry_t *bm = before->fields_map.u.map_val.entries;
  size_t bcnt = before->fields_map.u.map_val.count;
  const femu_map_entry_t *am = after->fields_map.u.map_val.entries;
  size_t acnt = after->fields_map.u.map_val.count;

  if (!femu_fn_rt_items_fit(bcnt, acnt, sizeof(femu_slice_t), (uint64_t)SIZE_MAX)) return false;
  if (bcnt + acnt == 0U) return true;
  femu_slice_t *out = femu_arena_alloc(arena, (bcnt + acnt) * sizeof(*out));
  if (!out) return false;
  size_t bi = 0U;
  size_t ai = 0U;
  size_t used = 0U;
  bool quoted = false;
  while (bi < bcnt || ai < acnt) {
    bool both = bi < bcnt && ai < acnt;
    int cmp = both ? femu_slice_cmp(bm[bi].key, am[ai].key) : 0;
    uint32_t step = femu_fn_rt_mask_step(bi < bcnt, ai < acnt, cmp,
                                         both && cmp == 0 && femu_fs_stored_equal(bm[bi].value, am[ai].value));
    femu_slice_t key = step == 1U ? bm[bi].key : am[ai].key;
    if (step != 2U) bi++;
    if (step != 1U) ai++;
    if (step == 0U) continue;
    if (!femu_fs_segment_simple(key.ptr, key.len)) {
      if (key.len > (SIZE_MAX - 2U) / 2U) return false;
      uint8_t *buf = femu_arena_alloc(arena, key.len * 2U + 2U);
      if (!buf) return false;
      key = femu_slice_from_bytes(buf, femu_fs_quote_segment(buf, key.ptr, key.len));
      quoted = true;
    }
    out[used++] = key;
  }
  if (quoted && used > 1U) qsort(out, used, sizeof(*out), rt_mask_order);
  *paths = out;
  *count = used;
  return true;
}

static void rt_ensure_staged_tx(femu_fn_runtime_t *rt) {
  if (!rt->has_staged_tx) {
    femu_fn_outbox_stage_begin(&rt->staged_tx);
    rt->staged_fs_seq = rt->next_fs_event_seq;
    rt->staged_st_seq = rt->next_st_event_seq;
    rt->staged_auth_seq = rt->next_auth_event_seq;
    rt->has_staged_tx = true;
  }
}

static void rt_auth_pending_clear(femu_fn_runtime_t *rt) {
  free(rt->auth_pending_staged);
  rt->auth_pending_staged = NULL;
  rt->auth_drop_staged = NULL;
  while (rt->auth_pending_head != NULL) {
    rt_auth_pending_t *head = rt->auth_pending_head;
    rt->auth_pending_head = head->next;
    free(head);
  }
  rt->auth_pending_tail = NULL;
  rt->auth_pending_count = 0U;
}

static void rt_cb_trigger_batch_commit(void *ctx) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt) return;
  if (rt->auth_pending_staged != NULL) {
    rt_auth_pending_t *held = rt->auth_pending_staged;
    if (rt->auth_pending_tail == NULL) rt->auth_pending_head = held;
    else rt->auth_pending_tail->next = held;
    rt->auth_pending_tail = held;
    rt->auth_pending_staged = NULL;
    rt->auth_pending_count++;
    rt->auth_deferred_total = femu_fn_rt_sat_inc(rt->auth_deferred_total);
  }
  if (rt->auth_drop_staged != NULL) {
    rt->auth_dropped_total = femu_fn_rt_sat_inc(rt->auth_dropped_total);
    fprintf(stderr, "[functions] an Auth user event was dropped: %s\n", rt->auth_drop_staged);
    rt->auth_drop_staged = NULL;
  }
  if (!rt->has_staged_tx) return;
  rt_commit_trigger_batch(rt, &rt->staged_tx);
  rt->next_fs_event_seq = rt->staged_fs_seq;
  rt->next_st_event_seq = rt->staged_st_seq;
  rt->next_auth_event_seq = rt->staged_auth_seq;
  rt->has_staged_tx = false;
}

static void rt_cb_trigger_batch_abort(void *ctx) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt) return;
  free(rt->auth_pending_staged);
  rt->auth_pending_staged = NULL;
  rt->auth_drop_staged = NULL;
  if (!rt->has_staged_tx) return;
  femu_fn_outbox_stage_abort(&rt->staged_tx);
  rt->has_staged_tx = false;
}

static bool rt_cb_fs_stage_mutated(void *ctx,
                                   femu_slice_t doc_name,
                                   const femu_fs_doc_t *before_opt,
                                   const femu_fs_doc_t *after_opt,
                                   const femu_cel_auth_t *auth_opt,
                                   bool is_admin_bypass,
                                   femu_i128_t commit_ns) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled) return true;
  if (!before_opt && !after_opt) return true;

  /* Parse `projects/{proj}/databases/{db}/documents/{rel_path}` */
  const char *raw = (const char *)doc_name.ptr;
  size_t rlen = doc_name.len;
  size_t docs = femu_fn_rt_find_text(doc_name.ptr, rlen, RT_LIT("/documents/"));
  if (docs == rlen) return true;
  const char *rel_path = raw + docs + 11U;
  size_t rel_len = rlen - docs - 11U;

  /* Extract database id between `/databases/` and `/documents/` */
  femu_slice_t db_id = femu_slice_from_cstr("(default)");
  size_t base = femu_fn_rt_find_text(doc_name.ptr, docs, RT_LIT("/databases/"));
  const size_t prefix = sizeof("projects/") - 1U;
  if (base == docs || base <= prefix ||
      !femu_fn_rt_bytes_eq(doc_name.ptr, prefix, RT_LIT("projects/")) ||
      !femu_slice_eq(femu_slice_from_bytes(doc_name.ptr + prefix, base - prefix),
                     femu_slice_from_cstr(rt->srv->project_id))) return true;
  {
    size_t db_l = docs - base - 11U;
    if (db_l > 0U) db_id = femu_slice_from_bytes((const uint8_t *)raw + base + 11U, db_l);
  }

  femu_fn_fs_event_t concrete_kind = (femu_fn_fs_event_t)femu_fn_rt_change_kind(before_opt != NULL, after_opt != NULL);

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 16384U)) {
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  femu_slice_t val_json = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t old_json = femu_slice_from_bytes(NULL, 0U);
  if ((after_opt && !femu_fs_doc_to_json(after_opt, NULL, &arena, &val_json)) ||
      (before_opt && !femu_fs_doc_to_json(before_opt, NULL, &arena, &old_json))) {
    femu_arena_destroy(&arena);
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  femu_slice_t *mask_paths;
  size_t mask_cnt;
  if (!rt_collect_update_mask_paths(before_opt, after_opt, &arena, &mask_paths, &mask_cnt)) {
    femu_arena_destroy(&arena);
    rt_cb_trigger_batch_abort(rt);
    return false;
  }

  char time_str[40];
  rt_format_rfc3339_short_frac(commit_ns, 9U, time_str);
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_ensure_staged_tx(rt);

  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_FIRESTORE) continue;
    if (!femu_slice_eq(db_id, femu_slice_from_cstr(def->fs_database))) continue;
    if (!femu_fn_rt_change_wanted(def->fs_event, concrete_kind)) continue;

    femu_fn_captures_t caps;
    if (!femu_fn_pattern_match(&def->fs_pattern, rel_path, rel_len, &caps)) continue;

    char seed[64];
    snprintf(seed, sizeof(seed), "fs-%" PRIx64 "-%" PRIu64, rt->event_seed, ++rt->staged_fs_seq);
    char ev_uuid[37];
    femu_fn_event_id_uuid(seed, ev_uuid);

    const char *base_ev_type =
        (def->fs_event == FEMU_FN_FS_WRITTEN)
            ? "google.cloud.firestore.document.v1.written"
            : ((concrete_kind == FEMU_FN_FS_CREATED)
                   ? "google.cloud.firestore.document.v1.created"
                   : ((concrete_kind == FEMU_FN_FS_UPDATED)
                          ? "google.cloud.firestore.document.v1.updated"
                          : "google.cloud.firestore.document.v1.deleted"));

    fn_dynbuf_t params_buf;
    fn_db_init(&params_buf, 128U);
    fn_db_puts(&params_buf, "{");
    for (uint32_t c = 0U; c < caps.count; c++) {
      if (c > 0U) fn_db_puts(&params_buf, ",");
      fn_db_put_json_str(&params_buf, caps.items[c].name, strlen(caps.items[c].name));
      fn_db_puts(&params_buf, ":");
      fn_db_put_json_str(&params_buf, caps.items[c].value_ptr, caps.items[c].value_len);
    }
    fn_db_puts(&params_buf, "}");

    fn_dynbuf_t ce;
    fn_db_init(&ce, 1024U);
    fn_db_puts(&ce, "{\"specversion\":\"1.0\",\"id\":");
    fn_db_put_json_str(&ce, ev_uuid, strlen(ev_uuid));
    /* The manifest may name a database with a quote or a line of its own. */
    fn_db_puts(&ce, ",\"source\":");
    {
      fn_dynbuf_t source;
      fn_db_init(&source, 128U);
      fn_db_printf(&source, "//firestore.googleapis.com/projects/%s/databases/%s", rt->srv->project_id, def->fs_database);
      if (source.oom) ce.oom = true;
      fn_db_put_json_str(&ce, source.buf ? source.buf : "", source.len);
      fn_db_free(&source);
    }
    fn_db_puts(&ce, ",\"subject\":");
    {
      fn_dynbuf_t subj;
      fn_db_init(&subj, femu_fn_rt_allocation_hint(rel_len, 0U, 16U, SIZE_MAX));
      fn_db_puts(&subj, "documents/");
      fn_db_append(&subj, rel_path, rel_len);
      if (subj.oom) ce.oom = true;
      fn_db_put_json_str(&ce, subj.buf ? subj.buf : "", subj.len);
      fn_db_free(&subj);
    }
    fn_db_printf(&ce,
                 ",\"type\":\"%s%s\",\"time\":\"%s\"",
                 base_ev_type,
                 def->fs_with_auth_context ? ".withAuthContext" : "",
                 time_str);
    femu_slice_t fs_loc =
        (rt->srv->services.profile.kind == FEMU_PROFILE_STRICT &&
         rt->srv->services.profile.firestore_location.len > 0U)
            ? rt->srv->services.profile.firestore_location
            : femu_slice_from_cstr("nam5");
    fn_db_printf(&ce, ",\"project\":\"%s\",\"database\":", rt->srv->project_id);
    fn_db_put_json_str(&ce, def->fs_database, strlen(def->fs_database));
    fn_db_puts(&ce, ",\"namespace\":\"(default)\",\"location\":");
    fn_db_put_json_str(&ce, (const char *)fs_loc.ptr, fs_loc.len);
    fn_db_puts(&ce, ",\"document\":");
    fn_db_put_json_str(&ce, rel_path, rel_len);
    if (def->fs_with_auth_context) {
      if (!rt_strict(rt)) {
        fn_db_puts(&ce, ",\"authtype\":\"unknown\",\"authid\":\"fake-auth-id@gmail.com\"");
      } else {
        uint32_t author = femu_fn_rt_write_author(auth_opt && auth_opt->present, auth_opt ? auth_opt->uid.len : 0U, is_admin_bypass);
        if (author == 1U) {
          fn_db_puts(&ce, ",\"authtype\":\"api_key\",\"authid\":");
          fn_db_put_json_str(&ce, (const char *)auth_opt->uid.ptr, auth_opt->uid.len);
        } else if (author == 2U) {
          fn_db_puts(&ce, ",\"authtype\":\"unknown\",\"authid\":\"owner\"");
        } else {
          fn_db_puts(&ce, ",\"authtype\":\"unauthenticated\"");
        }
      }
    }

    if (femu_fn_event_binary(def->generation, rt_strict(rt), def->fs_standalone, def->fs_protobuf_payload)) {
      /* Encode `google.events.cloud.firestore.v1.DocumentEventData` protobuf (tags 1, 2, 3) -> base64 */
      fn_dynbuf_t pb;
      fn_db_init(&pb, 512U);
      if (after_opt) {
        femu_slice_t vpb;
        if (!femu_fs_doc_to_pb(after_opt, NULL, &arena, &vpb)) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 1U, vpb.ptr, vpb.len);
      }
      if (before_opt) {
        femu_slice_t opb;
        if (!femu_fs_doc_to_pb(before_opt, NULL, &arena, &opb)) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 2U, opb.ptr, opb.len);
      }
      if (before_opt && after_opt) {
        fn_dynbuf_t mpb;
        fn_db_init(&mpb, 128U);
        for (size_t m = 0U; m < mask_cnt; m++) {
          rt_pb_append_bytes_field(&mpb, 1U, mask_paths[m].ptr, mask_paths[m].len);
        }
        if (mpb.oom) pb.oom = true;
        else rt_pb_append_bytes_field(&pb, 3U, (const uint8_t *)mpb.buf, mpb.len);
        fn_db_free(&mpb);
      }
      femu_slice_t b64 = femu_slice_from_cstr("");
      if (pb.oom ||
          femu_base64_std_encode(
              femu_slice_from_bytes((const uint8_t *)(pb.buf ? pb.buf : ""), pb.len), &arena, &b64) !=
              FEMU_CRYPTO_OK) {
        ce.oom = true;
      }
      fn_db_free(&pb);
      fn_db_puts(&ce, ",\"datacontenttype\":\"application/protobuf\",\"data\":");
      fn_db_put_json_str(&ce, (const char *)b64.ptr, b64.len);
    } else {
      fn_db_puts(&ce, ",\"datacontenttype\":\"application/json\",\"data\":{");
      bool first_d = true;
      if (after_opt && val_json.len > 0U) {
        fn_db_puts(&ce, "\"value\":");
        fn_db_append(&ce, (const char *)val_json.ptr, val_json.len);
        first_d = false;
      }
      if (before_opt && old_json.len > 0U) {
        if (!first_d) fn_db_puts(&ce, ",");
        fn_db_puts(&ce, "\"oldValue\":");
        fn_db_append(&ce, (const char *)old_json.ptr, old_json.len);
        first_d = false;
      }
      if (before_opt && after_opt) {
        if (!first_d) fn_db_puts(&ce, ",");
        fn_db_puts(&ce, "\"updateMask\":{\"fieldPaths\":[");
        for (size_t m = 0U; m < mask_cnt; m++) {
          if (m > 0U) fn_db_puts(&ce, ",");
          fn_db_put_json_str(&ce, (const char *)mask_paths[m].ptr, mask_paths[m].len);
        }
        fn_db_puts(&ce, "]}");
      }
      fn_db_puts(&ce, "}");
    }
    fn_db_puts(&ce, "}");

    rt->staged_tx.worker_write = rt->srv->services.worker_firestore;
    bool ok = !ce.oom && !params_buf.oom &&
              femu_fn_outbox_stage_add(&rt->outbox,
                                       &rt->staged_tx,
                                       def,
                                       "firestore",
                                       ev_uuid,
                                       ce.buf,
                                       ce.len,
                                       params_buf.buf,
                                       params_buf.len,
                                       now_ms);
    fn_db_free(&ce);
    fn_db_free(&params_buf);
    if (ok) rt_causal_mark_staged(&rt->staged_tx, base_ev_type, commit_ns);
    if (!ok) {
      femu_arena_destroy(&arena);
      rt_cb_trigger_batch_abort(rt);
      return false;
    }
  }

  femu_arena_destroy(&arena);
  return true;
}

typedef struct {
  femu_fn_runtime_t *rt;
  femu_fn_outbox_tx_t tx;
  femu_slice_t instance;
  const femu_rtdb_path_t *base;
  const femu_rtdb_tree_t *before, *after;
  const femu_rtdb_json_t *auth;
  femu_rtdb_access_t access;
  femu_i128_t at;
  bool strict, oversized;
} rt_database_commit_t;

static void rt_database_value(fn_dynbuf_t *out, const femu_rtdb_json_t *value, bool plain) {
  if (plain && value->kind == FEMU_RTDB_JSON_OBJECT) {
    const femu_rtdb_json_t *leaf = femu_rtdb_json_member(value, ".value");
    if (leaf) {
      rt_database_value(out, leaf, false);
      return;
    }
    fn_db_puts(out, "{");
    bool comma = false;
    for (size_t i = 0; i < value->count; i++) {
      const femu_rtdb_member_t *m = value->members + i;
      if (femu_fn_rt_bytes_eq(m->key, m->key_len, RT_LIT(".priority"))) continue;
      if (comma) fn_db_puts(out, ",");
      comma = true;
      fn_db_put_json_str(out, (const char *)m->key, m->key_len);
      fn_db_puts(out, ":");
      rt_database_value(out, m->value, true);
    }
    fn_db_puts(out, "}");
    return;
  }
  femu_rtdb_text_t text = {0};
  if (!femu_rtdb_json_render(value, FEMU_RTDB_JSON_COMPACT, &text)) out->oom = true;
  else fn_db_append(out, (const char *)text.bytes, text.len);
  femu_rtdb_text_free(&text);
}

/* Merge the two sorted member lists. A missing new member is an explicit deletion. */
static void rt_database_delta(fn_dynbuf_t *out, const femu_rtdb_json_t *old, const femu_rtdb_json_t *next, bool strict) {
  if (old->kind != FEMU_RTDB_JSON_OBJECT || next->kind != FEMU_RTDB_JSON_OBJECT ||
      (strict && (femu_rtdb_json_member(old, ".value") || femu_rtdb_json_member(next, ".value")))) {
    rt_database_value(out, next, strict);
    return;
  }
  static const femu_rtdb_json_t absent = {.kind = FEMU_RTDB_JSON_NULL};
  fn_db_puts(out, "{");
  bool comma = false;
  size_t i = 0, j = 0;
  while (i < old->count || j < next->count) {
    const femu_rtdb_member_t *a = i < old->count ? old->members + i : NULL;
    const femu_rtdb_member_t *b = j < next->count ? next->members + j : NULL;
    int cmp = a && b ? femu_slice_cmp(femu_slice_from_bytes(a->key, a->key_len), femu_slice_from_bytes(b->key, b->key_len)) : 0;
    uint32_t side = femu_fn_rt_merge_side(a != NULL, b != NULL, cmp);
    const femu_rtdb_member_t *key = side != 2U ? a : b;
    const femu_rtdb_json_t *left = side != 2U ? a->value : &absent, *right = side != 1U ? b->value : &absent;
    if (side != 2U) i++;
    if (side != 1U) j++;
    /* Compare priorities in the delta, even though the strict snapshot omits them. */
    if (femu_rtdb_sse_equal(left, right, true)) continue;
    if (comma) fn_db_puts(out, ",");
    comma = true;
    fn_db_put_json_str(out, (const char *)key->key, key->key_len);
    fn_db_puts(out, ":");
    rt_database_delta(out, left, right, strict);
  }
  fn_db_puts(out, "}");
}

static bool rt_database_event(rt_database_commit_t *c, const femu_fn_def_t *def, const femu_rtdb_path_t *path,
                              const femu_rtdb_json_t *old, const femu_rtdb_json_t *next) {
  static const char *const k_changes[] = {"created", "updated", "deleted"};
  const char *kind = k_changes[femu_fn_rt_change_kind(old->kind != FEMU_RTDB_JSON_NULL, next->kind != FEMU_RTDB_JSON_NULL)];
  const char *wanted = strrchr(def->db_type, '.') + 1;
  if (!femu_fn_database_accepts(!femu_rtdb_sse_equal(old, next, true), !strcmp(wanted, "written"), !strcmp(wanted, kind))) return true;
  char seed[64], id[37], time[40];
  snprintf(seed, sizeof(seed), "db-%" PRIx64 "-%" PRIu64, c->rt->event_seed, c->rt->outbox.next_seq_id + c->tx.count);
  if (c->strict) {
    uint8_t bytes[20];
    femu_fn_database_id_bytes(seed, bytes);
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 128)) return false;
    femu_slice_t encoded;
    bool ok = femu_base64_std_encode(femu_slice_from_bytes(bytes, sizeof(bytes)), &arena, &encoded) == FEMU_CRYPTO_OK &&
              encoded.len == 28;
    if (ok) {
      memcpy(id, encoded.ptr, encoded.len);
      id[encoded.len] = 0;
    }
    femu_arena_destroy(&arena);
    if (!ok) return false;
    rt_format_rfc3339_ms_cut(c->at, time);
  } else {
    femu_fn_event_id_uuid(seed, id);
    rt_format_rfc3339_short_frac(c->at, 9U, time);
  }
  fn_dynbuf_t ev, source;
  fn_db_init(&ev, 512);
  fn_db_init(&source, 128);
  fn_db_printf(&source, "//firebasedatabase.googleapis.com/projects/%s/locations/us-central1/instances/",
               c->strict ? "_" : c->rt->srv->project_id);
  fn_db_append(&source, (const char *)c->instance.ptr, c->instance.len);
  fn_db_printf(&ev, "{\"specversion\":\"1.0\",\"id\":\"%s\",\"time\":\"%s\",\"type\":\"%s\",\"source\":", id, time, def->db_type);
  if (!source.oom) fn_db_put_json_str(&ev, source.buf, source.len);
  else ev.oom = true;
  fn_db_free(&source);
  fn_db_puts(&ev, ",\"location\":\"us-central1\",\"firebasedatabasehost\":\"firebaseio.com\",\"instance\":");
  fn_db_put_json_str(&ev, (const char *)c->instance.ptr, c->instance.len);
  fn_db_puts(&ev, ",\"ref\":");
  fn_db_put_json_str(&ev, (const char *)path->text, path->len);
  char subject[FEMU_RTDB_PATH_CAP_BYTES + 6] = "refs/";
  memcpy(subject + 5, path->text, path->len);
  fn_db_puts(&ev, ",\"subject\":");
  fn_db_put_json_str(&ev, subject, 5 + path->len);
  if (!c->strict) fn_db_puts(&ev, ",\"datacontenttype\":\"application/json\"");
  uint32_t author = femu_fn_rt_database_author(c->access == FEMU_RTDB_ACCESS_USER && c->auth, c->strict, def->generation,
                                               c->access == FEMU_RTDB_ACCESS_ANONYMOUS);
  if (author == 1U) {
    fn_db_puts(&ev, ",\"authtype\":\"app_user\"");
    const femu_rtdb_json_t *uid = femu_rtdb_json_member(c->auth, "uid");
    if (uid && uid->kind == FEMU_RTDB_JSON_STRING) {
      fn_db_puts(&ev, ",\"authid\":");
      rt_database_value(&ev, uid, false);
    }
    if (def->generation == 1) {
      fn_db_puts(&ev, ",\"auth\":");
      rt_database_value(&ev, c->auth, false);
    }
  } else if (author != 0U) {
    fn_db_printf(&ev, ",\"authtype\":\"%s\"", author == 2U ? "unauthenticated" : "admin");
  }
  fn_db_puts(&ev, ",\"data\":{\"@type\":\"type.googleapis.com/google.events.firebase.database.v1.ReferenceEventData\",\"data\":");
  size_t start = ev.len;
  rt_database_value(&ev, old, c->strict);
  size_t data_bytes = ev.len - start;
  fn_db_puts(&ev, ",\"delta\":");
  start = ev.len;
  rt_database_delta(&ev, old, next, c->strict);
  c->oversized = c->strict && !ev.oom && !femu_fn_database_fits(1048576U, data_bytes, ev.len - start);
  fn_db_puts(&ev, "}}");
  bool ok = !c->oversized && !ev.oom && femu_fn_outbox_stage_add(&c->rt->outbox, &c->tx, def, "database", id, ev.buf, ev.len,
                                                NULL, 0, femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(c->at)));
  if (ok) rt_causal_mark_staged(&c->tx, def->db_type, c->at);
  fn_db_free(&ev);
  return ok;
}

/* Follow the written prefix, then visit the union of old and new children once per concrete reference.
 * A PATCH uses the final trees, so several edits below one capture produce one SDK Change. */
static bool rt_database_walk(rt_database_commit_t *c, const femu_fn_def_t *def, const char *ref,
                             const femu_rtdb_path_t *path) {
  while (*ref == '/') ref++;
  if (!*ref) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 4096)) return false;
    const femu_rtdb_json_t *old, *next;
    bool ok = femu_rtdb_json_wire(c->before, path, &arena, &old) == FEMU_RTDB_OK &&
              femu_rtdb_json_wire(c->after, path, &arena, &next) == FEMU_RTDB_OK &&
              rt_database_event(c, def, path, old, next);
    femu_arena_destroy(&arena);
    return ok;
  }
  size_t n = strcspn(ref, "/");
  const char *rest = ref + n;
  if (*ref == '{') {
    const char *eq = memchr(ref, '=', n);
    ref = eq ? eq + 1 : "*";
    n = eq ? (size_t)(rest - 1 - ref) : 1;
  }
  femu_rtdb_path_t child;
  const uint8_t *key;
  size_t len;
  bool fixed = femu_rtdb_path_key(c->base, path->depth, &key, &len);
  if (fixed || !memchr(ref, '*', n)) {
    if (!fixed) {
      key = (const uint8_t *)ref;
      len = n;
    }
    return !fn_database_glob(ref, n, (const char *)key, len) ||
           femu_rtdb_path_child(path, key, len, &child) != FEMU_RTDB_OK || rt_database_walk(c, def, rest, &child);
  }
  uint8_t a[FEMU_RTDB_MAX_PATH_BYTES], b[FEMU_RTDB_MAX_PATH_BYTES], previous[FEMU_RTDB_MAX_PATH_BYTES];
  const uint8_t *cursor = NULL;
  size_t used = 0, na, nb;
  for (;;) {
    bool left = femu_rtdb_tree_next_child(c->before, path, cursor, used, a, sizeof(a), &na);
    bool right = femu_rtdb_tree_next_child(c->after, path, cursor, used, b, sizeof(b), &nb);
    if (!left && !right) return true;
    bool first = femu_fn_rt_merge_side(left, right, left && right ? femu_rtdb_name_compare(a, na, b, nb) : 0) != 2U;
    used = first ? na : nb;
    memcpy(previous, first ? a : b, used);
    cursor = previous;
    if (fn_database_glob(ref, n, (const char *)cursor, used) &&
        femu_rtdb_path_child(path, cursor, used, &child) == FEMU_RTDB_OK && !rt_database_walk(c, def, rest, &child)) return false;
  }
}

bool femu_fn_database_enabled(const femu_fn_runtime_t *rt) {
  if (!rt || !rt->outbox.background_triggers_enabled) return false;
  for (uint32_t i = 0; i < rt->registry.count; i++)
    if (rt->registry.defs[i].kind == FEMU_FN_TRIG_DATABASE) return true;
  return false;
}

uint16_t femu_fn_database_publish(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base,
                              const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after,
                              femu_rtdb_access_t access, const femu_rtdb_json_t *auth) {
  femu_fn_runtime_t *rt = ctx;
  if (!femu_fn_database_enabled(rt)) return 0;
  const size_t suffix = sizeof("-default-rtdb") - 1;
  if (femu_fn_rt_ends_after(ns.ptr, ns.len, RT_LIT("-default-rtdb")) &&
      !femu_slice_eq(femu_slice_from_bytes(ns.ptr, ns.len - suffix), femu_slice_from_cstr(rt->srv->project_id))) return 0;
  rt_database_commit_t c = {.rt = rt, .instance = ns, .base = base, .before = before, .after = after,
                            .access = access, .auth = auth, .strict = rt_strict(rt),
                            .at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns())};
  femu_fn_outbox_stage_begin(&c.tx);
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (!femu_fn_rt_database_served(def->kind, def->generation, strcmp(def->region, "us-central1") == 0) ||
        !fn_database_glob(def->db_instance, strlen(def->db_instance), (const char *)ns.ptr, ns.len)) continue;
    if (!rt_database_walk(&c, def, def->db_ref, &root)) {
      femu_fn_outbox_stage_abort(&c.tx);
      return c.oversized ? 400 : 503;
    }
  }
  rt_commit_trigger_batch(rt, &c.tx);
  return 0;
}

static bool rt_cb_st_stage_event(void *ctx,
                                 uint8_t st_event_kind,
                                 femu_slice_t bucket,
                                 femu_slice_t object_name,
                                 femu_slice_t object_json,
                                 femu_i128_t time_created_ns,
                                 bool has_time_deleted,
                                 femu_i128_t time_deleted_ns,
                                 femu_i128_t admitted_ns,
                                 bool gcs_upload) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled || object_json.len == 0U) return true;

  const femu_services_t *svc = &rt->srv->services;
  if (svc->storage_bucket_project) {
    const char *owner = svc->storage_bucket_project(svc->storage_bucket_project_ctx, bucket);
    if (owner && !femu_slice_eq(femu_slice_from_cstr(owner), svc->project_id)) return true;
  }
  femu_fn_storage_event_t kind = (femu_fn_storage_event_t)st_event_kind;
  const char *ev_type =
      (kind == FEMU_FN_ST_FINALIZED)
          ? "google.cloud.storage.object.v1.finalized"
          : ((kind == FEMU_FN_ST_DELETED)
                 ? "google.cloud.storage.object.v1.deleted"
                 : ((kind == FEMU_FN_ST_METADATA_UPDATED)
                        ? "google.cloud.storage.object.v1.metadataUpdated"
                        : "google.cloud.storage.object.v1.archived"));

  femu_i128_t ce_inst =
      (femu_i128_t[]){time_created_ns, time_deleted_ns, admitted_ns}[femu_fn_rt_storage_instant(kind, has_time_deleted)];
  char ce_time[40];
  /* Firebase and GCS use the same precision for Storage notifications. */
  (void)gcs_upload;
  rt_format_rfc3339_short_frac(ce_inst, 6U, ce_time);
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_ensure_staged_tx(rt);

  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_STORAGE) continue;
    if (def->st_event != kind) continue;
    if (def->st_bucket[0] != '\0' &&
        !femu_fn_rt_bytes_eq((const uint8_t *)def->st_bucket, strlen(def->st_bucket), bucket.ptr, bucket.len)) {
      continue;
    }

    char seed[64];
    snprintf(seed, sizeof(seed), "storage-%" PRIx64 "-%" PRIu64, rt->event_seed, ++rt->staged_st_seq);
    char ev_id[32];
    femu_fn_storage_event_id(seed, ev_id);

    fn_dynbuf_t ce;
    fn_db_init(&ce, femu_fn_rt_allocation_hint(object_json.len, 0U, 512U, SIZE_MAX));
    fn_db_printf(&ce, "{\"specversion\":\"1.0\",\"id\":\"%s\",\"source\":", ev_id);
    {
      fn_dynbuf_t src;
      fn_db_init(&src, femu_fn_rt_allocation_hint(bucket.len, 0U, 64U, SIZE_MAX));
      fn_db_puts(&src, "//storage.googleapis.com/projects/_/buckets/");
      fn_db_append(&src, (const char *)bucket.ptr, bucket.len);
      if (src.oom) ce.oom = true;
      fn_db_put_json_str(&ce, src.buf ? src.buf : "", src.len);
      fn_db_free(&src);
    }
    fn_db_puts(&ce, ",\"subject\":");
    {
      fn_dynbuf_t sub;
      fn_db_init(&sub, femu_fn_rt_allocation_hint(object_name.len, 0U, 16U, SIZE_MAX));
      fn_db_puts(&sub, "objects/");
      fn_db_append(&sub, (const char *)object_name.ptr, object_name.len);
      if (sub.oom) ce.oom = true;
      fn_db_put_json_str(&ce, sub.buf ? sub.buf : "", sub.len);
      fn_db_free(&sub);
    }
    char admitted_time[40];
    const char *time = ce_time;
    if (def->generation == 1U) {
      rt_format_rfc3339_ms_cut(admitted_ns, admitted_time);
      time = admitted_time;
    }
    fn_db_printf(&ce, ",\"type\":\"%s\",\"time\":\"%s\",\"bucket\":", ev_type, time);
    fn_db_put_json_str(&ce, (const char *)bucket.ptr, bucket.len);
    fn_db_puts(&ce, ",\"data\":");
    if (has_time_deleted && object_json.len >= 2U && object_json.ptr[object_json.len - 1U] == '}') {
      char td_str[40];
      rt_format_rfc3339_ms_cut(time_deleted_ns, td_str);
      fn_db_append(&ce, (const char *)object_json.ptr, object_json.len - 1U);
      fn_db_printf(&ce, ",\"timeDeleted\":\"%s\"}", td_str);
    } else {
      fn_db_append(&ce, (const char *)object_json.ptr, object_json.len);
    }
    fn_db_puts(&ce, "}");

    bool ok = !ce.oom &&
              femu_fn_outbox_stage_add(
                  &rt->outbox, &rt->staged_tx, def, "storage", ev_id, ce.buf, ce.len, NULL, 0U, now_ms);
    fn_db_free(&ce);
    if (ok) rt_causal_mark_staged(&rt->staged_tx, ev_type, admitted_ns);
    if (!ok) {
      rt_cb_trigger_batch_abort(rt);
      return false;
    }
  }
  return true;
}

/* The tenant of the running Auth request (femu_auth_tenant.c), empty outside one. */
femu_slice_t auth_tenant_current(void);

static const char kAuthEventEnvelope[] =
    "{\"specversion\":\"1.0\",\"id\":\"%s\",\"source\":\"//firebaseauth.googleapis.com/projects/%s\","
    "\"type\":\"%s\",\"time\":\"%s\",\"datacontenttype\":\"application/json\",\"data\":";

/* A 2nd gen event is this head and the part `rt_auth_v2_tail` wrote. */
static const char kAuthV2EventEnvelope[] =
    "{\"specversion\":\"1.0\",\"id\":\"%s\",\"source\":\"//identitytoolkit.googleapis.com/projects/%s\","
    "\"type\":\"%s\",\"time\":\"%s\"";

/* Exclude the C terminator and four %s placeholders, then include the UUID and closing brace. */
enum {
  RT_AUTH_FIXED_BYTES = sizeof(kAuthEventEnvelope) - 1U - 4U * 2U + 36U + 1U,
  RT_AUTH_V2_FIXED_BYTES = sizeof(kAuthV2EventEnvelope) - 1U - 4U * 2U + 36U + 1U
};

/* One user change as both generations receive it. */
typedef struct {
  femu_slice_t user; /* The 1st gen user record. */
  femu_slice_t v2;   /* The 2nd gen event after its `time`, empty without a 2nd gen target. */
  femu_fn_auth_event_t kind;
  femu_i128_t at;
} rt_auth_change_t;

/* The members of a 1st gen user record, of its `metadata` or of one `providerData` entry, as 2nd gen names them. */
static void rt_auth_v2_members(fn_dynbuf_t *out, const femu_json_val_t *object, bool nested, femu_arena_t *arena) {
  static const char *const dropped[] = {"tokensValidAfterTime", "tenantId", "mfaInfo"};
  bool first = true;
  fn_db_puts(out, "{");
  for (size_t i = 0U; object->kind == FEMU_JSON_OBJECT && i < object->u.object_val.count; i++) {
    femu_slice_t key = object->u.object_val.members[i].key;
    const femu_json_val_t *value = object->u.object_val.members[i].value;
    /* 2nd gen provider entries carry no phone number, only the user itself does. */
    bool legacy = nested && femu_slice_eq(key, femu_slice_from_cstr("phoneNumber"));
    for (size_t k = 0U; !nested && k < sizeof(dropped) / sizeof(dropped[0]); k++) {
      legacy |= femu_slice_eq(key, femu_slice_from_cstr(dropped[k]));
    }
    bool metadata = !nested && femu_slice_eq(key, femu_slice_from_cstr("metadata"));
    bool providers = !nested && value->kind == FEMU_JSON_ARRAY && femu_slice_eq(key, femu_slice_from_cstr("providerData"));
    uint32_t action = femu_fn_auth_v2_member(value->kind == FEMU_JSON_NULL, legacy, metadata);
    if (action == 0U) continue;
    if (!first) fn_db_puts(out, ",");
    first = false;
    if (nested && femu_slice_eq(key, femu_slice_from_cstr("creationTime"))) key = femu_slice_from_cstr("createTime");
    fn_db_put_json_str(out, (const char *)key.ptr, key.len);
    fn_db_puts(out, ":");
    femu_slice_t text;
    if (action == 2U) {
      rt_auth_v2_members(out, value, true, arena);
    } else if (providers) {
      fn_db_puts(out, "[");
      for (size_t k = 0U; k < value->u.array_val.count; k++) {
        if (k != 0U) fn_db_puts(out, ",");
        rt_auth_v2_members(out, &value->u.array_val.items[k], true, arena);
      }
      fn_db_puts(out, "]");
    } else if (femu_json_write(value, arena, &text) == FEMU_JSON_OK) {
      fn_db_append(out, (const char *)text.ptr, text.len);
    } else {
      out->oom = true;
    }
  }
  fn_db_puts(out, "}");
}

/* The 2nd gen event from its `subject` on. The tenant is a CloudEvent attribute and not part of the user record. */
static bool rt_auth_v2_tail(fn_dynbuf_t *out, femu_slice_t user, femu_fn_auth_event_t kind, femu_slice_t tenant) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, femu_fn_rt_allocation_hint(user.len, user.len, 1024U, SIZE_MAX))) return false;
  femu_json_val_t record;
  femu_slice_t uid;
  const femu_json_val_t *id = NULL;
  bool ok = femu_json_parse(user, &arena, &record) == FEMU_JSON_OK;
  if (ok) id = femu_json_object_get(&record, femu_slice_from_cstr("uid"));
  ok = id != NULL && id->kind == FEMU_JSON_STRING && femu_json_write(id, &arena, &uid) == FEMU_JSON_OK;
  if (ok) {
    fn_db_puts(out, ",\"subject\":\"users/");
    fn_db_append(out, (const char *)uid.ptr + 1U, uid.len - 1U); /* The opening quote precedes `users/`. */
    if (tenant.len != 0U) {
      fn_db_puts(out, ",\"tenantid\":");
      fn_db_put_json_str(out, (const char *)tenant.ptr, tenant.len);
    }
    fn_db_puts(out, ",\"datacontenttype\":\"application/json\",\"data\":{");
    fn_db_puts(out, kind == FEMU_FN_AUTH_DELETE ? "\"oldValue\":" : "\"value\":");
    rt_auth_v2_members(out, &record, false, &arena);
    fn_db_puts(out, "}");
    ok = !out->oom;
  }
  femu_arena_destroy(&arena);
  return ok;
}

/* The bytes one user change adds to the outbox, false when they pass its limit. */
static bool rt_auth_change_bytes(const femu_fn_runtime_t *rt, const femu_fn_def_t *const *targets, uint32_t count,
                                 const rt_auth_change_t *change, size_t time, uint64_t *bytes) {
  uint32_t modern = 0U;
  for (uint32_t i = 0U; i < count; i++) modern += targets[i]->auth_v2 ? 1U : 0U;
  uint64_t project = strlen(rt->srv->project_id), legacy_size = 0U, modern_size = 0U;
  *bytes = 0U;
  return (modern == count ||
          rt_auth_delivery_bytes(RT_AUTH_FIXED_BYTES, project, strlen(rt_auth_event_type(change->kind)), time,
                                 change->user.len, 1U, FEMU_FN_MAX_ACTIVE_BYTES, &legacy_size)) &&
         (modern == 0U ||
          rt_auth_delivery_bytes(RT_AUTH_V2_FIXED_BYTES, project, strlen(rt_auth_v2_event_type(change->kind)), time,
                                 change->v2.len, 1U, FEMU_FN_MAX_ACTIVE_BYTES, &modern_size)) &&
         femu_fn_auth_batch_bytes(legacy_size, count - modern, modern_size, modern, FEMU_FN_MAX_ACTIVE_BYTES, bytes);
}

static bool rt_auth_stage_delivery(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx,
                                   const femu_fn_def_t *def, const rt_auth_change_t *change,
                                   const char *time, uint64_t seq, uint64_t now_ms) {
  char seed[64], uuid[37];
  snprintf(seed, sizeof(seed), "auth-%" PRIx64 "-%" PRIu64, rt->event_seed, seq);
  femu_fn_event_id_uuid(seed, uuid);
  const char *type = def->auth_v2 ? rt_auth_v2_event_type(change->kind) : rt_auth_event_type(change->kind);
  femu_slice_t rest = def->auth_v2 ? change->v2 : change->user;
  fn_dynbuf_t event;
  fn_db_init(&event, femu_fn_rt_allocation_hint(rest.len, 0U, 256U, SIZE_MAX));
  if (def->auth_v2) fn_db_printf(&event, kAuthV2EventEnvelope, uuid, rt->srv->project_id, type, time);
  else fn_db_printf(&event, kAuthEventEnvelope, uuid, rt->srv->project_id, type, time);
  fn_db_append(&event, (const char *)rest.ptr, rest.len);
  fn_db_puts(&event, "}");
  bool ok = !event.oom && femu_fn_outbox_stage_add(&rt->outbox, tx, def, "auth", uuid,
                                                  event.buf, event.len, NULL, 0U, now_ms);
  fn_db_free(&event);
  if (ok) rt_causal_mark_staged(tx, type, change->at);
  return ok;
}

static bool rt_auth_stage_deliveries(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx,
                                    const femu_fn_def_t *const *targets, uint32_t count,
                                    const rt_auth_change_t *change, uint64_t *seq) {
  char time[40];
  rt_format_rfc3339_ms_cut(change->at, time);
  uint64_t bytes;
  if (!rt_auth_change_bytes(rt, targets, count, change, strlen(time), &bytes) ||
      !femu_fn_outbox_can_enqueue(&rt->outbox, count, bytes)) return false;
  uint64_t now_ms = rt_now_virtual_ms(rt);
  for (uint32_t i = 0U; i < count; i++) {
    if (!rt_auth_stage_delivery(rt, tx, targets[i], change, time, ++*seq, now_ms)) return false;
  }
  return true;
}

static void rt_auth_admit_pending(femu_fn_runtime_t *rt) {
  while (femu_fn_rt_hold_drains(rt->auth_pending_head != NULL, rt->outbox.background_triggers_enabled)) {
    rt_auth_pending_t *head = rt->auth_pending_head;
    const femu_fn_def_t *targets[FEMU_FN_MAX_FUNCTIONS];
    uint32_t count = 0U;
    for (uint32_t i = 0U; i < head->count; i++) {
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, head->targets[i].name, head->targets[i].region);
      /* A reload can turn a held name into a 2nd gen trigger, for which no payload was held. */
      if (def != NULL && (!def->auth_v2 || head->v2_len != 0U)) targets[count++] = def;
    }
    if (count != 0U) {
      femu_fn_outbox_tx_t tx;
      femu_fn_outbox_stage_begin(&tx);
      uint64_t seq = rt->next_auth_event_seq;
      const uint8_t *user = (const uint8_t *)&head->targets[head->count];
      rt_auth_change_t change = {.user = femu_slice_from_bytes(user, head->user_len),
                                 .v2 = femu_slice_from_bytes(user + head->user_len, head->v2_len),
                                 .kind = head->kind, .at = head->at};
      if (!rt_auth_stage_deliveries(rt, &tx, targets, count, &change, &seq)) {
        femu_fn_outbox_stage_abort(&tx);
        return;
      }
      rt_commit_trigger_batch(rt, &tx);
      rt->next_auth_event_seq = seq;
    }
    rt->auth_pending_head = head->next;
    if (rt->auth_pending_head == NULL) rt->auth_pending_tail = NULL;
    rt->auth_pending_count--;
    free(head);
  }
}

/* Keep a change the outbox has no room for, or name why it is dropped. */
static void rt_auth_hold(femu_fn_runtime_t *rt, const femu_fn_def_t *const *targets, uint32_t count,
                         const rt_auth_change_t *change) {
  char time[40];
  rt_format_rfc3339_ms_cut(change->at, time);
  uint64_t bytes;
  bool fits = count <= rt->outbox.max_records && rt_auth_change_bytes(rt, targets, count, change, strlen(time), &bytes);
  uint32_t hold = femu_fn_rt_hold_event(fits, rt->auth_pending_count, rt->outbox.max_records);
  if (hold == 1U) {
    rt->auth_drop_staged = "its deliveries can never fit the event queue";
    return;
  }
  if (hold == 2U) {
    rt->auth_drop_staged = "the event queue is full and the held backlog is at its bound";
    return; /* The user change is independent of an exhausted notification backlog. */
  }

  /* Both lengths passed the outbox limit above when a target needs them, so their sum is small. */
  uint64_t body, allocation;
  bool room = femu_fn_rt_add_bytes(change->user.len, change->v2.len, &body) &&
              femu_fn_rt_auth_storage(sizeof(rt_auth_pending_t), count, sizeof(rt_auth_target_t), body, SIZE_MAX,
                                      &allocation);
  rt_auth_pending_t *held = room ? malloc((size_t)allocation) : NULL;
  if (held == NULL) {
    rt->auth_drop_staged = "the held event could not be allocated";
    return;
  }
  held->next = NULL;
  held->at = change->at;
  held->kind = change->kind;
  held->count = count;
  held->user_len = change->user.len;
  held->v2_len = change->v2.len;
  for (uint32_t i = 0U; i < count; i++) {
    memcpy(held->targets[i].name, targets[i]->name, sizeof(held->targets[i].name));
    memcpy(held->targets[i].region, targets[i]->region, sizeof(held->targets[i].region));
  }
  uint8_t *user = (uint8_t *)&held->targets[count];
  memcpy(user, change->user.ptr, change->user.len);
  if (change->v2.len != 0U) memcpy(user + change->user.len, change->v2.ptr, change->v2.len);
  rt->auth_pending_staged = held;
}

static bool rt_cb_auth_stage_event(void *ctx, uint8_t auth_event_kind,
                                   femu_slice_t user, femu_i128_t at, bool from_custom_token) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (!rt || !rt->outbox.background_triggers_enabled || user.len == 0U) return true;

  rt_auth_change_t change = {.user = user, .kind = (femu_fn_auth_event_t)auth_event_kind, .at = at};
  femu_slice_t tenant = auth_tenant_current();
  const femu_fn_def_t *targets[FEMU_FN_MAX_FUNCTIONS];
  uint32_t count = 0U;
  bool modern = false;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_AUTH || def->auth_event != change.kind ||
        !femu_fn_auth_origin_delivers(def->auth_v2, from_custom_token) ||
        !femu_fn_auth_tenant_delivers(def->auth_tenant[0] != '\0', tenant.len != 0U,
                                      femu_slice_eq(tenant, femu_slice_from_cstr(def->auth_tenant)))) continue;
    targets[count++] = def;
    modern |= def->auth_v2;
  }
  if (count == 0U) return true;

  fn_dynbuf_t tail;
  fn_db_init(&tail, 0U);
  if (modern && !rt_auth_v2_tail(&tail, user, change.kind, tenant)) {
    rt->auth_drop_staged = "the 2nd gen event could not be built";
    fn_db_free(&tail);
    return true;
  }
  change.v2 = femu_slice_from_bytes((const uint8_t *)tail.buf, tail.len);
  bool staged = false;
  if (rt->auth_pending_head == NULL) {
    rt_ensure_staged_tx(rt);
    staged = rt_auth_stage_deliveries(rt, &rt->staged_tx, targets, count, &change, &rt->staged_auth_seq);
    if (!staged) rt_cb_trigger_batch_abort(rt);
  }
  if (!staged) rt_auth_hold(rt, targets, count, &change);
  fn_db_free(&tail);
  return true;
}

static bool rt_publish_schedule(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_fn_schedule_time_t schedule,
                                femu_ps_service_t *svc, const char *message_id, femu_fn_outbox_tx_t *tx,
                                femu_ps_error_t *err);

static bool rt_same_schedule_run(const femu_fn_event_record_t *rec, void *context) {
  return rec->seq_id == *(const uint64_t *)context;
}

static bool rt_enqueue_schedule_run(femu_fn_runtime_t *rt,
                                    const femu_fn_def_t *def,
                                    femu_fn_schedule_time_t schedule, femu_ps_error_t *refusal) {
  char rfc[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(schedule.at, false, rfc, NULL) != FEMU_CLOCK_OK) {
    strcpy(rfc, "1970-01-01T00:00:00Z");
  }
  uint64_t trial_seq = rt->next_sched_event_seq + 1ULL;
  char ev_id[64];
  snprintf(ev_id, sizeof(ev_id), "sched-%" PRIx64 "-%" PRIu64, rt->event_seed, trial_seq);

  fn_dynbuf_t ce;
  fn_db_init(&ce, 512U);
  fn_db_printf(&ce,
               "{\"specversion\":\"1.0\",\"id\":\"%s\","
               "\"source\":\"//cloudscheduler.googleapis.com/projects/%s/locations/%s/jobs/firebase-schedule-%s-%s\","
               "\"type\":\"google.cloud.scheduler.job.v1.executed\",\"time\":\"%s\","
               "\"datacontenttype\":\"application/json\",\"data\":{"
               "\"jobName\":\"projects/%s/locations/%s/jobs/firebase-schedule-%s-%s\","
               "\"scheduleTime\":\"%s\"",
               ev_id,
               rt->srv->project_id,
               def->region,
               def->name,
               def->region,
               rfc,
               rt->srv->project_id,
               def->region,
               def->name,
               def->region,
               rfc);
  femu_ps_service_t *svc = femu_ps_schedule_resources(rt_strict(rt), def->generation) == FEMU_PS_SCHEDULE_REGIONAL
                               ? femu_ps_port_service(rt->srv) : NULL;
  char message_id[1U + 20U + 1U]; /* Prefix, full uint64_t decimal width and terminator. */
  uint64_t suffix = femu_ps_schedule_next(rt->schedule_suffix);
  if (svc != NULL && !ce.oom) {
    snprintf(message_id, sizeof(message_id), "2%016" PRIu64, suffix);
    fn_db_printf(&ce, ",\"messageId\":\"%s\"", message_id);
  }
  fn_db_puts(&ce, "}}");
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  bool ok = !ce.oom && femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "schedule", ev_id, ce.buf, ce.len,
                                                 NULL, 0U, schedule.now_ms);
  fn_db_free(&ce);
  if (!ok) {
    femu_fn_outbox_stage_abort(&tx);
    return false;
  }
  femu_ps_error_t err = {0};
  bool published = svc == NULL || rt_publish_schedule(rt, def, schedule, svc, message_id, &tx, &err);
  if (!published) {
    /* Publication failed after job admission. Retain only the failed job, never its subscribers. */
    femu_fn_outbox_stage_truncate(&tx, 1U);
    if (err.code == FEMU_PS_OK)
      femu_ps_fail(&err, FEMU_PS_RESOURCE_EXHAUSTED, "Functions topic-trigger admission was exhausted");
  }
  uint32_t first = rt->outbox.active_count;
  femu_fn_outbox_stage_commit(&rt->outbox, &tx);
  for (uint32_t i = first; i < rt->outbox.active_count; ++i) {
    femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (i == first) {
      snprintf(record->causal_event_type, sizeof(record->causal_event_type), "%s",
               "google.cloud.scheduler.job.v1.executed");
      record->causal_at = schedule.at;
      record->schedule_retry_origin_ms = femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(schedule.at));
    }
    record->ui_event_id = rt_ui_next_event(rt);
    rt_causal_register(rt, record, i == first && schedule.manual);
  }
  rt->next_sched_event_seq = trial_seq;
  if (!published) {
    uint64_t seq = rt->outbox.active[first].seq_id;
    femu_fn_event_record_t *failed = femu_fn_outbox_lease_selected(
        &rt->outbox, schedule.now_ms, schedule.at, rt_task_now_ms(rt), rt_same_schedule_run, &seq);
    if (failed != NULL) {
      char reason[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + 96U];
      snprintf(reason, sizeof(reason), "%s: %s", femu_ps_code_name(err.code), femu_ps_error_message(&err));
      failed->retry.max_attempts = 1U;
      failed->schedule_retry_window_ms = 0U;
      (void)rt_complete_attempt_inner(rt, false, failed, false, reason, schedule.now_ms, 0U, false, false, NULL);
    }
    if (refusal != NULL) {
      *refusal = err;
      return false;
    }
  }
  femu_ps_error_reset(&err);
  return true;
}

static femu_scheduler_overlap_t rt_scheduler_overlap(const femu_fn_runtime_t *rt) {
  return (femu_scheduler_overlap_t)femu_fn_rt_overlap_mode(rt->srv->scheduler.overlap, rt_strict(rt));
}

static bool rt_schedule_handler_busy(const femu_fn_runtime_t *rt, const femu_fn_def_t *def, bool running_only) {
  if (running_only && rt->outbox.running_count == 0U && rt->late_event_count == 0U) return false;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (femu_fn_rt_counts_busy(running_only, record->state) && strcmp(record->function_name, def->name) == 0 &&
        strcmp(record->region, def->region) == 0) {
      return true;
    }
  }
  for (uint32_t i = 0U; i < rt->late_event_count; i++) {
    if (!strcmp(rt->late_events[i].name, def->name) && !strcmp(rt->late_events[i].region, def->region)) return true;
  }
  return false;
}

static bool rt_schedule_rejects_overlap(femu_fn_runtime_t *rt, const femu_fn_def_t *def,
                                        femu_scheduler_overlap_t overlap) {
  uint32_t refusal = femu_fn_rt_overlap_refusal(
      overlap, (overlap == FEMU_SCHED_OVERLAP_SKIP || overlap == FEMU_SCHED_OVERLAP_REJECT) &&
                   rt_schedule_handler_busy(rt, def, false));
  if (refusal == 2U) {
    rt->schedule_overlap_rejected++;
    rt->outbox.dead_lettered_events_total = femu_fn_rt_sat_inc(rt->outbox.dead_lettered_events_total);
  }
  return refusal != 0U;
}

static bool rt_schedule_latest(const femu_fn_schedule_t *schedule, int64_t from, int64_t to, int64_t *latest) {
  int64_t next;
  if (!femu_fn_schedule_next_after(schedule, from, &next) || next > to) return false;
  *latest = next;
  /* Testing whether the successor stays in the window is monotone in the lower bound. */
  int64_t mid;
  while (femu_fn_rt_bisect(from, to, &mid)) {
    bool found = femu_fn_schedule_next_after(schedule, mid, &next);
    femu_fn_rt_window_step(found, found ? next : 0, mid, &from, &to, latest);
  }
  return true;
}

static void rt_advance_due_schedules(femu_fn_runtime_t *rt,
                                     int64_t now_ms_i64,
                                     uint64_t now_ms,
                                     bool forward_progress,
                                     const char *completing,
                                     const char *completing_region) {
  if (!rt || !rt->hello_received) return;
  femu_scheduler_config_t settings = rt->srv->scheduler;
  femu_scheduler_overlap_t overlap = rt_scheduler_overlap(rt);
  uint32_t sweep = femu_fn_rt_sweep_kind(settings.catch_up, overlap, settings.max_catch_up_runs);
  bool ordered = sweep == 1U;
  bool tracked_backlog = sweep == 2U;
  if (femu_fn_rt_sweep_repeats(tracked_backlog, forward_progress, completing != NULL, rt->catch_up_clock_sampled, now_ms_i64,
                               rt->catch_up_clock_ms)) {
    return;
  }
  rt->catch_up_clock_sampled = forward_progress;
  rt->catch_up_clock_ms = now_ms_i64;
  bool measure;
  uint32_t cap = femu_fn_rt_sweep_budget(settings.max_catch_up_runs, FEMU_FN_MAX_CATCH_UP_RUNS,
                                         forward_progress, settings.catch_up, ordered, &measure);
  uint32_t limit = cap;
  if (measure) {
    uint32_t retained = 0U;
    for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
      if (!rt->outbox.active[i].task_dispatch) retained++;
    }
    /* Admission samples the room once for the entire sweep. Only an existing backlog
     * suppresses the one-occurrence sweep when the room is exhausted. */
    limit = femu_fn_schedule_chunk(cap, retained, rt->catch_up_backlog_pending);
    if (limit == 0U) return;
  }
  rt->catch_up_backlog_pending = false;
  bool retry_admission = false;
  femu_fn_schedule_head_t heads[FEMU_FN_MAX_FUNCTIONS];
  _Static_assert(sizeof heads <= 16384U, "move schedule heads off the stack before increasing capacity");
  uint32_t count = 0U;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_SCHEDULE) continue;
    if (!femu_fn_rt_open_cursor(forward_progress, now_ms_i64, &def->has_last_scheduled, &def->last_scheduled_ms)) continue;
    bool in_flight = overlap == FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT &&
                     ((completing != NULL && strcmp(completing, def->name) == 0 &&
                       strcmp(completing_region, def->region) == 0) ||
                      rt_schedule_handler_busy(rt, def, true));
    uint32_t step = femu_fn_rt_sweep_step(settings.catch_up, sweep, in_flight);
    if (step == 0U) {
      def->last_scheduled_ms = now_ms_i64;
      continue;
    }
    if (step == 1U) {
      int64_t latest;
      if (!rt_schedule_latest(&def->schedule, def->last_scheduled_ms, now_ms_i64, &latest) ||
          rt_schedule_rejects_overlap(rt, def, overlap) ||
          rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(latest, now_ms), NULL)) {
        def->last_scheduled_ms = now_ms_i64;
      } else {
        rt->catch_up_backlog_pending = true;
      }
      continue;
    }
    if (step == 2U) {
      int64_t at;
      if (femu_fn_schedule_next_after(&def->schedule, def->last_scheduled_ms, &at) && at <= now_ms_i64) {
        heads[count++] = (femu_fn_schedule_head_t){at, i, limit};
      } else {
        def->last_scheduled_ms = now_ms_i64;
      }
      continue;
    }
    int64_t last_ok_ms = def->last_scheduled_ms;
    bool more_due = false;
    int64_t next_ms;
    uint32_t remaining = limit;
    while (femu_fn_schedule_next_after(&def->schedule, last_ok_ms, &next_ms) && next_ms <= now_ms_i64) {
      if (remaining == 0U) {
        /* Strict default drops the remainder of a full batch. Explicit catch-up tracks
         * the range until completion asks for the next sweep. */
        more_due = tracked_backlog || overlap != FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT;
        break;
      }
      if (!in_flight && !rt_schedule_rejects_overlap(rt, def, overlap) &&
          !rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(next_ms, now_ms), NULL)) {
        more_due = true;
        retry_admission = true;
        break;
      }
      last_ok_ms = next_ms;
      remaining--;
    }
    def->last_scheduled_ms = more_due ? last_ok_ms : now_ms_i64;
    rt->catch_up_backlog_pending |= more_due;
  }
  /* Commit only the admitted prefix. A deferred or refused head leaves its own cursor and every
   * later cursor before the next occurrence, including ties across the sweep boundary. */
  while (count != 0U) {
    uint32_t first = femu_fn_schedule_pick(heads, count);
    if (first == count) break;
    femu_fn_schedule_head_t *head = &heads[first];
    femu_fn_def_t *def = &rt->registry.defs[head->job];
    if (!rt_enqueue_schedule_run(rt, def, femu_fn_clock_due(head->at_ms, now_ms), NULL)) {
      retry_admission = true;
      break;
    }
    int64_t next = 0;
    bool found = femu_fn_schedule_next_after(&def->schedule, head->at_ms, &next);
    if (femu_fn_rt_commit_occurrence(head->at_ms, found, next, now_ms_i64, &head->remaining, &def->last_scheduled_ms)) {
      head->at_ms = next;
    } else {
      *head = heads[--count];
    }
  }
  rt->catch_up_backlog_pending |= count != 0U;
  /* A failed admission leaves the same instant eligible for another tick. */
  if (retry_admission) rt->catch_up_clock_sampled = false;
}

static bool rt_has_due_unscheduled_runs(const femu_fn_runtime_t *rt) {
  if (!rt || !rt->srv) {
    return false;
  }
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (!femu_fn_rt_cursor_passed(def->kind, def->has_last_scheduled, now_ms_i64, def->last_scheduled_ms)) continue;
    int64_t next_ms = 0;
    if (femu_fn_schedule_next_after(&def->schedule, def->last_scheduled_ms, &next_ms) &&
        next_ms <= now_ms_i64) {
      return true;
    }
  }
  return false;
}

/* --- Public Runtime Lifecycle, Tick, Clock Sync, & Control Plane Handlers --- */

bool femu_fn_runtime_is_quiescent(const femu_fn_runtime_t *rt, bool scope_all) {
  if (!rt) return true;
  if (rt->late_event_count != 0U || rt->auth_pending_count != 0U) return false;
  femu_fn_outbox_t ready = {.pending_count = rt->outbox.pending_count, .leased_count = rt->outbox.leased_count,
                            .running_count = rt->outbox.running_count, .retry_waiting_count = rt->outbox.retry_waiting_count};
  if (femu_fn_filter_future_tasks(scope_all, ready.pending_count | ready.retry_waiting_count)) {
    femu_i128_t instant = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
    femu_fn_exclude_future_tasks(&rt->outbox, &ready, instant, rt_task_now_ms(rt));
  }
  /* The scope is already applied. Every remaining retry blocks settlement. */
  if (!femu_fn_outbox_is_quiescent(&ready, true, rt->active_http_count + rt->active_blocking_count)) {
    return false;
  }
  return !rt_has_due_unscheduled_runs(rt);
}

typedef enum {
  RT_PUSH_IN_FLIGHT,
  RT_PUSH_READY,
  RT_PUSH_DEFERRED
} rt_await_push_state_t;
_Static_assert(RT_PUSH_IN_FLIGHT == 0 && RT_PUSH_READY == 1 && RT_PUSH_DEFERRED == 2, "push states of the runtime rules");

typedef struct {
  femu_slice_t name;
  int64_t at;
  uint32_t failures;
  rt_await_push_state_t state;
} rt_await_push_t;

typedef struct {
  size_t count, in_flight, ready, deferred, forward_pending;
  int64_t earliest;
  rt_await_push_t rows[FEMU_FN_AWAIT_LIMIT];
} rt_await_broker_t;

/* The registry is in name order. Keep the first 32 subscriptions with active deliveries first,
 * then ready subscriptions, then deferred retries. Compute totals even for omitted rows. */
static void rt_await_push_add(rt_await_broker_t *broker, rt_await_push_t row, size_t total) {
  size_t listed = femu_fn_await_listed(broker->count);
  broker->count = femu_fn_rt_push_total(row.state, row.at, broker->count, total,
                                         &broker->in_flight, &broker->ready, &broker->deferred, &broker->earliest);
  size_t pos = listed, shift;
  while (pos > 0U && row.state < broker->rows[pos - 1U].state) pos--;
  size_t next = femu_fn_rt_pending_insert(listed, pos, FEMU_FN_AWAIT_LIMIT, &shift);
  if (shift != 0U) memmove(&broker->rows[pos + 1U], &broker->rows[pos], shift * sizeof(broker->rows[0]));
  if (pos < next) broker->rows[pos] = row;
}

/* The reactor handles both products synchronously. No delivery transition can interleave these reads.
 * Before expiry we can stop at the first blocker. An expired request needs the full diagnostic counts. */
static bool rt_await_settled(femu_server_t *srv, const femu_conn_t *conn, const femu_await_project_t *projects,
                             bool expired, rt_await_broker_t *broker) {
  bool idle = conn->await_idle_named || femu_fn_runtime_is_quiescent(srv->fn_rt, conn->await_idle_scope_all);
  if (!conn->await_idle_include_broker || femu_fn_rt_wait_action(idle, expired, 0U) != 0U) return idle;
  *broker = (rt_await_broker_t){0};
  femu_ps_service_t *svc = femu_ps_port_service(srv);
  if (svc == NULL) return idle;
  femu_ps_pusher_t *pusher = femu_ps_port_pusher(srv);
  femu_i128_t instant = femu_vclock_sample(&srv->clock, rt_mono_ns());
  int64_t now = femu_fn_rt_clamp_instant(instant.hi, instant.lo);
  size_t total = femu_ps_registry_subscription_count(svc->reg);
  for (size_t i = 0U; i < total; i++) {
    femu_ps_sub_ref_t sub;
    femu_ps_registry_sub_ref_at(svc->reg, i, &sub);
    femu_slice_t name = sub.config->name, project, id;
    if (!femu_ps_name_split(name, "subscriptions", &project, &id) ||
        !femu_fn_await_has_project(projects, conn->await_idle_project_count, conn->await_idle_named, project)) continue;
    if (sub.config->has_dead_letter_policy) {
      size_t pending = femu_ps_sub_pending_forward_count(sub.state);
      broker->forward_pending += pending;
      if (pending != 0U) idle = false;
    }
    if (sub.config->push_endpoint.len == 0U) continue;
    bool in_flight = femu_ps_sub_outstanding_count(sub.state) != 0U;
    int64_t due = now;
    if (!in_flight && !femu_ps_sub_next_available_at(sub.state, sub.config, &due)) continue;
    int64_t resume;
    uint32_t failures = 0U;
    if (femu_ps_pusher_backoff(pusher, name, &resume, &failures) && resume > due) due = resume;
    bool blocked = femu_fn_await_push_blocks(conn->await_idle_scope_all, in_flight, due, now);
    if (!femu_fn_rt_push_continue(blocked, expired, &idle)) return false;
    rt_await_push_state_t state = (rt_await_push_state_t)femu_fn_rt_push_state(in_flight, due, now);
    rt_await_push_add(broker, (rt_await_push_t){name, due, failures, state}, total);
  }
  return idle;
}

static void rt_await_push_time(fn_dynbuf_t *out, int64_t nanos) {
  char at[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(femu_i128_from_i64(nanos), false, at, NULL) == FEMU_CLOCK_OK) {
    fn_db_put_json_str(out, at, strlen(at));
  } else {
    fn_db_puts(out, "null");
  }
}

static void rt_await_broker_json(fn_dynbuf_t *out, const rt_await_broker_t *broker) {
  const size_t listed = femu_fn_await_listed(broker->count);
  fn_db_puts(out, ",\"broker\":{");
  if (broker->forward_pending) fn_db_printf(out, "\"forwardPending\":%zu,", broker->forward_pending);
  fn_db_printf(out, "\"inFlight\":%zu,\"ready\":%zu,\"deferred\":%zu,\"truncated\":%zu,\"nextEligibleRetryAt\":",
               broker->in_flight, broker->ready, broker->deferred, broker->count - listed);
  if (broker->deferred == 0U) fn_db_puts(out, "null");
  else rt_await_push_time(out, broker->earliest);
  fn_db_puts(out, ",\"subscriptions\":[");
  for (size_t i = 0U; i < listed; i++) {
    const rt_await_push_t *row = &broker->rows[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{\"subscription\":");
    fn_db_put_json_str(out, (const char *)row->name.ptr, row->name.len);
    const char *state = row->state == RT_PUSH_IN_FLIGHT ? "in_flight" : row->state == RT_PUSH_READY ? "ready" : "deferred";
    fn_db_printf(out, ",\"state\":\"%s\",\"consecutiveFailures\":%u,\"nextRetryAt\":", state, row->failures);
    if (row->state == RT_PUSH_DEFERRED) rt_await_push_time(out, row->at);
    else fn_db_puts(out, "null");
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_runtime_status(const femu_fn_runtime_t *rt, fn_dynbuf_t *out);
static void rt_runtime_status_fields(const femu_fn_runtime_t *rt, fn_dynbuf_t *out);
static void rt_await_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool all, char hint[128]);

static void rt_reply_await_idle(femu_server_t *srv, femu_conn_t *conn, bool idle, const rt_await_broker_t *broker) {
  const femu_fn_runtime_t *rt = srv->fn_rt;
  bool tasks;
  uint32_t view = femu_fn_rt_wait_view(idle, conn->await_idle_compact, conn->await_idle_named, rt != NULL, &tasks);
  fn_dynbuf_t body;
  fn_db_init(&body, 384U);
  const char *scope = conn->await_idle_scope_all ? "all" : "runnable";
  if (idle) {
    fn_db_printf(&body, "{\"idle\":true,\"scope\":\"%s\"", scope);
    if (view == 1U) {
      fn_db_puts(&body, ",\"note\":\"no functions runtime is configured\"");
    } else if (view == 2U) {
      fn_db_puts(&body, ",\"status\":");
      rt_runtime_status(rt, &body);
    }
  } else {
    const char *name = NULL;
    if (tasks) {
      for (size_t i = 0; !name && i < rt->proxy_count; i++)
        if (rt->proxies[i]->active) name = rt->proxies[i]->function_name;
      for (uint32_t i = 0; !name && i < rt->outbox.active_count; i++) {
        const femu_fn_event_record_t *rec = &rt->outbox.active[i];
        if (femu_fn_rt_counts_busy(true, rec->state)) name = rec->function_name;
      }
      for (uint32_t i = 0; !name && i < rt->outbox.active_count; i++) {
        const femu_fn_event_record_t *rec = &rt->outbox.active[i];
        if (rec->state != FEMU_FN_EV_RETRY_WAITING) continue;
        bool excluded;
        bool future = femu_fn_task_retry_deferred(rec->task_dispatch, rt_task_now_ms(rt), rec->next_due_ms);
        (void)femu_fn_rt_task_deferred(FEMU_FN_AWAIT_RETRY, future, conn->await_idle_scope_all, &excluded);
        if (!excluded) name = rec->function_name;
      }
      if (!name) {
        femu_i128_t epoch = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
        for (uint32_t i = 0; !name && i < rt->outbox.active_count; i++) {
          const femu_fn_event_record_t *rec = &rt->outbox.active[i];
          if ((rec->state == FEMU_FN_EV_PENDING || rec->state == FEMU_FN_EV_LEASED) &&
              (conn->await_idle_scope_all || !femu_fn_event_waiting_for_schedule(rec, epoch))) name = rec->function_name;
        }
      }
    }
    fn_dynbuf_t task_status;
    char hint[128] = "";
    fn_db_init(&task_status, 0U);
    if (tasks) rt_await_tasks(rt, &task_status, conn->await_idle_scope_all, hint);
    fn_db_puts(&body, "{\"error\":{\"code\":504,\"message\":");
    char message[sizeof(rt->proxies[0]->function_name) + 80U + sizeof hint];
    snprintf(message, sizeof message, "DEADLINE_EXCEEDED : work is still outstanding%s%s%s", name ? " for " : "", name ? name : "", hint);
    fn_db_put_json_str(&body, message, strlen(message));
    fn_db_printf(&body, ",\"status\":{\"scope\":\"%s\"", scope);
    if (view == 3U) rt_runtime_status_fields(rt, &body);
    if (task_status.oom) body.oom = true;
    else fn_db_append(&body, task_status.buf, task_status.len);
    fn_db_free(&task_status);
  }
  if (idle && tasks) rt_await_tasks(rt, &body, conn->await_idle_scope_all, NULL);
  if (conn->await_idle_include_broker) rt_await_broker_json(&body, broker);
  fn_db_puts(&body, idle ? "}" : "}}}");
  if (body.oom) {
    femu_server_send_conn_json(srv, conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", conn->await_idle_keep_alive);
  } else {
    uint16_t status = idle ? 200U : 504U;
    femu_server_send_conn_json(srv, conn, status, k_reasons[femu_fn_rt_status_index(status)], body.buf, conn->await_idle_keep_alive);
  }
  fn_db_free(&body);
}

void femu_fn_await_poll(femu_server_t *srv) {
  if (srv->conn_high_water == 0U) return;
  uint64_t now_m = rt_mono_ms();
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t i = 0U; i < limit; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (!femu_fn_rt_conn_waits(c->active, c->paused_await_idle)) continue;
    rt_await_broker_t broker;
    bool expired = now_m >= c->await_idle_deadline_mono_ms;
    bool idle = rt_await_settled(srv, c, c->await_idle_projects, expired, &broker);
    if (femu_fn_rt_wait_action(idle, expired, 0U) != 0U) continue;
    free(c->await_idle_projects);
    c->await_idle_projects = NULL;
    c->paused_await_idle = false;
    rt_reply_await_idle(srv, c, idle, &broker);
    femu_server_resume_conn(srv, c);
  }
}

typedef struct {
  femu_fn_runtime_t *rt;
  uint32_t allocated[FEMU_FN_MAX_FUNCTIONS];
  uint32_t allocated_total;
  uint32_t running_total;
  uint32_t preferred_queue;
  uint32_t live[FEMU_FN_MAX_FUNCTIONS + 1U];
  uint32_t late[FEMU_FN_MAX_FUNCTIONS + 1U];
  uint32_t events;
  uint32_t late_events;
  bool external_busy;
  bool pending_secret;
  bool exclusive;
  uint64_t selected;
  bool selected_pass;
  bool uniform_pending;
  uint32_t pending_hint;
} rt_dispatch_capacity_t;

static bool rt_dispatch_eligible(const femu_fn_event_record_t *rec, void *context) {
  const rt_dispatch_capacity_t *capacity = context;
  femu_fn_runtime_t *rt = capacity->rt;
  bool schedule = strcmp(rec->trigger_type, "schedule") == 0;
  if (!femu_fn_trigger_enabled(rt->outbox.background_triggers_enabled, rec->task_dispatch, schedule)) return false;
  bool parallel = rt->srv->scheduler.overlap == FEMU_SCHED_OVERLAP_ALLOW && schedule;
  uint32_t mode = rt->srv->functions_event_mode;
  if (!mode && rt->srv->services.profile.production_exact) mode = 1U;
  bool blocked = capacity->events + capacity->late_events >= femu_fn_rt_event_cap(rt->srv->functions_max_running) ||
                 (!parallel && mode == 2U && capacity->events + capacity->late_events != 0U);
  uint32_t gate = femu_fn_rt_dispatch_gate(capacity->running_total, rt->srv->functions_max_running, rec->task_dispatch,
                                           rt->late_event_count, RT_MAX_LATE_EVENTS, parallel, blocked);
  bool hints = mode == 4U && rt->srv->services.functions_console_active;
  if (!gate && !(hints && blocked && !rec->task_dispatch && !rt->warned_event_reserve &&
                 capacity->running_total < rt->srv->functions_max_running && rt->late_event_count < RT_MAX_LATE_EVENTS))
    return false;
  if (!rec->task_dispatch) {
    uint32_t owner = rec->event_owner;
    const femu_fn_def_t *def = owner < rt->registry.count ? &rt->registry.defs[owner] : NULL;
    /* Serial selection checks exclusivity after finding the first otherwise runnable event. */
    uint32_t maximum = def ? femu_fn_rt_slots(def->event_concurrency,
        femu_fn_rt_instances(mode == 4U && !schedule, def->generation, def->max_instances)) : 1U;
    uint32_t limit = femu_fn_rt_live_limit(schedule, parallel, mode, def ? def->configured_concurrency : 0U, maximum);
    if (!rec->key_ready || !femu_fn_rt_event_room(capacity->live[owner], capacity->late[owner], limit, maximum))
      return false;
    if (hints && def && !gate) {
      rt->warned_event_reserve = true;
      fprintf(stderr, "[functions] %s is waiting for an event slot. Increase functions.maxGlobalConcurrency or reduce maxInstances.\n", def->name);
    }
    if (hints && gate && def && limit > 1U && !rt->warned_event_secret &&
        !rt->srv->services.profile.functions_isolation_function &&
        (capacity->exclusive || (def->has_secrets && capacity->running_total))) {
      rt->warned_event_secret = true;
      fprintf(stderr, "[functions] %s is waiting for exclusive secret access in the shared codebase process.\n", def->name);
    }
    return gate && !(mode != 2U && capacity->external_busy && def && def->has_secrets);
  }
  if (rec->task_queue_index >= rt->task_definition_count ||
      (capacity->external_busy && rt->task_definitions[rec->task_queue_index].has_secrets) ||
      !femu_fn_task_rate_ready(&rt->task_rates[rec->task_queue_index], rt_strict(rt))) return false;
  return femu_fn_rt_task_slot(rec->attempt, capacity->allocated_total, rt->srv->functions_max_running,
                              capacity->allocated[rec->task_queue_index],
                              rt->task_definitions[rec->task_queue_index].task_queue.max_concurrent_dispatches);
}

static bool rt_dispatch_selected(const femu_fn_event_record_t *rec, void *context) {
  const rt_dispatch_capacity_t *capacity = context;
  if (capacity->selected_pass) return capacity->selected == rec->seq_id;
  if (!rec->task_dispatch) return false;
  const femu_fn_runtime_t *rt = capacity->rt;
  if (capacity->running_total && !rt->srv->services.profile.functions_isolation_function &&
      rec->task_queue_index < rt->task_definition_count && rt->task_definitions[rec->task_queue_index].has_secrets)
    return false;
  return femu_fn_dispatch_turn(capacity->selected_pass, rec->task_dispatch, rec->attempt,
                               rec->task_queue_index, capacity->preferred_queue) &&
         rt_dispatch_eligible(rec, context);
}

static uint32_t rt_next_ready_task_queue(rt_dispatch_capacity_t *capacity, femu_i128_t instant) {
  const femu_fn_runtime_t *rt = capacity->rt;
  uint32_t best_distance = rt->task_definition_count;
  uint32_t best_queue = rt->task_definition_count;
  for (uint32_t i = 0U; i < rt->outbox.active_count && best_distance != 0U; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt) ||
        !rt_dispatch_eligible(rec, capacity) || femu_fn_event_waiting_for_schedule(rec, instant)) continue;
    const uint32_t index = rec->task_queue_index;
    const uint32_t distance = femu_fn_rt_turn_distance(index, rt->task_next_queue, rt->task_definition_count);
    if (distance < best_distance) {
      best_queue = index;
      best_distance = distance;
    }
  }
  return best_queue;
}

static void rt_expire_attempts(femu_fn_runtime_t *rt, uint64_t now_m_ms, uint64_t now_v_ms) {
  if (rt->outbox.running_count == 0U) return;
  uint32_t i = rt->outbox.active_head;
  while (i < rt->outbox.active_count) {
    femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_attempt_expired(rec->state, rec->watchdog_mono_ms, now_m_ms)) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
      continue;
    }
    uint64_t sequence = rec->seq_id;
    bool task = rec->task_dispatch;
    if (rt->late_event_count >= RT_MAX_LATE_EVENTS) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
      continue;
    }
    rt_late_event_t *late = &rt->late_events[rt->late_event_count++];
    late->task = task;
    late->has_secrets = rec->running_has_secrets;
    memcpy(late->name, rec->function_name, sizeof(late->name));
    memcpy(late->region, rec->region, sizeof(late->region));
    late->ordering = (femu_fn_ordering_t){0};
    if (rec->ordering.len) {
      late->ordering.bytes = malloc(rec->ordering.len);
      if (!late->ordering.bytes) {
        rt->late_event_count--;
        i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
        continue;
      }
      memcpy(late->ordering.bytes, rec->ordering.bytes, rec->ordering.len);
      late->ordering.len = rec->ordering.len;
    }
    late->sequence = rec->seq_id;
    late->attempt = rec->attempt;
    rt_attempt_id(rec, late->invocation_id);
    const char *failure = task ? "task dispatch deadline exceeded" : "background function execution timed out";
    bool settled = rt_complete_attempt(rt, rec, false, failure, now_v_ms,
        task && rt_strict(rt) ? 504U : 0U, false, true, NULL);
    if (!settled) free(rt->late_events[--rt->late_event_count].ordering.bytes);
    uint64_t current = i < rt->outbox.active_count ? rt->outbox.active[i].seq_id : 0U;
    /* Completion can also admit new work, so reacquire the successor after a removal. */
    if (current == sequence) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
    } else {
      i = rt->outbox.active_head;
      while (i < rt->outbox.active_count && rt->outbox.active[i].seq_id <= sequence)
        i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
    }
  }
}

/* The normal source watcher lives in the dead process. Poll only during cooldown. */
static uint64_t rt_source_tree(char *path, size_t root, size_t used, unsigned depth, const femu_json_val_t *ignore,
                               bool python, uint64_t seed) {
  DIR *dir = opendir(path);
  if (!dir) return 0;
  uint64_t tree = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    const char *name = entry->d_name;
    if (!strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, ".git") || !strcmp(name, "node_modules") ||
        !strcmp(name, "__pycache__") || (python && root == used && (!strcmp(name, "venv") || !strcmp(name, ".venv")))) continue;
    size_t n = strlen(name), overhead;
    if (!femu_fn_rt_join_room(true, used, n, PATH_MAX, &overhead)) continue;
    path[used] = '/';
    memcpy(path + used + 1U, name, n + 1U);
    const uint8_t *relative = (const uint8_t *)path + root + 1U;
    size_t len = used - root + n;
    /* Match the exact paths and wildcard suffixes used by femu_isolation.mjs. */
    bool skip = false;
    for (size_t i = 0; i < ignore->u.array_val.count && !skip; ++i) {
      const femu_json_val_t *item = &ignore->u.array_val.items[i];
      if (item->kind != FEMU_JSON_STRING) continue;
      femu_slice_t pattern = item->u.str_val;
      while (pattern.len >= 2U && !memcmp(pattern.ptr, "./", 2U)) {
        pattern.ptr += 2U;
        pattern.len -= 2U;
      }
      while (pattern.len >= 3U && !memcmp(pattern.ptr, "**/", 3U)) {
        pattern.ptr += 3U;
        pattern.len -= 3U;
      }
      if (pattern.len && pattern.ptr[0] == '*') {
        ++pattern.ptr;
        --pattern.len;
        skip = pattern.len <= len && !memcmp(relative + len - pattern.len, pattern.ptr, pattern.len);
      } else {
        skip = femu_fn_rt_bytes_eq(relative, len, pattern.ptr, pattern.len);
      }
    }
    if (skip) continue;
    struct stat st;
#ifdef _WIN32
    if (stat(path, &st)) continue;
#else
    if (lstat(path, &st)) continue;
#endif
    if (S_ISDIR(st.st_mode) && depth)
      tree ^= rt_source_tree(path, root, used + n + 1U, depth - 1U, ignore, python, seed);
    if (!S_ISREG(st.st_mode)) continue;
    uint64_t metadata[] = {(uint64_t)st.st_size, (uint64_t)st.st_ino, (uint64_t)st.st_mtime, (uint64_t)st.st_ctime,
#ifdef __APPLE__
                           (uint64_t)st.st_mtimespec.tv_nsec, (uint64_t)st.st_ctimespec.tv_nsec
#elif !defined(_WIN32)
                           (uint64_t)st.st_mtim.tv_nsec, (uint64_t)st.st_ctim.tv_nsec
#endif
    };
    /* Directory enumeration order is unspecified. Ignore directory timestamps so ignored writes stay invisible. */
    tree ^= femu_fn_fnv((const uint8_t *)metadata, sizeof metadata, femu_fn_fnv(relative, len, seed));
  }
  closedir(dir);
  return tree;
}

static uint64_t rt_source_fingerprint(const femu_fn_runtime_t *rt) {
  uint64_t tree = 0;
  for (size_t i = 0; i < rt->source_count; ++i) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 8192U)) continue;
    femu_json_val_t ignore;
    if (femu_json_parse(femu_slice_from_cstr(rt->sources[i].ignore), &arena, &ignore) == FEMU_JSON_OK &&
        ignore.kind == FEMU_JSON_ARRAY) {
      char path[PATH_MAX];
      size_t root = strlen(rt->sources[i].path);
      memcpy(path, rt->sources[i].path, root + 1U);
      tree ^= rt_source_tree(path, root, root, 16U, &ignore, rt->sources[i].python, 14695981039346656037ULL ^ i);
    }
    femu_arena_destroy(&arena);
  }
  return tree;
}

static void rt_resume_worker(femu_fn_runtime_t *rt, uint64_t now_m_ms) {
  if (!rt->recovering || rt_is_stopping(rt)) return;
  /* A rejected replacement manifest can close the process before the stdout EOF callback. */
  if (rt->startup_failed && rt->worker_pid <= 0 && !rt->restart_paused) {
    rt_recover_after_worker_death(rt, "replacement runner failed to start");
    return;
  }
  if (rt->restart_paused) {
    bool edited = false;
    if (now_m_ms >= rt->next_source_check_ms) {
      rt->next_source_check_ms = now_m_ms + 500U;
      edited = rt_source_fingerprint(rt) != rt->paused_fingerprint;
    }
    if (femu_fn_rt_resume(rt->restart_paused, now_m_ms, rt->restart_window_start_ms, edited)) {
      rt->restart_window_start_ms = now_m_ms;
      rt->restarts_in_window = 0U;
      char err[256] = {0};
      rt->restart_paused = !rt_spawn_worker(rt, err, sizeof err);
      if (rt->restart_paused) {
        rt->paused_fingerprint = rt_source_fingerprint(rt);
        fprintf(stderr, "warning: Functions runner restart failed: %s\n", err);
      }
    }
  }
}

static bool rt_event_snapshot(femu_fn_runtime_t *rt, rt_dispatch_capacity_t *capacity, bool shared) {
  memset(capacity, 0, sizeof(*capacity));
  capacity->rt = rt;
  capacity->external_busy = shared && (rt->active_http_count || rt->active_blocking_count);
  capacity->exclusive = shared && rt->active_secret_calls != 0U;
  capacity->running_total = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count,
                                                   rt->active_blocking_count, rt->late_event_count);
  /* Insert late attempts first, then active records in sequence order, including retries.
   * Slots borrow key storage only until the first lease (which may move records). */
  typedef struct { const femu_fn_ordering_t *key; uint32_t owner; bool late; } key_slot_t;
  size_t keyed_count = 0U;
  for (uint32_t n = 0; n < rt->late_event_count; n++) keyed_count += rt->late_events[n].ordering.len != 0U;
  for (uint32_t n = 0; n < rt->outbox.active_count; n++) keyed_count += rt->outbox.active[n].ordering.len != 0U;
  size_t slots = 2U * keyed_count + 1U;
  key_slot_t *keys = NULL;
  uint32_t first_owner = UINT32_MAX;
  capacity->uniform_pending = true;
  uint32_t i = rt->outbox.active_head;
  for (uint32_t j = 0U; j < rt->late_event_count || i < rt->outbox.active_count; j++) {
    const rt_late_event_t *late = j < rt->late_event_count ? &rt->late_events[j] : NULL;
    femu_fn_event_record_t *active = late ? NULL : &rt->outbox.active[i];
    if (shared && (late ? late->has_secrets : active->state == FEMU_FN_EV_RUNNING && active->running_has_secrets))
      capacity->exclusive = true;
    if (late && late->task) continue;
    if (late) capacity->late_events++;
    if (active) {
      i = FEMU_FN_FIFO_NEXT(&rt->outbox, i);
      if (active->task_dispatch) {
        if (shared && active->task_queue_index < rt->task_definition_count &&
            rt->task_definitions[active->task_queue_index].has_secrets) {
          if (active->state == FEMU_FN_EV_PENDING) capacity->pending_secret = true;
        }
        if (femu_fn_rt_capacity_use(true, active->state, active->attempt, active->task_queue_index,
                                    rt->task_definition_count) == 3U) {
          capacity->allocated[active->task_queue_index]++;
          capacity->allocated_total++;
        }
        continue;
      }
    }
    uint32_t owner;
    if (active && active->owner_generation == rt->registry_generation + 1U) {
      owner = active->event_owner;
    } else {
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, late ? late->name : active->function_name,
                                                      late ? late->region : active->region);
      owner = def ? (uint32_t)(def - rt->registry.defs) : FEMU_FN_MAX_FUNCTIONS;
      if (active) {
        active->owner_generation = rt->registry_generation + 1U;
        active->event_owner = owner;
      }
    }
    if (shared && active && active->state == FEMU_FN_EV_PENDING &&
        owner < rt->registry.count && rt->registry.defs[owner].has_secrets) capacity->pending_secret = true;
    if (late) capacity->late[owner]++;
    else if (active->state == FEMU_FN_EV_RUNNING) {
      capacity->live[owner]++;
      capacity->events++;
    }
    /* For a burst of unordered events of one function, the first pending record
     * determines admission for the entire burst. No round-robin search is needed. */
    if (active && active->state == FEMU_FN_EV_PENDING && capacity->pending_hint == 0U)
      capacity->pending_hint = (uint32_t)(active - rt->outbox.active) + 1U;
    if (active && active->state == FEMU_FN_EV_PENDING && capacity->uniform_pending) {
      if (first_owner == UINT32_MAX) first_owner = owner;
      capacity->uniform_pending = owner == first_owner && owner < rt->registry.count &&
          !active->ordering.len && !active->task_has_schedule && rt->registry.defs[owner].kind != FEMU_FN_TRIG_SCHEDULE;
    }
    const femu_fn_ordering_t *key = late ? &late->ordering : &active->ordering;
    if (!key->len) {
      if (active) active->key_ready = true;
      continue;
    }
    if (!keys) keys = calloc(slots, sizeof(*keys));
    if (!keys) return false;
    size_t k = femu_fn_fnv(key->bytes, key->len, owner) % slots;
    while (keys[k].key && (keys[k].owner != owner || keys[k].key->len != key->len ||
           memcmp(keys[k].key->bytes, key->bytes, key->len))) k = (k + 1U) % slots;
    if (active) active->key_ready = femu_fn_rt_key_ready(true, !keys[k].key,
                                                         active->state == FEMU_FN_EV_RUNNING, keys[k].late);
    if (!keys[k].key) keys[k] = (key_slot_t){key, owner, late != NULL};
  }
  free(keys);
  return true;
}

static femu_fn_event_record_t *rt_next_delivery(femu_fn_runtime_t *rt, rt_dispatch_capacity_t *capacity,
                                                 bool shared, femu_i128_t schedule_clock, uint64_t now_v_ms, uint64_t task_now) {
  femu_fn_event_record_t *rec = NULL;
  capacity->selected = 0U;
  capacity->selected_pass = false;
  if (capacity->exclusive) {
    /* Reuse the snapshot candidate while exclusive access blocks selection. */
    if (rt->srv->functions_event_mode == 4U && rt->srv->services.functions_console_active &&
        !rt->warned_event_secret && capacity->pending_hint && capacity->pending_hint <= rt->outbox.active_count) {
      const femu_fn_event_record_t *head = &rt->outbox.active[capacity->pending_hint - 1U];
      if (!head->task_dispatch && head->state == FEMU_FN_EV_PENDING && !femu_fn_event_waiting_for_schedule(head, schedule_clock))
        (void)rt_dispatch_eligible(head, capacity);
    }
    return NULL;
  }
  bool serial = rt->srv->functions_event_mode == 2U;
  bool writer_task = false;
  /* External requests may stay open indefinitely. Only drain readers once those requests finish. */
  for (uint32_t i = rt->outbox.active_head; !capacity->external_busy && capacity->pending_secret && i < rt->outbox.active_count;
       i = FEMU_FN_FIFO_NEXT(&rt->outbox, i)) {
    const femu_fn_event_record_t *candidate = &rt->outbox.active[i];
    /* Retry promotion already checked the appropriate clock. Initial leases have no retry deadline. */
    if (candidate->state != FEMU_FN_EV_PENDING || (serial && !candidate->task_dispatch)) continue;
    uint32_t index = candidate->task_dispatch ? candidate->task_queue_index : candidate->event_owner;
    bool secret = candidate->task_dispatch
        ? index < rt->task_definition_count && rt->task_definitions[index].has_secrets
        : index < rt->registry.count && rt->registry.defs[index].has_secrets;
    if (!secret || femu_fn_event_waiting_for_schedule(candidate, schedule_clock) ||
        femu_fn_task_expired(candidate->task_dispatch, candidate->attempt, candidate->task_attempt_limit,
                             task_now, candidate->task_retry_expiry_ms) || !rt_dispatch_eligible(candidate, capacity)) continue;
    if (!femu_fn_rt_exclusive_room(true, false, capacity->running_total != 0U, false)) return NULL;
    writer_task = candidate->task_dispatch;
    capacity->selected = candidate->seq_id;
    capacity->selected_pass = true;
    break;
  }
  /* On the serial event turn, keep the secret task as fallback if no event can run. */
  bool writer = capacity->selected_pass && (!serial || rt->prefer_task_next);
  uint32_t best = FEMU_FN_MAX_FUNCTIONS + 1U;
  for (uint32_t i = rt->outbox.active_head; !writer && i < rt->outbox.active_count; i = FEMU_FN_FIFO_NEXT(&rt->outbox, i)) {
    const femu_fn_event_record_t *candidate = &rt->outbox.active[i];
    if (candidate->task_dispatch || candidate->state != FEMU_FN_EV_PENDING) continue;
    if (femu_fn_event_waiting_for_schedule(candidate, schedule_clock) || !rt_dispatch_eligible(candidate, capacity)) {
      if (capacity->uniform_pending) break;
      continue;
    }
    uint32_t owner = candidate->event_owner;
    /* In serial mode only the first runnable event may request exclusive access. */
    if (serial && shared && owner < rt->registry.count && rt->registry.defs[owner].has_secrets &&
        capacity->running_total) {
      if (capacity->external_busy) break; /* Keep FIFO, but let non-secret tasks run. */
      return NULL;
    }
    uint32_t distance = owner < rt->registry.count
        ? femu_fn_rt_turn_distance(owner, rt->event_next % rt->registry.count, rt->registry.count)
        : FEMU_FN_MAX_FUNCTIONS;
    if (distance < best) {
      best = distance;
      capacity->selected = candidate->seq_id;
      capacity->selected_pass = true;
    }
    if (serial || !distance || capacity->uniform_pending) break;
  }
  bool selected = capacity->selected_pass;
  bool try_task = !writer_task && rt->task_definition_count && (!selected || rt->prefer_task_next);
  if (try_task) {
    capacity->selected_pass = false;
    capacity->preferred_queue = rt_next_ready_task_queue(capacity, schedule_clock);
    rec = femu_fn_outbox_lease_selected(&rt->outbox, now_v_ms, schedule_clock, task_now, rt_dispatch_selected, capacity);
  }
  if (!rec && selected) {
    capacity->selected_pass = true;
    rec = femu_fn_outbox_lease_selected(&rt->outbox, now_v_ms, schedule_clock, task_now, rt_dispatch_selected, capacity);
  }
  if (!rec) return NULL;
  rt->prefer_task_next = !rec->task_dispatch;
  capacity->running_total++;
  if (rec->task_dispatch) {
    capacity->exclusive = shared && rt->task_definitions[rec->task_queue_index].has_secrets;
    if (rec->attempt == 1U) {
      capacity->allocated[rec->task_queue_index]++;
      capacity->allocated_total++;
    }
  } else {
    uint32_t owner = rec->event_owner;
    capacity->live[owner]++;
    capacity->events++;
    if (owner < rt->registry.count) {
      rt->event_next = (owner + 1U) % rt->registry.count;
      capacity->exclusive = shared && rt->registry.defs[owner].has_secrets;
    }
  }
  rec->running_has_secrets = capacity->exclusive;
  return rec;
}

void femu_fn_runtime_tick(femu_fn_runtime_t *rt) {
  if (!rt) return;

  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  uint64_t now_v_ms = now_ms_i64 >= 0 ? (uint64_t)now_ms_i64 : 0ULL;
  uint64_t now_m_ms = rt_mono_ms();

  rt_resume_worker(rt, now_m_ms);
  rt_auth_admit_pending(rt);

  /* 1. Fire due Cron/Groc schedules when following real time & promote due retries */
  rt_advance_due_schedules(rt, now_ms_i64, now_v_ms, true, NULL, NULL);
  /* Freeze the retry clock through snapshot and lease so queue allocations stay valid. */
  uint64_t task_now = rt_task_now_ms(rt);
  (void)femu_fn_outbox_promote_due_retries_at(&rt->outbox, now_v_ms, task_now);

  /* 2. Settle expired attempts without restarting the worker. */
  rt_expire_attempts(rt, now_m_ms, now_v_ms);
  rt_auth_admit_pending(rt);

  /* 3. Check active HTTP/Callable proxy deadlines */
  for (uint32_t i = 0U; i < rt->proxy_count; i++) {
    femu_fn_http_proxy_t *px = rt->proxies[i];
    uint32_t step = femu_fn_rt_proxy_tick(px->active, femu_fn_rt_drop_on_fin(px->stream_policy, px->streaming),
                                          px->client_conn != NULL && px->client_conn->peer_eof, now_m_ms,
                                          px->deadline_mono_ms);
    if (step == 1U) {
      /* The caller of a stream went away: the runner's connection is dropped, which aborts the callable's
       * `response.signal` (reference `StreamCompletion::ClientGone`). */
      rt_drop_streamed_proxy(rt, px);
    } else if (step == 2U) {
      rt_timeout_http_proxy(rt, px, now_v_ms);
    }
  }

  if (rt->hello_received && rt->outbox.pending_count > 0U && rt->task_definition_count > 0U) {
    unsigned __int128 rate_now = rt_task_rate_now(rt);
    for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
      femu_fn_task_rate_refill(&rt->task_rates[i],
          rt->task_definitions[i].task_queue.max_dispatches_per_second, rt_strict(rt), rate_now);
    }
  }
  /* A synchronous fault can retire or replace records. Rebuild the snapshot only after such a mutation. */
  rt_dispatch_capacity_t capacity;
  bool rebuild = true;
  bool scan_faults = rt->outbox.running_count != 0U;
  bool shared = !rt->srv->services.profile.functions_isolation_function;
  while (rt->hello_received) {
    femu_i128_t schedule_clock = rt_task_schedule_clock(rt, now_inst);
    femu_fn_event_record_t *rec = NULL;
    femu_fault_t fault = {0};
    for (uint32_t i = rt->outbox.active_head; scan_faults && i < rt->outbox.active_count; i = FEMU_FN_FIFO_NEXT(&rt->outbox, i)) {
      femu_fn_event_record_t *held = &rt->outbox.active[i];
      if (!femu_fn_rt_fault_due(held->state, held->fault_due_ms, now_v_ms)) continue;
      rec = held;
      rec->fault_due_ms = 0;
      fault.http = rec->fault_status;
      fault.crash = rec->fault_crash;
      fault.dead_letter = rec->fault_dead_letter;
      fault.message = rec->fault_message;
      break;
    }
    if (!rec) {
      /* The virtual instant is fixed for this tick. Newly delayed faults are due later. */
      scan_faults = false;
      if (!rt->outbox.pending_count) break;
      if (rebuild && !rt_event_snapshot(rt, &capacity, shared)) break;
      rebuild = false;
      rec = rt_next_delivery(rt, &capacity, shared, schedule_clock, now_v_ms, task_now);
      if (!rec) break;
      fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id,
                                "functions.invoke", rec->function_name, rec->causal_event_type);
      if (fault.delay) {
        rec->fault_due_ms = now_v_ms + fault.delay * 1000;
        rec->watchdog_mono_ms = UINT64_MAX;
        rec->fault_status = fault.http;
        rec->fault_dead_letter = fault.dead_letter;
        rec->fault_crash = fault.crash;
        snprintf(rec->fault_message, sizeof(rec->fault_message), "%s", fault.message ? fault.message : "");
        continue;
      }
    }
    if (fault.crash) {
      rt_recover_after_worker_death(rt, "fault plan: crashRunner");
      break;
    }
    if (fault.http) {
      rebuild = true;
      if (fault.dead_letter) {
        rec->retry.max_attempts = rec->attempt;
        rec->schedule_retry_window_ms = 0;
      }
      (void)rt_complete_attempt_inner(rt, true, rec, false, fault.message, now_v_ms, fault.http, false, fault.http == 504, NULL);
      continue;
    }
    char invocation[FEMU_FN_REC_ID_CAP];
    rt_attempt_id(rec, invocation);
    bool task = rec->task_dispatch;
    if (rec->causal_event_type[0] != '\0') {
      rt_causal_transition(rt, rec->ui_event_id, "running", rec->attempt, now_inst, false);
    }
    uint32_t budget_ms = rec->timeout_ms;
    if (task) {
      /* Pin the reloaded definition when the attempt starts. */
      const femu_fn_def_t *current = femu_fn_registry_find(&rt->registry, rec->function_name, rec->region);
      if (current) rec->timeout_ms = current->timeout_ms;
      budget_ms = femu_fn_task_budget_ms(rec->timeout_ms, rec->task_deadline_seconds);
      rec->ui_event_id = rt_ui_next_event(rt);
      if (rec->attempt == 1U) {
        rt->task_next_queue = femu_fn_rt_ring_slot(rec->task_queue_index, 1U, rt->task_definition_count);
      }
      femu_fn_task_rate_take(&rt->task_rates[rec->task_queue_index], rt_strict(rt));
    }
    fn_dynbuf_t inv;
    fn_db_init(&inv, femu_fn_rt_allocation_hint(rec->event_json_len, rec->params_json_len, 256U, SIZE_MAX));
    fn_db_puts(&inv, "{\"type\":\"invoke\",\"invocationId\":");
    fn_db_put_json_str(&inv, invocation, strlen(invocation));
    /* Keep late-result correlation private. The public log identity follows the history event. */
    if (!task) fn_db_printf(&inv, ",\"logInvocationId\":\"%" PRIu64 "-%u\"", rec->ui_event_id, rec->attempt);
    fn_db_puts(&inv, ",\"function\":");
    fn_db_put_json_str(&inv, rec->function_name, strlen(rec->function_name));
    fn_db_puts(&inv, ",\"region\":");
    fn_db_put_json_str(&inv, rec->region, strlen(rec->region));
    fn_db_puts(&inv, ",\"entryPoint\":");
    fn_db_put_json_str(&inv, rec->entry_point, strlen(rec->entry_point));
    fn_db_puts(&inv, ",\"trigger\":");
    fn_db_put_json_str(&inv, rec->trigger_type, strlen(rec->trigger_type));
    fn_db_printf(&inv, ",\"attempt\":%u", rec->attempt);
    if (task) {
      fn_db_printf(&inv, ",\"dispatchDeadlineSeconds\":\"%" PRIu64 "\",\"taskExecutionCount\":%u,\"taskStrict\":%s",
                   rec->task_deadline_seconds, rec->task_execution_count, rec->task_strict ? "true" : "false");
      static const char *const kBoolText[2] = {"false", "true"};
      fn_db_printf(&inv, ",\"taskTimeoutMs\":%u,\"taskFunctionLimited\":%s", budget_ms,
                   kBoolText[rec->task_deadline_seconds > rec->timeout_ms / 1000U]);
      if (rec->task_strict) {
        __int128 epoch = femu_i128_to_native(rt_task_schedule_clock(rt, now_inst)) / 1000000000;
        fn_db_printf(&inv, ",\"taskEpochSeconds\":%" PRIu64, epoch < 0 ? 0U : (uint64_t)epoch);
      }
      if (rec->task_previous_response != 0U) fn_db_printf(&inv, ",\"taskPreviousResponse\":%u", (unsigned)rec->task_previous_response);
    }
    fn_db_puts(&inv, ",\"event\":");
    bool event_ready = rt_append_delivery_event(&inv, rec, rt_strict(rt));
    if (rec->params_json && rec->params_json_len > 0U) {
      fn_db_puts(&inv, ",\"params\":");
      fn_db_append(&inv, rec->params_json, rec->params_json_len);
    }
    fn_db_puts(&inv, "}");

    if (event_ready && !inv.oom && rt_send_ipc_json(rt, inv.buf, inv.len)) {
      if (rec->task_strict) {
        rec->task_last_dispatch = schedule_clock;
        if (rec->task_dispatch_count++ == 0U) rec->task_first_dispatch = schedule_clock;
        rec->task_response_status = 0U;
        rec->task_last_used_retry_schedule = rec->task_has_retry_schedule;
        rec->task_last_schedule = rec->task_retry_schedule;
      }
      rec->watchdog_mono_ms = task ? femu_fn_task_watchdog_deadline_ms(rt_mono_ms(), budget_ms)
                                  : now_m_ms + (uint64_t)rec->timeout_ms;
    } else {
      rebuild = true;
      (void)rt_complete_attempt(rt, rec, false, "IPC write failed", now_v_ms, 0U, false, false, NULL);
    }
    fn_db_free(&inv);
  }

  /* 5. Wake any `:awaitIdle` waiters whose quiescence predicate or deadline was reached */
  femu_fn_await_poll(rt->srv);
}

bool femu_fn_runtime_handle_io_event(femu_fn_runtime_t *rt, void *user_data, uint32_t events) {
  if (!rt || !user_data) return false;
  uint32_t pipe = femu_fn_rt_pipe_tag(user_data == RT_TAG_STDOUT(rt), user_data == RT_TAG_STDERR(rt),
                                      user_data == RT_TAG_STDIN(rt));
  if (pipe == 1U) {
    rt_on_stdout_readable(rt);
    femu_fn_runtime_tick(rt);
    return true;
  }
  if (pipe == 2U) {
    rt_on_stderr_readable(rt);
    return true;
  }
  if (pipe == 3U) {
    rt_flush_ipc_writes(rt);
    return true;
  }
  for (uint32_t i = 0U; i < rt->proxy_count; i++) {
    if (user_data == rt->proxies[i]) {
      rt_on_proxy_io(rt, rt->proxies[i], events);
      femu_fn_await_poll(rt->srv);
      return true;
    }
  }
  return false;
}

void femu_fn_runtime_on_client_conn_closed(femu_fn_runtime_t *rt, femu_conn_t *c) {
  if (!rt || !c) return;
  for (uint32_t i = 0U; i < rt->proxy_count; i++) {
    if (rt->proxies[i]->active && rt->proxies[i]->client_conn == c) {
      rt_proxy_close_slot(rt, rt->proxies[i]);
    }
  }
}

bool femu_fn_runtime_on_clock_changed(femu_fn_runtime_t *rt, bool forward_progress) {
  if (!rt) return true;
  bool settled = !rt->is_python;
  femu_i128_t mono = rt_mono_ns();
  femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, mono);
  femu_u128_t now_el = femu_vclock_elapsed_nanos(&rt->srv->clock, mono);
  int64_t now_ms_i64 = rt_i128_to_epoch_ms(now_inst);
  uint64_t now_ms = femu_fn_clock_outbox_ms(now_ms_i64);

  /* Only service IPC until Python HTTP listeners have applied this revision. */
  if (rt->hello_received) {
    bool sent = rt_sync_worker_clock(rt, now_inst, now_el);
    if (rt->is_python) {
      snprintf(rt->python_clock_id, sizeof rt->python_clock_id, "clk-%" PRIu64, rt->python_clock_sequence);
      rt->python_clock_ack = false;
      uint64_t deadline = rt_mono_ms() + 5000U;
      while (femu_fn_rt_hello_wait(rt_is_stopping(rt), !rt->hello_received, !sent, rt_mono_ms() < deadline)) {
        if (rt->ipc_wlen) rt_flush_ipc_writes(rt);
        rt_on_stdout_readable(rt);
        if (rt->python_clock_ack || !rt->hello_received || rt->stdin_fd < 0) break;
        if (rt->stderr_fd >= 0) rt_on_stderr_readable(rt);
        struct pollfd fds[] = {{rt->stdout_fd, POLLIN, 0}, {rt->stdin_fd, rt->ipc_wlen ? POLLOUT : 0, 0}};
        (void)poll(fds, 2, 5);
      }
      bool recover;
      settled = femu_fn_rt_clock_settled(rt->python_clock_ack, rt->python_clock_ok, rt->hello_received, &recover);
      if (recover)
        rt_recover_after_worker_death(rt, "Python clock synchronization failed");
    }
  }

  /* 2. Promote any `RetryWaiting` events whose `next_due_ms <= now_ms` */
  (void)femu_fn_outbox_promote_due_retries_at(&rt->outbox, now_ms, rt_task_now_ms(rt));

  /* 3. Enqueue due `Schedule` catch-up runs (`MAX_CATCH_UP_RUNS = 1000`, preserving cursor on capacity failure) */
  rt->catch_up_clock_sampled = false;
  rt_advance_due_schedules(rt, now_ms_i64, now_ms, forward_progress, NULL, NULL);

  femu_fn_runtime_tick(rt);
  return settled;
}

static void rt_task_stats_clear(femu_fn_runtime_t *rt) {
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    femu_fn_task_stat_destroy(&rt->task_statistics[i].added);
    femu_fn_task_stat_destroy(&rt->task_statistics[i].completed);
    femu_fn_task_stat_destroy(&rt->task_statistics[i].failed);
  }
}

static void rt_task_tombstones_clear(femu_fn_runtime_t *rt);
static void rt_task_operations_clear(femu_fn_runtime_t *rt);
static bool rt_provision_pubsub(femu_fn_runtime_t *rt, char *err_buf, size_t err_cap);

bool femu_fn_runtime_reset_epoch_and_respawn(femu_fn_runtime_t *rt,
                                             bool session_reset,
                                             bool wait_for_hello) {
  if (!rt) return true;
  uint64_t now_ms = rt_now_virtual_ms(rt);
  rt_abort_all_http_proxies(rt, false);
  rt->recovering = rt->restart_paused = false;
  rt->restarts_in_window = 0U;
  rt_stop_worker(rt);
  /* Before the hello wait pumps data ports, discard both keep-alive requests and
   * connections queued by the old generation on its private Firestore listener. */
  femu_server_t *srv = rt->srv;
  bool drain_ok = true;
  if (srv->worker_bound_firestore_port && srv->worker_firestore_listen_fd >= 0) {
    for (size_t i = 0U; i < srv->conn_high_water; ++i) {
      femu_conn_t *conn = &srv->conns[i];
      if (conn->active && conn->worker_firestore) femu_server_close_conn(srv, conn);
    }
    for (;;) {
      int fd = accept(srv->worker_firestore_listen_fd, NULL, NULL);
      if (fd >= 0) { close(fd); continue; }
      if (errno == EINTR || errno == ECONNABORTED) continue;
      if (errno != EAGAIN && errno != EWOULDBLOCK) drain_ok = false;
      break;
    }
  }
  memset(rt->worker_paused, 0, sizeof(rt->worker_paused));
  femu_fn_outbox_bump_epoch_and_clear(&rt->outbox, session_reset, now_ms);
  rt_auth_pending_clear(rt);
  rt->auth_deferred_total = 0U;
  rt->auth_dropped_total = 0U;
  rt->causal_head = 0U;
  rt->causal_count = 0U;
  rt->causal_reset_gaps = femu_fn_rt_sat_inc(rt->causal_reset_gaps);
  /* The console retains lifetime counts across a session reset. Snapshot restore starts a new count. */
  if (!session_reset) {
    femu_ui_history_destroy(&rt->ui_history);
    femu_ui_history_destroy(&rt->ui_dead_letters);
    rt->outbox.succeeded_events_total = 0U;
    rt->outbox.dead_lettered_events_total = 0U;
  }
  rt_task_tombstones_clear(rt);
  rt_task_operations_clear(rt);
  rt_task_stats_clear(rt);
  rt_task_rates_reset(rt);

  /* Re-anchor schedule cursors to current virtual clock after `:restore` or `/reset` */
  rt->catch_up_clock_sampled = false;
  rt->catch_up_backlog_pending = false;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    if (femu_fn_rt_kind_is(rt->registry.defs[i].kind, FEMU_FN_TRIG_SCHEDULE)) {
      rt->registry.defs[i].has_last_scheduled = true;
      rt->registry.defs[i].last_scheduled_ms = (int64_t)now_ms;
    }
  }

  if (!drain_ok) return false;
  rt->startup_failed = false;
  rt->startup_err[0] = '\0';
  rt->restarts_in_window = 0U;
  char serr[256] = {0};
  if (!rt_spawn_worker(rt, serr, sizeof(serr))) {
    return false;
  }
  if (wait_for_hello) {
    if (!rt_wait_for_hello(rt, rt->startup_timeout_ms, true, serr, sizeof(serr))) return false;
  }
  if (!rt_provision_pubsub(rt, serr, sizeof(serr))) return false;
  return true;
}

/* The console's names of the trigger kinds; the last one is for a value that is none of them. */
static const char *const k_trigger_kinds[] = {
  [FEMU_FN_TRIG_HTTPS] = "https",       [FEMU_FN_TRIG_CALLABLE] = "callable",
  [FEMU_FN_TRIG_FIRESTORE] = "firestore", [FEMU_FN_TRIG_STORAGE] = "storage",
  [FEMU_FN_TRIG_AUTH] = "auth",         [FEMU_FN_TRIG_AUTH_BLOCKING] = "blockingAuth",
  [FEMU_FN_TRIG_PUBSUB] = "pubsub",     [FEMU_FN_TRIG_SCHEDULE] = "schedule",
  [FEMU_FN_TRIG_TASKS] = "tasks",       [FEMU_FN_TRIG_REMOTE_CONFIG] = "remoteConfig",
  [FEMU_FN_TRIG_ALERT] = "eventarc",    [FEMU_FN_TRIG_EVENTARC] = "eventarc",
  [FEMU_FN_TRIG_DATABASE] = "database", [FEMU_FN_TRIG_DATABASE + 1] = "unknown"};

static void rt_ui_string(fn_dynbuf_t *out, const char *key, const char *value) {
  fn_db_printf(out, ",\"%s\":", key);
  fn_db_put_json_str(out, value, strlen(value));
}

static void rt_ui_trigger(fn_dynbuf_t *out, const femu_fn_def_t *def) {
  bool callable = def->kind == FEMU_FN_TRIG_CALLABLE;
  bool http = femu_fn_rt_is_http(def->kind);
  uint64_t named = femu_fn_rt_clip((uint64_t)def->kind, FEMU_FN_TRIG_DATABASE + 1U);
  fn_db_printf(out, ",\"trigger\":{\"kind\":\"%s\"", http ? "http" : k_trigger_kinds[named]);
  switch (def->kind) {
    case FEMU_FN_TRIG_HTTPS:
    case FEMU_FN_TRIG_CALLABLE:
      fn_db_printf(out, ",\"callable\":%s", callable ? "true" : "false");
      break;
    case FEMU_FN_TRIG_TASKS:
      fn_db_printf(out, ",\"maxAttempts\":%u,\"maxConcurrentDispatches\":%u",
                   def->task_queue.max_attempts, def->task_queue.max_concurrent_dispatches);
      break;
    case FEMU_FN_TRIG_PUBSUB:
      rt_ui_string(out, "topic", def->pubsub_topic);
      break;
    case FEMU_FN_TRIG_DATABASE:
      rt_ui_string(out, "event", def->db_type);
      rt_ui_string(out, "instance", def->db_instance);
      rt_ui_string(out, "ref", def->db_ref);
      break;
    case FEMU_FN_TRIG_FIRESTORE: {
      static const char *const events[] = {
          "google.cloud.firestore.document.v1.created", "google.cloud.firestore.document.v1.updated",
          "google.cloud.firestore.document.v1.deleted", "google.cloud.firestore.document.v1.written"};
      rt_ui_string(out, "event", events[def->fs_event]);
      rt_ui_string(out, "database", def->fs_database);
      rt_ui_string(out, "document", def->fs_document_raw);
      fn_db_printf(out, ",\"withAuthContext\":%s", def->fs_with_auth_context ? "true" : "false");
      break;
    }
    case FEMU_FN_TRIG_STORAGE: {
      static const char *const events[] = {
          "google.cloud.storage.object.v1.finalized", "google.cloud.storage.object.v1.deleted",
          "google.cloud.storage.object.v1.metadataUpdated", "google.cloud.storage.object.v1.archived"};
      rt_ui_string(out, "event", events[def->st_event]);
      rt_ui_string(out, "bucket", def->st_bucket);
      break;
    }
    case FEMU_FN_TRIG_AUTH:
      if (def->auth_v2) {
        rt_ui_string(out, "event", rt_auth_v2_event_type((uint32_t)def->auth_event));
        if (def->auth_tenant[0] != '\0') rt_ui_string(out, "tenantId", def->auth_tenant);
        break;
      }
      rt_ui_string(out, "event", def->auth_event == FEMU_FN_AUTH_CREATE
                                      ? "providers/firebase.auth/eventTypes/user.create"
                                      : "providers/firebase.auth/eventTypes/user.delete");
      break;
    case FEMU_FN_TRIG_AUTH_BLOCKING: {
      static const char *const events[] = {"beforeCreate", "beforeSignIn", "beforeSendEmail", "beforeSendSms"};
      rt_ui_string(out, "event", events[def->blocking_event]);
      fn_db_printf(out, ",\"tokenPolicy\":{\"accessToken\":%s,\"idToken\":%s,\"refreshToken\":%s}",
                   def->blocking_access_token ? "true" : "false", def->blocking_id_token ? "true" : "false",
                   def->blocking_refresh_token ? "true" : "false");
      break;
    }
    case FEMU_FN_TRIG_ALERT:
      rt_ui_string(out, "event", FEMU_FN_ALERT_EVENT);
      rt_ui_string(out, "channel", "google");
      fn_db_puts(out, ",\"filters\":{\"alerttype\":");
      fn_db_put_json_str(out, def->alert_type, strlen(def->alert_type));
      if (def->alert_has_app) rt_ui_string(out, "appid", def->alert_app);
      fn_db_puts(out, "}");
      break;
    case FEMU_FN_TRIG_EVENTARC:
      rt_ui_string(out, "event", def->eventarc_event_type);
      rt_ui_string(out, "channel", def->eventarc_channel);
      fn_db_puts(out, ",\"filters\":");
      fn_db_puts(out, (def->eventarc_filters_json && def->eventarc_filters_json[0]) ? def->eventarc_filters_json : "{}");
      break;
    case FEMU_FN_TRIG_REMOTE_CONFIG: break;
    case FEMU_FN_TRIG_SCHEDULE: {
      const char *zone = femu_fn_inventory_schedule_zone(def);
      rt_ui_string(out, "schedule", def->schedule_expr);
      if (zone) rt_ui_string(out, "timeZone", zone);
      else fn_db_puts(out, ",\"timeZone\":null");
      const femu_fn_schedule_retry_t *retry = &def->schedule_retry;
      fn_db_printf(out, ",\"retryConfig\":{\"retryCount\":%" PRIu32 ",\"maxRetrySeconds\":%" PRIu64
                        ",\"maxBackoffSeconds\":%" PRIu64 ",\"maxDoublings\":%" PRIu32
                        ",\"minBackoffSeconds\":%" PRIu64 "}",
                   retry->retry_count, retry->max_retry_seconds, retry->max_backoff_seconds,
                   retry->max_doublings, retry->min_backoff_seconds);
      break;
    }
  }
  fn_db_puts(out, "}");
}

static void rt_ui_task_schedule(fn_dynbuf_t *out, const femu_fn_event_record_t *record) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1024U)) {
    out->oom = true;
    return;
  }
  femu_json_val_t metadata;
  femu_slice_t json = femu_slice_from_bytes((const uint8_t *)record->event_json, record->event_json_len);
  if (femu_json_parse(json, &arena, &metadata) != FEMU_JSON_OK) {
    out->oom = true;
  } else {
    const femu_json_val_t *schedule = femu_json_object_get(&metadata, femu_slice_from_cstr("scheduleTime"));
    if (schedule != NULL && schedule->kind == FEMU_JSON_STRING) {
      fn_db_put_json_str(out, (const char *)schedule->u.str_val.ptr, schedule->u.str_val.len);
    } else {
      fn_db_puts(out, "null");
    }
  }
  femu_arena_destroy(&arena);
}

typedef struct {
  const femu_fn_event_record_t *task;
  uint32_t reason;
  bool excluded;
  unsigned __int128 deadline;
} rt_await_task_t;
_Static_assert(FEMU_FN_AWAIT_RETRY == 2 && FEMU_FN_AWAIT_SCHEDULE == 3, "deferred task reasons");

static void rt_await_nanos_string(fn_dynbuf_t *out, unsigned __int128 value) {
  char text[48];
  rt_format_u128_decimal((uint64_t)(value >> 64), (uint64_t)value, false, (uint8_t *)text);
  fn_db_put_json_str(out, text, strlen(text));
}

static void rt_await_task_insert(rt_await_task_t *rows, size_t count, rt_await_task_t row) {
  size_t listed = femu_fn_await_listed(count), pos = listed, shift;
  const femu_fn_event_record_t *task = row.task;
  while (pos > 0U) {
    const femu_fn_event_record_t *other = rows[pos - 1U].task;
    if (!femu_fn_await_before(strcmp(task->function_name, other->function_name), task->attempt != 0U,
                              task->seq_id, other->attempt != 0U, other->seq_id)) break;
    pos--;
  }
  size_t next = femu_fn_rt_pending_insert(listed, pos, FEMU_FN_AWAIT_LIMIT, &shift);
  if (shift != 0U) memmove(&rows[pos + 1U], &rows[pos], shift * sizeof(rows[0]));
  if (pos < next) rows[pos] = row;
}

/* The task clock determines backoff and throttling. The epoch clock determines schedule eligibility.
 * Retain only the first 32 rows, but compute counts and the next wakeup over every active record. */
static void rt_await_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool all, char hint[128]) {
  static const char *const names[] = {"ready", "activeHttp", "retryBackoff", "scheduleTime", "concurrencyLimit", "rateLimit"};
  uint32_t occupied[FEMU_FN_MAX_FUNCTIONS] = {0};
  size_t reasons[FEMU_FN_AWAIT_RATE + 1U] = {0};
  rt_await_task_t rows[FEMU_FN_AWAIT_LIMIT];
  size_t count = 0U, future = 0U;
  unsigned __int128 next = 0U, deferred = 0U;
  unsigned __int128 now = rt_task_rate_now(rt);
  femu_i128_t epoch = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *task = &rt->outbox.active[i];
    if (femu_fn_rt_capacity_use(task->task_dispatch, task->state, task->attempt,
                                task->task_queue_index, rt->task_definition_count) == 3U)
      occupied[task->task_queue_index]++;
  }
  for (uint32_t i = rt->outbox.active_head; i < rt->outbox.active_count; i = FEMU_FN_FIFO_NEXT(&rt->outbox, i)) {
    const femu_fn_event_record_t *task = &rt->outbox.active[i];
    if (!task->task_dispatch) continue;
    uint32_t index = task->task_queue_index;
    bool known = index < rt->task_definition_count;
    bool saturated = known && task->attempt == 0U &&
                     occupied[index] >= rt->task_definitions[index].task_queue.max_concurrent_dispatches;
    bool limited = known && !femu_fn_task_rate_ready(&rt->task_rates[index], rt_strict(rt));
    uint32_t reason = femu_fn_await_reason(task->state == FEMU_FN_EV_RUNNING, task->state == FEMU_FN_EV_RETRY_WAITING,
                                          femu_fn_event_waiting_for_schedule(task, epoch), saturated, limited);
    unsigned __int128 deadline = 0U, wait = 0U;
    if (reason == FEMU_FN_AWAIT_SCHEDULE) {
      femu_i128_t delta;
      if (femu_i128_checked_sub(task->task_schedule, epoch, &delta)) wait = (unsigned __int128)femu_i128_to_native(delta);
    } else {
      if (reason == FEMU_FN_AWAIT_RETRY) deadline = (unsigned __int128)task->next_due_ms * 1000000U;
      if (reason == FEMU_FN_AWAIT_RATE) {
        const femu_fn_task_rate_t *bucket = &rt->task_rates[index];
        uint64_t hi, lo;
        rt_await_refill((uint64_t)(bucket->last_nanos >> 64), (uint64_t)bucket->last_nanos,
                        (uint64_t)(bucket->period_nanos >> 64), (uint64_t)bucket->period_nanos,
                        (uint64_t)(bucket->budget_nanos >> 64), (uint64_t)bucket->budget_nanos,
                        rt_strict(rt), &hi, &lo);
        deadline = ((unsigned __int128)hi << 64) | lo;
      }
      if (deadline > now) wait = deadline - now;
    }
    bool excluded;
    future += femu_fn_rt_task_deferred(reason, deadline > now, all, &excluded);
    reasons[reason]++;
    if (wait != 0U && (next == 0U || wait < next)) next = wait;
    if (hint && !excluded && rt->srv->functions_tasks_virtual &&
        femu_dx_earlier(reason, (uint64_t)(wait >> 64), (uint64_t)wait, (uint64_t)(deferred >> 64), (uint64_t)deferred))
      deferred = wait;
    rt_await_task_insert(rows, count++, (rt_await_task_t){task, reason, excluded, deadline});
  }

  if (deferred != 0U && (deferred >> 64) < 999999999U) {
    femu_i128_t delta = {.hi = (int64_t)(deferred >> 64), .lo = (uint64_t)deferred}, due;
    char at[FEMU_RFC3339_MAX_BYTES];
    if (femu_i128_checked_add(epoch, delta, &due) &&
        femu_format_rfc3339(due, false, at, NULL) == FEMU_CLOCK_OK) {
      uint64_t seconds = femu_dx_seconds((uint64_t)delta.hi, delta.lo);
      snprintf(hint, 128U, ". Next task due at %s (virtual clock: advance by %" PRIu64 " seconds)", at, seconds);
    }
  }
  size_t listed = femu_fn_await_listed(count);
  fn_db_printf(out, ",\"tasks\":{\"clock\":\"%s\",\"runnable\":%zu,\"future\":%zu,\"excluded\":%zu,\"omitted\":%zu,"
                    "\"failedTotal\":%" PRIu64 ",\"nextEligibleMillis\":",
               rt->srv->functions_tasks_virtual ? "tasks" : "real", count - future, future,
               femu_fn_await_excluded(all, future), count - listed, rt->outbox.failed_tasks_total);
  if (next == 0U) fn_db_puts(out, "null");
  else rt_await_nanos_string(out, 1U + (next - 1U) / 1000000U);
  fn_db_puts(out, ",\"reasons\":{");
  bool first = true;
  for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
    if (reasons[i] == 0U) continue;
    fn_db_printf(out, "%s\"%s\":%zu", first ? "" : ",", names[i], reasons[i]);
    first = false;
  }
  fn_db_puts(out, "},\"waiting\":[");
  for (size_t i = 0U; i < listed; i++) {
    const rt_await_task_t *row = &rows[i];
    const femu_fn_event_record_t *task = row->task;
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_printf(out, "{\"excluded\":%s", row->excluded ? "true" : "false");
    rt_ui_string(out, "function", task->function_name);
    rt_ui_string(out, "queue", task->function_name);
    rt_ui_string(out, "reason", names[row->reason]);
    fn_db_puts(out, ",\"scheduleTime\":");
    if (task->attempt == 0U) rt_ui_task_schedule(out, task);
    else fn_db_puts(out, "null");
    fn_db_puts(out, ",\"waitMillis\":");
    if (row->deadline == 0U) fn_db_puts(out, "null");
    else rt_await_nanos_string(out, row->deadline > now ? (row->deadline - now) / 1000000U : 0U);
    fn_db_puts(out, ",\"elapsedDeadlineNanos\":");
    if (rt->srv->functions_tasks_virtual && row->deadline != 0U) rt_await_nanos_string(out, row->deadline);
    else fn_db_puts(out, "null");
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_ui_pending_tasks(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, const femu_fn_def_t *def) {
  const femu_fn_event_record_t *waiting[50];
  size_t listed = 0U;
  unsigned count = 0U;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt) ||
        strcmp(rec->function_name, def->name) != 0 || strcmp(rec->region, def->region) != 0) continue;
    count++;
    size_t pos = listed;
    while (pos > 0U && rec->seq_id < waiting[pos - 1U]->seq_id) pos--;
    size_t shift;
    listed = femu_fn_rt_pending_insert(listed, pos, sizeof(waiting) / sizeof(waiting[0]), &shift);
    if (pos == listed) continue;
    memmove(waiting + pos + 1U, waiting + pos, shift * sizeof(waiting[0]));
    waiting[pos] = rec;
  }
  fn_db_printf(out, ",\"pendingTaskCount\":%u,\"pendingTasks\":[", count);
  for (size_t i = 0U; i < listed; i++) {
    const femu_fn_event_record_t *rec = waiting[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{\"id\":");
    if (rec->task_emulator_key.ptr != NULL) {
      femu_slice_t name = femu_fn_task_key_name(rec->task_emulator_key);
      femu_slice_t id = femu_fn_task_leaf(name);
      fn_db_put_json_str(out, (const char *)id.ptr, id.len);
      fn_db_puts(out, ",\"name\":");
      fn_db_put_json_str(out, (const char *)name.ptr, name.len);
    } else {
      const char *id = rec->task_extended_id != NULL ? rec->task_extended_id : rec->event_id;
      fn_db_put_json_str(out, id, strlen(id));
      fn_dynbuf_t name;
      fn_db_init(&name, 256U);
      fn_db_printf(&name, "projects/%s/locations/%s/queues/%s/tasks/%s",
                   rt->srv->project_id, rec->region, rec->function_name, id);
      if (name.oom) out->oom = true;
      else rt_ui_string(out, "name", name.buf);
      fn_db_free(&name);
    }
    fn_db_puts(out, ",\"scheduleTime\":");
    rt_ui_task_schedule(out, rec);
    fn_db_printf(out, ",\"runNow\":%s}", rec->task_run_now ? "true" : "false");
  }
  fn_db_puts(out, "]");
}

static void rt_ui_status_function_names(const femu_fn_registry_t *registry, fn_dynbuf_t *out) {
  fn_db_puts(out, "[");
  for (uint32_t i = 0U; i < registry->count; i++) {
    if (i != 0U) fn_db_puts(out, ",");
    const char *name = registry->defs[i].name;
    fn_db_put_json_str(out, name, strlen(name));
  }
  fn_db_puts(out, "]");
}

static void rt_ui_causal_entry(fn_dynbuf_t *out, const rt_causal_entry_t *entry, uint64_t epoch) {
  fn_db_printf(out, "{\"eventId\":\"%" PRIu64 "\",\"epoch\":%" PRIu64, entry->id, epoch);
  bool scheduled = femu_fn_rt_bytes_eq((const uint8_t *)entry->source, strlen(entry->source), RT_LIT("schedule"));
  rt_ui_string(out, "source", scheduled ? "scheduler" : entry->source);
  rt_ui_string(out, "eventType", entry->type);
  rt_ui_string(out, "function", entry->function);
  fn_db_printf(out, ",\"parent\":null,\"terminal\":%s,\"phasesDropped\":%" PRIu64 ",\"phases\":[",
               entry->terminal ? "true" : "false", entry->phases_dropped);
  for (uint32_t i = 0U; i < entry->phase_count; i++) {
    const rt_causal_phase_t *phase = &entry->phases[i];
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_printf(out, "{\"phase\":\"%s\",\"attempt\":%u,\"at\":", phase->name, phase->attempt);
    char at[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(phase->at, false, at, NULL) == FEMU_CLOCK_OK) {
      fn_db_put_json_str(out, at, strlen(at));
    } else {
      fn_db_puts(out, "null");
    }
    fn_db_puts(out, "}");
  }
  fn_db_puts(out, "]}");
}

static void rt_ui_causality(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  const uint64_t epoch = rt->outbox.epoch - 1U;
  fn_db_printf(out, ",\"causality\":{\"epoch\":%" PRIu64 ",\"retained\":%u,\"retention\":%u,\"evicted\":%" PRIu64
                   ",\"resetGaps\":%" PRIu64 ",\"truncated\":%s,\"events\":[",
               epoch, rt->causal_count, RT_CAUSAL_RETENTION, rt->causal_evicted, rt->causal_reset_gaps,
               rt->causal_count > RT_CAUSAL_PROJECTION_LIMIT ? "true" : "false");
  uint32_t listed = 0U;
  for (unsigned terminal = 0U; terminal < 2U && listed < RT_CAUSAL_PROJECTION_LIMIT; terminal++) {
    for (uint32_t i = 0U; i < rt->causal_count && listed < RT_CAUSAL_PROJECTION_LIMIT; i++) {
      const rt_causal_entry_t *entry = &rt->causal[femu_fn_rt_ring_slot(rt->causal_head, i, RT_CAUSAL_RETENTION)];
      if (entry->terminal != (terminal != 0U)) continue;
      if (listed++ != 0U) fn_db_puts(out, ",");
      rt_ui_causal_entry(out, entry, epoch);
    }
  }
  fn_db_puts(out, "]}");
}

static void rt_runtime_status_fields(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  const femu_fn_outbox_t *box = &rt->outbox;
  femu_fn_activity_t activity = femu_fn_active_records(box);
  bool supervisor = rt->worker_pid > 0 && rt->hello_received;
  bool isolated = rt->registry.count > 0U &&
      femu_function_workers(rt->srv->services.profile.functions_isolation_function, rt->runner_argv != NULL);
  bool paused = rt->restart_paused;
  bool runner_alive = supervisor;
  if (isolated) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      paused |= supervisor && rt->worker_paused[i];
      runner_alive = runner_alive && femu_function_alive(supervisor, rt->started[i], rt->alive[i]);
    }
  }
  bool catch_up = rt->catch_up_backlog_pending || rt_has_due_unscheduled_runs(rt);
  unsigned running = rt_running_worker_count(box->running_count, rt->active_http_count, rt->active_blocking_count, 0U);
  uint64_t rejected = rt->schedule_overlap_rejected;

  fn_db_printf(out, ",\"pending\":%u,\"running\":%u,\"retryWaiting\":%u,\"succeeded\":%" PRIu64
                   ",\"deadLettered\":%" PRIu64 ",\"catchUpPending\":%s,\"tasksInFlight\":%u"
                   ",\"overlapRejected\":%" PRIu64
                   ",\"runnerAlive\":%s,\"restartPaused\":%s,\"epoch\":%" PRIu64,
               activity.pending, running, activity.retry_waiting, box->succeeded_events_total, box->dead_lettered_events_total,
               catch_up ? "true" : "false",
               activity.tasks_in_flight, rejected, runner_alive ? "true" : "false", paused ? "true" : "false", box->epoch - 1U);
  fn_db_printf(out, ",\"authEventsPending\":%u", rt->auth_pending_count);
  rt_ui_causality(rt, out);
  rt_ui_string(out, "timeZoneDatabase", femu_tzdb_version);
  fn_db_puts(out, ",\"functions\":");
  rt_ui_status_function_names(&rt->registry, out);
  /* A worker restart does not change the deployed source revision. */
  fn_db_puts(out, ",\"codebases\":[");
  if (isolated) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      const char *name = rt->registry.defs[i].name;
      bool alive = femu_function_alive(supervisor, rt->started[i], rt->alive[i]);
      if (i != 0U) fn_db_puts(out, ",");
      fn_db_printf(out, "{\"codebase\":\"%s\",\"generation\":%" PRIu64 ",\"runnerAlive\":%s,\"started\":%s,\"function\":",
                   rt->sources[rt->owner[i]].name, rt->sources[rt->owner[i]].revision,
                   alive ? "true" : "false", rt->started[i] ? "true" : "false");
      fn_db_put_json_str(out, name, strlen(name));
      fn_db_puts(out, ",\"functions\":[");
      fn_db_put_json_str(out, name, strlen(name));
      fn_db_puts(out, "]}");
    }
  } else {
    for (size_t j = 0; j < rt->source_count; ++j) {
      if (j) fn_db_puts(out, ",");
      fn_db_printf(out, "{\"codebase\":\"%s\",\"generation\":%" PRIu64 ",\"runnerAlive\":%s,\"functions\":[",
                   rt->sources[j].name, rt->sources[j].revision, runner_alive ? "true" : "false");
      bool first = true;
      for (uint32_t i = 0; i < rt->registry.count; ++i) {
        if (rt->owner[i] != j) continue;
        if (!first) fn_db_puts(out, ",");
        first = false;
        const char *name = rt->registry.defs[i].name;
        fn_db_put_json_str(out, name, strlen(name));
      }
      fn_db_puts(out, "]}");
    }
  }
  fn_db_puts(out, "],\"ignored\":");
  fn_db_puts(out, rt->registry.ignored_json != NULL ? rt->registry.ignored_json : "[]");
}

static void rt_runtime_status(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  fn_db_printf(out, "{\"tasks\":{\"failedTotal\":%" PRIu64 "}", rt->outbox.failed_tasks_total);
  rt_runtime_status_fields(rt, out);
  fn_db_puts(out, "}");
}

static void rt_worker_log_text(fn_dynbuf_t *out, femu_slice_t value) {
  if (value.ptr == NULL) fn_db_puts(out, "null");
  else fn_db_put_json_str(out, (const char *)value.ptr, value.len);
}

static void rt_log_record(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool ui, size_t i) {
  const femu_worker_logs_t *logs = &rt->worker_logs;
  uint64_t first_cursor = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  const femu_worker_log_record_t *record = femu_worker_logs_at(logs, i);
  uint8_t owner = 0;
  for (uint32_t j = 0; j < rt->registry.count; ++j) {
    if (femu_slice_eq(record->function, femu_slice_from_cstr(rt->registry.defs[j].name))) {
      owner = rt->owner[j];
      break;
    }
  }
  fn_db_printf(out, "{\"codebase\":\"%s\"", rt->sources[owner].name);
  if (ui) {
    fn_db_printf(out, ",\"runner\":\"%" PRIu64 "\",\"cursor\":\"%" PRIu64 "\"", logs->runner, first_cursor + i);
  }
  fn_db_printf(out, ",\"truncated\":%s", record->truncated ? "true" : "false");
  if (ui) rt_ui_string(out, "project", rt->srv->project_id);
  fn_db_puts(out, ",\"line\":");
  rt_worker_log_text(out, record->display);
  fn_db_puts(out, ",\"invocationId\":");
  rt_worker_log_text(out, record->invocation);
  fn_db_puts(out, ",\"function\":");
  rt_worker_log_text(out, record->function);
  fn_db_puts(out, "}");
}

/* Only the UI includes cursor metadata and a synthetic line for an evicted prefix. */
static void rt_worker_logs_json(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool ui) {
  const femu_worker_logs_t *logs = &rt->worker_logs;
  uint64_t first_cursor = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  bool marker = ui && first_cursor != 0U;
  fn_db_puts(out, ui ? "\"logs\":[" : "\"lines\":[");
  if (marker) fn_db_puts(out, "\"[fireemu] earlier function logs were truncated\"");
  for (size_t i = 0U; i < logs->count; i++) {
    if (i != 0U || marker) fn_db_puts(out, ",");
    rt_worker_log_text(out, femu_worker_logs_at(logs, i)->display);
  }
  fn_db_puts(out, ui ? "],\"logRecords\":[" : "],\"logs\":[");
  for (size_t i = 0U; i < logs->count; i++) {
    if (i != 0U) fn_db_puts(out, ",");
    rt_log_record(rt, out, ui, i);
  }
  fn_db_puts(out, "]");
  if (!ui) return;
  fn_db_puts(out, ",\"logScopes\":[");
  if (logs->runner != 0U) {
    fn_db_printf(out, "{\"codebase\":\"default\",\"runner\":\"%" PRIu64 "\",\"nextCursor\":\"%" PRIu64
                      "\",\"truncated\":%s,\"replaced\":false}",
                 logs->runner, logs->next_cursor, first_cursor != 0U ? "true" : "false");
  }
  fn_db_puts(out, "]");
}

#define FEMU_EA_OUTBOX_MAX_RECORDS 65536U
#define FEMU_EA_OUTBOX_MAX_BYTES (256U * 1024U * 1024U)

char *femu_fn_runtime_resource_service(const femu_fn_runtime_t *rt) {
  fn_dynbuf_t out;
  fn_db_init(&out, 768U);
  femu_fn_activity_t activity = femu_fn_active_records(&rt->outbox);
  uint64_t bytes_outstanding = 0, eventarc_bytes = 0;
  size_t eventarc_records = 0;
  for (size_t i = 0; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (!record->task_dispatch) bytes_outstanding += rt_resource_bytes(record->eventarc_retained_bytes, record->event_json_len + record->params_json_len, record->retained_metadata_bytes);
    if (!strcmp(record->trigger_type, "eventarc")) {
      eventarc_records++;
      eventarc_bytes += record->eventarc_retained_bytes;
    }
  }
  /* Source writes close their staged reservations within the same reactor turn. */
  fn_db_printf(&out, "{\"service\":\"functions\",\"gauges\":[{\"id\":\"outbox.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%u,\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"outbox.bytes\",\"measure\":\"logical\",\"unit\":\"bytes\",\"current\":%" PRIu64
                     ",\"limit\":%" PRIu64 ",\"reclaimable\":0},{\"id\":\"eventarc.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%zu,\"limit\":%u,\"reclaimable\":0},{\"id\":\"eventarc.bytes\","
                     "\"measure\":\"logical\",\"unit\":\"bytes\",\"current\":%" PRIu64 ",\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"history.records\",\"measure\":\"logical\","
                     "\"unit\":\"count\",\"current\":%zu,\"limit\":%u,\"reclaimable\":0},"
                     "{\"id\":\"dead_letters.records\",\"measure\":\"logical\",\"unit\":\"count\","
                     "\"current\":%zu,\"limit\":%u,\"reclaimable\":0},{\"id\":\"invocations.running\","
                     "\"measure\":\"logical\",\"unit\":\"count\",\"current\":%u,\"limit\":%" PRIu64 ",\"reclaimable\":0},"
                     "{\"id\":\"tasks.in_flight\",\"measure\":\"logical\",\"unit\":\"count\",\"current\":%u,"
                     "\"limit\":null,\"reclaimable\":0}],"
                     "\"refusals\":[{\"reason\":\"schedule.overlap\",\"count\":%" PRIu64 "}",
               femu_fn_outbox_event_count(rt->outbox.active_count, activity.tasks_in_flight), rt->outbox.max_records,
               bytes_outstanding, (uint64_t)FEMU_FN_MAX_ACTIVE_BYTES, eventarc_records, FEMU_EA_OUTBOX_MAX_RECORDS,
               eventarc_bytes, FEMU_EA_OUTBOX_MAX_BYTES,
               rt->ui_history.count, FEMU_UI_HISTORY_LIMIT, rt->ui_dead_letters.count, FEMU_UI_DEAD_LETTER_LIMIT,
               rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count), rt->srv->functions_max_running,
               activity.tasks_in_flight, rt->schedule_overlap_rejected);
  if (rt->auth_deferred_total != 0U) {
    fn_db_printf(&out, ",{\"reason\":\"admission.auth_event_deferred\",\"count\":%" PRIu64 "}", rt->auth_deferred_total);
  }
  if (rt->auth_dropped_total != 0U) {
    fn_db_printf(&out, ",{\"reason\":\"admission.auth_event_dropped\",\"count\":%" PRIu64 "}", rt->auth_dropped_total);
  }
  size_t total = rt->outbox.active_count + rt->active_http_count + rt->active_blocking_count + rt->late_event_count + rt->auth_pending_count;
  fn_db_printf(&out, "],\"roots\":{\"total\":%zu,\"truncated\":%s,\"items\":[", total, total > 64 ? "true" : "false");
  uint32_t slot = rt->outbox.active_head;
  for (size_t i = 0; i < total && i < 64; i++) {
    const char *kind = "invocation";
    char id[FEMU_FN_REC_ID_CAP] = {0};
    size_t bytes = 0;
    uint64_t index;
    uint32_t section = femu_fn_rt_root_section(i, rt->outbox.active_count, rt->late_event_count, rt->auth_pending_count,
                                               rt->active_http_count, &index);
    if (section == 0U) {
      const femu_fn_event_record_t *record = &rt->outbox.active[slot];
      slot = FEMU_FN_FIFO_NEXT(&rt->outbox, slot);
      uint32_t form = femu_fn_rt_root_kind(record->state);
      if (form == 0U)
        snprintf(id, sizeof(id), "%" PRIu64 "-%u", record->seq_id, record->attempt);
      else {
        kind = form == 1U ? "event.retry" : "event.pending";
        snprintf(id, sizeof(id), "EventId(%" PRIu64 ")", record->seq_id);
        bytes = rt_resource_bytes(record->eventarc_retained_bytes, record->event_json_len + record->params_json_len, record->retained_metadata_bytes);
      }
    } else if (section == 1U) {
      snprintf(id, sizeof(id), "%" PRIu64 "-%u", rt->late_events[index].sequence, rt->late_events[index].attempt);
    } else if (section == 2U) {
      kind = "event.pending";
      snprintf(id, sizeof(id), "auth-%zu", (size_t)index);
    } else if (section == 4U) {
      snprintf(id, sizeof(id), "blocking-auth-%" PRIu64, rt->blocking_ids[index]);
    } else {
      for (size_t j = 0; j < rt->proxy_count; j++) {
        if (!rt->proxies[j]->active) continue;
        if (!index) {
          snprintf(id, sizeof(id), "http-%" PRIu64, rt->proxies[j]->history_event);
          break;
        }
        index--;
      }
    }
    fn_db_printf(&out, "%s{\"kind\":\"%s\",\"id\":", i ? "," : "", kind);
    fn_db_put_json_str(&out, id, strlen(id));
    fn_db_printf(&out, ",\"count\":1,\"bytes\":%zu,\"outstanding\":true}", bytes);
  }
  fn_db_puts(&out, "]}}");
  if (out.oom) fn_db_free(&out);
  return out.buf;
}

static void rt_invocation_fields(fn_dynbuf_t *out, const femu_ui_invocation_t *record) {
  fn_db_printf(out, "\"eventId\":\"%" PRIu64 "\",\"attempt\":%u", record->event_id, record->attempt);
  rt_ui_string(out, "function", record->function);
  rt_ui_string(out, "outcome", record->outcome);
  if (record->http_method[0] != '\0') rt_ui_string(out, "httpMethod", record->http_method);
  fn_db_puts(out, "}");
}

static void rt_history_array(fn_dynbuf_t *out, const femu_ui_history_t *history, size_t capacity) {
  fn_db_puts(out, "[");
  for (size_t i = 0U; i < history->count; i++) {
    const femu_ui_invocation_t *record = femu_ui_history_at(history, capacity, i);
    if (i != 0U) fn_db_puts(out, ",");
    fn_db_puts(out, "{");
    rt_invocation_fields(out, record);
  }
  fn_db_puts(out, "]");
}

static void rt_history_json(const femu_fn_runtime_t *rt, fn_dynbuf_t *out) {
  fn_db_puts(out, "\"history\":");
  rt_history_array(out, &rt->ui_history, FEMU_UI_HISTORY_LIMIT);
  fn_db_puts(out, ",\"deadLetters\":");
  rt_history_array(out, &rt->ui_dead_letters, FEMU_UI_DEAD_LETTER_LIMIT);
}

char *femu_fn_runtime_ui_inventory(const femu_fn_runtime_t *rt) {
  fn_dynbuf_t out;
  fn_db_init(&out, 1024U);
  fn_db_puts(&out, "{\"configured\":true,\"session\":\"default\"");
  rt_ui_string(&out, "project", rt->srv->project_id);
  rt_ui_string(&out, "source", rt->functions_source);
  char clock[FEMU_RFC3339_MAX_BYTES];
  femu_i128_t now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  if (femu_format_rfc3339(now, false, clock, NULL) == FEMU_CLOCK_OK) rt_ui_string(&out, "clock", clock);
  char fn_host_buf[64];
  const char *fn_host = femu_server_connect_host(rt->srv->bind_hosts.functions, fn_host_buf);
  fn_db_printf(&out, ",\"functionsAddr\":\"%s:%u\"", fn_host, (unsigned)rt->srv->bound_functions_port);
  fn_db_puts(&out, ",\"codebases\":[");
  for (size_t i = 0; i < rt->source_count; ++i) {
    if (i) fn_db_puts(&out, ",");
    fn_db_printf(&out, "{\"codebase\":\"%s\",\"declared\":", rt->sources[i].name);
    const char *runtime = rt->sources[i].runtime;
    if (*runtime) fn_db_put_json_str(&out, runtime, strlen(runtime));
    else fn_db_puts(&out, "null");
    rt_ui_string(&out, "language", rt->sources[i].python ? "python" : "node");
    fn_db_puts(&out, "}");
  }
  fn_db_puts(&out, "],\"functions\":[");
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (i != 0U) fn_db_puts(&out, ",");
    uint8_t owner = rt->owner[i];
    fn_db_printf(&out, "{\"codebase\":\"%s\",\"runtime\":{\"declared\":", rt->sources[owner].name);
    const char *runtime = rt->sources[owner].runtime;
    if (*runtime) fn_db_put_json_str(&out, runtime, strlen(runtime));
    else fn_db_puts(&out, "null");
    rt_ui_string(&out, "language", rt->sources[owner].python ? "python" : "node");
    fn_db_puts(&out, "}");
    rt_ui_string(&out, "name", def->name);
    rt_ui_string(&out, "entryPoint", def->entry_point);
    rt_ui_string(&out, "region", def->region);
    fn_db_printf(&out, ",\"timeoutSeconds\":%u,\"retry\":%s,\"concurrency\":%u,\"configuredConcurrency\":",
                 def->timeout_ms / 1000U, def->retry_enabled ? "true" : "false", def->event_concurrency);
    if (def->configured_concurrency != 0U) fn_db_printf(&out, "%u", def->configured_concurrency);
    else fn_db_puts(&out, "null");
    if (def->max_instances) fn_db_printf(&out, ",\"maxInstances\":%u", def->max_instances);
    rt_ui_trigger(&out, def);
    int64_t next_ms;
    femu_i128_t next;
    if (def->kind == FEMU_FN_TRIG_SCHEDULE &&
        femu_fn_schedule_next_after(&def->schedule, rt_i128_to_epoch_ms(now), &next_ms) &&
        femu_i128_from_millis_checked(next_ms, &next) &&
        femu_format_rfc3339(next, false, clock, NULL) == FEMU_CLOCK_OK) {
      rt_ui_string(&out, "nextRun", clock);
    }
    if (femu_fn_rt_kind_is(def->kind, FEMU_FN_TRIG_TASKS)) rt_ui_pending_tasks(rt, &out, def);
    fn_db_puts(&out, "}");
  }
  fn_db_puts(&out, "],\"status\":");
  rt_runtime_status(rt, &out);
  fn_db_puts(&out, ",");
  rt_worker_logs_json(rt, &out, true);
  fn_db_puts(&out, ",");
  rt_history_json(rt, &out);
  fn_db_puts(&out, "}");
  if (out.oom) fn_db_free(&out);
  return out.buf;
}

static femu_product_verdict_t rt_tasks_reply(femu_server_t *srv, femu_conn_ref_t conn, const femu_http1_req_t *req,
                                              uint16_t status, const char *reason, const char *type, femu_slice_t body) {
  (void)femu_product_reply(srv, conn, status, reason, type, NULL, 0U, body, req->keep_alive);
  return FEMU_PRODUCT_REPLIED;
}

typedef enum {
  RT_TASK_NAME_FREE,
  RT_TASK_NAME_ACTIVE,
  RT_TASK_NAME_RETAINED,
  RT_TASK_NAME_UNAVAILABLE,
} rt_task_name_state_t;
_Static_assert(RT_TASK_NAME_FREE == 0 && RT_TASK_NAME_ACTIVE == 1 && RT_TASK_NAME_RETAINED == 2 &&
                 RT_TASK_NAME_UNAVAILABLE == 3, "name states of the runtime rules");

static uint64_t rt_task_name_hold_ms(const femu_fn_runtime_t *rt) {
  return femu_fn_rt_name_hold(rt->srv->functions_task_name_hold_configured, rt->srv->functions_task_name_hold_ms,
                              rt_strict(rt), rt->srv->services.profile.production_exact);
}

static bool rt_task_record_named(const femu_fn_event_record_t *record, const femu_fn_def_t *queue, femu_slice_t lookup) {
  if (!record->task_dispatch) return false;
  uint32_t identity = femu_fn_rt_task_identity(strcmp(record->function_name, queue->name) == 0,
                                              strcmp(record->region, queue->region) == 0,
                                              record->task_emulator_key.ptr != NULL, record->task_extended_id != NULL);
  if (identity == 0U) return false;
  if (identity == 1U) return femu_slice_eq(femu_fn_task_key_view(record->task_emulator_key), lookup);
  const char *stored = identity == 2U ? record->task_extended_id : record->event_id;
  return femu_fn_rt_bytes_eq(lookup.ptr, lookup.len, (const uint8_t *)stored, strlen(stored));
}

static void rt_task_tombstones_clear(femu_fn_runtime_t *rt) {
  femu_btree_destroy(&rt->task_tombstone_index);
  femu_btree_init(&rt->task_tombstone_index);
  for (uint32_t i = 0U; i < rt->task_tombstone_count; i++) {
    uint32_t slot = femu_fn_rt_ring_slot(rt->task_tombstone_head, i, FEMU_TASK_COMPLETED_NAMES);
    free(rt->task_tombstones[slot].name);
  }
  free(rt->task_tombstones);
  rt->task_tombstones = NULL;
  rt->task_tombstone_head = 0U;
  rt->task_tombstone_count = 0U;
  rt->task_tombstone_bytes = 0U;
  rt->task_tombstone_failed = false;
}

static bool rt_task_tombstone_remove_oldest(femu_fn_runtime_t *rt) {
  rt_task_tombstone_t *entry = &rt->task_tombstones[rt->task_tombstone_head];
  femu_slice_t key = femu_slice_from_bytes((const uint8_t *)entry->name, entry->length);
  femu_slice_t value;
  uint64_t state[3] = {0};
  bool indexed = femu_btree_get(&rt->task_tombstone_index, key, &value);
  if (indexed) {
    if (value.len != sizeof(state)) return false;
    memcpy(state, value.ptr, sizeof(state));
  }
  bool erase;
  uint64_t remaining;
  if (!femu_fn_rt_retired_pop(rt->task_tombstone_count, rt->task_tombstone_bytes, entry->bytes,
                              indexed, entry->sequence, state[2], &erase, &remaining)) return false;
  if (erase) {
    bool removed = false;
    if (femu_btree_remove(&rt->task_tombstone_index, key, &removed) != FEMU_STORE_OK || !removed) return false;
  }
  rt->task_tombstone_bytes = (size_t)remaining;
  free(entry->name);
  rt->task_tombstone_head = femu_fn_rt_ring_slot(rt->task_tombstone_head, 1U, FEMU_TASK_COMPLETED_NAMES);
  rt->task_tombstone_count--;
  return true;
}

static bool rt_task_tombstone_expire(femu_fn_runtime_t *rt, uint64_t now, uint64_t hold) {
  while (rt->task_tombstone_count != 0U && hold != UINT64_MAX) {
    const rt_task_tombstone_t *entry = &rt->task_tombstones[rt->task_tombstone_head];
    if (!femu_fn_rt_name_expired(now, entry->finished_ms, hold)) break;
    if (!rt_task_tombstone_remove_oldest(rt)) return false;
  }
  return true;
}

static void rt_task_record_statistics(femu_fn_runtime_t *rt, const femu_fn_event_record_t *record) {
  uint32_t stat = femu_fn_rt_task_stat(record->attempt, record->state);
  if (stat == 0U) return;
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    const femu_fn_def_t *queue = &rt->task_definitions[i];
    if (strcmp(queue->name, record->function_name) != 0 || strcmp(queue->region, record->region) != 0) continue;
    femu_u128_t now = rt_task_stats_now(rt);
    (void)femu_fn_task_stat_record(&rt->task_statistics[i].completed, now, RT_TASK_STATS_COMPLETED_NS);
    if (stat == 2U) {
      (void)femu_fn_task_stat_record(&rt->task_statistics[i].failed, now, RT_TASK_STATS_ADDED_NS);
    }
    return;
  }
}

static void rt_task_record_retired_name(void *context, const femu_fn_event_record_t *record) {
  femu_fn_runtime_t *rt = context;
  rt_task_record_statistics(rt, record);
  uint64_t hold = rt_task_name_hold_ms(rt);
  uint32_t mode = femu_fn_rt_retire_mode(hold, rt_strict(rt));
  bool immediate_strict = mode == 1U;
  bool immediate_emulator = mode == 2U;
  if (immediate_strict) hold = RT_TASK_IMMEDIATE_LOOKUP_MS;
  char name[1024];
  femu_slice_t key = femu_fn_task_key_view(record->task_emulator_key);
  bool emulator = key.ptr != NULL;
  if (!emulator) {
    const char *id = record->task_extended_id != NULL ? record->task_extended_id : record->event_id;
    int length = snprintf(name, sizeof(name), "projects/%s/locations/%s/queues/%s/tasks/%s",
                          rt->srv->project_id, record->region, record->function_name, id);
    if (length <= 0 || !femu_fn_rt_printed(length, sizeof(name))) goto unavailable;
    key = femu_slice_from_bytes((const uint8_t *)name, (size_t)length);
  }
  uint64_t bytes;
  size_t queue_len = emulator ? 0U : strlen(record->function_name);
  if (!femu_fn_rt_retired_charge(emulator, key.len, queue_len, FEMU_TASK_COMPLETED_NAME_BYTES, &bytes) ||
      !rt_task_tombstone_expire(rt, record->task_finished_ms, immediate_emulator ? UINT64_MAX : hold)) goto unavailable;
  uint64_t state[3] = {record->task_finished_ms, record->task_name_released ? 1U : 0U, record->seq_id};
  femu_slice_t value = femu_slice_from_bytes((const uint8_t *)state, sizeof(state));
  femu_slice_t previous = {0};
  bool found = !immediate_strict && femu_btree_get(&rt->task_tombstone_index, key, &previous);
  uint32_t action = femu_fn_rt_retired_action(mode, found, previous.len, sizeof(state));
  if (action == 3U) goto unavailable;
  if (action == 1U) return;
  if (action == 2U) {
    memcpy(&state[2], previous.ptr + 2U * sizeof(uint64_t), sizeof(state[2]));
    if (femu_btree_upsert(&rt->task_tombstone_index, key, value, NULL) != FEMU_STORE_OK) goto unavailable;
    return;
  }
  if (rt->task_tombstones == NULL) {
    rt->task_tombstones = calloc(FEMU_TASK_COMPLETED_NAMES, sizeof(*rt->task_tombstones));
    if (rt->task_tombstones == NULL) goto unavailable;
  }
  char *stored = malloc(key.len);
  if (stored == NULL) goto unavailable;
  memcpy(stored, key.ptr, key.len);
  while (femu_fn_rt_name_evicts(rt->task_tombstone_count, FEMU_TASK_COMPLETED_NAMES, bytes, rt->task_tombstone_bytes,
                                FEMU_TASK_COMPLETED_NAME_BYTES)) {
    if (!rt_task_tombstone_remove_oldest(rt)) {
      free(stored);
      goto unavailable;
    }
  }
  bool changed = false;
  if (femu_btree_upsert(&rt->task_tombstone_index, key, value, &changed) != FEMU_STORE_OK || (!changed && !immediate_strict)) {
    free(stored);
    goto unavailable;
  }
  uint32_t slot = femu_fn_rt_ring_slot(rt->task_tombstone_head, rt->task_tombstone_count, FEMU_TASK_COMPLETED_NAMES);
  rt->task_tombstones[slot] = (rt_task_tombstone_t){stored, key.len, (size_t)bytes, record->task_finished_ms, record->seq_id};
  rt->task_tombstone_bytes += (size_t)bytes;
  rt->task_tombstone_count++;
  return;

unavailable:
  /* Publishing an unprotected name would let the next create bypass its retention window. */
  rt->task_tombstone_failed = true;
}

static rt_task_name_state_t rt_task_completed_name_state(femu_fn_runtime_t *rt, femu_slice_t key, uint64_t hold) {
  if (rt->task_tombstone_failed) return RT_TASK_NAME_UNAVAILABLE;
  uint64_t now = rt_task_now_ms(rt);
  if (!rt_task_tombstone_expire(rt, now, hold)) return RT_TASK_NAME_UNAVAILABLE;
  femu_slice_t timestamp;
  if (!femu_btree_get(&rt->task_tombstone_index, key, &timestamp) ||
      timestamp.len != 3U * sizeof(uint64_t)) return RT_TASK_NAME_FREE;
  uint64_t finished;
  memcpy(&finished, timestamp.ptr, sizeof(finished));
  return femu_fn_rt_name_expired(now, finished, hold) ? RT_TASK_NAME_FREE : RT_TASK_NAME_RETAINED;
}

static rt_task_name_state_t rt_task_name_state(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t lookup, femu_slice_t key) {
  const femu_fn_outbox_t *outbox = &rt->outbox;
  for (uint32_t i = 0U; i < outbox->active_count; i++) {
    if (rt_task_record_named(&outbox->active[i], queue, lookup)) return RT_TASK_NAME_ACTIVE;
  }
  uint64_t hold = rt_task_name_hold_ms(rt);
  if (hold == 0U) return RT_TASK_NAME_FREE;
  return rt_task_completed_name_state(rt, key, hold);
}

static const femu_json_val_t *rt_task_field(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static void rt_task_headers(fn_dynbuf_t *out, const femu_json_val_t *headers) {
  fn_db_puts(out, "{");
  bool first = true;
  if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < headers->u.object_val.count; i++) {
      const femu_json_member_t *h = &headers->u.object_val.members[i];
      if (!femu_fn_rt_kind_is(h->value->kind, FEMU_JSON_STRING)) continue;
      femu_slice_t value = h->value->u.str_val;
      if (!first) fn_db_puts(out, ",");
      first = false;
      fn_db_put_json_str(out, (const char *)h->key.ptr, h->key.len);
      fn_db_puts(out, ":");
      fn_db_put_json_str(out, (const char *)value.ptr, value.len);
    }
  }
  fn_db_puts(out, "}");
}

static const char *rt_task_json_failure(femu_slice_t input, femu_arena_t *arena) {
  static const char prefix[] = "the task's httpRequest body is not JSON";
  char detail[FEMU_SERDE_MESSAGE_SIZE];
  if (femu_serde_json_check(input, detail)) return prefix;
  size_t cap = sizeof(prefix) + 2U + sizeof(detail);
  char *text = femu_arena_alloc_aligned(arena, cap, 1U);
  if (!text) return prefix;
  (void)snprintf(text, cap, "%s: %s", prefix, detail);
  return text;
}

static void rt_task_strict_duration_text(char text[32], uint64_t seconds, uint32_t fraction) {
  uint32_t digits;
  uint32_t width = femu_fn_rt_frac_form(fraction, &digits);
  if (width == 0U) (void)snprintf(text, 32U, "%" PRIu64 "s", seconds);
  else (void)snprintf(text, 32U, "%" PRIu64 ".%0*" PRIu32 "s", seconds, (int)width, digits);
}

static void rt_task_strict_error(fn_dynbuf_t *out, uint16_t status, const char *message) {
  /* In the order of femu_fn_rt_status_index. A 200 or 504 is never written as an error here. */
  static const char *const codes[] = {"INTERNAL", "INTERNAL", "INVALID_ARGUMENT", "NOT_FOUND", "ALREADY_EXISTS",
                                      "RESOURCE_EXHAUSTED", "UNAVAILABLE", "INTERNAL"};
  const char *code = status == 405U ? "UNIMPLEMENTED" : codes[femu_fn_rt_status_index(status)];
  fn_db_printf(out, "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  fn_db_put_json_str(out, message, strlen(message));
  fn_db_puts(out, ",\n    \"status\": ");
  fn_db_put_json_str(out, code, strlen(code));
  fn_db_puts(out, "\n  }\n}\n");
}

/* The error of one bad field. `path` is absent for the request itself. */
static void rt_task_bad_field(fn_dynbuf_t *out, const char *path, femu_slice_t message) {
  if (!message.ptr) {
    out->oom = true;
    return;
  }
  fn_db_puts(out, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
  fn_db_put_json_str(out, (const char *)message.ptr, message.len);
  fn_db_puts(out, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n      {\n"
                  "        \"@type\": \"type.googleapis.com/google.rpc.BadRequest\",\n        \"fieldViolations\": [\n          {\n");
  if (path != NULL) fn_db_printf(out, "            \"field\": \"%s\",\n", path);
  fn_db_puts(out, "            \"description\": ");
  fn_db_put_json_str(out, (const char *)message.ptr, message.len);
  fn_db_puts(out, "\n          }\n        ]\n      }\n    ]\n  }\n}\n");
}

/* The reference visits the sorted Value maps from the request down to httpRequest. */
static bool rt_task_unknown_field(femu_arena_t *arena, fn_dynbuf_t *out, const femu_json_val_t *object,
                                  const char *path, const char *const *names) {
  if (object == NULL || !femu_fn_rt_kind_is(object->kind, FEMU_JSON_OBJECT)) return false;
  for (size_t i = 0U; i < object->u.object_val.count; ++i) {
    femu_slice_t key = object->u.object_val.members[i].key;
    size_t j = 0U;
    while (names[j] != NULL && !femu_fn_rt_bytes_eq(key.ptr, key.len, (const uint8_t *)names[j], strlen(names[j]))) ++j;
    if (names[j] != NULL) continue;
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_UNKNOWN, femu_slice_from_cstr(path),
                                                   (femu_slice_t){0}, FEMU_GOOGLE_RAW, key);
    rt_task_bad_field(out, path, message);
    return true;
  }
  return false;
}

/* Where a field sits in the request: `base` names the entry of a batch, and is absent for a single task. */
enum { RT_TASK_PATH_BYTES = 80 };

static const char *rt_task_path(char out[RT_TASK_PATH_BYTES], const char *base, const char *field) {
  (void)snprintf(out, RT_TASK_PATH_BYTES, "%s%s%s", base != NULL ? base : "", base != NULL ? "." : "", field);
  return out;
}

static void rt_task_strict_time_failure(fn_dynbuf_t *out, const char *base, bool timestamp, bool duration) {
  char paths[2][RT_TASK_PATH_BYTES];
  const char *fields[2] = {rt_task_path(paths[0], base, "task.schedule_time"),
                           rt_task_path(paths[1], base, "task.dispatch_deadline")};
  char messages[2][256];
  femu_google_format(messages[0], sizeof(messages[0]), FEMU_GOOGLE_INVALID, fields[0], "type.googleapis.com/google.protobuf.Timestamp",
                     FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Field 'scheduleTime', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."));
  femu_google_format(messages[1], sizeof(messages[1]), FEMU_GOOGLE_INVALID, fields[1], "type.googleapis.com/google.protobuf.Duration",
                     FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Field 'dispatchDeadline', Illegal duration format; duration must end with 's'"));
  uint32_t first;
  const uint32_t end = femu_fn_rt_violations(timestamp, duration, &first);
  char message[sizeof(messages)];
  (void)snprintf(message, sizeof(message), "%s%s%s", timestamp ? messages[0] : "",
                 timestamp && duration ? "\n" : "", duration ? messages[1] : "");
  fn_db_puts(out, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
  fn_db_put_json_str(out, message, strlen(message));
  fn_db_puts(out, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n      {\n"
                  "        \"@type\": \"type.googleapis.com/google.rpc.BadRequest\",\n        \"fieldViolations\": [\n");
  for (size_t i = first; i < end; i++) {
    fn_db_puts(out, i == first ? "          {\n" : ",\n          {\n");
    fn_db_puts(out, "            \"field\": ");
    fn_db_put_json_str(out, fields[i], strlen(fields[i]));
    fn_db_puts(out, ",\n            \"description\": ");
    fn_db_put_json_str(out, messages[i], strlen(messages[i]));
    fn_db_puts(out, "\n          }");
  }
  fn_db_puts(out, "\n        ]\n      }\n    ]\n  }\n}\n");
}

static void rt_task_strict_headers(fn_dynbuf_t *out, const femu_json_val_t *headers, femu_arena_t *arena) {
  fn_db_puts(out, "{\n      \"User-Agent\": \"Google-Cloud-Tasks\"");
  if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < headers->u.object_val.count; i++) {
      const femu_json_member_t *header = &headers->u.object_val.members[i];
      femu_slice_t name = header->key;
      if (femu_fn_rt_ascii_ieq(name.ptr, name.len, RT_LIT("user-agent")) ||
          (name.len >= 9U && femu_fn_rt_ascii_ieq(name.ptr, 9U, RT_LIT("x-google-"))) ||
          (name.len >= 12U && femu_fn_rt_ascii_ieq(name.ptr, 12U, RT_LIT("x-appengine-")))) continue;
      femu_slice_t value;
      if (femu_json_write(header->value, arena, &value) != FEMU_JSON_OK) {
        out->oom = true;
        return;
      }
      fn_db_puts(out, ",\n      ");
      fn_db_put_json_str(out, (const char *)name.ptr, name.len);
      fn_db_puts(out, ": ");
      fn_db_append(out, (const char *)value.ptr, value.len);
    }
  }
  fn_db_puts(out, "\n    }");
}

static void rt_task_timestamp_micros(femu_i128_t instant, char out[40]) {
  char full[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(instant, false, full, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00.000000Z");
    return;
  }
  char *end = strchr(full, 'Z');
  char *dot = strchr(full, '.');
  char fraction[7] = "000000";
  if (dot) {
    size_t length = (size_t)(end - dot - 1);
    for (size_t i = 0U; i < 6U; i++) fraction[i] = (char)femu_fn_rt_frac_digit((const uint8_t *)dot + 1, length, i);
  }
  (void)snprintf(out, 40U, "%.*s.%sZ", (int)((dot ? dot : end) - full), full, fraction);
}


static void rt_task_attempt_summary(fn_dynbuf_t *out, const femu_fn_event_record_t *record, femu_slice_t initial) {
  if (record->task_dispatch_count == 0U) return;
  char first[40], last[40], retry[40];
  rt_task_timestamp_micros(record->task_first_dispatch, first);
  rt_task_timestamp_micros(record->task_last_dispatch, last);
  if (record->task_last_used_retry_schedule) {
    rt_task_timestamp_micros(record->task_last_schedule, retry);
    initial = femu_slice_from_cstr(retry);
  }
  fn_db_printf(out, ",\n  \"dispatchCount\": %u,\n  \"firstAttempt\": {\"dispatchTime\": \"%s\"},"
                    "\n  \"lastAttempt\": {\"dispatchTime\": \"%s\", \"scheduleTime\": ",
      record->task_dispatch_count, first, last);
  fn_db_put_json_str(out, (const char *)initial.ptr, initial.len);
  if (record->task_response_status != 0U) {
    char response[40];
    rt_task_timestamp_micros(record->task_last_response, response);
    fn_db_printf(out, ", \"responseTime\": \"%s\", \"responseStatus\": "
                      "{\"code\": %u, \"message\": \"HTTP response status %u\"}",
        response, (unsigned)femu_fn_rt_rpc_code(record->task_response_status), (unsigned)record->task_response_status);
  }
  fn_db_puts(out, "}");
  if (record->task_response_count != 0U) fn_db_printf(out, ",\n  \"responseCount\": %u", record->task_response_count);
}

/* google.cloud.tasks.v2.RetryConfig in its field order, which every answer keeps. */
static const char *const k_task_retry_fields[] = {"maxAttempts", "maxRetryDuration", "minBackoff", "maxBackoff",
                                                  "maxDoublings", NULL};

static void rt_task_strict_answer(fn_dynbuf_t *out, const char *name, femu_slice_t url, const femu_json_val_t *http,
                                  femu_slice_t encoded, femu_slice_t schedule, femu_slice_t creation, femu_slice_t deadline,
                                  bool full, const femu_json_val_t *retry, const femu_fn_event_record_t *record,
                                  femu_slice_t admin_name, femu_arena_t *arena) {
  fn_db_puts(out, "{\n  \"name\": ");
  fn_db_put_json_str(out, name, strlen(name));
  fn_db_puts(out, ",\n  \"httpRequest\": {\n    \"url\": ");
  fn_db_put_json_str(out, (const char *)url.ptr, url.len);
  fn_db_puts(out, ",\n    \"httpMethod\": \"POST\",\n    \"headers\": ");
  rt_task_strict_headers(out, rt_task_field(http, "headers"), arena);
  if (full) {
    fn_db_puts(out, ",\n    \"body\": ");
    fn_db_put_json_str(out, (const char *)encoded.ptr, encoded.len);
  }
  static const char *const token_keys[] = {"oauthToken", "oidcToken"};
  for (size_t i = 0U; i < sizeof(token_keys) / sizeof(token_keys[0]); i++) {
    const femu_json_val_t *token = rt_task_field(http, token_keys[i]);
    if (femu_fn_rt_stored_oidc(record != NULL, token != NULL, i)) token = rt_task_field(http, "oidc");
    if (token != NULL) {
      /* ProtoJSON emits the service account before the optional scope or audience. */
      if (token->kind == FEMU_JSON_OBJECT && token->u.object_val.count > 0U) {
        fn_db_printf(out, ",\n    \"%s\": {", token_keys[i]);
        size_t written = 0U;
        for (unsigned pass = 0U; pass < 2U; ++pass) {
          for (size_t j = 0U; j < token->u.object_val.count; ++j) {
            const femu_json_member_t *field = &token->u.object_val.members[j];
            if (femu_slice_eq(field->key, femu_slice_from_cstr("serviceAccountEmail")) != (pass == 0U)) continue;
            femu_slice_t value;
            if (femu_json_write(field->value, arena, &value) != FEMU_JSON_OK) {
              out->oom = true;
              return;
            }
            fn_db_puts(out, written++ ? ",\n      " : "\n      ");
            fn_db_put_json_str(out, (const char *)field->key.ptr, field->key.len);
            fn_db_puts(out, ": ");
            fn_db_append(out, (const char *)value.ptr, value.len);
          }
        }
        fn_db_puts(out, "\n    }");
        continue;
      }
      femu_slice_t serialized;
      if (femu_json_write(token, arena, &serialized) != FEMU_JSON_OK) {
        out->oom = true;
        return;
      }
      fn_db_printf(out, ",\n    \"%s\": ", token_keys[i]);
      fn_db_append(out, (const char *)serialized.ptr, serialized.len);
    }
  }
  fn_db_puts(out, "\n  },\n  \"scheduleTime\": ");
  if (record && record->task_has_retry_schedule) {
    char retry[40];
    rt_task_timestamp_micros(record->task_retry_schedule, retry);
    fn_db_put_json_str(out, retry, strlen(retry));
  } else {
    fn_db_put_json_str(out, (const char *)schedule.ptr, schedule.len);
  }
  fn_db_puts(out, ",\n  \"createTime\": ");
  fn_db_put_json_str(out, (const char *)creation.ptr, creation.len);
  fn_db_puts(out, ",\n  \"dispatchDeadline\": ");
  fn_db_put_json_str(out, (const char *)deadline.ptr, deadline.len);
  if (admin_name.ptr) {
    fn_db_puts(out, ",\"task\":{\"name\":");
    fn_db_put_json_str(out, (const char *)admin_name.ptr, admin_name.len);
    fn_db_puts(out, ",\"scheduleTime\":");
    if (record && record->task_has_retry_schedule) {
      char retry[40];
      rt_task_timestamp_micros(record->task_retry_schedule, retry);
      fn_db_put_json_str(out, retry, strlen(retry));
    } else {
      fn_db_put_json_str(out, (const char *)schedule.ptr, schedule.len);
    }
    fn_db_puts(out, "}");
  }
  if (record) rt_task_attempt_summary(out, record, schedule);
  fn_db_printf(out, ",\n  \"view\": \"%s\"", full ? "FULL" : "BASIC");
  if (retry != NULL && retry->kind == FEMU_JSON_OBJECT) {
    fn_db_puts(out, ",\n  \"retryConfig\": {");
    bool first = true;
    for (size_t i = 0U; k_task_retry_fields[i] != NULL; i++) {
      const femu_json_val_t *member = rt_task_field(retry, k_task_retry_fields[i]);
      femu_slice_t value;
      if (member == NULL) continue;
      if (femu_json_write(member, arena, &value) != FEMU_JSON_OK) {
        out->oom = true;
        return;
      }
      fn_db_printf(out, "%s\n    \"%s\": ", first ? "" : ",", k_task_retry_fields[i]);
      fn_db_append(out, (const char *)value.ptr, value.len);
      first = false;
    }
    fn_db_puts(out, retry->u.object_val.count != 0U ? "\n  }" : "}");
  }
  fn_db_puts(out, "\n}\n");
}

static uint16_t rt_task_decode_request(const femu_json_val_t *encoded, bool strict, femu_arena_t *arena,
                                        femu_slice_t *dispatch_body, femu_slice_t *body_json, const char **error) {
  if (encoded == NULL || !femu_fn_rt_kind_is(encoded->kind, FEMU_JSON_STRING)) {
    *error = "the task's httpRequest must carry a base64 body";
    return 400U;
  }
  femu_slice_t decoded;
  femu_crypto_err_t decode = femu_base64_std_decode_task_body(encoded->u.str_val, arena, &decoded);
  if (decode == FEMU_CRYPTO_ERR_OOM) {
    *error = "out of memory";
    return 500U;
  }
  if (decode != FEMU_CRYPTO_OK) {
    *error = "the task's httpRequest body is not base64";
    return 400U;
  }
  femu_json_val_t body;
  femu_json_err_t json = femu_json_parse(decoded, arena, &body);
  uint32_t verdict = femu_fn_rt_body_verdict(strict, json == FEMU_JSON_OK, json == FEMU_JSON_ERR_OOM);
  if (verdict == 1U) {
    *error = rt_task_json_failure(decoded, arena);
    return 400U;
  }
  if (verdict == 2U || (!strict && femu_json_write(&body, arena, body_json) != FEMU_JSON_OK) ||
      femu_base64_std_encode(decoded, arena, dispatch_body) != FEMU_CRYPTO_OK) {
    *error = "out of memory";
    return 500U;
  }
  return 0U;
}

/* The documented batch bounds. */
enum { RT_TASK_BATCH_CREATE_MAX = 100, RT_TASK_BATCH_DELETE_MAX = 1000 };

/* What the strict routes read from one CreateTaskRequest before they look at the queue's names. */
typedef struct {
  femu_slice_t schedule; /* As the caller wrote it, or a leap second folded into `normalized`. */
  char normalized[FEMU_RFC3339_MAX_BYTES];
  femu_i128_t due;
  int64_t deadline_seconds;
  uint32_t deadline_fraction;
  femu_fn_task_queue_options_t retry; /* The queue's options with the task's `retryConfig` over them. */
  femu_slice_t retry_text;            /* The `retryConfig` the task keeps, empty without one. */
} rt_task_fields_t;

/* A ProtoJSON int32 is a number or its decimal text. The range is the caller's. */
static bool rt_task_integer(const femu_json_val_t *value, int64_t *out) {
  *out = 0;
  if (value->kind == FEMU_JSON_INT64) *out = value->u.int64_val;
  else if (value->kind == FEMU_JSON_DOUBLE) {
    double number = value->u.double_val;
    if (!(number >= INT32_MIN && number <= INT32_MAX) || (double)(int64_t)number != number) return false;
    *out = (int64_t)number;
  } else return value->kind == FEMU_JSON_STRING &&
              femu_svc_decimal_i64(value->u.str_val.ptr, 0U, value->u.str_val.len, out);
  return true;
}

/* Lay a task's own `retryConfig` over the queue's options. A member it leaves out keeps the queue's value. */
static uint16_t rt_task_retry_config(const femu_json_val_t *config, const char *base, femu_arena_t *arena,
                                     rt_task_fields_t *fields, fn_dynbuf_t *answer, const char **error) {
  static const char *const protos[] = {"max_attempts", "max_retry_duration", "min_backoff", "max_backoff", "max_doublings"};
  enum { ATTEMPTS, BUDGET, MIN_BACKOFF, MAX_BACKOFF, DOUBLINGS, MEMBERS };
  if (config == NULL || config->kind == FEMU_JSON_NULL) return 0U;
  *error = "out of memory";
  char path[RT_TASK_PATH_BYTES], at[RT_TASK_PATH_BYTES + 24];
  rt_task_path(path, base, "task.retry_config");
  if (config->kind != FEMU_JSON_OBJECT) {
    femu_slice_t shown;
    if (femu_json_write(config, arena, &shown) != FEMU_JSON_OK) return 500U;
    rt_task_bad_field(answer, path, femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(path),
        femu_slice_from_cstr("type.googleapis.com/google.cloud.tasks.v2.RetryConfig"), FEMU_GOOGLE_LITERAL, shown));
    return answer->oom ? 500U : 400U;
  }
  if (rt_task_unknown_field(arena, answer, config, path, k_task_retry_fields)) return answer->oom ? 500U : 400U;

  int64_t given[MEMBERS] = {0};
  bool present[MEMBERS] = {0};
  fn_dynbuf_t text;
  fn_db_init(&text, 0U);
  for (size_t i = 0U; i < MEMBERS; i++) {
    const char *name = k_task_retry_fields[i];
    bool duration = i != ATTEMPTS && i != DOUBLINGS;
    const femu_json_val_t *value = rt_task_field(config, name);
    if (value == NULL || value->kind == FEMU_JSON_NULL) continue;
    uint32_t fraction; /* Cloud Tasks cuts these durations to the second. */
    present[i] = duration ? value->kind == FEMU_JSON_STRING &&
                                           femu_fn_task_strict_duration(value->u.str_val, &given[i], &fraction)
                                     : rt_task_integer(value, &given[i]) && given[i] >= INT32_MIN && given[i] <= INT32_MAX;
    if (!present[i]) {
      femu_slice_t shown;
      char detail[96];
      (void)snprintf(at, sizeof(at), "%s.%s", path, protos[i]);
      (void)snprintf(detail, sizeof(detail), "Field '%s', Illegal duration format; duration must end with 's'", name);
      if (duration) shown = femu_slice_from_cstr(detail);
      else if (femu_json_write(value, arena, &shown) != FEMU_JSON_OK) answer->oom = true;
      if (!answer->oom) {
        rt_task_bad_field(answer, at, femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(at),
            femu_slice_from_cstr(duration ? "type.googleapis.com/google.protobuf.Duration" : "TYPE_INT32"),
            FEMU_GOOGLE_LITERAL, shown));
      }
      fn_db_free(&text);
      return answer->oom ? 500U : 400U;
    }
    if (duration || given[i] != 0) {
      fn_db_printf(&text, duration ? "%s\"%s\":\"%" PRId64 "s\"" : "%s\"%s\":%" PRId64,
                   text.len != 0U ? "," : "{", name, given[i]);
    }
  }
  fn_db_puts(&text, text.len != 0U ? "}" : "{}");
  uint8_t *kept = text.oom ? NULL : femu_arena_alloc(arena, text.len);
  if (kept != NULL) {
    memcpy(kept, text.buf, text.len);
    fields->retry_text = femu_slice_from_bytes(kept, text.len);
  }
  fn_db_free(&text);
  if (kept == NULL) return 500U;

  femu_fn_task_queue_options_t *retry = &fields->retry;
  if (!femu_fn_task_retry_attempts(given[ATTEMPTS], retry->max_attempts, &retry->max_attempts)) {
    *error = "Task.retryConfig.maxAttempts must be greater than or equal to -1.";
    return 400U;
  }
  if (!femu_fn_task_retry_doublings(given[DOUBLINGS], retry->max_doublings, &retry->max_doublings)) {
    *error = "Task.retryConfig.maxDoublings must not be negative.";
    return 400U;
  }
  if (!femu_fn_task_retry_ms(present[BUDGET], given[BUDGET], retry->max_retry_ms, &retry->max_retry_ms) ||
      !femu_fn_task_retry_ms(present[MIN_BACKOFF], given[MIN_BACKOFF], retry->min_backoff_ms, &retry->min_backoff_ms) ||
      !femu_fn_task_retry_ms(present[MAX_BACKOFF], given[MAX_BACKOFF], retry->max_backoff_ms, &retry->max_backoff_ms)) {
    *error = "The durations of Task.retryConfig must not be negative.";
    return 400U;
  }
  retry->has_max_retry_ms |= present[BUDGET];
  if (!femu_fn_task_retry_backoff(present[MIN_BACKOFF], present[MAX_BACKOFF], &retry->min_backoff_ms, &retry->max_backoff_ms)) {
    *error = "Task.retryConfig.minBackoff must be less than or equal to Task.retryConfig.maxBackoff.";
    return 400U;
  }
  return 0U;
}

/* The ProtoJSON errors of one CreateTaskRequest, which no part of a batch survives. 0 when it has none. */
static uint16_t rt_task_strict_fields(const femu_fn_def_t *queue, const femu_json_val_t *request, const char *base,
                                      femu_arena_t *arena, rt_task_fields_t *fields, fn_dynbuf_t *answer,
                                      const char **error) {
  /* A batch entry repeats the queue in `parent`. The single route takes it from the URL. */
  static const char *const request_fields[] = {"task", "responseView", "parent", NULL};
  static const char *const single_fields[] = {"task", "responseView", NULL};
  static const char *const task_fields[] = {"name", "appEngineHttpRequest", "httpRequest", "scheduleTime", "createTime",
                                            "dispatchDeadline", "dispatchCount", "responseCount", "firstAttempt", "lastAttempt",
                                            "retryConfig", NULL};
  static const char *const http_fields[] = {"url", "httpMethod", "headers", "body", "oauthToken", "oidcToken", NULL};
  const femu_json_val_t *task = rt_task_field(request, "task");
  const femu_json_val_t *http = rt_task_field(task, "httpRequest");
  const femu_json_val_t *when = rt_task_field(task, "scheduleTime");
  const femu_json_val_t *deadline = rt_task_field(task, "dispatchDeadline");
  char task_path[RT_TASK_PATH_BYTES], http_path[RT_TASK_PATH_BYTES];
  *fields = (rt_task_fields_t){.retry = queue->task_queue};
  if (rt_task_unknown_field(arena, answer, request, base, base != NULL ? request_fields : single_fields) ||
      rt_task_unknown_field(arena, answer, task, rt_task_path(task_path, base, "task"), task_fields) ||
      rt_task_unknown_field(arena, answer, http, rt_task_path(http_path, base, "task.http_request"), http_fields)) {
    *error = "out of memory";
    return answer->oom ? 500U : 400U;
  }
  femu_slice_t schedule = when != NULL && when->kind == FEMU_JSON_STRING ? when->u.str_val : (femu_slice_t){0};
  char *normalized = fields->normalized;
  bool bad_time = schedule.ptr != NULL && femu_parse_rfc3339(schedule, &fields->due, NULL) != FEMU_CLOCK_OK;
  if (bad_time && schedule.len >= 20U && schedule.len < sizeof(fields->normalized) &&
      schedule.ptr[17] == '6' && schedule.ptr[18] == '0') {
    memcpy(normalized, schedule.ptr, schedule.len);
    normalized[17] = '5';
    normalized[18] = '9';
    if (femu_parse_rfc3339(femu_slice_from_bytes((uint8_t *)normalized, schedule.len), &fields->due, NULL) == FEMU_CLOCK_OK &&
        femu_i128_checked_add(fields->due, femu_i128_from_i64(1000000000), &fields->due) &&
        femu_format_rfc3339(fields->due, true, normalized, NULL) == FEMU_CLOCK_OK) {
      schedule = femu_slice_from_cstr(normalized);
      bad_time = false;
    }
  }
  fields->schedule = schedule;
  bool bad_duration = deadline != NULL && deadline->kind == FEMU_JSON_STRING &&
                      !femu_fn_task_strict_duration(deadline->u.str_val, &fields->deadline_seconds, &fields->deadline_fraction);
  if (bad_time || bad_duration) {
    rt_task_strict_time_failure(answer, base, bad_time, bad_duration);
    return 400U;
  }
  return rt_task_retry_config(rt_task_field(task, "retryConfig"), base, arena, fields, answer, error);
}

static uint16_t rt_task_enqueue(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, const femu_json_val_t *request,
                                const char *base, bool admin_route, femu_arena_t *arena, fn_dynbuf_t *answer, const char **error) {
  /* The reference reserves the count after queue lookup, including explicitly named or refused tasks. */
  uint64_t reservation = ++rt->next_task;
  bool strict = rt_strict(rt);
  femu_i128_t logical_now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  femu_i128_t instant = rt_task_schedule_clock(rt, logical_now);
  const femu_json_val_t *task = rt_task_field(request, "task");
  const femu_json_val_t *http = rt_task_field(task, "httpRequest");
  const femu_json_val_t *encoded = rt_task_field(http, "body");
  const femu_json_val_t *when = rt_task_field(task, "scheduleTime");
  const femu_json_val_t *deadline = rt_task_field(task, "dispatchDeadline");
  femu_slice_t schedule = when != NULL && when->kind == FEMU_JSON_STRING ? when->u.str_val : (femu_slice_t){0};
  femu_i128_t due = instant;
  int64_t secs = 0;
  uint32_t frac = 0U;
  rt_task_fields_t fields = {.retry = queue->task_queue};
  if (strict) {
    uint16_t failure = rt_task_strict_fields(queue, request, base, arena, &fields, answer, error);
    if (failure != 0U) return failure;
    schedule = fields.schedule;
    if (schedule.ptr != NULL) due = fields.due;
    secs = fields.deadline_seconds;
    frac = fields.deadline_fraction;
  }
  uint32_t shape = femu_fn_rt_task_shape(strict, task != NULL, http != NULL,
                                         rt_task_field(task, "appEngineHttpRequest") != NULL);
  if (shape == 1U) {
    *error = "Task.payload_type is not set.";
    return 400U;
  }
  if (shape == 2U) {
    *error = "the request body must carry a task";
    return 400U;
  }
  if (shape == 3U) {
    *error = "the task must carry an httpRequest";
    return 400U;
  }
  femu_slice_t dispatch_body, body_json;
  if (!strict) {
    uint16_t failure = rt_task_decode_request(encoded, false, arena, &dispatch_body, &body_json, error);
    if (failure != 0U) return failure;
  }

  char uri[512], prefix[512], name[1024], id[501], fn_host_buf[64];
  const char *fn_host = femu_server_connect_host(rt->srv->bind_hosts.functions, fn_host_buf);
  int uri_len = snprintf(uri, sizeof(uri), "http://%s:%u/%s/%s/%s", fn_host, (unsigned)rt->srv->bound_functions_port,
                         rt->srv->project_id, queue->region, queue->name);
  int prefix_len = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                            rt->srv->project_id, queue->region, queue->name);
  if (!femu_fn_rt_printed(uri_len, sizeof(uri)) || !femu_fn_rt_printed(prefix_len, sizeof(prefix))) {
    *error = "the task queue route is too long";
    return 400U;
  }
  const femu_json_val_t *url = rt_task_field(http, "url");
  /* The production address of the queue's own function names the same function, which runs here. */
  if (url != NULL && url->kind == FEMU_JSON_STRING && url->u.str_val.len != 0U &&
      !femu_fn_rt_bytes_eq(url->u.str_val.ptr, url->u.str_val.len, (const uint8_t *)uri, strlen(uri)) &&
      !femu_fn_task_production_url(url->u.str_val.ptr, url->u.str_val.len, (const uint8_t *)queue->region, strlen(queue->region),
                                   (const uint8_t *)rt->srv->project_id, strlen(rt->srv->project_id),
                                   (const uint8_t *)queue->name, strlen(queue->name))) {
    *error = "a task may only be dispatched to this emulator's own function URL";
    return 400U;
  }
  const femu_json_val_t *given_name = rt_task_field(task, "name");
  if (strict && given_name != NULL && given_name->kind == FEMU_JSON_STRING && given_name->u.str_val.len != 0U) {
    femu_slice_t full = given_name->u.str_val;
    size_t plen = (size_t)prefix_len;
    const char *const labels[] = {"projects", "locations", "queues", "tasks"};
    size_t start = 0U;
    bool shaped = true;
    for (size_t part = 0U; part < 8U; part++) {
      size_t end = femu_fn_rt_find_byte(full.ptr, start, full.len, '/');
      if (end == start || (end == full.len) != (part == 7U) ||
          (part % 2U == 0U && !femu_slice_eq(femu_slice_from_bytes(full.ptr + start, end - start),
                                             femu_slice_from_cstr(labels[part / 2U])))) {
        shaped = false;
        break;
      }
      if (part != 7U) start = end + 1U;
    }
    femu_slice_t leaf = femu_slice_from_bytes(full.ptr + start, full.len - start);
    if (!shaped || !femu_fn_rt_id_fits(leaf.ptr, leaf.len, sizeof(id)) || !femu_fn_task_strict_id_valid(leaf)) {
      fn_db_puts(answer, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": ");
      if (shaped) {
        fn_dynbuf_t msg;
        fn_db_init(&msg, 0U);
        fn_db_puts(&msg, "Task ID \"");
        fn_db_append(&msg, (const char *)leaf.ptr, leaf.len);
        fn_db_puts(&msg, "\" can contain only letters ([A-Za-z]), numbers ([0-9]), hyphens (-), or underscores (_). Task ID must between 1 and 500 characters.");
        if (msg.oom) answer->oom = true;
        else fn_db_put_json_str(answer, msg.buf, msg.len);
        fn_db_free(&msg);
      } else {
        const char *format = "Task name must be formatted: \"projects/<PROJECT_ID>/locations/<LOCATION_ID>/queues/<QUEUE_ID>/tasks/<TASK_ID>\".";
        fn_db_put_json_str(answer, format, strlen(format));
      }
      fn_db_printf(answer, ",\n    \"status\": \"INVALID_ARGUMENT\",\n    \"details\": [\n      {\n"
                   "        \"@type\": \"type.googleapis.com/google.rpc.Help\",\n        \"links\": [\n          {\n"
                   "            \"description\": \"Definition of task %s\",\n"
                   "            \"url\": \"https://cloud.google.com/tasks/docs/reference/rest/v2/projects.locations.queues.tasks#Task.FIELDS.name\"\n"
                   "          }\n        ]\n      }\n    ]\n  }\n}\n", shaped ? "ID" : "name");
      return answer->oom ? 500U : 400U;
    }
    if (start != plen || !femu_fn_rt_has_prefix(full.ptr, full.len, (const uint8_t *)prefix, plen)) {
      size_t suffix = strlen("/tasks/");
      char *msg = femu_arena_alloc(arena, start + sizeof(prefix) + 128U);
      if (!msg) { *error = "out of memory"; return 500U; }
      snprintf(msg, start + sizeof(prefix) + 128U,
               "The queue name from request ('%.*s') must be the same as the queue name in the named task ('%.*s').",
               (int)(plen - suffix), prefix, (int)(start - suffix), (const char *)full.ptr);
      *error = msg;
      return 400U;
    }
    memcpy(id, full.ptr + plen, full.len - plen);
    id[full.len - plen] = '\0';
  } else {
    uint64_t generated = strict ? femu_fn_task_strict_id(femu_fn_rt_task_residue(instant.hi, instant.lo), reservation) : reservation;
    (void)snprintf(id, sizeof(id), "%" PRIu64, generated);
  }
  (void)snprintf(name, sizeof(name), "%s%s", prefix, id);
  const femu_json_val_t *headers = rt_task_field(http, "headers");
  int64_t signed_now = rt_i128_to_epoch_ms(logical_now);
  uint64_t now = signed_now < 0 ? 0U : (uint64_t)signed_now;
  char clock_text[FEMU_RFC3339_MAX_BYTES];
  bool parse_schedule;
  uint32_t source = femu_fn_rt_schedule_input(strict, rt->srv->functions_tasks_virtual, rt->srv->functions_date_virtual,
                                               rt->srv->task_clock_only_caller_times, schedule.ptr != NULL, &parse_schedule);
  if (source != 0U) {
    if (source == 1U) {
      if (femu_format_rfc3339(instant, false, clock_text, NULL) != FEMU_CLOCK_OK) {
        *error = "clock instant cannot be represented as scheduleTime";
        return 400U;
      }
      schedule = femu_slice_from_cstr(clock_text);
    } else {
      if (parse_schedule && femu_parse_rfc3339(schedule, &due, NULL) != FEMU_CLOCK_OK) {
        *error = "scheduleTime must be RFC 3339";
        return 400U;
      }
      if (source == 3U || source == 4U) {
        femu_i128_t other = source == 3U ? rt_task_wall_time() : logical_now;
        /* These RFC 3339 instants fit well within the range of signed 128-bit subtraction. */
        __int128 own_delta = femu_i128_to_native(due) - femu_i128_to_native(instant);
        femu_i128_t delta;
        (void)femu_i128_checked_sub(due, other, &delta);
        __int128 other_delta = femu_i128_to_native(delta);
        __int128 own_distance = own_delta < 0 ? -own_delta : own_delta;
        __int128 other_distance = other_delta < 0 ? -other_delta : other_delta;
        femu_i128_t rebased;
        if (other_distance < own_distance &&
            femu_i128_checked_add(instant, delta, &rebased) &&
            femu_format_rfc3339(rebased, false, clock_text, NULL) == FEMU_CLOCK_OK) {
          schedule = femu_slice_from_cstr(clock_text);
          due = rebased;
        }
      }
    }
  }
  char creation[FEMU_RFC3339_MAX_BYTES], deadline_text[32];
  femu_slice_t resource = femu_slice_from_cstr(name);
  femu_slice_t leaf = femu_slice_from_cstr(id);
  femu_mut_slice_t emulator_key = {0};
  uint64_t strict_deadline_seconds = 0U;
  if (strict) {
    int64_t fallback = (int64_t)rt->srv->functions_task_deadline_seconds;
    if (fallback == 0) fallback = rt->srv->services.profile.production_exact ? 600 : 60;
    if (!femu_fn_rt_task_deadline(secs, frac, fallback, &secs, &strict_deadline_seconds)) {
      *error = "Task.dispatchDeadline must be between [15s, 30m].";
      return 400U;
    }
    rt_task_strict_duration_text(deadline_text, (uint64_t)secs, frac);
    __int128 target = femu_i128_to_native(due);
    __int128 current = femu_i128_to_native(instant);
    if (target < current) due = instant;
    if (target - current > (__int128)2592000 * 1000000000) {
      femu_fn_schedule_t zone = {0};
      int64_t utc = (int64_t)(target / 1000000000);
      if (!femu_calendar_zone_open("America/Los_Angeles", &zone)) {
        *error = "cannot resolve schedule time zone";
        return 500U;
      }
      int64_t offset = femu_calendar_local(&zone, utc) - utc;
      femu_i128_t local;
      char *msg = femu_arena_alloc(arena, 256U);
      if (!msg || !femu_i128_checked_add(due, femu_i128_from_i64(offset * 1000000000), &local) ||
          femu_format_rfc3339(local, true, clock_text, NULL) != FEMU_CLOCK_OK) {
        *error = "cannot format schedule time";
        return 500U;
      }
      size_t digits = strlen(clock_text) - 1U;
      while (digits > 19U && clock_text[digits-1] == '0') digits--;
      if (digits > 19U && clock_text[digits-1] == '.') digits--;
      snprintf(msg, 256U, "The Task.scheduleTime, %.*s%+03d:00, is too far in the future. Schedule time must be no more than 720h in the future.",
               (int)digits, clock_text, (int)(offset / 3600));
      *error = msg;
      return 400U;
    }
    int64_t micros = femu_fn_rt_floor_rem((int64_t)(femu_i128_to_native(due) % 1000), 1000);
    int64_t fraction_of_second = femu_fn_rt_floor_rem((int64_t)(current % 1000000000), 1000000000);
    femu_i128_t created;
    if (!femu_i128_checked_sub(due, femu_i128_from_i64(micros), &due) ||
        !femu_i128_checked_sub(instant, femu_i128_from_i64(fraction_of_second), &created) ||
        femu_format_rfc3339(due, true, clock_text, NULL) != FEMU_CLOCK_OK ||
        femu_format_rfc3339(created, true, creation, NULL) != FEMU_CLOCK_OK) {
      *error = "clock instant cannot be represented as scheduleTime";
      return 400U;
    }
    schedule = femu_slice_from_cstr(clock_text);

    uint64_t task_size = encoded != NULL && encoded->kind == FEMU_JSON_STRING ? (encoded->u.str_val.len / 4U) * 3U : 0U;
    if (headers != NULL && headers->kind == FEMU_JSON_OBJECT) {
      for (size_t i = 0U; i < headers->u.object_val.count && task_size <= 1048576U; i++) {
        const femu_json_member_t *header = &headers->u.object_val.members[i];
        size_t value = header->value->kind == FEMU_JSON_STRING ? header->value->u.str_val.len : 0U;
        task_size = femu_fn_rt_payload_charge(task_size, header->key.len, value);
      }
    }
    if (task_size > 1048576U) {
      *error = "Task size too large";
      return 400U;
    }
    uint16_t failure = rt_task_decode_request(encoded, true, arena, &dispatch_body, &body_json, error);
    if (failure != 0U) return failure;
  } else {
    if (given_name != NULL && given_name->kind == FEMU_JSON_STRING) {
      resource = given_name->u.str_val;
      if (resource.len && resource.ptr[0] == '/') {
        resource.ptr++;
        resource.len--;
      }
      leaf = femu_fn_task_leaf(resource);
      /* Preserve ordinary event labels. Task identity and dispatch use the unabridged slices. */
      if (femu_fn_rt_id_fits(leaf.ptr, leaf.len, FEMU_FN_REC_ID_CAP)) {
        memcpy(id, leaf.ptr, leaf.len);
        id[leaf.len] = '\0';
      }
    }
    emulator_key = femu_fn_task_new_key(queue->name, "", resource);
    if (emulator_key.ptr == NULL) {
      *error = "the local task queue capacity is exhausted";
      return 429U;
    }
  }
  femu_slice_t key = strict ? resource : femu_fn_task_key_view(emulator_key);
  rt_task_name_state_t held = rt_task_name_state(rt, queue, strict ? leaf : key, key);
  uint32_t conflict = femu_fn_rt_name_conflict(held, strict);
  if (conflict != 0U) free(emulator_key.ptr);
  if (conflict == 1U) {
    *error = "temporarily unable to release expired task names";
    return 503U;
  }
  if (conflict != 0U) {
    *error = conflict == 2U ? "A task with the same name already exists" :
             conflict == 3U ? "Requested entity already exists" :
             "The task cannot be created because a task with this name existed too recently. For more information about task de-duplication see https://cloud.google.com/tasks/docs/reference/rest/v2/projects.locations.queues.tasks/create#body.request_body.FIELDS.task.";
    return 409U;
  }
  fn_dynbuf_t metadata;
  fn_db_init(&metadata, 256U);
  fn_db_puts(&metadata, "{\"id\":");
  fn_db_put_json_str(&metadata, (const char *)leaf.ptr, leaf.len);
  fn_db_puts(&metadata, ",\"region\":");
  fn_db_put_json_str(&metadata, queue->region, strlen(queue->region));
  fn_db_puts(&metadata, ",\"body\":");
  fn_db_put_json_str(&metadata, (const char *)dispatch_body.ptr, dispatch_body.len);
  fn_db_puts(&metadata, ",\"headers\":");
  rt_task_headers(&metadata, headers);
  fn_db_puts(&metadata, ",\"scheduleTime\":");
  if (schedule.ptr != NULL) {
    fn_db_put_json_str(&metadata, (const char *)schedule.ptr, schedule.len);
  } else {
    fn_db_puts(&metadata, "null");
  }
  if (strict) {
    fn_db_puts(&metadata, ",\"url\":");
    fn_db_put_json_str(&metadata, uri, strlen(uri));
    fn_db_puts(&metadata, ",\"createTime\":");
    fn_db_put_json_str(&metadata, creation, strlen(creation));
    fn_db_puts(&metadata, ",\"dispatchDeadline\":");
    fn_db_put_json_str(&metadata, deadline_text, strlen(deadline_text));
    const femu_json_val_t *oauth = rt_task_field(http, "oauthToken");
    if (oauth != NULL) {
      femu_slice_t raw_oauth;
      if (femu_json_write(oauth, arena, &raw_oauth) != FEMU_JSON_OK) metadata.oom = true;
      else {
        fn_db_puts(&metadata, ",\"oauthToken\":");
        fn_db_append(&metadata, (const char *)raw_oauth.ptr, raw_oauth.len);
      }
    }
    const femu_json_val_t *oidc = rt_task_field(http, "oidcToken");
    const femu_json_val_t *email = rt_task_field(oidc, "serviceAccountEmail");
    if (email != NULL && email->kind == FEMU_JSON_STRING) {
      const femu_json_val_t *audience = rt_task_field(oidc, "audience");
      femu_slice_t target = audience != NULL && audience->kind == FEMU_JSON_STRING && audience->u.str_val.len != 0U
                                ? audience->u.str_val : femu_slice_from_cstr(uri);
      fn_db_puts(&metadata, ",\"oidc\":{\"serviceAccountEmail\":");
      fn_db_put_json_str(&metadata, (const char *)email->u.str_val.ptr, email->u.str_val.len);
      fn_db_puts(&metadata, ",\"audience\":");
      fn_db_put_json_str(&metadata, (const char *)target.ptr, target.len);
      fn_db_puts(&metadata, "}");
    }
    if (fields.retry_text.len != 0U) {
      fn_db_puts(&metadata, ",\"retryConfig\":");
      fn_db_append(&metadata, (const char *)fields.retry_text.ptr, fields.retry_text.len);
    }
  }
  fn_db_puts(&metadata, "}");

  /* Firebase Admin uses the unversioned endpoint and reads task.name. Both profiles keep its leading slash. */
  femu_slice_t admin_name = {0};
  if (admin_route) {
    uint8_t *path = resource.len < SIZE_MAX ? femu_arena_alloc(arena, resource.len + 1U) : NULL;
    if (!path) answer->oom = true;
    else {
      path[0] = '/';
      if (resource.len) memcpy(path + 1U, resource.ptr, resource.len);
      admin_name = femu_slice_from_bytes(path, resource.len + 1U);
    }
  }
  const femu_json_val_t *view = rt_task_field(request, "responseView");
  bool full = view && view->kind == FEMU_JSON_STRING && femu_slice_eq(view->u.str_val, femu_slice_from_cstr("FULL"));
  if (strict) {
    femu_json_val_t retry = {.kind = FEMU_JSON_NULL};
    if (fields.retry_text.len != 0U && femu_json_parse(fields.retry_text, arena, &retry) != FEMU_JSON_OK) answer->oom = true;
    rt_task_strict_answer(answer, name, femu_slice_from_cstr(uri), http, encoded->u.str_val,
        femu_slice_from_cstr(clock_text), femu_slice_from_cstr(creation), femu_slice_from_cstr(deadline_text), full, &retry,
        NULL, admin_name, arena);
  } else {
    /* CreateTask returns a Task directly. Keep dispatch metadata independent of the response view. */
    if (femu_format_rfc3339(instant, true, creation, NULL) != FEMU_CLOCK_OK) {
      free(emulator_key.ptr);
      fn_db_free(&metadata);
      *error = "clock instant cannot be represented as createTime";
      return 400U;
    }
    fn_db_puts(answer, "{\"name\":");
    fn_db_put_json_str(answer, (const char *)resource.ptr, resource.len);
    fn_db_puts(answer, ",\"httpRequest\":{\"url\":");
    fn_db_put_json_str(answer, uri, strlen(uri));
    fn_db_puts(answer, ",\"httpMethod\":\"POST\",\"headers\":");
    rt_task_headers(answer, headers);
    if (full) {
      fn_db_puts(answer, ",\"body\":");
      fn_db_put_json_str(answer, (const char *)dispatch_body.ptr, dispatch_body.len);
    }
    fn_db_puts(answer, "},\"scheduleTime\":");
    if (!schedule.ptr) schedule = femu_slice_from_cstr(creation);
    fn_db_put_json_str(answer, (const char *)schedule.ptr, schedule.len);
    fn_db_puts(answer, ",\"createTime\":");
    fn_db_put_json_str(answer, creation, strlen(creation));
    if (admin_name.ptr) {
      fn_db_puts(answer, ",\"task\":{\"name\":");
      fn_db_put_json_str(answer, (const char *)admin_name.ptr, admin_name.len);
      fn_db_puts(answer, ",\"httpRequest\":{\"url\":");
      fn_db_put_json_str(answer, uri, strlen(uri));
      fn_db_puts(answer, ",\"body\":");
      fn_db_append(answer, (const char *)body_json.ptr, body_json.len);
      fn_db_puts(answer, ",\"headers\":");
      rt_task_headers(answer, headers);
      fn_db_puts(answer, "},\"scheduleTime\":");
      fn_db_put_json_str(answer, (const char *)schedule.ptr, schedule.len);
      fn_db_puts(answer, "}");
    }
    fn_db_puts(answer, "}");
  }

  femu_fn_def_t delivery = *queue;
  uint64_t deadline_seconds = strict ? strict_deadline_seconds : femu_fn_task_emulator_deadline_seconds(
      deadline != NULL && deadline->kind == FEMU_JSON_STRING ? deadline->u.str_val : (femu_slice_t){0});
  uint64_t retry_budget = fields.retry.has_max_retry_ms ? fields.retry.max_retry_ms : 0U;
  uint32_t attempts;
  uint32_t max_attempts = femu_fn_rt_task_attempts(fields.retry.max_attempts, retry_budget, &attempts);
  delivery.retry_policy = (femu_fn_retry_policy_t){
      .max_attempts = max_attempts,
      .min_backoff_ms = fields.retry.min_backoff_ms,
      .max_backoff_ms = fields.retry.max_backoff_ms,
      .max_doublings = fields.retry.max_doublings,
  };
  uint64_t seq_id = 0U;
  size_t long_id_bytes = strlen(id) >= FEMU_FN_REC_ID_CAP ? strlen(id) + 1U : 0U;
  char *long_id = long_id_bytes != 0U ? strdup(id) : NULL;
  uint64_t extra, total;
  bool accepted = femu_fn_rt_task_storage(metadata.oom || answer->oom, long_id != NULL, metadata.len, long_id_bytes,
                                          emulator_key.len, &extra, &total) &&
      femu_fn_outbox_can_enqueue(&rt->outbox, 1U, total) &&
      femu_fn_outbox_enqueue(&rt->outbox, &delivery, "tasks", id, metadata.buf, metadata.len, NULL, 0U,
                             now, &seq_id) && seq_id != 0U;
  if (accepted) {
    femu_fn_event_record_t *record = &rt->outbox.active[rt->outbox.active_count - 1U];
    record->task_extended_id = long_id;
    record->task_emulator_key = emulator_key;
    rt->outbox.active_bytes += extra;
    record->task_dispatch = true;
    size_t queue_index = (size_t)(queue - rt->task_definitions);
    record->task_queue_index = (uint32_t)queue_index;
    (void)femu_fn_task_stat_record(&rt->task_statistics[queue_index].added, rt_task_stats_now(rt), RT_TASK_STATS_ADDED_NS);
    record->task_strict = strict;
    record->task_production_gaps = strict && rt->srv->services.profile.functions_task_retry_backoff_production;
    record->task_deadline_seconds = deadline_seconds;
    record->task_attempt_limit = attempts;
    record->task_retry_budget_ms = retry_budget;
    if (source != 0U) {
      record->task_has_schedule = true;
      record->task_schedule = due;
    }
  }
  fn_db_free(&metadata);
  if (!accepted) {
    free(long_id);
    free(emulator_key.ptr);
    answer->len = 0U;
    if (answer->buf != NULL) answer->buf[0] = '\0';
    *error = "the local task queue capacity is exhausted";
    return 429U;
  }
  return 200U;
}

#define FEMU_EA_IPC_MAX_EVENT_BYTES (16U * 1024U * 1024U - 4096U)

static void rt_eventarc_quota_used(const femu_fn_runtime_t *rt, uint64_t *out_records, uint64_t *out_bytes) {
  uint64_t recs = 0U, bytes = 0U;
  for (uint32_t i = 0U; i < rt->outbox.active_count; i++) {
    const femu_fn_event_record_t *rec = &rt->outbox.active[i];
    if (strcmp(rec->trigger_type, "eventarc") == 0) {
      recs++;
      bytes += rec->eventarc_retained_bytes;
    }
  }
  *out_records = recs;
  *out_bytes = bytes;
}

bool femu_fn_ui_alert(femu_fn_runtime_t *rt, femu_slice_t type, femu_slice_t app, femu_slice_t event,
                      uint32_t *delivered) {
  *delivered = 0U;
  if (!rt->outbox.background_triggers_enabled) return true;
  uint64_t ea_records = 0U, ea_bytes = 0U;
  rt_eventarc_quota_used(rt, &ea_records, &ea_bytes);
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  size_t alert_et_len = strlen(FEMU_FN_ALERT_EVENT);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_ALERT || !femu_fn_rt_bytes_eq(type.ptr, type.len, (const uint8_t *)def->alert_type, strlen(def->alert_type)) ||
        (def->alert_has_app && (!app.ptr || !femu_fn_rt_bytes_eq(app.ptr, app.len, (const uint8_t *)def->alert_app, strlen(def->alert_app))))) continue;
    if (event.len > FEMU_EA_IPC_MAX_EVENT_BYTES) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    uint64_t rb;
    if (!femu_fn_rt_record_bytes(strlen(def->name), alert_et_len, sizeof("google") - 1U, event.len, 0U, &rb) ||
        !femu_fn_rt_eventarc_reserve(rb, FEMU_EA_OUTBOX_MAX_RECORDS, FEMU_EA_OUTBOX_MAX_BYTES, &ea_records, &ea_bytes)) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    if (!femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "eventarc", "ui-alert",
                                  (const char *)event.ptr, event.len, NULL, 0U, now)) {
      femu_fn_outbox_stage_abort(&tx);
      return false;
    }
    tx.items[tx.count - 1U].eventarc_retained_bytes = (size_t)rb;
    rt_causal_mark_staged(&tx, FEMU_FN_ALERT_EVENT, at);
  }
  *delivered = tx.count;
  rt_commit_trigger_batch(rt, &tx);
  return true;
}

int femu_fn_eventarc_dispatch(femu_fn_runtime_t *rt, const femu_ea_registry_t *reg, const char *channel,
                              const femu_ea_published_event_t *evs, size_t count, uint32_t *delivered) {
  *delivered = 0U;
  if (!rt || !reg) return 3;
  if (!rt->outbox.background_triggers_enabled || count == 0U) return 0;

  uint64_t ea_records = 0U, ea_bytes = 0U;
  rt_eventarc_quota_used(rt, &ea_records, &ea_bytes);

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  for (size_t e = 0U; e < count; e++) {
    const femu_ea_published_event_t *ev = &evs[e];
    if (!ev->event_type || !femu_fn_rt_event_type_ok((const uint8_t *)ev->event_type, ev->event_type_len)) {
      fprintf(stderr,
              "[functions] eventarc: an event on %s with a type this emulator cannot deliver was not delivered\n",
              channel);
      continue;
    }
    const char **fns = NULL;
    const char **regions = NULL;
    size_t fcount = 0U;
    bool lim = false;
    if (!femu_ea_registry_match(reg, channel, ev->event_type, ev->event_type_len, ev->attrs, ev->attr_count,
                                FEMU_EA_OUTBOX_MAX_RECORDS, &fns, &regions, &fcount, &lim)) {
      femu_fn_outbox_stage_abort(&tx);
      return lim ? 1 : 3;
    }
    size_t raw_len = ev->raw_data ? strlen(ev->raw_data) : 0U;
    for (size_t f = 0U; f < fcount; f++) {
      const femu_fn_def_t *def = femu_fn_registry_find(&rt->registry, fns[f], regions ? regions[f] : NULL);
      if (!def) continue;
      if (ev->event_json_len > FEMU_EA_IPC_MAX_EVENT_BYTES) {
        free(fns);
        free(regions);
        femu_fn_outbox_stage_abort(&tx);
        return 2;
      }
      uint64_t rb;
      if (!femu_fn_rt_record_bytes(strlen(def->name), ev->event_type_len, strlen(channel), ev->event_json_len, raw_len, &rb) ||
          !femu_fn_rt_eventarc_reserve(rb, FEMU_EA_OUTBOX_MAX_RECORDS, FEMU_EA_OUTBOX_MAX_BYTES, &ea_records, &ea_bytes)) {
        free(fns);
        free(regions);
        femu_fn_outbox_stage_abort(&tx);
        return 1;
      }
      if (!femu_fn_outbox_stage_add(&rt->outbox, &tx, def, "eventarc", channel,
                                    ev->event_json, ev->event_json_len, NULL, 0U, now)) {
        free(fns);
        free(regions);
        femu_fn_outbox_stage_abort(&tx);
        return 1;
      }
      tx.items[tx.count - 1U].eventarc_retained_bytes = (size_t)rb;
      rt_causal_mark_staged(&tx, ev->event_type, at);
    }
    free(fns);
    free(regions);
  }
  *delivered = tx.count;
  rt_commit_trigger_batch(rt, &tx);
  return 0;
}

static bool ea_filters_match_def(const femu_fn_def_t *def, const femu_ea_parsed_trigger_t *parsed) {
  if (def->kind == FEMU_FN_TRIG_ALERT) {
    size_t expected = def->alert_has_app ? 2U : 1U;
    if (parsed->filter_count != expected) return false;
    bool has_type = false, has_app = !def->alert_has_app;
    size_t at_len = strlen(def->alert_type);
    size_t aa_len = strlen(def->alert_app);
    for (size_t i = 0U; i < parsed->filter_count; i++) {
      const uint8_t *key = (const uint8_t *)parsed->filters[i].key, *val = (const uint8_t *)parsed->filters[i].val;
      size_t key_len = parsed->filters[i].key_len, val_len = parsed->filters[i].val_len;
      if (femu_fn_rt_bytes_eq(key, key_len, RT_LIT("alerttype")) &&
          femu_fn_rt_bytes_eq(val, val_len, (const uint8_t *)def->alert_type, at_len)) {
        has_type = true;
      } else if (def->alert_has_app && femu_fn_rt_bytes_eq(key, key_len, RT_LIT("appid")) &&
                 femu_fn_rt_bytes_eq(val, val_len, (const uint8_t *)def->alert_app, aa_len)) {
        has_app = true;
      }
    }
    return has_type && has_app;
  }
  const char *fjson = (def->eventarc_filters_json && def->eventarc_filters_json[0]) ? def->eventarc_filters_json : "{}";
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 2048U)) return false;
  femu_json_val_t root;
  bool ok = false;
  if (femu_json_parse(femu_slice_from_cstr(fjson), &arena, &root) == FEMU_JSON_OK &&
      root.kind == FEMU_JSON_OBJECT && root.u.object_val.count == parsed->filter_count) {
    ok = true;
    for (size_t i = 0U; i < parsed->filter_count; i++) {
      femu_slice_t k = femu_slice_from_bytes((const uint8_t *)parsed->filters[i].key, parsed->filters[i].key_len);
      femu_slice_t ev = femu_slice_from_bytes((const uint8_t *)parsed->filters[i].val, parsed->filters[i].val_len);
      const femu_json_val_t *v = femu_json_object_get(&root, k);
      if (!v || v->kind != FEMU_JSON_STRING || !femu_slice_eq(v->u.str_val, ev)) {
        ok = false;
        break;
      }
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

const char *femu_fn_eventarc_resolve_fn(const femu_fn_runtime_t *rt, const char *project,
                                        const char *trigger_name, const femu_ea_parsed_trigger_t *parsed) {
  if (!rt || !project || !trigger_name || !parsed) return NULL;
  if (strcmp(project, rt->srv->project_id) != 0) return NULL;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_ALERT && def->kind != FEMU_FN_TRIG_EVENTARC) continue;
    const char *ev_type = def->kind == FEMU_FN_TRIG_ALERT ? FEMU_FN_ALERT_EVENT : def->eventarc_event_type;
    const char *ch = def->kind == FEMU_FN_TRIG_ALERT ? FEMU_EA_GOOGLE_CHANNEL : def->eventarc_channel;
    if (strcmp(ev_type, parsed->event_type) != 0) continue;
    char canon[sizeof("projects//") + sizeof(rt->srv->project_id) + sizeof(def->eventarc_channel)];
    uint32_t form = femu_fn_rt_channel_form(strcmp(ch, FEMU_EA_GOOGLE_CHANNEL) == 0, strncmp(ch, "projects/", 9U) == 0);
    if (form == 0U) {
      snprintf(canon, sizeof(canon), "%s", FEMU_EA_GOOGLE_CHANNEL);
    } else if (form == 1U) {
      snprintf(canon, sizeof(canon), "%s", ch);
    } else {
      snprintf(canon, sizeof(canon), "projects/%s/%s", rt->srv->project_id, ch);
    }
    if (strcmp(canon, parsed->match_channel) != 0) continue;
    if (!ea_filters_match_def(def, parsed)) continue;
    char key[sizeof(def->region) + sizeof(def->name) + sizeof("--0-") + sizeof(def->eventarc_channel)];
    if (form == 0U) {
      snprintf(key, sizeof(key), "%s-%s-0", def->region, def->name);
    } else {
      snprintf(key, sizeof(key), "%s-%s-0-%s", def->region, def->name, ch);
    }
    if (strcmp(trigger_name, key) == 0) return def->name;
  }
  return NULL;
}

const femu_fn_def_t *femu_fn_ui_lookup(const femu_fn_runtime_t *rt, femu_slice_t name) {
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->registry.defs[i].name, strlen(rt->registry.defs[i].name))) return &rt->registry.defs[i];
  }
  return NULL;
}

uint16_t femu_fn_ui_enqueue(femu_fn_runtime_t *rt, const femu_fn_def_t *def, const femu_json_val_t *request,
                            femu_arena_t *arena, char **body) {
  fn_dynbuf_t answer;
  fn_db_init(&answer, 0U);
  const char *error = "Tried to queue a task from a non-existent queue";
  uint16_t status = 404U;
  for (uint32_t i = 0; i < rt->task_definition_count; i++) {
    const femu_fn_def_t *queue = &rt->task_definitions[i];
    if (strcmp(queue->name, def->name) || strcmp(queue->region, def->region)) continue;
    status = rt_task_enqueue(rt, queue, request, NULL, false, arena, &answer, &error);
    break;
  }
  uint32_t plan = femu_fn_rt_enqueue_plan(status == 200U, answer.len != 0U, rt_strict(rt));
  if (plan % 4U == 1U) rt_task_strict_error(&answer, status, error);
  if (plan % 4U == 2U) fn_db_puts(&answer, error);
  /* The Tasks port renders production errors as pretty JSON. The console embeds the compact value in its message. */
  if (plan >= 4U && !answer.oom && answer.buf) {
    femu_json_val_t value;
    femu_slice_t compact;
    if (femu_json_parse(femu_slice_from_cstr(answer.buf), arena, &value) != FEMU_JSON_OK ||
        femu_json_write(&value, arena, &compact) != FEMU_JSON_OK) {
      answer.oom = true;
    } else {
      answer.len = 0;
      fn_db_append(&answer, (const char *)compact.ptr, compact.len);
    }
  }
  if (answer.oom) fn_db_free(&answer);
  *body = answer.buf;
  return status;
}

static void rt_event_start(fn_dynbuf_t *out, const char *event, const char *project) {
  fn_db_printf(out, "event: %s\ndata: {\"project\":", event);
  fn_db_put_json_str(out, project, strlen(project));
}

char *femu_fn_ui_events(const femu_fn_runtime_t *rt, femu_fn_ui_cursor_t *cursor, bool initial,
                        size_t *out_len, size_t *out_cap) {
  if (out_len != NULL) *out_len = 0U;
  if (out_cap != NULL) *out_cap = 0U;
  const femu_worker_logs_t *logs = &rt->worker_logs;
  const char *project = rt->srv->project_id;
  uint64_t generation = rt->outbox.epoch - 1U;
  const femu_ui_history_t *history = &rt->ui_history;
  uint64_t base = history->count ? femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, 0)->sequence - 1U
                                 : rt->ui_last_history;
  uint64_t first = femu_fn_rt_first_cursor(logs->next_cursor, logs->count);
  bool alive = rt->worker_pid > 0 && rt->hello_received;
  bool replaced = cursor->runner != logs->runner;
  bool resync = femu_fn_rt_resync(initial, cursor->generation, generation, cursor->sequence, base);
  fn_dynbuf_t out;
  fn_db_init(&out, 0U);
  if (!initial) {
    if (replaced || alive != cursor->alive) {
      rt_event_start(&out, "status", project);
      fn_db_puts(&out, ",\"status\":");
      rt_runtime_status(rt, &out);
      fn_db_puts(&out, "}\n\n");
    }
    uint64_t next;
    bool truncated;
    if (femu_fn_rt_log_resume(replaced, cursor->log_cursor, first, &next, &truncated)) {
      rt_event_start(&out, "log-state", project);
      fn_db_printf(&out, ",\"logScopes\":[{\"codebase\":\"default\",\"runner\":\"%" PRIu64
                         "\",\"nextCursor\":\"%" PRIu64 "\",\"truncated\":%s,\"replaced\":%s}]}\n\n",
                   logs->runner, logs->next_cursor, truncated ? "true" : "false", replaced ? "true" : "false");
      rt_event_start(&out, "log", project);
      fn_db_puts(&out, ",\"line\":\"[fireemu] earlier function logs were truncated\",\"record\":null}\n\n");
    }
    for (; next < logs->next_cursor; next++) {
      size_t i = (size_t)(next - first);
      rt_event_start(&out, "log", project);
      fn_db_puts(&out, ",\"line\":");
      rt_worker_log_text(&out, femu_worker_logs_at(logs, i)->display);
      fn_db_puts(&out, ",\"record\":");
      rt_log_record(rt, &out, true, i);
      fn_db_puts(&out, "}\n\n");
    }
  }
  if (resync) {
    rt_event_start(&out, initial ? "snapshot" : "resync", project);
    if (initial) {
      fn_db_puts(&out, ",");
      rt_worker_logs_json(rt, &out, true);
    }
    fn_db_printf(&out, ",\"generation\":%" PRIu64 ",\"invocations\":[", generation);
  }
  size_t start = history->count;
  while (start && (resync || femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, start - 1U)->sequence > cursor->sequence))
    start--;
  for (size_t n = start; n < history->count; n++) {
    const femu_ui_invocation_t *record = femu_ui_history_at(history, FEMU_UI_HISTORY_LIMIT, n);
    if (resync) fn_db_puts(&out, n == start ? "{" : ",{");
    else {
      rt_event_start(&out, "invocation", project);
      fn_db_puts(&out, ",");
    }
    fn_db_printf(&out, "\"sequence\":%" PRIu64 ",", record->sequence);
    rt_invocation_fields(&out, record);
    if (!resync) fn_db_puts(&out, "\n\n");
  }
  if (resync) fn_db_puts(&out, "]}\n\n");
  if (out.oom) {
    fn_db_free(&out);
  } else {
    *cursor = (femu_fn_ui_cursor_t){generation, rt->ui_last_history, logs->runner, logs->next_cursor, alive};
    if (out_len != NULL) *out_len = out.len;
    if (out_cap != NULL) *out_cap = out.cap;
  }
  return out.buf;
}

static void rt_task_stats(femu_fn_runtime_t *rt, fn_dynbuf_t *result) {
  fn_db_puts(result, "{");
  if (rt != NULL) {
    femu_u128_t now = rt_task_stats_now(rt);
    const femu_fn_outbox_t *box = &rt->outbox;
    bool first = true;
    for (uint32_t q = 0U; q < rt->task_definition_count; q++) {
      const femu_fn_def_t *def = &rt->task_definitions[q];
      unsigned pending = 0U;
      rt_task_statistics_t *statistics = &rt->task_statistics[q];
      uint64_t added = femu_fn_task_stat_count(&statistics->added, now, RT_TASK_STATS_ADDED_NS);
      uint64_t completed = femu_fn_task_stat_count(&statistics->completed, now, RT_TASK_STATS_COMPLETED_NS);
      uint64_t failed = femu_fn_task_stat_count(&statistics->failed, now, RT_TASK_STATS_ADDED_NS);
      for (uint32_t i = 0U; i < box->active_count; i++) {
        const femu_fn_event_record_t *rec = &box->active[i];
        if (!femu_fn_rt_task_waiting(rec->task_dispatch, rec->state, rec->attempt)) continue;
        if (strcmp(rec->function_name, def->name) == 0 && strcmp(rec->region, def->region) == 0) pending++;
      }
      char key[320];
      int size = snprintf(key, sizeof(key), "queue:%s-%s-%s", rt->srv->project_id, def->region, def->name);
      if (!femu_fn_rt_printed(size, sizeof(key))) continue;
      if (!first) fn_db_puts(result, ",");
      first = false;
      fn_db_put_json_str(result, key, (size_t)size);
      char failed_text[FEMU_JSON_F64_MAX_BYTES];
      char rate_text[FEMU_JSON_F64_MAX_BYTES];
      char added_text[FEMU_JSON_F64_MAX_BYTES];
      if (!femu_json_format_f64((double)failed / 5.0, failed_text)) continue;
      if (!femu_json_format_f64(def->task_queue.max_dispatches_per_second, rate_text)) continue;
      if (!femu_json_format_f64((double)added / 5.0, added_text)) continue;
      unsigned concurrent = def->task_queue.max_concurrent_dispatches;
      fn_db_printf(result,
                   ":{\"completedLastMin\":%" PRIu64 ",\"failedTasks\":%s,\"maxConcurrent\":%u,\"maxRate\":%s,"
                   "\"numberOfTasks\":%u,\"runningTasks\":%u,\"tasksAdded\":%s}",
                   completed, failed_text, concurrent, rate_text, pending, concurrent, added_text);
    }
  }
  fn_db_puts(result, "}");
}

static bool rt_task_delete(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t key, bool strict) {
  femu_fn_outbox_t *box = &rt->outbox;
  uint64_t now = rt_now_virtual_ms(rt), task_now = rt_task_now_ms(rt);
  for (uint32_t i = box->active_head; i < box->active_count; i = FEMU_FN_FIFO_NEXT(box, i)) {
    femu_fn_event_record_t *rec = &box->active[i];
    if (!rt_task_record_named(rec, queue, key)) continue;
    if (femu_fn_outbox_cancel_pending_task(box, rec->seq_id, now, task_now, !strict)) return true;
    bool released = femu_fn_rt_releases_name(strict, rec->task_name_released);
    if (released) rec->task_name_released = true;
    return released;
  }
  if (strict) return false;
  /* The emulator remembers whether DELETE acknowledged a name independently of retention. */
  femu_slice_t value;
  uint64_t state[3];
  if (!femu_btree_get(&rt->task_tombstone_index, key, &value) || value.len != sizeof(state)) return false;
  memcpy(state, value.ptr, sizeof(state));
  if (state[1] != 0U) return false;
  state[1] = 1U;
  bool changed = false;
  return femu_btree_upsert(&rt->task_tombstone_index, key,
                           femu_slice_from_bytes((const uint8_t *)state, sizeof(state)),
                           &changed) == FEMU_STORE_OK && changed;
}

static bool rt_task_response_view(femu_slice_t query, femu_arena_t *arena, bool *full) {
  *full = false;
  while (query.len > 0U) {
    size_t length = femu_fn_rt_find_byte(query.ptr, 0U, query.len, '&');
    size_t key_length = femu_fn_rt_find_byte(query.ptr, 0U, length, '=');
    if (key_length != length) {
      femu_slice_t key;
      if (!femu_svc_percent_decode_bytes(femu_slice_from_bytes(query.ptr, key_length), true, arena, &key)) return false;
      if (femu_fn_rt_bytes_eq(key.ptr, key.len, RT_LIT("responseView"))) {
        femu_slice_t value;
        if (!femu_svc_percent_decode_bytes(femu_slice_from_bytes(query.ptr + key_length + 1U, length - key_length - 1U), true, arena, &value)) return false;
        *full = femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("FULL"));
        return *full || femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("BASIC")) || femu_fn_rt_bytes_eq(value.ptr, value.len, RT_LIT("VIEW_UNSPECIFIED"));
      }
    }
    if (length == query.len) break;
    query = femu_slice_from_bytes(query.ptr + length + 1U, query.len - length - 1U);
  }
  return true;
}

static uint16_t rt_task_get(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, femu_slice_t target,
    femu_slice_t query, femu_arena_t *arena, fn_dynbuf_t *answer, const char **error) {
  bool full;
  if (!rt_task_response_view(query, arena, &full)) {
    *error = "Invalid value for responseView.";
    return 400U;
  }
  *error = "Requested entity was not found.";
  char id[501];
  if (!queue || !femu_fn_rt_id_fits(target.ptr, target.len, sizeof(id))) return 404U;
  memcpy(id, target.ptr, target.len);
  id[target.len] = '\0';
  char name[1024];
  int count = snprintf(name, sizeof(name), "projects/%s/locations/%s/queues/%s/tasks/%s",
      rt->srv->project_id, queue->region, queue->name, id);
  if (count <= 0 || !femu_fn_rt_printed(count, sizeof(name))) return 404U;

  for (uint32_t i = rt->outbox.active_head; i < rt->outbox.active_count; i = FEMU_FN_FIFO_NEXT(&rt->outbox, i)) {
    const femu_fn_event_record_t *record = &rt->outbox.active[i];
    if (!rt_task_record_named(record, queue, femu_slice_from_cstr(id))) continue;
    femu_json_val_t task;
    if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)record->event_json, record->event_json_len),
        arena, &task) != FEMU_JSON_OK) break;
    const femu_json_val_t *url = rt_task_field(&task, "url");
    const femu_json_val_t *creation = rt_task_field(&task, "createTime");
    const femu_json_val_t *schedule = rt_task_field(&task, "scheduleTime");
    const femu_json_val_t *deadline = rt_task_field(&task, "dispatchDeadline");
    const femu_json_val_t *body = rt_task_field(&task, "body");
    if (!url || url->kind != FEMU_JSON_STRING || !creation || creation->kind != FEMU_JSON_STRING ||
        !schedule || schedule->kind != FEMU_JSON_STRING || !deadline || deadline->kind != FEMU_JSON_STRING ||
        !body || body->kind != FEMU_JSON_STRING) break;
    rt_task_strict_answer(answer, name, url->u.str_val, &task, body->u.str_val, schedule->u.str_val,
        creation->u.str_val, deadline->u.str_val, full, rt_task_field(&task, "retryConfig"), record, (femu_slice_t){0}, arena);
    return 200U;
  }
  rt_task_name_state_t held = rt_task_name_state(rt, queue, femu_slice_from_cstr(id), femu_slice_from_cstr(name));
  if (held == RT_TASK_NAME_FREE && rt_task_name_hold_ms(rt) == 0U) {
    held = rt_task_completed_name_state(rt, femu_slice_from_cstr(name), RT_TASK_IMMEDIATE_LOOKUP_MS);
  }
  uint32_t lookup = femu_fn_rt_name_lookup(held);
  if (lookup == 1U) {
    *error = "The task no longer exists, though a task with this name existed recently. "
             "The task either successfully completed or was deleted.";
  } else if (lookup == 2U) {
    *error = "Task status unavailable.";
    return 503U;
  }
  return 404U;
}

/* Copy pretty JSON into a deeper level. Its strings hold no raw line break. */
static void rt_task_indent(fn_dynbuf_t *out, const char *text, size_t length, const char *pad) {
  while (length != 0U && text[length - 1U] == '\n') length--;
  for (size_t at = 0U; at < length;) {
    size_t end = femu_fn_rt_find_byte((const uint8_t *)text, at, length, '\n');
    fn_db_append(out, text + at, end - at);
    if (end == length) return;
    fn_db_puts(out, "\n");
    fn_db_puts(out, pad);
    at = end + 1U;
  }
}

/* One entry of `failedRequests`, a google.rpc.Status under the entry's index. */
static void rt_task_batch_failure(fn_dynbuf_t *failed, size_t index, uint16_t status, const char *message, size_t length) {
  fn_db_printf(failed, "%s\n      \"%zu\": {\n        \"code\": %u,\n        \"message\": ", failed->len != 0U ? "," : "",
               index, (unsigned)femu_fn_rt_rpc_code(status));
  fn_db_put_json_str(failed, message, length);
  fn_db_puts(failed, "\n      }");
}

/* The entries of a batch request, checked before the first one changes anything. 0 when the batch can run. */
static uint16_t rt_task_batch_check(const femu_json_val_t *request, bool create, const char *parent, femu_arena_t *arena,
                                    const femu_fn_def_t *queue, const femu_json_val_t **entries, fn_dynbuf_t *answer,
                                    const char **error) {
  static const char *const create_fields[] = {"requests", "requestId", "parent", NULL};
  static const char *const delete_fields[] = {"names", "requestId", "parent", NULL};
  *error = "The request body must be a JSON object.";
  if (request->kind != FEMU_JSON_OBJECT) return 400U;
  if (rt_task_unknown_field(arena, answer, request, NULL, create ? create_fields : delete_fields)) {
    return answer->oom ? 500U : 400U;
  }
  const femu_json_val_t *id = rt_task_field(request, "requestId");
  if (id != NULL && id->kind != FEMU_JSON_NULL &&
      !(id->kind == FEMU_JSON_STRING &&
        (id->u.str_val.len == 0U || femu_fn_task_request_id(id->u.str_val.ptr, id->u.str_val.len)))) {
    *error = "request_id must be a UUID.";
    return 400U;
  }
  const femu_json_val_t *list = rt_task_field(request, create ? "requests" : "names");
  uint64_t count = list != NULL && list->kind == FEMU_JSON_ARRAY ? list->u.array_val.count : 0U;
  if (!femu_fn_task_batch_size(count, create ? RT_TASK_BATCH_CREATE_MAX : RT_TASK_BATCH_DELETE_MAX)) {
    *error = create ? "A batch must contain between 1 and 100 requests." : "A batch must contain between 1 and 1000 names.";
    return 400U;
  }
  *entries = list;
  size_t parent_len = strlen(parent);
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &list->u.array_val.items[i];
    if (!create) {
      femu_slice_t name = entry->kind == FEMU_JSON_STRING ? entry->u.str_val : (femu_slice_t){0};
      if (femu_fn_rt_has_prefix(name.ptr, name.len, (const uint8_t *)parent, parent_len) &&
          femu_fn_rt_has_prefix(name.ptr + parent_len, name.len - parent_len, RT_LIT("/tasks/")) &&
          femu_fn_task_strict_id_valid(femu_slice_from_bytes(name.ptr + parent_len + 7U, name.len - parent_len - 7U))) continue;
      *error = "Every task name of a batch must name a task of the queue in the request.";
      return 400U;
    }
    const femu_json_val_t *own = rt_task_field(entry, "parent");
    if (entry->kind != FEMU_JSON_OBJECT ||
        (own != NULL && !(own->kind == FEMU_JSON_STRING &&
                          femu_fn_rt_bytes_eq(own->u.str_val.ptr, own->u.str_val.len, (const uint8_t *)parent, parent_len)))) {
      *error = "Every request of a batch must be a task for the queue in the request.";
      return 400U;
    }
    char base[32];
    rt_task_fields_t fields;
    (void)snprintf(base, sizeof(base), "requests[%zu]", i);
    uint16_t failure = rt_task_strict_fields(queue, entry, base, arena, &fields, answer, error);
    if (failure != 0U) return failure;
  }
  return 0U;
}

static void rt_task_operation_drop(femu_fn_runtime_t *rt) {
  rt_task_operation_t *oldest = &rt->task_operations[rt->task_operation_head];
  rt->task_operation_bytes -= oldest->length;
  free(oldest->text);
  *oldest = (rt_task_operation_t){0};
  rt->task_operation_head = femu_fn_rt_ring_slot(rt->task_operation_head, 1U, RT_TASK_OPERATIONS);
  rt->task_operation_count--;
}

static void rt_task_operations_clear(femu_fn_runtime_t *rt) {
  while (rt->task_operation_count != 0U) rt_task_operation_drop(rt);
}

/* The JSON of the newest operation `id` below `scope`, a queue's name or the name of a location. */
static bool rt_task_operation_find(const femu_fn_runtime_t *rt, femu_slice_t scope, bool queue, femu_slice_t id,
                                   femu_slice_t *json) {
  for (uint32_t i = rt->task_operation_count; i-- > 0U;) {
    const rt_task_operation_t *kept = &rt->task_operations[femu_fn_rt_ring_slot(rt->task_operation_head, i, RT_TASK_OPERATIONS)];
    const uint8_t *text = (const uint8_t *)kept->text;
    if (!femu_fn_rt_bytes_eq(text, queue ? kept->queue : kept->location, scope.ptr, scope.len) ||
        !femu_fn_rt_ascii_ieq(text + kept->queue, RT_TASK_OPERATION_ID, id.ptr, id.len)) continue;
    size_t head = kept->queue + RT_TASK_OPERATION_ID;
    *json = femu_slice_from_bytes(text + head, kept->length - head);
    return true;
  }
  return false;
}

/* Keep an operation in place of the oldest ones. Its batch has run, so one that cannot be kept is still answered. */
static void rt_task_operation_keep(femu_fn_runtime_t *rt, femu_slice_t queue, size_t location,
                                   const char id[RT_TASK_OPERATION_ID + 1], femu_slice_t json) {
  size_t head = queue.len + RT_TASK_OPERATION_ID;
  uint64_t length;
  char *text = femu_fn_rt_add_bytes(head, json.len, &length) ? malloc((size_t)length) : NULL;
  if (text == NULL) return;
  memcpy(text, queue.ptr, queue.len);
  memcpy(text + queue.len, id, RT_TASK_OPERATION_ID);
  memcpy(text + head, json.ptr, json.len);
  while (rt->task_operation_count != 0U &&
         femu_fn_rt_name_evicts(rt->task_operation_count, RT_TASK_OPERATIONS, length, rt->task_operation_bytes,
                                RT_TASK_OPERATION_BYTES)) rt_task_operation_drop(rt);
  uint32_t slot = femu_fn_rt_ring_slot(rt->task_operation_head, rt->task_operation_count, RT_TASK_OPERATIONS);
  rt->task_operations[slot] = (rt_task_operation_t){text, location, queue.len, (size_t)length};
  rt->task_operation_count++;
  rt->task_operation_bytes += length;
}

/* Production answers `tasks:batchCreate` and `tasks:batchDelete` with a long-running operation. Nothing here outlives the
 * request, so the operation is already done. Entries succeed or fail on their own. A repeated `requestId` runs nothing and
 * gets the first operation back. */
static uint16_t rt_task_batch(femu_fn_runtime_t *rt, const femu_fn_def_t *queue, const femu_json_val_t *request, bool create,
                              femu_arena_t *arena, fn_dynbuf_t *answer, const char **error) {
  char parent[512], uuid[37], started[FEMU_RFC3339_MAX_BYTES], ended[FEMU_RFC3339_MAX_BYTES];
  int length = snprintf(parent, sizeof(parent), "projects/%s/locations/%s/queues/%s", rt->srv->project_id, queue->region, queue->name);
  if (!femu_fn_rt_printed(length, sizeof(parent))) {
    *error = "the task queue route is too long";
    return 400U;
  }
  const femu_json_val_t *entries = NULL;
  uint16_t refused = rt_task_batch_check(request, create, parent, arena, queue, &entries, answer, error);
  if (refused != 0U) return refused;
  const femu_json_val_t *id = rt_task_field(request, "requestId");
  bool identified = id != NULL && id->kind == FEMU_JSON_STRING && id->u.str_val.len != 0U;
  femu_slice_t before;
  if (identified && rt_task_operation_find(rt, femu_slice_from_cstr(parent), true, id->u.str_val, &before)) {
    fn_db_append(answer, (const char *)before.ptr, before.len);
    return 200U;
  }

  femu_i128_t now = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
  bool timed = femu_format_rfc3339(now, false, started, NULL) == FEMU_CLOCK_OK;
  size_t count = entries->u.array_val.count, failures = 0U;
  fn_dynbuf_t tasks, failed;
  fn_db_init(&tasks, 0U);
  fn_db_init(&failed, 0U);
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &entries->u.array_val.items[i];
    if (!create) {
      femu_slice_t id = femu_slice_from_bytes(entry->u.str_val.ptr + (size_t)length + 7U, entry->u.str_val.len - (size_t)length - 7U);
      if (rt_task_delete(rt, queue, id, true)) continue;
      failures++;
      rt_task_batch_failure(&failed, i, 404U, "Requested entity was not found.",
                            sizeof("Requested entity was not found.") - 1U);
      continue;
    }
    char base[32];
    const char *message = "";
    fn_dynbuf_t task;
    fn_db_init(&task, 0U);
    (void)snprintf(base, sizeof(base), "requests[%zu]", i);
    uint16_t status = rt_task_enqueue(rt, queue, entry, base, false, arena, &task, &message);
    if (status == 200U) {
      fn_db_puts(&tasks, tasks.len != 0U ? ",\n      " : "\n      ");
      rt_task_indent(&tasks, task.buf, task.len, "      ");
    } else {
      /* A detailed error is already JSON. The operation keeps its message. */
      femu_json_val_t parsed;
      const femu_json_val_t *text = NULL;
      femu_slice_t shown = femu_slice_from_cstr(message);
      if (task.len != 0U && femu_json_parse(femu_slice_from_bytes((const uint8_t *)task.buf, task.len), arena, &parsed) == FEMU_JSON_OK) {
        text = rt_task_field(rt_task_field(&parsed, "error"), "message");
      }
      if (text != NULL && text->kind == FEMU_JSON_STRING) shown = text->u.str_val;
      failures++;
      rt_task_batch_failure(&failed, i, status, (const char *)shown.ptr, shown.len);
    }
    fn_db_free(&task);
  }

  now = rt_task_schedule_clock(rt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()));
  timed = timed && femu_format_rfc3339(now, false, ended, NULL) == FEMU_CLOCK_OK;
  char seed[64];
  (void)snprintf(seed, sizeof(seed), "default-task-batch-%" PRIu64, ++rt->next_task_batch);
  femu_fn_event_id_uuid(seed, uuid);
  if (identified) memcpy(uuid, id->u.str_val.ptr, sizeof(uuid) - 1U); /* femu_fn_task_request_id checked the length. */
  const char *kind = create ? "BatchCreateTasks" : "BatchDeleteTasks";
  uint32_t outcome = femu_fn_task_batch_outcome(count, failures);
  fn_db_printf(answer, "{\n  \"name\": \"projects/%s/locations/%s/operations/%s\",\n  \"metadata\": {\n"
                       "    \"@type\": \"type.googleapis.com/google.cloud.tasks.v2.%sMetadata\"",
               rt->srv->project_id, queue->region, uuid, kind);
  if (timed) fn_db_printf(answer, ",\n    \"startTime\": \"%s\",\n    \"endTime\": \"%s\"", started, ended);
  fn_db_printf(answer, ",\n    \"state\": \"%s\"", outcome == 0U ? "SUCCEEDED" : "PARTIALLY_SUCCEEDED");
  if (outcome != 0U) {
    fn_db_puts(answer, ",\n    \"failedRequests\": {");
    fn_db_append(answer, failed.buf, failed.len);
    fn_db_puts(answer, "\n    }");
  }
  fn_db_puts(answer, "\n  },\n  \"done\": true,\n");
  if (outcome == 2U) {
    fn_db_printf(answer, "  \"error\": {\n    \"code\": 10,\n    \"message\": \"None of the requests succeeded, refer to "
                         "%sMetadata.failed_requests for individual error details\"\n  }\n}\n", kind);
  } else if (create) {
    fn_db_puts(answer, "  \"response\": {\n    \"@type\": \"type.googleapis.com/google.cloud.tasks.v2.BatchCreateTasksResponse\",\n"
                       "    \"tasks\": [");
    fn_db_append(answer, tasks.buf, tasks.len);
    fn_db_puts(answer, "\n    ]\n  }\n}\n");
  } else {
    fn_db_puts(answer, "  \"response\": {\n    \"@type\": \"type.googleapis.com/google.protobuf.Empty\"\n  }\n}\n");
  }
  answer->oom |= tasks.oom || failed.oom;
  fn_db_free(&tasks);
  fn_db_free(&failed);
  if (!answer->oom) {
    size_t location = (size_t)length - strlen(queue->name) - (sizeof("/queues/") - 1U);
    rt_task_operation_keep(rt, femu_slice_from_cstr(parent), location, uuid,
                           femu_slice_from_bytes((const uint8_t *)answer->buf, answer->len));
  }
  return 200U;
}

/* `GET projects/<p>/locations/<l>/operations/<id>`, with `segments` from the project's name on. */
static uint16_t rt_task_operation_get(const femu_fn_runtime_t *rt, const femu_slice_t *segments, fn_dynbuf_t *answer,
                                      const char **error) {
  char scope[512];
  femu_slice_t json;
  int length = snprintf(scope, sizeof(scope), "projects/%.*s/locations/%.*s", (int)segments[0].len,
                        (const char *)segments[0].ptr, (int)segments[2].len, (const char *)segments[2].ptr);
  if (!femu_fn_rt_printed(length, sizeof(scope)) ||
      !rt_task_operation_find(rt, femu_slice_from_cstr(scope), false, segments[4], &json)) {
    *error = "Requested entity was not found.";
    return 404U;
  }
  fn_db_append(answer, (const char *)json.ptr, json.len);
  return 200U;
}

static void rt_task_unserved_method(fn_dynbuf_t *out, const femu_http1_req_t *req) {
  fn_db_puts(out, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
                  "<title>Error</title>\n</head>\n<body>\n<pre>Cannot ");
  fn_db_append(out, (const char *)req->method.ptr, req->method.len);
  fn_db_puts(out, " ");
  for (size_t i = 0U; i < req->target.len; i++) {
    uint32_t entity = femu_fn_rt_html_entity(req->target.ptr[i], true);
    if (entity != 0U) fn_db_puts(out, k_html_entities[entity]);
    else fn_db_append(out, (const char *)req->target.ptr + i, 1U);
  }
  fn_db_puts(out, "</pre>\n</body>\n</html>\n");
}

static femu_product_verdict_t rt_tasks_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                               const femu_http1_req_t *req) {
  (void)ctx;
  const char *error = "Not Found";
  const char *reason = "Not Found";
  uint16_t status = 404U;
  bool json_error = false;
  bool html_error = false;
  bool strict = false;
  bool production_response = false;
  fn_dynbuf_t answer;
  fn_db_init(&answer, 0U);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    return rt_tasks_reply(srv, conn, req, 500U, "Internal Server Error", "text/plain",
                          femu_slice_from_cstr("out of memory"));
  }

  femu_slice_t stats = req->path_raw;
  stats.len = femu_fn_rt_trim_byte(stats.ptr, 0U, stats.len, '/');
  if (femu_fn_rt_bytes_eq(stats.ptr, stats.len, RT_LIT("/queueStats"))) {
    femu_arena_destroy(&arena);
    if (!femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("GET"))) {
      return rt_tasks_reply(srv, conn, req, 405U, "Method Not Allowed", "text/plain; charset=utf-8",
                            femu_slice_from_cstr("Method Not Allowed"));
    }
    rt_task_stats(srv->fn_rt, &answer);
    femu_product_verdict_t verdict = rt_tasks_reply(
        srv, conn, req, answer.oom ? 500U : 200U, answer.oom ? "Internal Server Error" : "OK", "application/json",
        answer.oom ? femu_slice_from_cstr("{}") : femu_slice_from_bytes((const uint8_t *)answer.buf, answer.len));
    fn_db_free(&answer);
    return verdict;
  }

  femu_rest_path_t path;
  uint32_t path_form = 0U;
  /* Only production serves the batches. The emulator profile knows no custom method. */
  bool batches = srv->fn_rt != NULL && rt_strict(srv->fn_rt);
  bool routed = femu_fn_rt_find_byte(req->path_raw.ptr, 0U, req->path_raw.len, '%') == req->path_raw.len &&
                femu_rest_split_and_decode_path(req->path_raw, &arena, &path) == FEMU_WIRE_OK;
  /* The Cloud Tasks clients put the API version in front of the path. firebase-admin leaves it out for an emulator. */
  bool versioned = routed && path.segment_count != 0U && femu_fn_task_api_version(path.segments[0].ptr, path.segments[0].len);
  uint32_t operation = !routed || path.segment_count == 0U ? 0U : femu_fn_task_operation_path(
      path.segment_count, versioned, path.custom_method.len != 0U, batches);
  const femu_slice_t *named = operation != 0U ? &path.segments[operation - 1U] : NULL;
  const femu_slice_t *segments = &path.segments[versioned ? 1U : 0U];
  size_t segment_count = routed ? path.segment_count - (versioned ? 1U : 0U) : 0U;
  if (named != NULL && femu_fn_rt_bytes_eq(named[0].ptr, named[0].len, RT_LIT("projects")) &&
      femu_fn_rt_bytes_eq(named[2].ptr, named[2].len, RT_LIT("locations")) &&
      femu_fn_rt_bytes_eq(named[4].ptr, named[4].len, RT_LIT("operations"))) {
    production_response = femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("GET"));
    if (production_response) {
      status = rt_task_operation_get(srv->fn_rt, named + 1, &answer, &error);
      reason = k_reasons[femu_fn_rt_status_index(status)];
    } else {
      status = 405U;
      reason = error = "Method Not Allowed";
    }
  } else if (routed &&
      (path_form = femu_fn_rt_tasks_path(segment_count,
                                         femu_fn_task_method(path.custom_method.ptr, path.custom_method.len, batches))) != 0U &&
      femu_fn_rt_bytes_eq(segments[0].ptr, segments[0].len, RT_LIT("projects")) && femu_fn_rt_bytes_eq(segments[2].ptr, segments[2].len, RT_LIT("locations")) &&
      femu_fn_rt_bytes_eq(segments[4].ptr, segments[4].len, RT_LIT("queues")) &&
      (path_form == 1U || femu_fn_rt_bytes_eq(segments[6].ptr, segments[6].len, RT_LIT("tasks")))) {
    femu_fn_runtime_t *rt = srv->fn_rt;
    strict = rt != NULL && rt_strict(rt);
    bool batch = path_form == 4U || path_form == 5U;
    bool enqueue = path_form == 2U || batch;
    bool item = path_form == 3U;
    const femu_fn_def_t *queue = NULL;
    if (rt != NULL && (batch || path.custom_method.len == 0U) && femu_fn_rt_bytes_eq(segments[1].ptr, segments[1].len, (const uint8_t *)srv->project_id, strlen(srv->project_id))) {
      for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
        const femu_fn_def_t *def = &rt->task_definitions[i];
        if (femu_fn_rt_bytes_eq(segments[3].ptr, segments[3].len, (const uint8_t *)def->region, strlen(def->region)) &&
            femu_fn_rt_bytes_eq(segments[5].ptr, segments[5].len, (const uint8_t *)def->name, strlen(def->name))) {
          queue = def;
          break;
        }
      }
    }
    femu_json_val_t parsed;
    uint32_t action = femu_fn_rt_tasks_action(item, strict, femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("GET")),
                                              femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("DELETE")), femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("POST")));
    uint32_t posted = femu_fn_rt_queue_action(enqueue, queue != NULL,
                                              rt != NULL && rt->hello_received && rt->worker_http_port != 0U);
    if (action == 1U) {
      status = rt_task_get(rt, queue, segments[7], req->query_raw, &arena, &answer, &error);
      production_response = true;
      reason = k_reasons[femu_fn_rt_status_index(status)];
    } else if (action == 2U) {
      production_response = strict;
      if (queue == NULL) {
        error = strict ? "Queue does not exist. If you just created the queue, wait at least a minute for the queue to initialize."
                       : "Tried to remove a task from a non-existent queue";
      } else {
        femu_slice_t target = segments[7];
        bool removed = false;
        if (strict) {
          if (femu_fn_rt_id_fits(target.ptr, target.len, 501U)) {
            removed = rt_task_delete(rt, queue, target, true);
          }
        } else {
          char prefix[512];
          int length = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                                rt->srv->project_id, queue->region, queue->name);
          if (length > 0 && femu_fn_rt_printed(length, sizeof(prefix))) {
            femu_mut_slice_t key = femu_fn_task_new_key(queue->name, prefix, target);
            if (key.ptr == NULL) {
              status = 503U;
              reason = "Service Unavailable";
              error = "out of memory";
            } else {
              removed = rt_task_delete(rt, queue, femu_fn_task_key_view(key), false);
              free(key.ptr);
            }
          }
        }
        if (removed) {
          fn_db_puts(&answer, strict ? "{}\n" : "{\"res\":\"OK\"}");
          status = 200U;
        } else if (status == 404U) {
          error = strict ? "Requested entity was not found." : "Tried to remove a task that doesn't exist";
        }
      }
    } else if (action == 3U) {
      rt_task_unserved_method(&answer, req);
      html_error = !answer.oom;
    } else if (action == 4U) {
      status = 405U;
      reason = error = "Method Not Allowed";
    } else if (enqueue && femu_json_parse(req->body, &arena, &parsed) != FEMU_JSON_OK) {
      status = 400U;
      reason = "Bad Request";
      error = "the request body is not JSON";
    } else if (posted == 1U) {
      error = strict ? "Queue does not exist. If you just created the queue, wait at least a minute for the queue to initialize."
                     : "Tried to queue a task from a non-existent queue";
      production_response = strict;
    } else if (posted == 2U) {
      fn_dynbuf_t message;
      fn_db_init(&message, 0U);
      fn_db_printf(&message, "no onTaskDispatched function named %.*s",
                   (int)segments[5].len, (const char *)segments[5].ptr);
      if (path.custom_method.len != 0U) {
        fn_db_printf(&message, ":%.*s", (int)path.custom_method.len, (const char *)path.custom_method.ptr);
      }
      fn_db_printf(&message, " in %.*s/%.*s", (int)segments[1].len, (const char *)segments[1].ptr,
                   (int)segments[3].len, (const char *)segments[3].ptr);
      if (!message.oom) {
        fn_db_puts(&answer, "{\"error\":");
        fn_db_put_json_str(&answer, message.buf, message.len);
        fn_db_puts(&answer, "}");
        json_error = !answer.oom;
      }
      fn_db_free(&message);
    } else if (posted == 3U) {
      fn_db_puts(&answer, "{\"taskQueueConfig\":{\"queue\":");
      fn_db_put_json_str(&answer, queue->name, strlen(queue->name));
      fn_db_puts(&answer, "}}");
      status = 200U;

    } else if (posted == 4U) {
      status = 503U;
      reason = "Service Unavailable";
      error = "the functions listener is not bound, so a task queue has no default URI";
    } else {
      status = batch ? rt_task_batch(rt, queue, &parsed, path_form == 4U, &arena, &answer, &error)
                     : rt_task_enqueue(rt, queue, &parsed, NULL, !versioned, &arena, &answer, &error);
      production_response = strict;
      reason = k_reasons[femu_fn_rt_status_index(status)];
    }
  }
  if (production_response && status != 200U) {
    if (answer.len == 0U || answer.oom) {
      fn_db_free(&answer);
      fn_db_init(&answer, 0U);
      rt_task_strict_error(&answer, status, error);
    }
    json_error = !answer.oom;
  } else if (status != 200U && !html_error && !json_error) {
    /* A client library reads the reason from the JSON error, whatever the profile. */
    fn_db_free(&answer);
    fn_db_init(&answer, 0U);
    rt_task_strict_error(&answer, status, error);
    json_error = !answer.oom;
  }
  /* Production escapes HTML delimiters after rendering the strict JSON document. */
  if (production_response && !html_error && !answer.oom && answer.buf && strpbrk(answer.buf, "<>&")) {
    fn_dynbuf_t escaped;
    fn_db_init(&escaped, answer.len);
    for (size_t at = 0U; at < answer.len;) {
      size_t run = strcspn(answer.buf + at, "<>&");
      fn_db_append(&escaped, answer.buf + at, run);
      at += run;
      if (at < answer.len) fn_db_printf(&escaped, "\\u%04x", (unsigned char)answer.buf[at++]);
    }
    fn_db_free(&answer);
    answer = escaped;
    if (answer.oom) {
      status = 500U;
      reason = "Internal Server Error";
      error = "out of memory";
      json_error = false;
    }
  }
  bool success = status == 200U && !answer.oom;
  if (status == 200U && !success) {
    status = 500U;
    reason = "Internal Server Error";
    error = "out of memory";
  }
  static const char *const media[] = {"text/html; charset=utf-8", "application/json; charset=UTF-8",
                                      "application/json; charset=utf-8", "application/json",
                                      "text/plain; charset=utf-8"};
  const char *type = media[femu_fn_rt_tasks_media(html_error, production_response, success, json_error,
                                                  femu_fn_rt_bytes_eq(req->method.ptr, req->method.len, RT_LIT("DELETE")))];
  femu_product_verdict_t verdict = rt_tasks_reply(
      srv, conn, req, status, success ? "OK" : reason, type,
      success || json_error || html_error ? femu_slice_from_bytes((const uint8_t *)answer.buf, answer.len) : femu_slice_from_cstr(error));
  fn_db_free(&answer);
  femu_arena_destroy(&arena);
  return verdict;
}

const femu_product_ops_t femu_tasks_product_ops = {
    .name = "tasks",
    .max_body_bytes = 100U * 1024U,
    .strict_max_body_bytes = 4U * 1024U * 1024U,
    .on_request = rt_tasks_request,
};

/* `first` is the first queue of the function. A function in several regions has one queue of its name in each. */
static void rt_run_tasks_now(femu_fn_runtime_t *rt, uint32_t first, femu_conn_t *conn,
                             const femu_http1_req_t *req, const femu_json_val_t *body) {
  const femu_fn_def_t *queue = &rt->task_definitions[first];
  const femu_json_val_t *task = rt_task_field(body, "task");
  femu_slice_t id = {0};
  if (task != NULL && task->kind != FEMU_JSON_NULL) {
    if (task->kind != FEMU_JSON_STRING || task->u.str_val.len == 0U) {
      femu_server_send_conn_json(rt->srv, conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : task must be a non-empty string\"}}", req->keep_alive);
      return;
    }
    id = task->u.str_val;
  }

  fn_dynbuf_t response;
  fn_db_init(&response, 6U * sizeof(queue->name) + 64U);
  if (response.oom) {
    femu_server_send_conn_json(rt->srv, conn, 503U, "Service Unavailable",
        "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", req->keep_alive);
    return;
  }
  uint32_t released = 0U;
  for (uint32_t i = first; i < rt->task_definition_count; i++) {
    const femu_fn_def_t *regional = &rt->task_definitions[i];
    if (strcmp(regional->name, queue->name) != 0) continue;
    femu_slice_t wanted = id;
    /* Only strict tasks require a canonical name. An emulator selector can name a single alias. */
    if (id.ptr != NULL && rt_strict(rt)) {
      char prefix[512];
      int length = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/queues/%s/tasks/",
                            rt->srv->project_id, regional->region, regional->name);
      if (length > 0 && femu_fn_rt_printed(length, sizeof(prefix)) && id.len > (size_t)length &&
          femu_fn_rt_has_prefix(id.ptr, id.len, (const uint8_t *)prefix, (size_t)length)) {
        wanted.ptr += length;
        wanted.len -= (size_t)length;
      }
    }
    released += femu_fn_outbox_run_tasks_now(&rt->outbox, i, wanted);
  }
  if (released == 0U && id.ptr != NULL) {
    femu_server_send_conn_json(rt->srv, conn, 404U, "Not Found",
        "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no pending task with that id\"}}", req->keep_alive);
  } else {
    fn_db_printf(&response, "{\"released\":%u,\"function\":", released);
    fn_db_put_json_str(&response, queue->name, strlen(queue->name));
    fn_db_puts(&response, "}");
    if (released != 0U) femu_fn_runtime_tick(rt);
    femu_server_send_conn_json(rt->srv, conn, 200U, "OK", response.buf, req->keep_alive);
  }
  fn_db_free(&response);
}

/* The error text itself quotes the raw name. The enclosing JSON string then quotes that text. */
static void rt_run_name_refusal(femu_fn_runtime_t *rt, femu_conn_t *conn, bool ka, femu_slice_t name, bool known) {
  fn_dynbuf_t message, answer;
  fn_db_init(&message, 0U);
  fn_db_init(&answer, 0U);
  fn_db_puts(&message, known ? "INVALID_ARGUMENT : function " : "INVALID_ARGUMENT : unknown function ");
  fn_db_put_json_str(&message, (const char *)name.ptr, name.len);
  if (known) fn_db_puts(&message, " is not scheduled");
  fn_db_puts(&answer, "{\"error\":{\"code\":400,\"message\":");
  fn_db_put_json_str(&answer, message.buf, message.len);
  fn_db_puts(&answer, "}}");
  if (message.oom || answer.oom) {
    femu_server_send_conn_json(rt->srv, conn, 503U, "Service Unavailable",
        "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
  } else {
    femu_server_send_conn_json(rt->srv, conn, 400U, "Bad Request", answer.buf, ka);
  }
  fn_db_free(&answer);
  fn_db_free(&message);
}

/* Each generation shares one encoded payload across the entire publication. */
static bool rt_remote_event(const femu_json_val_t *data, const femu_json_val_t *context,
                            bool first, femu_arena_t *arena, femu_slice_t *out) {
  femu_json_member_t fields[7];
  size_t count = 2U;
  if (first) {
    fields[0] = (femu_json_member_t){femu_slice_from_cstr("context"), context};
    fields[1] = (femu_json_member_t){femu_slice_from_cstr("data"), data};
  } else {
    /* All six allowed context keys sort after "data". */
    bool object = context->kind == FEMU_JSON_OBJECT;
    count = femu_fn_remote_fields(object, object ? context->u.object_val.count : 0U);
    if (!count) return false;
    fields[0] = (femu_json_member_t){femu_slice_from_cstr("data"), data};
    for (size_t i = 1U; i < count; i++) fields[i] = context->u.object_val.members[i - 1U];
  }
  femu_json_val_t event = {.kind = FEMU_JSON_OBJECT, .u.object_val = {fields, count}};
  return femu_json_write(&event, arena, out) == FEMU_JSON_OK;
}

static bool rt_stage_remote(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t one, femu_slice_t two) {
  femu_i128_t at = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t now = rt_now_virtual_ms(rt);
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_REMOTE_CONFIG) continue;
    femu_slice_t event = def->generation == 1U ? one : two;
    const char *type = def->generation == 1U ? "google.firebase.remoteconfig.update"
                                             : "google.firebase.remoteconfig.remoteConfig.v1.updated";
    uint64_t metadata = femu_fn_remote_metadata((uint32_t)strlen(def->name), (uint32_t)strlen(type),
                                                (uint32_t)strlen(rt->srv->project_id));
    if (!femu_fn_outbox_stage_add(&rt->outbox, tx, def, "remoteConfig", NULL,
                                  (const char *)event.ptr, event.len, NULL, 0U, now) ||
        !femu_fn_outbox_can_enqueue(&rt->outbox, tx->count, tx->bytes + metadata)) {
      return false;
    }
    tx->bytes += metadata;
    tx->items[tx->count - 1U].retained_metadata_bytes = metadata;
    rt_causal_mark_staged(tx, type, at);
  }
  return true;
}

int femu_fn_runtime_remote_update(femu_fn_runtime_t *rt, femu_slice_t one, femu_slice_t two) {
  if (!rt->outbox.background_triggers_enabled) return 0;
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  if (!rt_stage_remote(rt, &tx, one, two)) {
    femu_fn_outbox_stage_abort(&tx);
    return 429;
  }
  rt_commit_trigger_batch(rt, &tx);
  return 0;
}

static void rt_remote_publish(femu_fn_runtime_t *rt, femu_conn_t *client, const femu_http1_req_t *req,
                              femu_arena_t *arena, const femu_json_val_t *body) {
  const femu_json_val_t *v1 = femu_fn_remote_get(body, "v1Context");
  const femu_json_val_t *v2 = femu_fn_remote_get(body, "v2Context");
  bool first = false, second = false;
  for (uint32_t i = 0; i < rt->registry.count; i++) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    if (def->kind != FEMU_FN_TRIG_REMOTE_CONFIG) continue;
    if (def->generation == 1U) first = true;
    else second = true;
  }
  if (!femu_fn_remote_valid(body, rt->srv->project_id) ||
      !femu_fn_remote_ready(first, second, v1 != NULL, v2 != NULL)) {
    femu_server_send_conn_json(rt->srv, client, 400U, "Bad Request",
        "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : Remote Config metadata or generation context is invalid\"}}",
        req->keep_alive);
    return;
  }

  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  if (rt->outbox.background_triggers_enabled) {
    const femu_json_val_t *data = femu_fn_remote_get(body, "data");
    femu_slice_t one = {0}, two = {0};
    if ((first && !rt_remote_event(data, v1, true, arena, &one)) ||
        (second && !rt_remote_event(data, v2, false, arena, &two))) {
      femu_fn_outbox_stage_abort(&tx);
      femu_server_send_conn_json(rt->srv, client, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE : the functions runtime cannot admit events\"}}", req->keep_alive);
      return;
    }
    if (!rt_stage_remote(rt, &tx, one, two)) {
      femu_fn_outbox_stage_abort(&tx);
      femu_server_send_conn_json(rt->srv, client, 429U, "Too Many Requests",
          "{\"error\":{\"code\":429,\"message\":\"RESOURCE_EXHAUSTED : the functions event queue is at capacity\"}}", req->keep_alive);
      return;
    }
  }
  char response[48];
  snprintf(response, sizeof(response), "{\"deliveries\":%u}", tx.count);
  rt_commit_trigger_batch(rt, &tx);
  femu_fn_runtime_tick(rt);
  femu_server_send_conn_json(rt->srv, client, 200U, "OK", response, req->keep_alive);
}

/* Like functions_route, strip the literal suffix without splitting or unescaping the name. */
static void rt_manual_run(femu_fn_runtime_t *rt, femu_conn_t *client_conn,
                          const femu_http1_req_t *req, femu_slice_t tail, femu_arena_t *arena) {
  bool ka = req->keep_alive;
  femu_json_val_t body = {0};
  bool remote = femu_fn_rt_bytes_eq(tail.ptr, tail.len, RT_LIT("remoteConfig:publish"));
  if (req->body.len != 0U && (remote ? femu_json_parse_preserve_number_kinds(req->body, arena, &body)
                                    : femu_json_parse(req->body, arena, &body)) != FEMU_JSON_OK) {
    femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
        "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
    return;
  }
  if (remote) {
    rt_remote_publish(rt, client_conn, req, arena, &body);
    return;
  }
  femu_slice_t name = femu_slice_from_bytes(tail.ptr, femu_fn_task_run_name_size(tail.ptr, tail.len));
  if (name.len == 0U) {
    femu_server_send_conn_json(rt->srv, client_conn, 404U, "Not Found",
        "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
    return;
  }
  for (uint32_t i = 0U; i < rt->task_definition_count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->task_definitions[i].name, strlen(rt->task_definitions[i].name))) {
      rt_run_tasks_now(rt, i, client_conn, req, &body);
      return;
    }
  }
  const femu_fn_def_t *def = NULL;
  for (uint32_t i = 0U; i < rt->registry.count; i++) {
    if (femu_fn_rt_bytes_eq(name.ptr, name.len, (const uint8_t *)rt->registry.defs[i].name, strlen(rt->registry.defs[i].name))) {
      def = &rt->registry.defs[i];
      break;
    }
  }
  if (!def || def->kind != FEMU_FN_TRIG_SCHEDULE) {
    rt_run_name_refusal(rt, client_conn, ka, name, def != NULL);
    return;
  }
  const char *fname = def->name;
  femu_scheduler_overlap_t overlap = rt_scheduler_overlap(rt);
  if (rt_schedule_rejects_overlap(rt, def, overlap)) {
    fn_dynbuf_t answer;
    fn_db_init(&answer, 256U);
    char message[FEMU_FN_REC_NAME_CAP + 96U];
    (void)snprintf(message, sizeof(message),
                   "INVALID_ARGUMENT : a run of \"%s\" is already queued or running (scheduler.overlap = %s)",
                   fname, overlap == FEMU_SCHED_OVERLAP_SKIP ? "Skip" : "Reject");
    fn_db_puts(&answer, "{\"error\":{\"code\":400,\"message\":");
    fn_db_put_json_str(&answer, message, strlen(message));
    fn_db_puts(&answer, "}}");
    femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request", answer.buf, ka);
    fn_db_free(&answer);
    return;
  }
  femu_i128_t now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  femu_ps_error_t refusal = {0};
  if (!rt_enqueue_schedule_run(rt, def, femu_fn_clock_manual(now), &refusal)) {
    bool rejected = refusal.code != FEMU_PS_OK;
    char message[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + FEMU_FN_REC_NAME_CAP + 128U];
    if (rejected) {
      snprintf(message, sizeof(message), "INVALID_ARGUMENT : %s: %s",
               femu_ps_code_name(refusal.code), femu_ps_error_message(&refusal));
      femu_ps_error_reset(&refusal);
    } else {
      snprintf(message, sizeof(message),
               "RESOURCE_EXHAUSTED : the functions event queue is at capacity; the run of \"%s\" was not enqueued", fname);
    }
    fn_dynbuf_t answer;
    fn_db_init(&answer, 256U);
    fn_db_printf(&answer, "{\"error\":{\"code\":%u,\"message\":", rejected ? 400U : 429U);
    fn_db_put_json_str(&answer, message, strlen(message));
    fn_db_puts(&answer, "}}");
    femu_server_send_conn_json(rt->srv, client_conn, rejected ? 400U : 429U,
                               rejected ? "Bad Request" : "Too Many Requests", answer.buf, ka);
    fn_db_free(&answer);
    return;
  }
  femu_fn_runtime_tick(rt);
  fn_dynbuf_t response;
  fn_db_init(&response, 96U);
  fn_db_puts(&response, "{\"enqueued\":true,\"function\":");
  fn_db_put_json_str(&response, fname, strlen(fname));
  fn_db_puts(&response, "}");
  femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK",
                             response.buf ? response.buf : "{\"enqueued\":true}", ka);
  fn_db_free(&response);
  return;
}

static void rt_control_read(femu_fn_runtime_t *rt, femu_conn_t *conn, uint8_t view, bool keep_alive) {
  if (view == FEMU_FN_VIEW_MISSING) {
    femu_server_send_conn_json(rt->srv, conn, 404U, "Not Found",
                               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", keep_alive);
    return;
  }
  fn_dynbuf_t out;
  fn_db_init(&out, 1024U);
  if (view == FEMU_FN_VIEW_STATUS) {
    rt_runtime_status(rt, &out);
  } else {
    fn_db_puts(&out, "{");
    if (view == FEMU_FN_VIEW_LOGS) rt_worker_logs_json(rt, &out, false);
    else rt_history_json(rt, &out);
    fn_db_puts(&out, "}");
  }
  uint16_t status = out.oom ? 503U : 200U;
  const char *reason = k_reasons[femu_fn_rt_status_index(status)];
  const char *body = out.oom ? "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}" : out.buf;
  if (view == FEMU_FN_VIEW_STATUS) {
    femu_server_send_conn_json(rt->srv, conn, status, reason, body, keep_alive);
  } else {
    femu_server_send_conn_diagnostic_json(rt->srv, conn, status, reason, body, keep_alive);
  }
  fn_db_free(&out);
}

/* A default wait excludes the projects registered when it started, even if ownership later changes. */
static bool rt_await_projects(const femu_session_registry_t *registry, const char *named, femu_await_project_t *rows,
                              size_t *count) {
  uint32_t scope = femu_fn_rt_await_scope(named != NULL, registry != NULL);
  if (scope == 0U) return femu_fn_await_append(rows, FEMU_SESSIONS_MAX, count, femu_slice_from_cstr(named));
  if (scope == 1U) return true;
  for (size_t i = 0U; i < femu_sessions_count(registry); i++) {
    const char *project = femu_sessions_project_at(registry, i);
    if (strcmp(project, femu_sessions_default_project(registry)) == 0) continue;
    if (!femu_fn_await_append(rows, FEMU_SESSIONS_MAX, count, femu_slice_from_cstr(project))) return false;
  }
  return true;
}

static void rt_await_unknown(femu_server_t *srv, femu_conn_t *conn, femu_slice_t session, bool valid_name, bool ka) {
  fn_dynbuf_t message, body;
  fn_db_init(&message, 128U);
  fn_db_init(&body, 192U);
  fn_db_puts(&message, "NOT_FOUND : unknown session");
  if (valid_name) {
    fn_db_puts(&message, " ");
    fn_db_put_json_str(&message, (const char *)session.ptr, session.len);
  }
  fn_db_puts(&body, "{\"error\":{\"code\":404,\"message\":");
  if (!message.oom) fn_db_put_json_str(&body, message.buf, message.len);
  fn_db_puts(&body, "}}");
  if (message.oom || body.oom) {
    femu_server_send_conn_json(srv, conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
  } else {
    femu_server_send_conn_json(srv, conn, 404U, "Not Found", body.buf, ka);
  }
  fn_db_free(&message);
  fn_db_free(&body);
}

void femu_fn_await_idle(femu_server_t *srv, femu_conn_t *client_conn, const femu_http1_req_t *req, femu_slice_t session) {
  bool ka = req->keep_alive;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
    return;
  }
  uint64_t timeout_ms = 30000ULL;
  femu_fn_await_options_t options = {.all = true};
  femu_json_val_t jb;
  if (req->body.len > 0U && femu_json_parse(req->body, &arena, &jb) != FEMU_JSON_OK) {
    femu_arena_destroy(&arena);
    femu_server_send_conn_json(srv, client_conn, 400U, "Bad Request",
                               "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
    return;
  }
  bool named = !femu_slice_eq(session, femu_slice_from_cstr("default"));
  bool valid_name = session.len != 0U && femu_fn_rt_find_byte(session.ptr, 0U, session.len, '/') == session.len;
  const char *project = named && valid_name && srv->sessions != NULL ? femu_sessions_project(srv->sessions, session) : NULL;
  if (named && project == NULL) {
    femu_arena_destroy(&arena);
    rt_await_unknown(srv, client_conn, session, valid_name, ka);
    return;
  }
  if (req->body.len > 0U) {
    uint32_t err = femu_fn_await_decode(rt_task_field(&jb, "scope"), rt_task_field(&jb, "includeBroker"),
                                        rt_task_field(&jb, "compact"), &options);
    if (err != 0U) {
      const char *message = err == 1U
        ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : scope must be all or runnable\"}}"
        : err == 2U
        ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : includeBroker must be a boolean\"}}"
        : "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : compact must be a boolean\"}}";
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(srv, client_conn, 400U, "Bad Request", message, ka);
      return;
    }
    const femu_json_val_t *timeout = rt_task_field(&jb, "timeoutSeconds");
    if (timeout != NULL) {
      double seconds = 30.0;
      if (timeout->kind == FEMU_JSON_INT64) seconds = (double)timeout->u.int64_val;
      if (timeout->kind == FEMU_JSON_UINT64) seconds = (double)timeout->u.uint64_val;
      if (timeout->kind == FEMU_JSON_DOUBLE) seconds = timeout->u.double_val;
      timeout_ms = seconds <= 0.0 ? 0ULL : seconds >= 600.0 ? 600000ULL : (uint64_t)(seconds * 1000.0);
    }
  }
  femu_arena_destroy(&arena);

  femu_await_project_t projects[FEMU_SESSIONS_MAX];
  client_conn->await_idle_project_count = 0U;
  if (options.broker && !rt_await_projects(srv->sessions, project, projects, &client_conn->await_idle_project_count)) {
    femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
    return;
  }
  if (!named) femu_fn_runtime_tick(srv->fn_rt);
  client_conn->await_idle_named = named;
  client_conn->await_idle_scope_all = options.all;
  client_conn->await_idle_compact = options.compact;
  client_conn->await_idle_include_broker = options.broker;
  client_conn->await_idle_keep_alive = ka;
  rt_await_broker_t broker;
  bool idle = rt_await_settled(srv, client_conn, projects, timeout_ms == 0ULL, &broker);
  uint32_t action = femu_fn_rt_wait_action(idle, timeout_ms == 0ULL, client_conn->await_idle_project_count);
  if (action == 0U) {
    rt_reply_await_idle(srv, client_conn, idle, &broker);
    return;
  }
  /* Immediate replies never allocate a retained scope. Only suspended waits own a copy. */
  if (action == 2U) {
    uint64_t bytes;
    bool fits = femu_fn_rt_array_size(client_conn->await_idle_project_count, sizeof(projects[0]), SIZE_MAX, &bytes);
    client_conn->await_idle_projects = fits ? malloc((size_t)bytes) : NULL;
    if (client_conn->await_idle_projects == NULL) {
      femu_server_send_conn_json(srv, client_conn, 503U, "Service Unavailable",
                                 "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE\"}}", ka);
      return;
    }
    memcpy(client_conn->await_idle_projects, projects, bytes);
  }
  client_conn->paused_await_idle = true;
  client_conn->await_idle_deadline_mono_ms = rt_mono_ms() + timeout_ms;
  femu_server_sync_conn_events(srv, client_conn);
}

static const char *rt_publish_message_error(const femu_json_val_t *message) {
  if (message->kind != FEMU_JSON_OBJECT) return "each message must be an object";
  const femu_json_val_t *data = femu_json_object_get(message, femu_slice_from_cstr("data"));
  if (data != NULL && data->kind != FEMU_JSON_NULL) {
    if (data->kind != FEMU_JSON_STRING) return "data must be a base64 string";
    femu_slice_t value = data->u.str_val;
    size_t body = femu_fn_rt_trim_byte(value.ptr, 0U, value.len, '=');
    if (!femu_fn_data_length(value.len, value.len - body)) return "data must be base64";
    if (!femu_fn_rt_base64_text(value.ptr, body)) return "data must be base64";
  }
  const femu_json_val_t *key = femu_json_object_get(message, femu_slice_from_cstr("orderingKey"));
  if (key != NULL && key->kind != FEMU_JSON_NULL &&
      !femu_fn_order_key(key->kind == FEMU_JSON_STRING, key->kind == FEMU_JSON_STRING ? key->u.str_val.len : 0U))
    return "orderingKey must be a string of at most 1024 bytes";
  const femu_json_val_t *attrs = femu_json_object_get(message, femu_slice_from_cstr("attributes"));
  if (attrs != NULL && attrs->kind != FEMU_JSON_NULL) {
    if (attrs->kind != FEMU_JSON_OBJECT) return "attributes must be an object of strings";
    for (size_t i = 0U; i < attrs->u.object_val.count; i++) {
      if (attrs->u.object_val.members[i].value->kind != FEMU_JSON_STRING)
        return "attributes must be an object of strings";
    }
  }
  return NULL;
}

static const char *rt_trigger_topic(femu_fn_runtime_t *rt, const femu_fn_def_t *def,
                                    char scheduled[FEMU_PS_MAX_ID_LEN + 1U], bool *topic_only) {
  *topic_only = false;
  uint32_t source = femu_fn_rt_topic_source(def->kind, femu_ps_schedule_resources(rt_strict(rt), def->generation));
  if (source == 1U) return def->pubsub_topic;
  if (source == 0U) return NULL;
  *topic_only = source == 2U;
  _Static_assert(sizeof("firebase-schedule--") + sizeof(def->name) + sizeof(def->region) <= FEMU_PS_MAX_ID_LEN + 1U,
                 "A scheduled topic must fit without truncation");
  snprintf(scheduled, FEMU_PS_MAX_ID_LEN + 1U, "firebase-schedule-%s%s%s", def->name,
           *topic_only ? "-" : "", *topic_only ? def->region : "");
  return scheduled;
}

static const char *rt_matching_topic(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_slice_t topic,
                                     char scheduled[FEMU_PS_MAX_ID_LEN + 1U]) {
  bool regional;
  const char *id = rt_trigger_topic(rt, def, scheduled, &regional);
  if (id == NULL || (def->kind == FEMU_FN_TRIG_SCHEDULE && !regional)) return NULL;
  return femu_slice_eq(topic, femu_slice_from_cstr(id)) ? id : NULL;
}

static bool rt_stage_topic(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t topic,
                           const char *msg_id, femu_slice_t data_str, femu_slice_t attrs_json,
                           const femu_slice_t *ordering, const char *pub_time, uint64_t now_ms, femu_i128_t now_ns,
                           bool include_schedules) {
  for (uint32_t fi = 0U; fi < rt->registry.count; fi++) {
    const femu_fn_def_t *def = &rt->registry.defs[fi];
    if (!include_schedules && def->kind == FEMU_FN_TRIG_SCHEDULE) continue;
    char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
    const char *topic_id = rt_matching_topic(rt, def, topic, scheduled);
    if (topic_id == NULL) continue;

    char sub_id[256];
    uint8_t naming = femu_fn_subscription_generation(rt_strict(rt), def->generation);
    femu_fn_pubsub_subscription_id(
        rt->srv->project_id, def->region, def->name, naming, topic_id, sub_id, sizeof(sub_id));

    fn_dynbuf_t ce;
    fn_db_init(&ce, femu_fn_rt_allocation_hint(data_str.len, attrs_json.len, 512U, SIZE_MAX));
    fn_db_printf(&ce,
                 "{\"specversion\":\"1.0\",\"id\":\"%s\","
                 "\"source\":\"//pubsub.googleapis.com/projects/%s/topics/%s\","
                 "\"type\":\"google.cloud.pubsub.topic.v1.messagePublished\","
                 "\"time\":\"%s\",\"data\":{\"message\":{\"messageId\":\"%s\",\"data\":",
                 msg_id,
                 rt->srv->project_id,
                 topic_id,
                 pub_time,
                 msg_id);
    fn_db_put_json_str(&ce, (const char *)data_str.ptr, data_str.len);
    fn_db_puts(&ce, ",\"attributes\":");
    fn_db_append(&ce, (const char *)attrs_json.ptr, attrs_json.len);
    fn_db_printf(&ce, ",\"publishTime\":\"%s\"", pub_time);
    if (ordering != NULL) {
      fn_db_puts(&ce, ",\"orderingKey\":");
      fn_db_put_json_str(&ce, (const char *)ordering->ptr, ordering->len);
    }
    fn_db_printf(&ce, "},\"subscription\":\"projects/%s/subscriptions/%s\"}}", rt->srv->project_id, sub_id);
    bool ok = !ce.oom &&
              femu_fn_outbox_stage_add(
                  &rt->outbox, tx, def, "pubsub", msg_id, ce.buf, ce.len, NULL, 0U, now_ms);
    fn_db_free(&ce);
    const char *type = "google.cloud.pubsub.topic.v1.messagePublished";
    uint64_t metadata = femu_ps_event_metadata((uint32_t)strlen(def->name), (uint32_t)strlen(type), (uint32_t)topic.len);
    if (!ok || !femu_fn_outbox_can_enqueue(&rt->outbox, tx->count, tx->bytes + metadata))
      return false;
    tx->bytes += metadata;
    if (ordering && ordering->len) {
      femu_fn_ordering_t *key = &tx->items[tx->count - 1U].ordering;
      if (ordering->len > 1024U) return false;
      key->bytes = malloc(ordering->len);
      if (!key->bytes) return false;
      memcpy(key->bytes, ordering->ptr, ordering->len);
      key->len = (uint32_t)ordering->len;
    }
    tx->items[tx->count - 1U].retained_metadata_bytes = metadata;
    rt_causal_mark_staged(tx, type, now_ns);
  }
  return true;
}

static bool rt_publish_schedule(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_fn_schedule_time_t schedule,
                                femu_ps_service_t *svc, const char *message_id, femu_fn_outbox_tx_t *tx,
                                femu_ps_error_t *err) {
  char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
  bool regional;
  const char *id = rt_trigger_topic(rt, def, scheduled, &regional);
  if (!regional || id == NULL) return false;
  femu_slice_t topic = femu_slice_from_cstr(id);
  femu_ps_name_t name;
  char full[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//topics/")];
  if (!femu_ps_topic_name_new(femu_slice_from_cstr(rt->srv->project_id), topic, &name, err) ||
      !femu_ps_name_format(&name, "topics", full, sizeof(full))) return false;
  femu_ps_attr_t attr = {.key = femu_slice_from_cstr("scheduled"), .value = femu_slice_from_cstr("true")};
  femu_ps_message_t message = {.attrs = &attr, .attr_count = 1U};
  femu_slice_t chosen = femu_slice_from_cstr(message_id);
  int64_t at = femu_fn_rt_clamp_instant(schedule.at.hi, schedule.at.lo);
  femu_ps_prepared_t *batch = NULL;
  if (!femu_ps_prepare_publish(svc->reg, femu_slice_from_cstr(full), &message, 1U, &chosen, FEMU_PS_USER_PUBLISH, at, &batch, err))
    return false;
  char time[40];
  femu_i128_t delivered = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  rt_format_rfc3339_ms_cut(delivered, time);
  /* The job already owns a reservation. Only its ordinary subscribers need a second delivery. */
  bool ok = !rt->outbox.background_triggers_enabled ||
            rt_stage_topic(rt, tx, topic, message_id, femu_slice_from_cstr(""),
                           femu_slice_from_cstr("{\"scheduled\":\"true\"}"), NULL, time, schedule.now_ms, delivered, false);
  if (ok) ok = femu_ps_commit_prepared(svc->reg, batch, at, NULL, err);
  femu_ps_prepared_free(batch);
  return ok;
}

static bool rt_stage_public_message(femu_fn_runtime_t *rt, femu_fn_outbox_tx_t *tx, femu_slice_t topic,
                                    const femu_ps_stored_t *stored, const char *time, uint64_t ms, femu_i128_t ns) {
  char id[32];
  if (!femu_fn_rt_message_id(stored->message_id.ptr, stored->message_id.len, (uint8_t *)id, sizeof(id))) return false;
  const femu_ps_message_t *message = &stored->message;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  femu_slice_t encoded;
  fn_dynbuf_t attrs;
  fn_db_init(&attrs, 128U);
  fn_db_puts(&attrs, "{");
  for (size_t i = 0U; i < message->attr_count; i++) {
    const femu_ps_attr_t *attr = &message->attrs[i];
    if (i != 0U) fn_db_puts(&attrs, ",");
    fn_db_put_json_str(&attrs, (const char *)attr->key.ptr, attr->key.len);
    fn_db_puts(&attrs, ":");
    fn_db_put_json_str(&attrs, (const char *)attr->value.ptr, attr->value.len);
  }
  fn_db_puts(&attrs, "}");
  const femu_slice_t *key = message->ordering_key.len ? &message->ordering_key : NULL;
  bool ok = !attrs.oom && femu_base64_std_encode(message->data, &arena, &encoded) == FEMU_CRYPTO_OK &&
            rt_stage_topic(rt, tx, topic, id, encoded, femu_slice_from_bytes((const uint8_t *)attrs.buf, attrs.len),
                           key, time, ms, ns, true);
  fn_db_free(&attrs);
  femu_arena_destroy(&arena);
  return ok;
}

/* No broker state changes until every function has reserved space. Outbox commit cannot fail. */
static bool rt_publish_prepared(void *ctx, femu_ps_registry_t *reg, femu_slice_t name,
                                const femu_ps_prepared_t *batch, int64_t logical,
                                femu_ps_published_t *out, femu_ps_error_t *err) {
  femu_fn_runtime_t *rt = ctx;
  femu_slice_t project, topic;
  bool local = femu_ps_name_split(name, "topics", &project, &topic) &&
               femu_slice_eq(project, femu_slice_from_cstr(rt->srv->project_id));
  bool subscribed = false;
  if (local) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      const femu_fn_def_t *def = &rt->registry.defs[i];
      char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
      if (rt_matching_topic(rt, def, topic, scheduled) != NULL) {
        subscribed = true;
        break;
      }
    }
  }
  if (!femu_ps_stage_events(rt->outbox.background_triggers_enabled, local, subscribed))
    return femu_ps_commit_prepared(reg, batch, logical, out, err);

  femu_i128_t ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
  uint64_t ms = rt_now_virtual_ms(rt);
  char time[40];
  rt_format_rfc3339_ms_cut(ns, time);
  femu_fn_outbox_tx_t tx;
  femu_fn_outbox_stage_begin(&tx);
  size_t count;
  femu_ps_stored_t *const *records = femu_ps_prepared_messages(batch, &count);
  for (size_t i = 0U; i < count; i++) {
    if (!rt_stage_public_message(rt, &tx, topic, records[i], time, ms, ns)) {
      femu_fn_outbox_stage_abort(&tx);
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "Functions topic-trigger admission was exhausted");
    }
  }
  if (!femu_ps_commit_prepared(reg, batch, logical, out, err)) {
    femu_fn_outbox_stage_abort(&tx);
    return false;
  }
  rt_commit_trigger_batch(rt, &tx);
  return true;
}

bool femu_fn_runtime_handle_control_http1(femu_fn_runtime_t *rt,
                                          femu_conn_t *client_conn,
                                          const femu_http1_req_t *req) {
  if (!rt || !rt->srv || rt->shutting_down) return false;
  bool ka = req->keep_alive;
  femu_slice_t m = req->method;

  static const char functions[] = "/v1/sessions/default/functions";
  size_t offset, length;
  bool functions_path = femu_fn_rt_has_prefix(req->path_raw.ptr, req->path_raw.len, RT_LIT(functions));
  uint32_t route = femu_fn_rt_control_path(req->path_raw.ptr, req->path_raw.len, sizeof(functions) - 1U,
                                           functions_path, femu_fn_rt_bytes_eq(m.ptr, m.len, RT_LIT("GET")),
                                           femu_fn_rt_bytes_eq(m.ptr, m.len, RT_LIT("POST")), &offset, &length);
  if (route == 1U) {
    uint8_t view = femu_fn_control_view(req->path_raw.ptr + offset, length);
    rt_control_read(rt, client_conn, view, ka);
    return true;
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) return false;

  if (route == 2U) {
    femu_slice_t tail = femu_slice_from_bytes(req->path_raw.ptr + offset, length);
    rt_manual_run(rt, client_conn, req, tail, &arena);
    femu_arena_destroy(&arena);
    return true;
  }

  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  if (femu_rest_split_and_decode_path(req->path_raw, &arena, &rp) != FEMU_WIRE_OK) {
    femu_arena_destroy(&arena);
    return false;
  }

  /* 2. `POST /v1/sessions/{session}/clock:runDue` */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 4U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      rt->srv->sessions != NULL && femu_sessions_project(rt->srv->sessions, rp.segments[2]) != NULL &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("clock")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("runDue"))) {
    femu_json_val_t body = {0};
    bool valid = req->body.len == 0U || femu_json_parse_preserve_number_kinds(req->body, &arena, &body) == FEMU_JSON_OK;
    const femu_json_val_t *value = valid ? femu_json_object_get(&body, femu_slice_from_cstr("budget")) : NULL;
    int64_t budget = !value ? 1000 : value->kind == FEMU_JSON_INT64 ? value->u.int64_val : 0;
    femu_arena_destroy(&arena);
    if (!valid) {
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
      return true;
    }
    if (!femu_fn_timer_budget(budget)) {
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
          "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : budget must be 1..10000\"}}", ka);
      return true;
    }
    uint32_t refused = femu_fn_rt_drain_refusal(rt->is_python, rt->srv->functions_timers_virtual, rt->clock_report != NULL,
                                                rt->hello_received, rt->stdin_fd >= 0);
    if (refused == 1U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"virtual application timers are disabled\"}}", ka);
      return true;
    }
    if (refused == 2U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"application timer drain unavailable\"}}", ka);
      return true;
    }
    char command[144];
    snprintf(rt->clock_invocation, sizeof(rt->clock_invocation), "rundue-%" PRIu64, ++rt->clock_request);
    snprintf(command, sizeof(command), "{\"type\":\"clock:runDue\",\"invocationId\":\"%s\",\"budget\":%" PRId64 "}",
             rt->clock_invocation, budget);
    fn_dynbuf_t report;
    fn_db_init(&report, 0U);
    rt->clock_report = &report;
    rt->clock_failed = false;
    rt->waiting_clock_ran = true;
    if (rt_send_ipc_json(rt, command, strlen(command))) {
      uint64_t deadline = rt_mono_ms() + 5000ULL;
#ifdef FEMU_TEST_ALLOC_COUNTERS
      if (femu_fn_test_wait_deadline) femu_fn_test_wait_deadline(rt->stdout_fd, &deadline);
#endif
      while (!rt_is_stopping(rt) && rt->waiting_clock_ran) {
        /* Check both nonblocking pipes before deciding whether another wait is allowed. */
        rt_on_stdout_readable(rt);
        rt_on_stderr_readable(rt);
        if (!rt->waiting_clock_ran || rt_is_stopping(rt) || rt_mono_ms() >= deadline) break;
        femu_server_pump_reentrant_once(rt->srv, 5);
      }
    }
    rt->waiting_clock_ran = false;
    rt->clock_report = NULL;
    if (femu_fn_timer_success(report.oom, report.len == 0U, rt->clock_failed)) {
      femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", report.buf, ka);
    } else if (report.oom || report.len == 0U) {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable",
          "{\"error\":{\"code\":503,\"message\":\"application timer drain failed\"}}", ka);
    } else {
      femu_server_send_conn_json(rt->srv, client_conn, 503U, "Service Unavailable", report.buf, ka);
    }
    fn_db_free(&report);
    return true;
  }

  /* 3. Hub & Control background trigger toggles:
   *    `PUT /functions/disableBackgroundTriggers`, `PUT /functions/enableBackgroundTriggers`,
   *    `PUT /v1/sessions/default/functions/disableBackgroundTriggers`, `.../enableBackgroundTriggers` */
  bool is_hub_toggle =
      (rp.segment_count == 2U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("functions")) &&
       rp.custom_method.len == 0U);
  bool is_sess_toggle =
      (rp.segment_count == 5U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
       femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
       femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
       femu_slice_eq(rp.segments[3], femu_slice_from_cstr("functions")) &&
       rp.custom_method.len == 0U);
  if (femu_slice_eq(m, femu_slice_from_cstr("PUT")) && (is_hub_toggle || is_sess_toggle)) {
    femu_slice_t leaf = is_hub_toggle ? rp.segments[1] : rp.segments[4];
    if (femu_slice_eq(leaf, femu_slice_from_cstr("disableBackgroundTriggers")) ||
        femu_slice_eq(leaf, femu_slice_from_cstr("enableBackgroundTriggers"))) {
      bool enable = femu_slice_eq(leaf, femu_slice_from_cstr("enableBackgroundTriggers"));
      femu_arena_destroy(&arena);
      if (rt) {
        femu_fn_runtime_set_background_triggers(rt, enable);
      }
      femu_server_send_conn_json(
          rt->srv,
          client_conn,
          200U,
          "OK",
          enable ? "{\"enabled\":true,\"backgroundTriggersEnabled\":true}"
                 : "{\"enabled\":false,\"backgroundTriggersEnabled\":false}",
          ka);
      return true;
    }
  }

  if (!rt) {
    femu_arena_destroy(&arena);
    return false;
  }

  /* 8. `POST /v1/sessions/default/pubsub/topics/{topic}:publish` */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 6U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("pubsub")) &&
      femu_slice_eq(rp.segments[4], femu_slice_from_cstr("topics")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("publish"))) {
    femu_json_val_t jb;
    const femu_json_val_t *messages = NULL;
    if (femu_json_parse_preserve_number_kinds(req->body, &arena, &jb) == FEMU_JSON_OK)
      messages = femu_json_object_get(&jb, femu_slice_from_cstr("messages"));
    bool array = messages != NULL && messages->kind == FEMU_JSON_ARRAY;
    size_t msg_cnt = array ? messages->u.array_val.count : 0U;
    const femu_json_val_t *single_arr = array ? messages->u.array_val.items : NULL;
    const char *error = array ? NULL : "messages must be an array";
    for (size_t mi = 0U; mi < msg_cnt && error == NULL; mi++)
      error = rt_publish_message_error(&single_arr[mi]);
    femu_slice_t topic = rp.segments[5];
    if (error == NULL && !femu_fn_rt_text_within(true, topic.len, 255U)) error = "topic must be 1..=255 characters";
    if (error != NULL) {
      char reply[192];
      (void)snprintf(reply, sizeof(reply), "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : %s\"}}", error);
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request", reply, ka);
      return true;
    }
    if (msg_cnt == 0U) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", "{\"messageIds\":[]}", ka);
      return true;
    }

    /* Resolve every message before reserving IDs or staging any event. */
    uint64_t bytes;
    bool fits = femu_fn_rt_array_size(msg_cnt, sizeof(femu_slice_t), SIZE_MAX, &bytes);
    femu_slice_t *payloads = fits ? femu_arena_alloc(&arena, (size_t)bytes) : NULL;
    bool prepared = payloads != NULL;
    for (size_t mi = 0U; prepared && mi < msg_cnt; mi++) {
      const femu_json_val_t *data = femu_json_object_get(&single_arr[mi], femu_slice_from_cstr("data"));
      const femu_json_val_t *json = femu_json_object_get(&single_arr[mi], femu_slice_from_cstr("json"));
      if (femu_fn_use_json(data == NULL, data != NULL && data->kind == FEMU_JSON_NULL, json != NULL)) {
        femu_slice_t bytes;
        prepared = femu_json_write(json, &arena, &bytes) == FEMU_JSON_OK &&
                   femu_base64_std_encode(bytes, &arena, &payloads[mi]) == FEMU_CRYPTO_OK;
      } else {
        payloads[mi] = data != NULL && data->kind == FEMU_JSON_STRING ? data->u.str_val : femu_slice_from_cstr("");
      }
    }
    if (!prepared) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error",
                                 "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return true;
    }

    femu_i128_t now_ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
    char pub_time[40];
    rt_format_rfc3339_ms_cut(now_ns, pub_time);
    uint64_t now_ms = rt_now_virtual_ms(rt);

    fn_dynbuf_t resp_ids;
    fn_db_init(&resp_ids, 128U);
    fn_db_puts(&resp_ids, "{\"messageIds\":[");

    femu_fn_outbox_tx_t pub_tx;
    femu_fn_outbox_stage_begin(&pub_tx);
    uint64_t trial_seq = rt->pubsub_message_position;

    for (size_t mi = 0U; mi < msg_cnt; mi++) {
      const femu_json_val_t *mobj = &single_arr[mi];
      char msg_id[32];
      trial_seq = femu_fn_message_advance(trial_seq, rt->pubsub_message_step);
      femu_ps_message_id(femu_fn_message_counter(trial_seq), msg_id);
      if (mi > 0U) fn_db_puts(&resp_ids, ",");
      fn_db_put_json_str(&resp_ids, msg_id, strlen(msg_id));

      if (!rt->outbox.background_triggers_enabled) {
        continue;
      }

      const femu_json_val_t *jattrs = femu_json_object_get(mobj, femu_slice_from_cstr("attributes"));
      const femu_json_val_t *jord = femu_json_object_get(mobj, femu_slice_from_cstr("orderingKey"));
      femu_slice_t data_str = payloads[mi];
      femu_slice_t attrs_json = femu_slice_from_cstr("{}");
      if (jattrs && jattrs->kind == FEMU_JSON_OBJECT) {
        (void)femu_json_write(jattrs, &arena, &attrs_json);
      }

      const femu_slice_t *ordering = jord && jord->kind == FEMU_JSON_STRING ? &jord->u.str_val : NULL;
      if (!rt_stage_topic(rt, &pub_tx, topic, msg_id, data_str, attrs_json, ordering, pub_time, now_ms, now_ns, true)) {
        femu_fn_outbox_stage_abort(&pub_tx);
        fn_db_free(&resp_ids);
        femu_arena_destroy(&arena);
        femu_server_send_conn_json(
            rt->srv,
            client_conn,
            429U,
            "Too Many Requests",
            "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"EventOutbox capacity exhausted\"}}",
            ka);
        return true;
      }
    }
    fn_db_puts(&resp_ids, "]}");
    if (resp_ids.oom) {
      femu_fn_outbox_stage_abort(&pub_tx);
      fn_db_free(&resp_ids);
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
      return true;
    }
    rt_commit_trigger_batch(rt, &pub_tx);
    rt->pubsub_message_position = trial_seq;
    femu_arena_destroy(&arena);
    femu_fn_runtime_tick(rt);
    femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", resp_ids.buf, ka);
    fn_db_free(&resp_ids);
    return true;
  }

  /* 9. `POST /v1/sessions/default/appCheck:mintToken` (an RS256 App Check token for tests) */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && rp.segment_count == 4U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("sessions")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("default")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("appCheck")) &&
      femu_slice_eq(rp.custom_method, femu_slice_from_cstr("mintToken"))) {
    femu_slice_t app_id = femu_slice_from_cstr("1:000000000000:web:fireemu");
    femu_slice_t proj_id = femu_slice_from_cstr(rt->srv->project_id);
    int64_t ttl_sec = 3600;
    int64_t iat_off_sec = 0;

    if (req->body.len > 0U) {
      femu_json_val_t jb;
      if (femu_json_parse(req->body, &arena, &jb) != FEMU_JSON_OK || jb.kind != FEMU_JSON_OBJECT) {
        femu_arena_destroy(&arena);
        femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                   "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return true;
      }
      const femu_json_val_t *japp = femu_json_object_get(&jb, femu_slice_from_cstr("appId"));
      if (japp) {
        bool text = japp->kind == FEMU_JSON_STRING;
        if (!femu_fn_rt_text_within(text, text ? japp->u.str_val.len : 0U, 128U)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        app_id = japp->u.str_val;
      }
      const femu_json_val_t *jproj = femu_json_object_get(&jb, femu_slice_from_cstr("projectId"));
      if (jproj) {
        bool text = jproj->kind == FEMU_JSON_STRING;
        if (!femu_fn_rt_text_within(text, text ? jproj->u.str_val.len : 0U, 63U)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        proj_id = jproj->u.str_val;
      }
      const femu_json_val_t *jttl = femu_json_object_get(&jb, femu_slice_from_cstr("ttlSeconds"));
      if (jttl) {
        bool whole = jttl->kind == FEMU_JSON_INT64;
        if (!femu_fn_rt_week_seconds(whole, whole ? jttl->u.int64_val : 0)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        ttl_sec = jttl->u.int64_val;
      }
      const femu_json_val_t *jiatoff = femu_json_object_get(&jb, femu_slice_from_cstr("iatOffsetSeconds"));
      if (jiatoff) {
        bool whole = jiatoff->kind == FEMU_JSON_INT64;
        if (!femu_fn_rt_week_seconds(whole, whole ? jiatoff->u.int64_val : 0)) {
          femu_arena_destroy(&arena);
          femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                     "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
          return true;
        }
        iat_off_sec = jiatoff->u.int64_val;
      }
    }

    femu_i128_t now_inst = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
    int64_t now_ms_s = rt_i128_to_epoch_ms(now_inst);
    int64_t now_sec = femu_fn_rt_floor_seconds(now_ms_s);
    int64_t iat = now_sec + iat_off_sec;
    int64_t exp = iat + ttl_sec;

    /* Signed by the App Check module with this process's RS256 key, so the token verifies exactly like one the
     * debug-token exchange issued (the app is registered on first use, in a project of its own if needed). */
    femu_slice_t jwt_tok = femu_slice_from_bytes(NULL, 0U);
    if (!femu_appcheck_mint_test_token(rt->srv->services.appcheck, proj_id, app_id, iat, exp, &arena, &jwt_tok)) {
      femu_arena_destroy(&arena);
      femu_server_send_conn_json(rt->srv, client_conn, 400U, "Bad Request",
                                 "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"the App Check "
                                 "registry refused this app or project\"}}",
                                 ka);
      return true;
    }

    fn_dynbuf_t out;
    fn_db_init(&out, femu_fn_rt_allocation_hint(jwt_tok.len, app_id.len, 128U, SIZE_MAX));
    fn_db_puts(&out, "{\"token\":");
    fn_db_put_json_str(&out, (const char *)jwt_tok.ptr, jwt_tok.len);
    fn_db_puts(&out, ",\"appId\":");
    fn_db_put_json_str(&out, (const char *)app_id.ptr, app_id.len);
    fn_db_printf(&out, ",\"ttl\":\"%" PRId64 "s\",\"expireTimeMs\":%" PRId64 "}", ttl_sec, exp * 1000);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json(rt->srv, client_conn, 200U, "OK", out.buf ? out.buf : "{}", ka);
    fn_db_free(&out);
    return true;
  }

  femu_arena_destroy(&arena);
  return false;
}

static bool rt_locate_runner_script(const char *override_path, bool supervised, char *out_buf, size_t out_cap) {
  if (override_path && override_path[0] != '\0') {
    if (access(override_path, R_OK) == 0) {
      char *rp = realpath(override_path, NULL);
      if (rp) {
        snprintf(out_buf, out_cap, "%s", rp);
        free(rp);
        return true;
      }
    }
    return false;
  }
  femu_runner_location_t runner;
  femu_find_runner(&runner, supervised);
  if (!runner.source || !femu_fn_rt_printed((int64_t)strlen(runner.path), out_cap))
    return false;
  strcpy(out_buf, runner.path);
  return true;
}

static bool rt_read_configured_manifest(const char *path, fn_dynbuf_t *text, char *err, size_t err_cap) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) {
    snprintf(err, err_cap, "functions manifest %s: %s", path, strerror(errno));
    return false;
  }
  fn_db_init(text, 4096U);
  char chunk[4096];
  size_t size;
  while (!text->oom && (size = fread(chunk, 1U, sizeof(chunk), file)) != 0U) {
    if (!femu_fn_rt_items_fit(text->len, size, 1U, FEMU_FN_MAX_FRAME_BYTES)) {
      snprintf(err, err_cap, "functions manifest %s: file too large", path);
      fclose(file);
      return false;
    }
    fn_db_append(text, chunk, size);
  }
  bool ok = !text->oom && !ferror(file);
  if (!ok) snprintf(err, err_cap, "functions manifest %s: could not read content", path);
  fclose(file);
  return ok;
}

/* The broker remains private until startup succeeds. Server teardown discards any partial registry on failure. */
static bool rt_provision_pubsub(femu_fn_runtime_t *rt, char *err_buf, size_t err_cap) {
  femu_ps_service_t *svc = femu_ps_port_service(rt->srv);
  if (svc == NULL) return true;
  femu_slice_t project = femu_slice_from_cstr(rt->srv->project_id);
  femu_ps_error_t err = {0};
  for (uint32_t i = 0U; i < rt->registry.count; ++i) {
    const femu_fn_def_t *def = &rt->registry.defs[i];
    char scheduled[FEMU_PS_MAX_ID_LEN + 1U];
    bool topic_only;
    const char *topic_id = rt_trigger_topic(rt, def, scheduled, &topic_only);
    if (topic_id == NULL) continue;

    femu_ps_name_t topic_name;
    char topic[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//topics/")];
    if (!femu_ps_topic_name_new(project, femu_slice_from_cstr(topic_id), &topic_name, &err) ||
        !femu_ps_name_format(&topic_name, "topics", topic, sizeof(topic))) goto fail;
    femu_ps_topic_t target = {.name = femu_slice_from_cstr(topic)};
    bool exists = femu_ps_registry_topic_exists(svc->reg, target.name);
    if (topic_only) {
      if (!exists && !femu_ps_registry_create_topic(svc->reg, &target, &err)) goto fail;
      continue;
    }

    char id[FEMU_PS_MAX_ID_LEN + 1U];
    uint8_t naming = femu_fn_subscription_generation(rt_strict(rt), def->generation);
    femu_fn_pubsub_subscription_id(rt->srv->project_id, def->region, def->name, naming, topic_id, id, sizeof(id));
    femu_ps_name_t sub_name;
    char subscription[FEMU_PS_MAX_PROJECT_LEN + FEMU_PS_MAX_ID_LEN + sizeof("projects//subscriptions/")];
    if (!femu_ps_subscription_name_new(project, femu_slice_from_cstr(id), &sub_name, &err) ||
        !femu_ps_name_format(&sub_name, "subscriptions", subscription, sizeof(subscription))) goto fail;
    femu_ps_subscription_config_t config = {.name = femu_slice_from_cstr(subscription), .topic = target.name,
                                             .ack_deadline_seconds = FEMU_PS_DEFAULT_ACK_DEADLINE_SECONDS};
    femu_slice_t existing = femu_ps_registry_reported_topic(svc->reg, config.name);
    uint8_t action = femu_ps_provision_action(exists, existing.len != 0U, femu_slice_eq(existing, target.name));
    if (action == FEMU_PS_PROVISION_CONFLICT) {
      femu_ps_fail(&err, FEMU_PS_FAILED_PRECONDITION, "subscription already targets a different topic");
      goto fail;
    }
    if (action == FEMU_PS_PROVISION_BOTH && !femu_ps_registry_create_topic(svc->reg, &target, &err)) goto fail;
    if (action != FEMU_PS_PROVISION_REUSE && !femu_ps_registry_create_subscription(svc->reg, &config, &err)) goto fail;
    if (!femu_ps_registry_mark_function_subscription(svc->reg, config.name, &err)) goto fail;
    continue;

  fail:
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "function %s cannot provision Pub/Sub topic %s: %s",
                                    def->name, topic_id, err.message ? err.message : "out of memory");
    femu_ps_error_reset(&err);
    return false;
  }
  return true;
}

femu_fn_runtime_t *femu_fn_runtime_create(femu_server_t *srv,
                                          const char *functions_dir,
                                          const struct femu_fn_codebase *codebases, size_t codebase_count,
                                          const char *runtime,
                                          const char *ignore,
                                          const char *runner_script_override,
                                          char *const *runner,
                                          const char *manifest_path,
                                          const uint64_t *message_seed,
                                          char *err_buf,
                                          size_t err_cap) {
  if (!srv || (codebase_count && !codebases) || !functions_dir || functions_dir[0] == '\0') return NULL;

  if (codebase_count > 1 && manifest_path) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "functions.manifest requires a single selected codebase");
    return NULL;
  }
  if (!femu_functions_runtime_supported(runtime)) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "unsupported runtime %s", runtime);
    return NULL;
  }
  char *abs_dir = realpath(functions_dir, NULL);
  if (!abs_dir) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "functions directory not found: %s", functions_dir);
    return NULL;
  }

  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)calloc(1U, sizeof(femu_fn_runtime_t));
  if (!rt) {
    free(abs_dir);
    return NULL;
  }
  uint64_t seed;
  if (message_seed != NULL) seed = *message_seed;
  else if (!femu_crypto_random_bytes((uint8_t *)&seed, sizeof(seed))) {
    free(abs_dir);
    free(rt);
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "cannot initialize Functions message IDs");
    return NULL;
  }
  rt->event_seed = seed;
  uint64_t state = femu_fn_rt_message_mix(&seed);
  /* Reduce before adding two so the all-ones word cannot overflow. */
  rt->pubsub_message_step = femu_fn_rt_message_step(femu_fn_rt_message_mix(&state), FEMU_PS_MESSAGE_ID_SPAN);
  rt->pubsub_message_position = femu_fn_rt_message_mix(&state) % FEMU_PS_MESSAGE_ID_SPAN;
  rt->schedule_suffix = femu_fn_rt_message_mix(&state) % 10000000000000000ULL;
  rt->srv = srv;
  snprintf(rt->functions_dir, sizeof(rt->functions_dir), "%s", abs_dir);
  free(abs_dir);

  rt->worker_pid = -1;
  rt->worker_pgid = -1;
  rt->stdin_fd = -1;
  rt->stdout_fd = -1;
  rt->stderr_fd = -1;


  snprintf(rt->python_ignore, sizeof rt->python_ignore, "%s", ignore && *ignore ? ignore : "[]");
  rt->is_python = codebase_count <= 1 && !runner && !runner_script_override && femu_functions_python(rt->functions_dir, runtime);
  if (rt->is_python) {
    char detail[FEMU_FN_STARTUP_ERROR_CAP];
    if (!femu_python_preflight(functions_dir, runtime, &rt->python, detail, sizeof detail) ||
        !femu_find_python_runner(rt->runner_script, detail, sizeof detail)) {
      if (err_buf && err_cap) snprintf(err_buf, err_cap, "the Functions codebase \"%s\": %s", codebase_count ? codebases->name : "default", detail);
      free(rt);
      return NULL;
    }
  } else if ((runner == NULL || runner_script_override != NULL || codebase_count > 1) &&
      !rt_locate_runner_script(runner_script_override,
                               femu_fn_rt_supervises(rt->is_python, codebase_count, srv->services.profile.functions_isolation_function, runner != NULL, true),
                               rt->runner_script, sizeof(rt->runner_script))) {
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "femu_runner.mjs not found");
    free(rt);
    return NULL;
  }

  const char *script = strrchr(rt->runner_script, '/');
  /* Keep the direct HTTP transport for implicit, shared Node sources. Isolated sources
   * need the supervisor's generation watcher even without a declared codebase. */
  rt->supervise_sources = femu_fn_rt_supervises(rt->is_python, codebase_count, srv->services.profile.functions_isolation_function,
                                                runner != NULL, script && !strcmp(script + 1, "femu_runner.mjs"));
  if (!rt->is_python && !runner && srv->services.profile.functions_isolation_function &&
      script && !strcmp(script + 1, "index.mjs")) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "functions.isolation=function requires femu_runner.mjs, not index.mjs. productionExact can enable functions.isolation=function. Unset FIREEMU_RUNNER_NODE or remove --runner-script.");
    free(rt);
    return NULL;
  }
  if (femu_fn_rt_codebases_refused(codebase_count, FEMU_FN_CODEBASE_LIMIT, rt->supervise_sources)) {
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "multiple codebases require the bundled supervisor");
    free(rt);
    return NULL;
  }
  rt->source_count = codebase_count ? codebase_count : 1;
  for (size_t i = 0; i < rt->source_count; ++i) {
    const femu_fn_codebase_t *base = codebase_count ? &codebases[i] : NULL;
    const char *source = base ? base->source : functions_dir;
    const char *declared = base ? base->runtime : runtime;
    strcpy(rt->sources[i].name, base ? base->name : "default");
    snprintf(rt->sources[i].runtime, sizeof rt->sources[i].runtime, "%s", declared ? declared : "");
    if (!realpath(source, rt->sources[i].path) || !femu_functions_runtime_supported(declared)) {
      if (err_buf && err_cap) snprintf(err_buf, err_cap, "missing source or unsupported runtime for codebase %s", rt->sources[i].name);
      free(rt);
      return NULL;
    }
    rt->sources[i].python = rt->is_python || (codebase_count > 1 && !runner && femu_functions_python(source, declared));
    if (rt->sources[i].python && !rt->is_python) {
      char detail[FEMU_FN_STARTUP_ERROR_CAP] = "Python virtual timers are unavailable";
      femu_python_env_t env;
      if (srv->functions_timers_virtual || !femu_python_preflight(source, declared, &env, detail, sizeof detail) ||
          !femu_find_python_runner(rt->python_script, detail, sizeof detail)) {
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "the Functions codebase \"%s\": %s", rt->sources[i].name, detail);
        free(rt);
        return NULL;
      }
    }
    const char *patterns = base ? base->ignore : ignore;
    snprintf(rt->sources[i].ignore, sizeof rt->sources[i].ignore, "%s", patterns && *patterns ? patterns : "[]");
  }
  rt->functions_source = strdup(functions_dir);
  if (rt->functions_source == NULL) {
    free(rt);
    return NULL;
  }
  femu_fn_env_init(&rt->user_env);
  femu_fn_registry_init(&rt->registry);
  femu_fn_outbox_init(&rt->outbox);
  rt->outbox.max_records = srv->functions_max_outbox_records ? srv->functions_max_outbox_records : FEMU_FN_MAX_ACTIVE_RECORDS;
  femu_btree_init(&rt->task_tombstone_index);
  rt->outbox.task_name_retired = rt_task_record_retired_name;
  rt->outbox.task_name_context = rt;

  if (runner != NULL && runner_script_override == NULL) {
    while (runner[rt->runner_argc] != NULL) rt->runner_argc++;
    bool inspect = rt->srv->services.profile.functions_inspector[0] != 0;
    if (inspect) rt->runner_argc++;
    rt->runner_argv = calloc(rt->runner_argc + 5U, sizeof(*rt->runner_argv));
    if (rt->runner_argv == NULL || rt->runner_argc == 0U) {
      femu_fn_runtime_destroy(rt);
      return NULL;
    }
    for (size_t i = 0U; i < rt->runner_argc; i++) {
      uint64_t from = femu_fn_rt_runner_arg(i, inspect);
      rt->runner_argv[i] = strdup(from == 0U ? rt->srv->services.profile.functions_inspector : runner[from - 1U]);
      if (rt->runner_argv[i] == NULL) {
        femu_fn_runtime_destroy(rt);
        return NULL;
      }
    }
    rt->runner_argv[rt->runner_argc] = "--source";
    rt->runner_argv[rt->runner_argc + 1U] = rt->functions_dir;
    rt->runner_argv[rt->runner_argc + 2U] = "--codebase";
    rt->runner_argv[rt->runner_argc + 3U] = rt->sources[0].name;
  }

  if (manifest_path != NULL && !rt_read_configured_manifest(manifest_path, &rt->configured_manifest, err_buf, err_cap)) {
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  if (!rt->is_python && !rt->supervise_sources && !femu_fn_dotenv_load_dir(rt->functions_dir, srv->project_id, &rt->user_env, err_buf, err_cap)) {
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  femu_slice_t timeout = femu_slice_from_cstr(femu_fn_env_get(&rt->user_env, RT_TIMEOUT_KEY));
  size_t timeout_start, timeout_end;
  rt->sources[0].dotenv_timeout_ms = femu_fn_rt_emulator_timeout_ms(timeout.ptr, timeout.len, &timeout_start, &timeout_end);

  /* Create 0700 isolated credential sandbox so worker SDKs never leak host ADC / gcloud credentials! */
  snprintf(rt->sandbox_dir, sizeof(rt->sandbox_dir), "/tmp/fireemu-fn-sbx-XXXXXX");
#ifdef _WIN32
  if (!femu_win_temp(rt->sandbox_dir, sizeof(rt->sandbox_dir))) {
#else
  if (!mkdtemp(rt->sandbox_dir)) {
#endif
    if (err_buf && err_cap > 0U) snprintf(err_buf, err_cap, "mkdtemp failed");
    rt->sandbox_dir[0] = '\0';
    femu_fn_runtime_destroy(rt);
    return NULL;
  }
  (void)chmod(rt->sandbox_dir, 0700);
  char gc_dir[320];
  char nocred_file[320];
  snprintf(gc_dir, sizeof(gc_dir), "%s/gcloud", rt->sandbox_dir);
  snprintf(nocred_file, sizeof(nocred_file), "%s/no-credentials.json", rt->sandbox_dir);
  (void)mkdir(gc_dir, 0700);
  /* firebase-admin 11 and 12 read this file in initializeApp() and refuse one without a known `type`. The values are
   * placeholders that no Google endpoint accepts. tools/runner-python/fireemu_runner/credentials.py recognizes them. */
  FILE *nf = fopen(nocred_file, "wb");
  if (nf) {
    (void)fputs("{\"type\":\"authorized_user\",\"client_id\":\"fireemu-emulator\",\"client_secret\":\"fireemu-emulator\","
                "\"refresh_token\":\"fireemu-emulator\"}", nf);
    fclose(nf);
  }

  srv->fn_rt = rt;
  srv->admission_closed_for_startup = true;
  bool worker_ready = rt_spawn_worker(rt, err_buf, err_cap) && rt_wait_for_hello(rt, rt->startup_timeout_ms, true, err_buf, err_cap);
  if (!worker_ready || !rt_provision_pubsub(rt, err_buf, err_cap)) {
    srv->admission_closed_for_startup = false;
    femu_fn_runtime_destroy(rt);
    return NULL;
  }

  /* Register two-phase cross-service trigger & Blocking Auth callbacks on `srv->services` */
  femu_ps_service_t *broker = femu_ps_port_service(srv);
  if (broker) {
    broker->bridge_ctx = rt;
    broker->publish_prepared = rt_publish_prepared;
  }
  srv->services.trigger_ctx = rt;
  srv->services.on_fs_stage_mutated = rt_cb_fs_stage_mutated;
  srv->services.on_st_stage_event = rt_cb_st_stage_event;
  srv->services.on_auth_blocking = rt_cb_auth_blocking;
  srv->services.on_auth_blocking_policy = rt_cb_auth_blocking_policy;
  srv->services.on_auth_stage_event = rt_cb_auth_stage_event;
  srv->services.on_trigger_batch_commit = rt_cb_trigger_batch_commit;
  srv->services.on_trigger_batch_abort = rt_cb_trigger_batch_abort;
  srv->admission_closed_for_startup = false;
  return rt;
}

void femu_fn_runtime_set_background_triggers(femu_fn_runtime_t *rt, bool enabled) {
  rt->outbox.background_triggers_enabled = enabled;
  if (!enabled) rt_auth_pending_clear(rt);
}

void femu_fn_runtime_destroy(femu_fn_runtime_t *rt) {
  if (!rt) return;
  rt->shutting_down = true;
  femu_ps_service_t *broker = rt->srv ? femu_ps_port_service(rt->srv) : NULL;
  if (broker && broker->bridge_ctx == rt) {
    broker->bridge_ctx = NULL;
    broker->publish_prepared = NULL;
  }
  rt_cb_trigger_batch_abort(rt);
  rt_abort_all_http_proxies(rt, false);
  if (rt->srv) {
    for (size_t i = 0U; i < rt->srv->conn_high_water; i++) {
      if (femu_fn_rt_conn_waits(rt->srv->conns[i].active, rt->srv->conns[i].paused_await_idle)) {
        free(rt->srv->conns[i].await_idle_projects);
        rt->srv->conns[i].await_idle_projects = NULL;
        rt->srv->conns[i].paused_await_idle = false;
      }
    }
  }
  rt_stop_worker(rt);
  if (rt->srv) {
    if (rt->srv->fn_rt == rt) {
      rt->srv->fn_rt = NULL;
    }
    rt->srv->services.trigger_ctx = NULL;
    rt->srv->services.on_fs_stage_mutated = NULL;
    rt->srv->services.on_st_stage_event = NULL;
    rt->srv->services.on_auth_blocking = NULL;
    rt->srv->services.on_auth_blocking_policy = NULL;
    rt->srv->services.on_auth_stage_event = NULL;
    rt->srv->services.on_trigger_batch_commit = NULL;
    rt->srv->services.on_trigger_batch_abort = NULL;
  }
  if (rt->runner_argv != NULL) {
    for (size_t i = 0U; i < rt->runner_argc; i++) free(rt->runner_argv[i]);
    free(rt->runner_argv);
  }
  for (size_t i = 0U; i < rt->proxy_count; ++i) free(rt->proxies[i]);
  free(rt->proxies);
  free(rt->functions_source);
  fn_db_free(&rt->configured_manifest);
  femu_worker_logs_destroy(&rt->worker_logs);
  femu_ui_history_destroy(&rt->ui_history);
  femu_ui_history_destroy(&rt->ui_dead_letters);
  free(rt->ipc_wbuf);
  free(rt->frame_body_buf);
  femu_fn_registry_destroy(&rt->registry);
  rt_task_stats_clear(rt);
  free(rt->task_statistics);
  free(rt->task_definitions);
  rt_task_tombstones_clear(rt);
  rt_task_operations_clear(rt);
  rt_auth_pending_clear(rt);
  femu_fn_outbox_destroy(&rt->outbox);
  free(rt->pending_manifest);
  free(rt->python_manifest);
  femu_fn_env_destroy(&rt->worker_secrets);
  for (size_t i = 0; i < rt->source_count; ++i) femu_fn_env_destroy(&rt->sources[i].dotenv_keys);
  femu_fn_env_destroy(&rt->user_env);
  if (rt->sandbox_dir[0] != '\0') {
    char gc_dir[320];
    char nocred_file[320];
    snprintf(gc_dir, sizeof(gc_dir), "%s/gcloud", rt->sandbox_dir);
    snprintf(nocred_file, sizeof(nocred_file), "%s/no-credentials.json", rt->sandbox_dir);
    (void)unlink(nocred_file);
    (void)rmdir(gc_dir);
    (void)rmdir(rt->sandbox_dir);
  }
  free(rt);
}
