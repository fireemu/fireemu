/* --- Stored Document Load / Save + Security Rules Bridge --- */

static bool decode_stored_doc_bytes_ex(femu_slice_t doc_name,
                                       femu_slice_t raw,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t *out_doc,
                                       bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  memset(out_doc, 0, sizeof(*out_doc));
  uint32_t format = femu_svc_document_format(raw.ptr, raw.len);
  if (format != 0U) {
    out_doc->name = femu_svc_arena_dup(arena, doc_name);
    if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&out_doc->create_time.seconds, (uint8_t *)&out_doc->create_time.nanos);
    femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&out_doc->update_time.seconds, (uint8_t *)&out_doc->update_time.nanos);
    femu_slice_t pb_tail = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
    if (format == 2U) {
      return decode_pb_doc_entries(pb_tail, 1U, false, arena, NULL, &out_doc->fields_map, out_oom, NULL, 0U, false);
    }
    femu_slice_t pb_body = femu_svc_arena_dup(arena, pb_tail);
    if (pb_tail.len > 0U && pb_body.ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_codec_err_t cerr = fs_decode_pb_value(pb_body, arena, &out_doc->fields_map);
    if (cerr != FEMU_CODEC_OK || out_doc->fields_map.kind != FEMU_VAL_MAP) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }

  femu_json_val_t jdoc;
  femu_json_err_t jerr = femu_json_parse(raw, arena, &jdoc);
  if (jerr != FEMU_JSON_OK || jdoc.kind != FEMU_JSON_OBJECT) {
    if (jerr == FEMU_JSON_ERR_OOM && out_oom != NULL) *out_oom = true;
    return false;
  }
  out_doc->name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && out_doc->name.ptr == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  const femu_json_val_t *jn = femu_json_object_get(&jdoc, femu_slice_from_cstr("name"));
  const femu_json_val_t *jf = femu_json_object_get(&jdoc, femu_slice_from_cstr("fields"));
  const femu_json_val_t *jct = femu_json_object_get(&jdoc, femu_slice_from_cstr("createTime"));
  const femu_json_val_t *jut = femu_json_object_get(&jdoc, femu_slice_from_cstr("updateTime"));

  uint32_t shape = femu_svc_document_shape(jn ? jn->kind : 0U, jut ? jut->kind : 0U, jf ? jf->kind : 0U,
                                             jf && jf->kind == FEMU_JSON_OBJECT ? jf->u.object_val.count : 0U);
  if (shape != 0U) {
    femu_i128_t c_inst = femu_i128_zero(), u_inst = femu_i128_zero();
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      (void)femu_parse_rfc3339(jct->u.str_val, &c_inst, NULL);
    }
    (void)femu_parse_rfc3339(jut->u.str_val, &u_inst, NULL);
    out_doc->create_time = femu_services_i128_to_ts(c_inst);
    out_doc->update_time = femu_services_i128_to_ts(u_inst);
    out_doc->fields_map.kind = FEMU_VAL_MAP;
    if (shape == 2U) {
      size_t cnt = jf->u.object_val.count;
      if (femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t)) == 2U) {
        if (out_oom) *out_oom = true;
        return false;
      }
      femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(jf->u.object_val.members[i].value, arena, 0U, &vs[i], out_oom, false)) {
          return false;
        }
        ents[i].key = femu_svc_arena_dup(arena, jf->u.object_val.members[i].key);
        if (ents[i].key.ptr == NULL) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
      out_doc->fields_map.u.map_val.entries = ents;
      out_doc->fields_map.u.map_val.count = cnt;
    }
    return true;
  }

  /* Legacy M3 raw JSON object compatibility (`PUT` with `{"score":1000000}`) */
  return plain_json_to_fs_value_ex(&jdoc, arena, &out_doc->fields_map, out_oom);
}

static bool load_stored_doc(const femu_cow_btree_t *store,
                            femu_slice_t doc_name,
                            femu_arena_t *arena,
                            bool *out_exists,
                            femu_fs_doc_t *out_doc) {
  *out_exists = false;
  femu_slice_t raw;
  bool found = femu_btree_get(store, doc_name, &raw);
  bool decoded = found && decode_stored_doc_bytes_ex(doc_name, raw, arena, out_doc, NULL);
  return femu_svc_load_outcome(found, decoded, out_exists);
}

/* Stored-value rules of the reference (`store.rs` validate_value): no array directly inside an
 * array, timestamps within the representable years, strings and bytes within the value limit. */
static bool validate_value_write_in(bool enterprise, const femu_value_t *v, uint32_t depth, bool inside_array) {
  uint32_t mode = femu_svc_write_mode(v != NULL, v ? v->kind : 0U, depth, inside_array);
  if (mode == 0U) return false;
  if (mode == 2U) {
    _Static_assert(FEMU_MAX_VECTOR_DIMENSIONS == 2048U, "Vector dimension limit changed");
    uint32_t issue = femu_tail_write_vector_issue_kind(
        femu_svc_vector_fault(femu_firestore_validate_vector_write(v) == FEMU_CODEC_OK, v->u.vector_val.count));
    if (!issue) return true;
    s_fs_map_detail = issue == 1U ? "Cannot have a zero length vector."
                    : issue == 2U ? "Vectors must be at most 2048 dimensions."
                                  : "Vector cannot contain NaN values.";
    return false;
  }
  if (mode == 3U) return femu_fs_timestamp_seconds_ok(v->u.timestamp_val.seconds);
  if (mode == 4U) return femu_fs_value_bytes_ok(v->u.slice_val.len, enterprise);
  if (mode == 5U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!validate_value_write_in(enterprise, &v->u.array_val.items[i], depth + 1U, true)) return false;
    }
    return true;
  }
  if (mode == 6U) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (femu_firestore_validate_field_name(v->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
        return false;
      }
      if (!validate_value_write_in(enterprise, v->u.map_val.entries[i].value, depth + 1U, false)) return false;
    }
    return true;
  }
  return true;
}

/* Size charged for a document name: each segment after the namespace costs its bytes plus one,
 * plus 16. The namespace is consumed in order (`projects/`, `/databases/`, `/documents/`), since
 * a project or database id may itself be `documents`; a name without that shape is charged
 * whole (reference `size.rs` reference_size). */
uint64_t femu_fs_document_name_size(femu_slice_t name) {
  size_t database;
  size_t start = femu_svc_document_start(name.ptr, name.len, &database);
  (void)femu_tail_doc_name_charge_bounds(start, name.len);
  return femu_fs_name_charge(name.ptr, name.len, start);
}

static uint64_t fs_value_size(const femu_value_t *v, uint32_t depth) {
  if (!v) return 0U;
  uint32_t mode = femu_svc_charge_mode(v->kind, depth);
  if (!mode) return 0U;
  if (mode == 1U) {
    uint64_t slice_len = (v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES) ? v->u.slice_val.len : 0U;
    uint64_t vec_cnt = v->kind == FEMU_VAL_VECTOR ? v->u.vector_val.count : 0U;
    uint64_t length = femu_tail_scalar_charge_length(v->kind, slice_len, vec_cnt);
    return femu_svc_scalar_size(v->kind, length);
  }
  if (mode == 2U) return femu_fs_document_name_size(v->u.slice_val);
  uint64_t size = 0U;
  if (mode == 3U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      size = femu_svc_add_charge(size, fs_value_size(&v->u.array_val.items[i], depth + 1U));
    }
  } else {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      const femu_map_entry_t *entry = &v->u.map_val.entries[i];
      size = femu_svc_entry_charge(size, entry->key.len, fs_value_size(entry->value, depth + 1U), true);
    }
  }
  return size;
}

uint64_t femu_fs_field_value_size(const femu_value_t *value) { return fs_value_size(value, 0U); }


static bool validate_fields_map_write(const femu_value_t *fields_map, bool enterprise) {
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U)) return false;
  for (size_t i = 0U; i < fields_map->u.map_val.count; i++) {
    if (femu_firestore_validate_field_name(fields_map->u.map_val.entries[i].key, false) != FEMU_PATH_OK) {
      return false;
    }
    if (!validate_value_write_in(enterprise, fields_map->u.map_val.entries[i].value, 0U, false)) {
      return false;
    }
  }
  return true;
}

static bool save_stored_doc(femu_cow_btree_t *store,
                            const femu_fs_doc_t *doc,
                            femu_arena_t *arena, bool enterprise) {
  if (!validate_fields_map_write(&doc->fields_map, enterprise)) {
    return false;
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  uint8_t header[28] = {0};
  femu_tail_pb_stored_magic(header);
  femu_svc_write_stamp(header, 4U, (const uint8_t *)&doc->create_time.seconds, (const uint8_t *)&doc->create_time.nanos);
  femu_svc_write_stamp(header, 16U, (const uint8_t *)&doc->update_time.seconds, (const uint8_t *)&doc->update_time.nanos);
  if (!sbuf_put(&b, header, sizeof(header))) {
    sbuf_free(&b);
    return false;
  }
  for (size_t i = 0U;; i++) {
    uint32_t tag = femu_svc_doc_tag(true, i, doc->fields_map.u.map_val.count);
    if (!tag) break;
    if (!encode_pb_map_entry_mode(&b,
                             doc->fields_map.u.map_val.entries[i].key,
                             doc->fields_map.u.map_val.entries[i].value,
                             tag,
                             0U, false)) {
      sbuf_free(&b);
      return false;
    }
  }
  femu_slice_t bin;
  if (!sbuf_finish_arena(&b, &bin)) return false;
  return femu_btree_upsert(store, doc->name, bin, NULL) == FEMU_STORE_OK;
}

/* Shared multi-operation `RULES-DOC-ACCESS-MULTI-TOTAL` (`20`) deduplicated path tracker (`rules.rs:133`) */
typedef struct {
  femu_slice_t seen_paths[FEMU_CEL_DOC_READS_MULTI + 1U];
  size_t seen_count;
  bool exceeded;
} svc_read_budget_t;

typedef struct {
  femu_services_t *svc;
  femu_slice_t project_id;
  const femu_cow_btree_t *before_tree; /* Optional snapshot tree for transactional `get` */
  const femu_cow_btree_t *after_tree;  /* Optional staged post-commit tree for `getAfter` */
  svc_read_budget_t *multi_budget;     /* Optional shared 20-document budget across `:commit` / `:batchGet` / query */
} svc_rules_lookup_ctx_t;

_Static_assert(FEMU_CEL_DOC_READS_MULTI == 20U && FEMU_CEL_MAX_PATH_SEGS == 256U, "CEL path and read budgets changed");
_Static_assert(FEMU_CEL_METHOD_GET == 0 && FEMU_CEL_METHOD_LIST == 1 && FEMU_CEL_METHOD_CREATE == 2 &&
               FEMU_CEL_METHOD_UPDATE == 3 && FEMU_CEL_METHOD_DELETE == 4, "CEL method order changed");

static bool svc_doc_lookup_cb(void *user_ctx,
                              femu_slice_t canonical_path,
                              bool after_write,
                              femu_arena_t *arena,
                              bool *out_exists,
                              femu_cel_val_t *out_doc_map) {
  svc_rules_lookup_ctx_t *ctx = (svc_rules_lookup_ctx_t *)user_ctx;
  /* `canonical_path` = `"/databases/{db}/documents/{rel...}"` -> prepend `"projects/{proj}"` */
  if (canonical_path.len < 2U || canonical_path.ptr[0] != '/') {
    *out_exists = false;
    return true;
  }
  size_t full_len = (size_t)femu_svc_timeline_bytes(9U, ctx->project_id.len, canonical_path.len, SIZE_MAX);
  if (!full_len) return false;
  uint8_t *full = (uint8_t *)femu_arena_alloc(arena, full_len);
  if (full == NULL) return false;
  femu_svc_lookup_name(full, ctx->project_id.ptr, ctx->project_id.len, canonical_path.ptr, canonical_path.len);

  femu_slice_t doc_name = femu_slice_from_bytes(full, full_len);
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK) {
    *out_exists = false;
    return true;
  }

  /* Record distinct document accesses in shared multi-operation budget (`RULES-DOC-ACCESS-MULTI-TOTAL = 20`) */
  if (ctx->multi_budget != NULL) {
    bool already_seen = false;
    for (size_t i = 0U; i < ctx->multi_budget->seen_count; i++) {
      femu_slice_t previous = ctx->multi_budget->seen_paths[i];
      if (femu_svc_name_matches(doc_name.ptr, doc_name.len, previous.ptr, previous.len)) {
        already_seen = true;
        break;
      }
    }
    size_t next;
    uint32_t step = femu_svc_read_step(already_seen, ctx->multi_budget->seen_count, &next);
    if (step == 2U) {
      ctx->multi_budget->exceeded = true;
      return false; /* Triggers HARD_ERR and then PERMISSION_DENIED. */
    }
    if (step == 1U) {
      ctx->multi_budget->seen_paths[ctx->multi_budget->seen_count] = doc_name;
      ctx->multi_budget->seen_count = next;
    }
  }

  uint32_t source = femu_svc_lookup_tree(after_write, ctx->after_tree != NULL, ctx->before_tree != NULL);
  const femu_cow_btree_t *tree = source == 2U ? ctx->after_tree : source == 1U ? ctx->before_tree : ctx->svc->firestore_store;
  femu_fs_doc_t fdoc;
  bool exists = false;
  if (!load_stored_doc(tree, doc_name, arena, &exists, &fdoc)) return false;
  if (!exists) {
    *out_exists = false;
    return true;
  }
  *out_exists = true;
  return femu_cel_make_firestore_resource(
      vw.database_id, vw.relative_path, &fdoc.fields_map, arena, out_doc_map);
}

/* --- `request.query` of a Firestore `list` (`rules.rs:2078` `query_value`) --- */

#include "femu_fs_segment.h"

/* Canonical dotted form of a field path (`field_path.rs:326` `canonical`): a simple segment
 * (`[A-Za-z_][A-Za-z0-9_]*`) is written plain, any other in backticks with a backslash before
 * each backtick and backslash. */
static bool canonical_field_path(femu_slice_t fp, femu_arena_t *arena, femu_slice_t *out) {
  size_t cap = (size_t)femu_svc_path_capacity(fp.len, SIZE_MAX);
  if (!cap) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  uint8_t *seg = (uint8_t *)femu_arena_alloc(arena, fp.len + 1U);
  if (buf == NULL || seg == NULL) return false;
  size_t o = 0U;
  size_t i = 0U;
  while (i < fp.len) {
    bool first = i == 0U;
    femu_slice_t part;
    size_t lo, hi;
    size_t next = femu_svc_canonical_step(fp.ptr, fp.len, i, &lo, &hi);
    if (lo != i) part = femu_slice_from_bytes(seg, femu_fs_fp_unescape(fp.ptr, lo, hi, seg));
    else part = femu_slice_from_bytes(fp.ptr + lo, hi - lo);
    i = next;
    if (!first) buf[o++] = '.';
    bool plain = part.len && femu_fs_fp_ident_end(part.ptr, part.len, 0U) == part.len;
    o = fs_prop_put_segment(buf, cap, o, part.ptr, part.len, plain);
  }
  *out = femu_slice_from_bytes(buf, o);
  return true;
}

/* Build the nine-key `request.query` map of a `list`. `orderBy` holds the explicit clauses
 * only (the implied order of an inequality field and of `__name__` is not part of it), as a
 * map from the canonical field path to "ASC" / "DESC"; a repeated field keeps its last
 * direction. Entries are in key order, as the reference's `BTreeMap` iterates. */
static bool build_request_query_value(femu_slice_t database_id,
                                      const femu_structured_query_t *query,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out) {
  enum { RQ_KEYS = 9 };
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, RQ_KEYS * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vals = (femu_cel_val_t *)femu_arena_alloc(arena, RQ_KEYS * sizeof(femu_cel_val_t));
  size_t ocap = femu_svc_order_slots(query->order_count, SIZE_MAX / sizeof(femu_cel_kv_t), SIZE_MAX / sizeof(femu_cel_val_t));
  if (!ocap) return false;
  femu_cel_kv_t *o_ents = (femu_cel_kv_t *)femu_arena_alloc(arena, ocap * sizeof(femu_cel_kv_t));
  femu_cel_val_t *o_vals = (femu_cel_val_t *)femu_arena_alloc(arena, ocap * sizeof(femu_cel_val_t));
  if (ents == NULL || vals == NULL || o_ents == NULL || o_vals == NULL) return false;
  memset(vals, 0, RQ_KEYS * sizeof(femu_cel_val_t));
  memset(o_vals, 0, ocap * sizeof(femu_cel_val_t));

  size_t ocnt = 0U;
  for (size_t i = 0U; i < query->order_count; i++) {
    femu_slice_t key;
    if (!canonical_field_path(query->order_by[i].field_path, arena, &key)) return false;
    size_t pos = 0U;
    uint32_t action;
    do {
      int comparison = pos < ocnt ? femu_svc_key_order(o_ents[pos].key.ptr, o_ents[pos].key.len, key.ptr, key.len) : 0;
      action = femu_svc_order_action(pos, ocnt, comparison);
      if (action == 0U) pos++;
    } while (action == 0U);
    femu_cel_val_t *dir;
    if (action == 1U) {
      dir = &o_vals[(size_t)(o_ents[pos].val - o_vals)];
    } else {
      for (size_t k = ocnt; k > pos; k--) o_ents[k] = o_ents[k - 1U];
      dir = &o_vals[ocnt++];
      o_ents[pos].key = key;
      o_ents[pos].val = dir;
    }
    dir->kind = FEMU_CEL_VAL_STRING;
    dir->u.slice_v = femu_slice_from_cstr(query->order_by[i].descending ? "DESC" : "ASC");
  }

  size_t n = 0U;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = query->all_descendants;
  ents[n].key = femu_slice_from_cstr("allDescendants");
  n++;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = false;
  ents[n].key = femu_slice_from_cstr("distinct");
  n++;
  vals[n].kind = FEMU_CEL_VAL_MAP;
  ents[n].key = femu_slice_from_cstr("groupBy");
  n++;
  vals[n].kind = FEMU_CEL_VAL_STRING;
  vals[n].u.slice_v = query->collection_id;
  ents[n].key = femu_slice_from_cstr("kind");
  n++;
  if (query->has_limit) {
    vals[n].kind = FEMU_CEL_VAL_INT;
    vals[n].u.int_v = (int64_t)query->limit;
  } else {
    vals[n].kind = FEMU_CEL_VAL_NULL;
  }
  ents[n].key = femu_slice_from_cstr("limit");
  n++;
  vals[n].kind = FEMU_CEL_VAL_INT;
  vals[n].u.int_v = (int64_t)query->offset;
  ents[n].key = femu_slice_from_cstr("offset");
  n++;
  vals[n].kind = FEMU_CEL_VAL_MAP;
  // tmt:ignore[comparison-boundary] an empty map's entry pointer is never read
  vals[n].u.map_v.entries = ocnt > 0U ? o_ents : NULL;
  vals[n].u.map_v.count = ocnt;
  ents[n].key = femu_slice_from_cstr("orderBy");
  n++;
  /* `parent`: null at the root, else the parent document's path. */
  vals[n].kind = FEMU_CEL_VAL_NULL;
  // tmt:ignore[integer-threshold] a parent document path is at least three bytes (a/b)
  if (query->parent_doc.len > 0U) {
    size_t parts = femu_svc_document_segments(query->parent_doc.ptr, 1U, query->parent_doc.len);
    size_t pcap = femu_svc_parent_slots(parts, query->parent_doc.ptr[0] == '/', SIZE_MAX / sizeof(femu_slice_t));
    if (!pcap) return false;
    femu_slice_t *psegs = (femu_slice_t *)femu_arena_alloc(arena, pcap * sizeof(femu_slice_t));
    if (psegs == NULL) return false;
    size_t pc = 0U;
    psegs[pc++] = femu_slice_from_cstr("databases");
    psegs[pc++] = database_id;
    psegs[pc++] = femu_slice_from_cstr("documents");
    size_t p = 0U;
    while (p < query->parent_doc.len) {
      size_t st = p;
      p = femu_svc_find(query->parent_doc.ptr, p, query->parent_doc.len, '/');
      if (p > st) psegs[pc++] = femu_slice_from_bytes(query->parent_doc.ptr + st, p - st);
      p = femu_svc_component_next(query->parent_doc.ptr, p, query->parent_doc.len);
    }
    vals[n].kind = FEMU_CEL_VAL_PATH;
    vals[n].u.path_v.segs = psegs;
    vals[n].u.path_v.count = pc;
  }
  ents[n].key = femu_slice_from_cstr("parent");
  n++;
  vals[n].kind = FEMU_CEL_VAL_BOOL;
  vals[n].u.bool_v = false;
  ents[n].key = femu_slice_from_cstr("selectOnlyKeys");
  n++;
  // tmt:ignore[comparison-boundary,comparison-margin] one more step only writes past the nine entries, which nothing reads
  for (size_t i = 0U; i < n; i++) ents[i].val = &vals[i];

  memset(out, 0, sizeof(*out));
  out->kind = FEMU_CEL_VAL_MAP;
  out->u.map_v.entries = ents;
  out->u.map_v.count = n;
  return true;
}

/* Records production's text for the error `err` the request is about to be answered with, under the strict
 * profile (the emulator profile keeps its generic texts), and returns `err`. `detail` is NUL-terminated, static
 * or in the request's arena. */
/* Production's text for a transaction that is over (reference `store.rs` `TRANSACTION_NO_LONGER_VALID`). */
static const char kFsTxGone[] = "The referenced transaction has expired or is no longer valid.";
static const char kFsCountNegative[] = "The `up_to` value in a COUNT aggregation must be greater than or equal to zero.";

static femu_svc_err_t fs_record_error(femu_services_t *svc, femu_svc_err_t err, const char *detail) {
  svc->fs_err_detail = detail;
  svc->fs_err_detail_code = err;
  return err;
}

static femu_svc_err_t fs_fail(femu_services_t *svc, femu_svc_err_t err, const char *detail) {
  uint32_t mode = femu_tail_error_detail_mode((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, detail != NULL);
  return mode != 0U ? fs_record_error(svc, err, detail) : err;
}

/* `snprintf` into the arena; NULL when out of memory (the reply then uses the generic text). */
/* A decode refusal's text (reference `decode.rs` `DecodeError::Refused`, `query_messages.rs`): the query parsers have
 * no service at hand, so they leave it here and `fs_err_text` answers it, under the strict profile, for an
 * INVALID_ARGUMENT that has no detail of its own. Each request starts without one (the services run on one thread). */
static _Thread_local const char *s_fs_decode_detail;
/* Borrowed only until the REST error is rendered. The next dispatch clears it before any route can fail. */
static _Thread_local femu_slice_t s_fs_refused_name;
static const char kFsNegativeOffset[] = "offset is negative";
static const char kFsNegativeLimit[] = "limit is negative";

/* A message in the arena, with a NUL of a quoted name made visible (the replies take it as a C string); NULL when out of
 * memory (the reply then uses the generic text). */
static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  femu_slice_t out = femu_format(arena, true, fmt, ap);
  va_end(ap);
  return (const char *)out.ptr;
}


/* Production's text for a document name the parser refused, or NULL where none is known (reference adapter-grpc
 * `decode.rs` `observed_document_path_error` over core-firestore `path.rs` `DocumentPath::parse` and core-types
 * `ids.rs` `validate_path_segment`). The first fault decides, in the reference's order: an odd number of segments;
 * then each segment in turn (empty, over 1500 bytes, a control character, `.` or `..`, `__.*__`), with a segment-specific fallback on REST; then more than 100 collections; then a name charged more than 6144 bytes. A name longer than
 * 8192 bytes is not quoted back. */
static const char *fs_doc_name_refusal(femu_arena_t *arena, femu_slice_t name, bool rest) {
  _Static_assert(FEMU_PATH_OK == 0 && FEMU_PATH_ERR_DOT_RESERVED == 6 && FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED == 7,
                 "Document segment diagnostics changed");
  _Static_assert(FEMU_MAX_SUBCOLLECTION_DEPTH == 100U && FEMU_MAX_DOCUMENT_NAME_BYTES == 6144U,
                 "Document name limits changed");
  if (name.ptr == NULL) return NULL;
  size_t after_db;
  size_t start = femu_svc_document_start(name.ptr, name.len, &after_db);
  size_t slash = rest && after_db ? femu_svc_find(name.ptr, after_db, name.len, '/') : name.len;
  if (!femu_svc_doc_parent(rest, start, slash)) {
    uint32_t message = femu_svc_parent_message(name.ptr, name.len, slash, rest, femu_fs_document_name_quotable(name.len));
    if (message == 0U) return NULL;
    const char *suffix = message == 2U ? " is not a document name" : "";
    return fs_fmt(arena, "invalid parent: %.*s%s", (int)name.len, (const char *)name.ptr, suffix);
  }
  /* Reuse the diagnosis already rendered by the shared path decoder after checking the parent. */
  bool earlier = rest && s_fs_decode_detail != NULL;
  bool quotable = femu_fs_document_name_quotable(name.len);
  size_t segments = earlier || start == name.len ? 0U : femu_svc_document_segments(name.ptr, start, name.len);
  uint32_t message = femu_svc_document_message(rest, earlier, start == name.len, segments, quotable);
  if (message == 1U) return s_fs_decode_detail;
  if (message == 2U) return "invalid parent: path is empty";
  if (message == 5U) return NULL;
  int name_len = (int)name.len;
  if (message == 3U) return fs_fmt(arena, "Document name \"%.*s\" lacks \"/\" at index %zu.", name_len, (const char *)name.ptr, name.len);
  if (message == 4U) return fs_fmt(arena, "invalid parent: document path has %zu segments; expected an even number", segments);
  size_t seg_start = start;
  size_t index = 0U;
  for (;;) {
    size_t i = femu_svc_find(name.ptr, seg_start, name.len, '/');
    femu_slice_t seg = femu_slice_from_bytes(name.ptr + seg_start, i - seg_start);
    bool collection = femu_fs_document_segment_is_collection(index);
    if (femu_tail_doc_name_coll_too_long(collection, seg.len, FEMU_MAX_ID_UTF8_BYTES))
      return "The key path element kind is longer than 1500 bytes.";
    femu_path_err_t validation = femu_firestore_validate_id(seg);
    uint64_t key;
    if (!collection && validation == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED && femu_ok_numeric_id(seg.ptr, seg.len, &key))
      validation = FEMU_PATH_OK;
    uint32_t fault = femu_svc_segment_fault(collection, quotable, rest, validation);
    if (fault == 1U) {
      return fs_fmt(arena, "Document name \"%.*s\" contains a collection id \"%.*s\" at index %zu.", name_len,
                    (const char *)name.ptr, (int)seg.len, (const char *)seg.ptr, seg_start);
    }
    if (fault == 2U) {
      return fs_fmt(arena, "Collection id \"%.*s\" is invalid because it is reserved.", (int)seg.len,
                    (const char *)seg.ptr);
    }
    if (fault == 4U) return NULL;
    if (fault == 3U) {
      char diagnostic[128];
      const char *problem = femu_fs_identifier_problem(seg, diagnostic);
      return fs_fmt(arena, "invalid parent: segment %zu: %s", index, problem);
    }
    size_t next_start = seg_start, next_index = index;
    if (!femu_tail_doc_name_seg_advance(i, name.len, index, SIZE_MAX, &next_start, &next_index)) break;
    seg_start = next_start;
    index = next_index;
  }
  uint32_t limit = femu_svc_name_limit(segments, name.len - start);
  if (limit == 1U) return "Key path is too long. Cannot exceed 100 elements.";
  if (limit == 2U) return "The document name is longer than 6144 bytes.";
  return NULL;
}

/* --- Production's wording for a stored value over a limit (strict profile) --- */

/* A property path while a document is walked: the names from the top-level property down, and their bytes joined by
 * dots (reference `store.rs` `PropertyPath`). */
typedef struct fs_prop_path {
  const struct fs_prop_path *parent;
  femu_slice_t name;
  size_t bytes;
  femu_slice_t top; /* The original property name survives descent through maps and arrays. */
} fs_prop_path_t;

/* The dotted canonical form of `path`, as far as `cap` bytes hold it. */
static size_t fs_prop_format(const fs_prop_path_t *path, char *out, size_t cap, bool quoted) {
  const fs_prop_path_t *chain[FEMU_MAX_NESTING_DEPTH + 4U];
  size_t depth = 0U;
  for (const fs_prop_path_t *at = path; at != NULL; at = at->parent) {
    size_t next_depth = depth;
    if (!femu_tail_prop_chain_push(depth, sizeof(chain) / sizeof(chain[0]), &next_depth)) break;
    chain[depth] = at;
    depth = next_depth;
  }
  size_t n = 0U;
  for (size_t i = depth; i > 0U; i--) {
    uint32_t sep = femu_tail_prop_sep_action(i, depth, n, cap);
    if (sep == 2U) return n;
    if (sep == 1U) out[n++] = '.';
    femu_slice_t name = chain[i - 1U]->name;
    if (quoted) {
      bool plain = name.len && femu_fs_fp_ident_end(name.ptr, name.len, 0U) == name.len;
      n = fs_prop_put_segment((uint8_t *)out, cap, n, name.ptr, name.len, plain);
      if (n == cap) return n;
    } else {
      size_t take = femu_svc_property_room(n, cap, name.len);
      if (take) memcpy(out + n, name.ptr, take);
      size_t next_n = n;
      bool truncated = femu_tail_prop_copy_advance(n, cap, take, name.len, &next_n);
      n = next_n;
      if (truncated) return n;
    }
  }
  return n;
}

static const char *fs_invalid_nested_entity(femu_arena_t *arena, const fs_prop_path_t *path) {
  femu_slice_t top = path->top;
  return fs_fmt(arena, "Property %.*s contains an invalid nested entity.", (int)top.len, (const char *)top.ptr);
}

/* Production's text for the first fault of a value (reference `store.rs` `validate_value`, with
 * `field_value_too_long` and `invalid_nested_entity`), or NULL: a string or bytes payload over the value limit, an
 * empty or over-long map key, and a key over 1,494 bytes of a map an array holds. A map is read in key order. */
static const char *fs_value_refusal(femu_arena_t *arena, bool enterprise, const femu_value_t *v, bool production, bool inside_array, const fs_prop_path_t *path,
                                    uint32_t depth, bool *over_limit) {
  size_t bytes = 0U;
  size_t slice_len = (v != NULL && (v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES)) ? v->u.slice_val.len : 0U;
  if (!femu_tail_value_refusal_precheck(v != NULL, depth, FEMU_MAX_NESTING_DEPTH, v ? v->kind : 0U, slice_len, &bytes)) return NULL;
  _Static_assert(FEMU_FS_MAX_VALUE_BYTES == 1048487U && FEMU_MAX_FIELD_NAME_BYTES == 1500U && FEMU_FS_MAX_PATH_BYTES == 1500U,
                 "Stored value or path limits changed");
  uint32_t fault = femu_svc_payload_fault(v->kind, femu_fs_value_bytes_ok(bytes, enterprise) ? 0U : bytes, path->parent != NULL, inside_array);
  if (fault == 1U || fault == 2U) *over_limit = true;
  if (fault == 3U) return "Nested arrays are not allowed";
  if (fault == 2U) return fs_invalid_nested_entity(arena, path);
  if (fault == 1U) {
    char name[2U * FEMU_MAX_FIELD_NAME_BYTES + 2U] = {0};
    size_t n = fs_prop_format(path, name, sizeof(name), true);
    return fs_fmt(arena, "The value of property \"%.*s\" is longer than %u bytes.", (int)n, name, enterprise ? FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE - 89U : FEMU_FS_MAX_VALUE_BYTES);
  }
  if (femu_tail_value_refusal_ts_range(v->kind, v->kind == FEMU_VAL_TIMESTAMP ? v->u.timestamp_val.seconds : 0,
                                       FEMU_FS_MIN_TIMESTAMP_SECS, FEMU_FS_MAX_TIMESTAMP_SECS))
    return kFsTimestampRange;
  uint32_t kstep = femu_tail_value_refusal_kind_step(v->kind);
  if (kstep == 1U) {
    fs_stored_value_diagnostic_t reference = {v->u.slice_val, fs_stored_reference_error(v->u.slice_val.ptr, v->u.slice_val.len), false};
    if (reference.kind == 0U) return NULL;
    const char *text = fs_stored_reference_problem(reference, arena, NULL);
    return text ? text : "Invalid argument";
  }
  if (kstep == 2U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_value_refusal(arena, enterprise, &v->u.array_val.items[i], production, true, path, depth + 1U, over_limit);
      if (text != NULL) return text;
    }
    return NULL;
  }
  if (kstep != 3U) return NULL;
  const char *first = NULL;
  bool first_limit = false;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key.ptr, key.len, first_key.ptr, first_key.len)) continue;
    const char *text = NULL;
    uint32_t problem = femu_svc_nested_key(key.len, production, inside_array);
    bool entry_limit = (problem == 1U && key.len != 0U) || problem == 2U;
    if (problem == 1U) {
      text = fs_invalid_nested_entity(arena, path);
    } else if (problem == 2U) {
      text = "Property array contains an invalid nested entity.";
    } else {
      fs_prop_path_t child = {path, key, femu_tail_prop_child_bytes(path->bytes, key.len, SIZE_MAX), path->top};
      text = fs_value_refusal(arena, enterprise, v->u.map_val.entries[i].value, production, false, &child, depth + 1U, &entry_limit);
    }
    if (text != NULL) {
      first = text;
      first_key = key;
      first_limit = entry_limit;
    }
  }
  *over_limit = first_limit;
  return first;
}

/* Production's text for the first path of more than 1,500 bytes a value implies by nesting (reference `store.rs`
 * `check_stored_field_paths`, `field_path.rs` `implied_path_too_long_message`: "Property " and the path, 400 bytes
 * in all), or NULL. */
static const char *fs_implied_path_refusal(femu_arena_t *arena, const femu_value_t *v, const fs_prop_path_t *path, uint32_t depth, bool production) {
  if (!v) return NULL;
  uint32_t mode = femu_svc_implied_mode(depth, path->bytes, v->kind, production);
  if (!mode) return NULL;
  if (mode == 1U) {
    enum { PATH_ROOM = 400 - 9 };
    char text[PATH_ROOM + 4] = {0};
    size_t n = fs_prop_format(path, text, sizeof(text), production);
    n = femu_svc_property_cut((const uint8_t *)text, n, PATH_ROOM);
    return fs_fmt(arena, "Property %.*s", (int)n, text);
  }
  if (mode == 2U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      const char *text = fs_implied_path_refusal(arena, &v->u.array_val.items[i], path, depth + 1U, production);
      if (text != NULL) return text;
    }
    return NULL;
  }
  const char *first = NULL;
  femu_slice_t first_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < v->u.map_val.count; i++) {
    femu_slice_t key = v->u.map_val.entries[i].key;
    if (first != NULL && !fs_key_before(key.ptr, key.len, first_key.ptr, first_key.len)) continue;
    fs_prop_path_t child = {path, key, femu_tail_prop_child_bytes(path->bytes, key.len, SIZE_MAX), path->top};
    const char *text = fs_implied_path_refusal(arena, v->u.map_val.entries[i].value, &child, depth + 1U, production);
    if (text != NULL) {
      first = text;
      first_key = key;
    }
  }
  return first;
}

/* Whether the strict profile refuses to store `fields` as the document `doc_name`, leaving production's text
 * (reference `store.rs` `validate_document`): the first faulty top-level property in name order
 * (`fs_value_refusal`), then, with `whole_document`, the document's size (adapter-grpc `local.rs`
 * `rest_limit_diagnostic`), then a path the document implies (`fs_implied_path_refusal`). The key and path bounds
 * of a map an array holds are the production scope's alone: the emulator profile is not asked. A fault without
 * known wording is left to the checks of both profiles. */
static bool fs_fields_refused(femu_services_t *svc, femu_arena_t *arena, femu_slice_t doc_name, const femu_value_t *fields,
                              bool whole_document) {
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (femu_tail_fields_refused_phase(fields != NULL, fields ? fields->kind : 0U, FEMU_VAL_MAP, production) == 0U) return false;
  bool value_limit = false;
  const char *text = NULL;
  femu_slice_t text_key = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < fields->u.map_val.count; i++) {
    femu_slice_t key = fields->u.map_val.entries[i].key;
    if (text != NULL && !fs_key_before(key.ptr, key.len, text_key.ptr, text_key.len)) continue;
    fs_prop_path_t root = {NULL, key, key.len, key};
    bool over_limit = false;
    const char *found = fs_value_refusal(arena, svc->profile.firestore_enterprise, fields->u.map_val.entries[i].value, production, false, &root, 0U, &over_limit);
    if (found != NULL) {
      value_limit = over_limit;
      text = found;
      text_key = key;
    }
  }
  if (production && value_limit) FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
  uint32_t phase = femu_svc_limit_phase(production, whole_document, text != NULL);
  if (phase == 2U && validate_fields_map_write(fields, svc->profile.firestore_enterprise)) {
    uint64_t doc_limit = svc->profile.firestore_enterprise
        ? (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES_ENTERPRISE
        : (uint64_t)FEMU_FS_MAX_DOCUMENT_BYTES;
    uint64_t size = 0U;
    if (femu_tail_doc_size_exceeded(femu_fs_document_name_size(doc_name), fs_value_size(fields, 0U),
                                    doc_limit, UINT64_MAX, &size)) {
      FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
      uint8_t current[32], maximum[32];
      fs_format_grouped(size, current);
      fs_format_grouped(doc_limit, maximum);
      text = fs_fmt(arena,
                    "Document '%.*s' cannot be written because its size (%s bytes) exceeds the maximum allowed size of %s bytes.",
                    (int)doc_name.len, (const char *)doc_name.ptr, (const char *)current, (const char *)maximum);
    }
  }
  if (phase != 0U && text == NULL) {
    for (size_t i = 0U; i < fields->u.map_val.count; i++) {
      femu_slice_t key = fields->u.map_val.entries[i].key;
      if (text != NULL && !fs_key_before(key.ptr, key.len, text_key.ptr, text_key.len)) continue;
      fs_prop_path_t root = {NULL, key, key.len, key};
      const char *found = fs_implied_path_refusal(arena, fields->u.map_val.entries[i].value, &root, 0U, production);
      if (found != NULL) {
        if (text == NULL && production) FEMU_TRIAGE_COUNT_IF(svc, request_limits, true);
        text = found;
        text_key = key;
      }
    }
  }
  if (text == NULL) return false;
  (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, text);
  return true;
}

/* The index accounting that follows the document's own checks (reference `store.rs` `commit`:
 * `document_index_usage_with_known_size` after `validate_document`): under the strict profile, the create charge of
 * `doc_name` holding `fields` against the indexes its database plans with at `now` (`*out_charge`), or production's
 * refusal. The emulator profile charges nothing (`*out_charge` 0). */
static femu_svc_err_t fs_index_charge(femu_services_t *svc, femu_slice_t doc_name, const femu_value_t *fields,
                                      femu_i128_t now, femu_arena_t *arena, uint64_t *out_charge) {
  *out_charge = 0U;
  femu_doc_path_view_t vw;
  uint32_t perr = svc->profile.kind == FEMU_PROFILE_STRICT
      ? (uint32_t)femu_firestore_parse_document_path(doc_name, &vw)
      : 1U;
  if (!femu_tail_charge_gate((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, perr, (uint32_t)FEMU_PATH_OK)) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_usage_t usage;
  bool oom = false;
  const char *text = femu_fs_document_index_usage(&set, doc_name, fields, arena, &usage, &oom);
  femu_svc_err_t status = femu_svc_index_status(oom, text != NULL);
  uint32_t out = femu_tail_charge_outcome((uint32_t)status, (uint32_t)FEMU_SVC_OK, (uint32_t)FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (out == 1U) return fs_fail(svc, status, text);
  if (out == 2U) return status;
  *out_charge = usage.charged_bytes;
  return FEMU_SVC_OK;
}

/* `delete_transaction_check` (strict only): deleting the stored `doc_name` holding `fields` over `route`. */
static femu_svc_err_t fs_delete_charge(femu_services_t *svc, femu_slice_t doc_name, const femu_value_t *fields,
                                       femu_fs_write_route_t route, femu_i128_t now, femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  uint32_t perr = svc->profile.kind == FEMU_PROFILE_STRICT
      ? (uint32_t)femu_firestore_parse_document_path(doc_name, &vw)
      : 1U;
  if (!femu_tail_charge_gate((uint32_t)svc->profile.kind, (uint32_t)FEMU_PROFILE_STRICT, perr, (uint32_t)FEMU_PATH_OK)) {
    return FEMU_SVC_OK;
  }
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, vw.project_id, vw.database_id, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  bool oom = false;
  const char *text = femu_fs_delete_transaction_refusal(&set, doc_name, fields, route, arena, &oom);
  femu_svc_err_t status = femu_svc_index_status(oom, text != NULL);
  uint32_t out = femu_tail_charge_outcome((uint32_t)status, (uint32_t)FEMU_SVC_OK, (uint32_t)FEMU_SVC_ERR_INVALID_ARGUMENT);
  return out == 1U ? fs_fail(svc, status, text) : status;
}

/* `femu_firestore_parse_document_path` for a name a request gave: a refusal leaves production's text for it (when
 * one is known) where `fs_err_text` finds it under the strict profile. */
static femu_path_err_t fs_parse_doc_name(femu_arena_t *arena, femu_slice_t name, femu_doc_path_view_t *out_view) {
  femu_path_err_t err = femu_firestore_parse_document_path(name, out_view);
  if (err != FEMU_PATH_OK) {
    s_fs_refused_name = name;
    s_fs_decode_detail = fs_doc_name_refusal(arena, name, false);
  }
  return err;
}

/* Whether an end user's request is refused because no Firestore ruleset is loaded (reference `rules.rs`
 * `without_ruleset`): production refuses every client request to a database without a `cloud.firestore` release
 * with its usual denial (the strict profile); the official emulator allows it (the emulator profile). */
static bool fs_unruled_refuses(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  return femu_svc_rules_route(false, femu_services_firestore_ruleset(svc, project, database) != NULL,
                              svc->profile.refuse_without_ruleset) == 1U;
}

/* Explain, once per run and only on stderr, how to serve the edition a refused pipeline needs. The answer itself is
 * production's, which cannot name a local setting. */
static void fs_edition_note(femu_services_t *svc) {
  if (!svc->fs_edition_note_pending) return;
  svc->fs_edition_note_pending = false;
  fputs("hint: Firestore refused a pipeline because Pipeline Operations need the Enterprise edition and this suite serves "
        "Standard; set firestore.edition = \"enterprise\" in fireemu.toml (or \"firestore\": {\"edition\": \"enterprise\"} "
        "in fireemu.json) and restart\n", stderr);
  fflush(stderr);
}

static const char *const k_rules_methods[] = {"get", "list", "create", "update", "delete", "read"};

static void fs_rules_fput_quoted(FILE *out, const char *prefix, femu_slice_t s, size_t length) {
  fputc('"', out);
  fputs(prefix, out);
  for (size_t i = 0U; i < length; i++) {
    uint8_t part[6];
    size_t n = femu_svc_denial_octet(part, s.ptr[i]);
    (void)fwrite(part, 1U, n, out);
  }
  fputc('"', out);
}

void femu_rules_note_denial(femu_services_t *svc, const char *service, femu_cel_method_t method, femu_slice_t path,
                            femu_slice_t location, const femu_cel_auth_t *auth, const char *reason) {
  bool signed_in = auth != NULL && auth->present;
  femu_diag_log_denial(&svc->denials, service, k_rules_methods[fs_cel_method_name(method)], path, location, signed_in,
                       femu_slice_from_bytes(signed_in ? auth->uid.ptr : NULL, signed_in ? auth->uid.len : 0U), reason);
}

static void fs_rules_log_denial(femu_services_t *svc,
                                const char *service,
                                femu_cel_method_t method,
                                femu_slice_t path,
                                femu_slice_t location,
                                const femu_cel_auth_t *auth,
                                const char *reason) {
  if (svc == NULL) return;
  if (reason == NULL) reason = "denied by Security Rules";
  femu_rules_note_denial(svc, service, method, path, location, auth, reason);
  if (!svc->rules_denial_log_active) return;
  const char *loc_prefix = strcmp(service, "storage") == 0 ? "bucket " : "database ";
  fprintf(stderr, "note: %s: Security Rules denied %s on ", service, k_rules_methods[fs_cel_method_name(method)]);
  fs_rules_fput_quoted(stderr, "", path, femu_svc_log_prefix(true, path.len));
  fputs(" in ", stderr);
  fs_rules_fput_quoted(stderr, loc_prefix, location, femu_svc_log_prefix(true, location.len));
  bool visible = auth && auth->present;
  size_t uid = femu_svc_log_prefix(visible, visible ? auth->uid.len : 0U);
  if (uid) {
    fprintf(stderr, " (request.auth.uid ");
    fs_rules_fput_quoted(stderr, "", auth->uid, uid);
    fprintf(stderr, ")");
  } else {
    fprintf(stderr, " (no request.auth)");
  }
  fprintf(stderr, ": %s\n", reason);
  fflush(stderr);
}

static inline femu_i128_t femu_fs_rules_request_time(const femu_services_t *svc, femu_i128_t now_ns,
                                                       const femu_fs_timeline_t *timeline) {
  if (svc->profile.kind != FEMU_PROFILE_EMULATOR) return now_ns;
  if (timeline && !timeline->restored_clock) {
    now_ns = fs_timeline_now(true, timeline->floor_ns, now_ns);
    now_ns = fs_timeline_now(timeline->has_commit, timeline->commit_ns, now_ns);
  }
  femu_timestamp_t ts = femu_services_i128_to_ts(now_ns);
  return femu_i128_from_sec_nanos(ts.seconds, femu_fs_request_nanos((uint32_t)ts.nanos));
}

static femu_svc_err_t check_firestore_rules_query(femu_services_t *svc,
                                                  const femu_doc_path_view_t *vw,
                                                  femu_cel_method_t method,
                                                  const femu_cel_auth_t *auth,
                                                  bool bypass_rules,
                                                  femu_i128_t now,
                                                  const femu_value_t *existing_fields,
                                                  bool include_req_res,
                                                  const femu_value_t *req_fields,
                                                  bool has_q_limit,
                                                  int64_t q_limit,
                                                  bool has_q_offset,
                                                  int64_t q_offset,
                                                  const femu_cow_btree_t *before_tree,
                                                  const femu_cow_btree_t *after_tree,
                                                  uint32_t max_doc_reads,
                                                  svc_read_budget_t *multi_budget,
                                                  bool fail_on_absent_resource_used,
                                                  const femu_cel_val_t *request_query,
                                                  femu_cel_coverage_t *replay,
                                                  femu_arena_t *arena) {
  /* Bypassed requests do not consult the database's ruleset. */
  const femu_cel_ruleset_t *rules = bypass_rules ? NULL : femu_services_firestore_ruleset(svc, vw->project_id, vw->database_id);
  uint32_t route = femu_svc_rules_route(bypass_rules, rules != NULL, !bypass_rules && svc->profile.refuse_without_ruleset);
  if (route == 1U && replay == NULL) {
    svc->unruled_denials.firestore++;
    femu_rules_note_denial(svc, "firestore", method, vw->relative_path, vw->database_id, auth, FEMU_DIAG_NO_RULES);
  }
  if (route != 2U) return route == 1U ? FEMU_SVC_ERR_PERMISSION_DENIED : FEMU_SVC_OK;

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = vw->database_id;
  segs[scnt++] = femu_slice_from_cstr("documents");
  size_t p = 0U;
  while (p < vw->relative_path.len) {
    size_t next;
    if (!femu_svc_path_slot(scnt, &next)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    size_t st = p;
    p = femu_svc_find(vw->relative_path.ptr, p, vw->relative_path.len, '/');
    segs[scnt] = femu_slice_from_bytes(vw->relative_path.ptr + st, p - st);
    scnt = next;
    p = femu_svc_component_next(vw->relative_path.ptr, p, vw->relative_path.len);
  }

  uint32_t resources = femu_svc_rules_resources(existing_fields != NULL, include_req_res, req_fields != NULL);
  femu_cel_val_t ex_res, rq_res;
  if (resources & 1U) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, existing_fields, arena, &ex_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  if (resources & 2U) {
    if (!femu_cel_make_firestore_resource(
            vw->database_id, vw->relative_path, req_fields, arena, &rq_res)) {
      return FEMU_SVC_ERR_OOM;
    }
  }

  svc_rules_lookup_ctx_t lctx = {svc, vw->project_id, before_tree, after_tree, multi_budget};
  femu_cel_eval_req_t ereq;
  memset(&ereq, 0, sizeof(ereq));
  ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
  ereq.method = method;
  ereq.path_segs = segs;
  ereq.path_seg_count = scnt;
  /* A write's REQUEST_TIME and the rule evaluating that value share the aligned commit instant. */
  ereq.request_time = femu_fs_rules_request_time(svc, now, after_tree ? NULL : fs_timeline_lookup(svc, vw->project_id, vw->database_id));
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = (resources & 1U) != 0U;
  ereq.existing_resource = ereq.has_existing_resource ? &ex_res : NULL;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = (resources & 2U) != 0U;
  ereq.request_resource = ereq.has_request_resource ? &rq_res : NULL;
  ereq.has_query_limit = has_q_limit;
  ereq.query_limit = q_limit;
  ereq.has_query_offset = has_q_offset;
  ereq.query_offset = q_offset;
  ereq.request_query = request_query; /* A `list` of a query; NULL keeps `limit` / `offset` */
  ereq.max_doc_reads = max_doc_reads;
  ereq.doc_lookup = svc_doc_lookup_cb;
  ereq.non_document_access_fails = svc->profile.kind == FEMU_PROFILE_STRICT;
  ereq.doc_lookup_ctx = &lctx;

  femu_cel_eval_res_t eres;
  if (replay) ereq.coverage = replay;
  bool evaluated = replay ? femu_cel_evaluate(rules, &ereq, arena, &eres) == FEMU_CEL_OK :
                            femu_rules_evaluate(svc, rules, vw->project_id, &ereq, arena, &eres) == FEMU_CEL_OK;
  bool over_budget = evaluated && !replay && multi_budget && multi_budget->exceeded;
  bool used_absent = evaluated && !replay && eres.absent_resource_used;
  uint32_t reason;
  femu_svc_err_t verdict = femu_svc_rules_verdict(evaluated, replay != NULL, over_budget,
                                                   fail_on_absent_resource_used, existing_fields != NULL, used_absent,
                                                   evaluated && eres.decision == FEMU_CEL_DECISION_ALLOW, &reason);
  if (reason) {
    static const char *const explanations[] = {NULL, "read budget exceeded", "resource is null", "no allow rule matched"};
    fs_rules_log_denial(svc, "firestore", method, vw->relative_path, vw->database_id, auth, explanations[reason]);
  }
  return verdict;
}

static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena);
static const char *fs_doc_not_found_msg(femu_arena_t *arena, femu_slice_t doc_name);

static femu_svc_err_t fs_rest_write_precond_refusal(femu_services_t *svc, femu_svc_err_t error, femu_slice_t doc_name,
                                                   bool document_route, femu_timestamp_t stored, femu_timestamp_t required,
                                                   femu_arena_t *arena) {
  const char *message;
  uint32_t kind = femu_fs_rest_precondition_kind(error == FEMU_SVC_ERR_ALREADY_EXISTS, error == FEMU_SVC_ERR_NOT_FOUND,
                                                 error == FEMU_SVC_ERR_FAILED_PRECONDITION, document_route);
  switch (femu_tail_precond_refusal_route(kind)) {
    case 1U:
      message = fs_precond_message(error, doc_name, arena);
      break;
    case 2U:
      message = fs_doc_not_found_msg(arena, doc_name);
      break;
    case 3U:
      message = fs_fmt(arena, "the stored version (%" PRId64 ") does not match the required base version (%" PRId64 ")",
                       femu_fs_listen_signed(femu_fs_entity_micros((uint64_t)stored.seconds, stored.nanos)),
                       femu_fs_listen_signed(femu_fs_entity_micros((uint64_t)required.seconds, required.nanos)));
      break;
    default:
      return error;
  }
  return message ? fs_record_error(svc, error, message) : error;
}

/* --- Programmatic Firestore CRUD --- */

femu_svc_err_t femu_rules_replay_get(femu_services_t *svc, femu_slice_t name, const femu_cel_auth_t *auth,
                                     femu_i128_t now, femu_cel_coverage_t *coverage, femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, name, &vw) != FEMU_PATH_OK) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  bool exists = false;
  femu_fs_doc_t doc;
  if (!load_stored_doc(svc->firestore_store, name, arena, &exists, &doc)) return FEMU_SVC_ERR_OOM;
  return check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_GET, auth, false, now,
                                     exists ? &doc.fields_map : NULL, false, NULL, false, 0, false, 0,
                                     NULL, NULL, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, coverage, arena);
}

femu_svc_err_t femu_fs_get_doc(femu_services_t *svc,
                               femu_slice_t doc_name,
                               const femu_cel_auth_t *auth,
                               bool bypass_rules,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t doc;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &doc)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_GET, auth, bypass_rules, now,
                                                   exists ? &doc.fields_map : NULL, false, NULL, false, 0LL, false, 0LL,
                                                   NULL, NULL, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  rerr = femu_svc_presence_status(rerr, exists, false);
  if (rerr != FEMU_SVC_OK) return rerr;
  *out_doc = doc;
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_lock_check_single(femu_services_t *svc,
                                           const femu_doc_path_view_t *vw,
                                           femu_slice_t doc_name,
                                           const femu_cow_btree_t *staged,
                                           femu_i128_t now,
                                           femu_arena_t *arena);

femu_svc_err_t femu_fs_create_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  femu_doc_path_view_t vw;
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U) ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, true) ||
      !validate_fields_map_write(fields_map, svc->profile.firestore_enterprise) ||
      !femu_fs_document_fits(femu_fs_document_name_size(doc_name), fs_value_size(fields_map, 0U), svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint64_t charge = 0U;
  femu_svc_err_t cerr = fs_index_charge(svc, doc_name, fields_map, now, arena, &charge);
  if (cerr != FEMU_SVC_OK) return cerr;
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }
  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_timestamp_t ts = femu_services_i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc = {0};
  ndoc.name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = *fields_map;
  if (!fs_cut_to_micros(&ndoc.fields_map, arena)) return FEMU_SVC_ERR_OOM;
  ndoc.create_time = ts;
  ndoc.update_time = ts;

  /* Stage post-write CoW view so `getAfter()` / `existsAfter()` sees `ndoc` */
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!exists && !save_stored_doc(&staged_tree, &ndoc, arena, svc->profile.firestore_enterprise)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }
  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_CREATE, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, &ndoc.fields_map, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    /* Locks are judged after the rules and before the write's own preconditions (`store.rs`). */
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  rerr = femu_svc_presence_status(rerr, exists, true);
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, NULL, &ndoc, auth, bypass_rules, commit_ns);
  bool fits = accepted && history_fits_live_budget(svc, &staged_tree, vw.project_id, vw.database_id);
  femu_fs_timeline_t *timeline = fits ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, fits, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc,
                                  bool rest_precondition) {
  femu_doc_path_view_t vw;
  if (!femu_svc_document_fields(fields_map != NULL, fields_map ? fields_map->kind : 0U) ||
      fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK ||
      fs_fields_refused(svc, arena, doc_name, fields_map, false) ||
      !validate_fields_map_write(fields_map, svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  /* Compute merged post-write `fields_map` before Rules evaluation (`request.resource.data` is post-merge!).
   * Note: an explicit empty `update_mask` (`update_mask != NULL && update_mask->count == 0`) touches zero
   * fields and therefore preserves `cur.fields_map` (or `{}` when `!exists`)! */
  femu_value_t merged;
  uint32_t base = femu_svc_merge_base(update_mask != NULL, exists);
  if (base != 0U) {
    if (base == 1U) {
      merged = cur.fields_map;
    } else {
      memset(&merged, 0, sizeof(merged));
      merged.kind = FEMU_VAL_MAP;
    }
    for (size_t i = 0U; i < update_mask->count; i++) {
      femu_slice_t segs[32];
      uint8_t segs_scratch[FS_PATH_SCRATCH];
      size_t scnt = split_field_path(update_mask->field_paths[i], segs, segs_scratch);
      if (scnt == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      for (size_t s = 0U; s < scnt; s++) {
        if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
          return FEMU_SVC_ERR_INVALID_ARGUMENT;
        }
      }
      const femu_value_t *nv = lookup_field_path(fields_map, update_mask->field_paths[i]);
      if (!map_set_path(&merged, segs, scnt, nv, arena)) return FEMU_SVC_ERR_OOM;
    }
  } else {
    merged = *fields_map;
  }
  if (!fs_cut_to_micros(&merged, arena)) return FEMU_SVC_ERR_OOM;
  if (fs_fields_refused(svc, arena, doc_name, &merged, true) || !validate_fields_map_write(&merged, svc->profile.firestore_enterprise) ||
      !femu_fs_document_fits(femu_fs_document_name_size(doc_name), fs_value_size(&merged, 0U), svc->profile.firestore_enterprise)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint64_t charge = 0U;
  femu_svc_err_t cerr = fs_index_charge(svc, doc_name, &merged, now, arena, &charge);
  if (cerr != FEMU_SVC_OK) return cerr;

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_timestamp_t ts = femu_services_i128_to_ts(commit_ns);
  femu_fs_doc_t ndoc = {0};
  ndoc.name = femu_svc_arena_dup(arena, doc_name);
  if (doc_name.len > 0U && ndoc.name.ptr == NULL) {
    return FEMU_SVC_ERR_OOM;
  }
  ndoc.fields_map = merged;
  ndoc.create_time = exists ? cur.create_time : ts;
  ndoc.update_time = ts;

  /* Precondition governs method (`rules.rs:1402`) */
  femu_fs_precond_t condition = precond ? *precond : (femu_fs_precond_t){0};
  femu_cel_method_t method = (femu_cel_method_t)femu_svc_update_method(condition, exists);

  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (!save_stored_doc(&staged_tree, &ndoc, arena, svc->profile.firestore_enterprise)) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, method, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, &merged, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = femu_svc_precondition(condition, exists, cur.update_time);
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rest_precondition ? fs_rest_write_precond_refusal(svc, perr, doc_name, true,
        exists ? cur.update_time : (femu_timestamp_t){0}, condition.update_time, arena) : perr;
  }
  /* A write that leaves the stored fields identical is not a change: the document keeps its update time,
   * only the commit clock advances (`store.rs` commit staging, `stored_fields_eq`). */
  if (exists && femu_fs_stored_equal(&cur.fields_map, &merged)) {
    femu_btree_destroy(&staged_tree);
    if (out_doc != NULL) *out_doc = cur;
    return fs_advance_commit_clock(svc, vw.project_id, vw.database_id, now, commit_ns);
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, exists ? &cur : NULL, &ndoc, auth, bypass_rules, commit_ns);
  bool fits = accepted && history_fits_live_budget(svc, &staged_tree, vw.project_id, vw.database_id);
  femu_fs_timeline_t *timeline = fits ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, fits, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (out_doc != NULL) *out_doc = ndoc;
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc) {
  return fs_update_doc(svc, doc_name, fields_map, update_mask, precond, auth, bypass_rules, now, arena, out_doc, false);
}

static femu_svc_err_t fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  bool rest_precondition) {
  femu_doc_path_view_t vw;
  if (fs_parse_doc_name(arena, doc_name, &vw) != FEMU_PATH_OK) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool exists = false;
  femu_fs_doc_t cur;
  if (!load_stored_doc(svc->firestore_store, doc_name, arena, &exists, &cur)) {
    return FEMU_SVC_ERR_OOM;
  }

  femu_i128_t commit_ns = next_firestore_commit_ns(svc, vw.project_id, vw.database_id, now);
  femu_cow_btree_t staged_tree;
  femu_btree_fork_view(svc->firestore_store, &staged_tree);
  if (exists && femu_btree_remove(&staged_tree, doc_name, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged_tree);
    return FEMU_SVC_ERR_OOM;
  }

  femu_svc_err_t rerr = check_firestore_rules_query(svc, &vw, FEMU_CEL_METHOD_DELETE, auth, bypass_rules, now,
                                                   exists ? &cur.fields_map : NULL, true, NULL, false, 0LL, false, 0LL,
                                                   NULL, &staged_tree, FEMU_CEL_DOC_READS_SINGLE, NULL, false, NULL, NULL, arena);
  if (rerr == FEMU_SVC_OK) {
    rerr = tx_lock_check_single(svc, &vw, doc_name, &staged_tree, now, arena);
  }
  if (rerr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return rerr;
  }

  femu_svc_err_t perr = femu_svc_precondition(precond ? *precond : (femu_fs_precond_t){0}, exists, cur.update_time);
  uint32_t phase = femu_svc_delete_phase(perr, rest_precondition, exists);
  if (phase == 1U) {
    (void)fs_rest_write_precond_refusal(svc, perr, doc_name, true, exists ? cur.update_time : (femu_timestamp_t){0},
                                          precond ? precond->update_time : (femu_timestamp_t){0}, arena);
  }
  if (phase == 3U) {
    /* A delete is priced per route (reference `store.rs`, `delete_transaction_check`): this is DeleteDocument. */
    perr = fs_delete_charge(svc, doc_name, &cur.fields_map, FEMU_FS_ROUTE_DELETE_DOCUMENT, now, arena);
  }
  if (perr != FEMU_SVC_OK) {
    femu_btree_destroy(&staged_tree);
    return perr;
  }
  if (phase == 2U) {
    femu_btree_destroy(&staged_tree);
    return fs_advance_commit_clock(svc, vw.project_id, vw.database_id, now, commit_ns);
  }
  bool accepted = svc->on_fs_stage_mutated == NULL ||
                  svc->on_fs_stage_mutated(svc->trigger_ctx, doc_name, &cur, NULL, auth, bypass_rules, commit_ns);
  femu_fs_timeline_t *timeline = accepted ? fs_timeline_prepare_commit(svc, vw.project_id, vw.database_id, now) : NULL;
  femu_svc_err_t status = femu_svc_publication_status(accepted, true, timeline != NULL);
  if (status != FEMU_SVC_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    femu_btree_destroy(&staged_tree);
    return status;
  }
  history_replace(svc, timeline, doc_name);
  femu_btree_adopt_fork(svc->firestore_store, &staged_tree);
  record_firestore_commit(svc, timeline, commit_ns);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena) {
  return fs_delete_doc(svc, doc_name, precond, auth, bypass_rules, now, arena, false);
}
