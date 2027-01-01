/* --- PartitionQuery (reference `partition.rs`, `local.rs` partition_query, `rest/mod.rs`) ---
 *
 * A collection group ordered by `__name__` is split at sampled keys: a key is a sample when an
 * FNV-1a hash of its relative path is a multiple of 141; a request for `partitionCount` cursors
 * gets that many samples in the order of a second hash, returned in key order. A small group has no
 * sample, and so no cursor. The official emulator answers UNIMPLEMENTED; the reference serves it. */

#include "femu_fs_partition_rules.h"

#define FS_PARTITION_SHAPE_REFUSAL                                                                          \
  "PartitionQuery requires a collection group query ordered by __name__ only (no filters, order bys, limits, " \
  "offsets or cursors)"

typedef struct {
  uint64_t priority;
  size_t index; /* Position in key order */
} fs_partition_sample_t;

static int fs_partition_sample_cmp(const void *a, const void *b) {
  const fs_partition_sample_t *x = (const fs_partition_sample_t *)a;
  const fs_partition_sample_t *y = (const fs_partition_sample_t *)b;
  return femu_fs_partition_priority_cmp(x->priority, x->index, y->priority, y->index);
}

static int fs_size_cmp(const void *a, const void *b) {
  size_t x = *(const size_t *)a;
  size_t y = *(const size_t *)b;
  return femu_fs_partition_index_cmp(x, y);
}

bool femu_fs_partition_is_sample(femu_slice_t relative_path) {
  return femu_fs_partition_sample(fs_partition_key_hash((const uint8_t *)"sample", sizeof("sample") - 1U, relative_path.ptr, relative_path.len));
}

femu_svc_err_t femu_fs_partition_cursors(const femu_slice_t *names,
                                         size_t name_count,
                                         size_t count,
                                         femu_arena_t *arena,
                                         size_t **out_idx,
                                         size_t *out_n) {
  *out_idx = NULL;
  *out_n = 0U;
  if (name_count == 0U || count == 0U) return FEMU_SVC_OK;
  if (name_count > SIZE_MAX / sizeof(fs_partition_sample_t)) return FEMU_SVC_ERR_OOM;
  fs_partition_sample_t *samples =
      (fs_partition_sample_t *)femu_arena_alloc(arena, name_count * sizeof(fs_partition_sample_t));
  if (samples == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = 0U;
  for (size_t i = 0U; i < name_count; i++) {
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(names[i], &vw) != FEMU_PATH_OK) continue;
    if (!femu_fs_partition_is_sample(vw.relative_path)) continue;
    samples[n].priority = fs_partition_key_hash((const uint8_t *)"priority", sizeof("priority") - 1U, vw.relative_path.ptr, vw.relative_path.len);
    samples[n].index = i;
    n++;
  }
  if (n == 0U) return FEMU_SVC_OK;
  qsort(samples, n, sizeof(samples[0]), fs_partition_sample_cmp);
  size_t take = femu_fs_listing_emit(n, 0U, count);
  size_t *idx = (size_t *)femu_arena_alloc(arena, take * sizeof(size_t));
  if (idx == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < take; i++) idx[i] = samples[i].index;
  qsort(idx, take, sizeof(size_t), fs_size_cmp);
  *out_idx = idx;
  *out_n = take;
  return FEMU_SVC_OK;
}

static bool fs_partition_has_unary_key(const femu_query_filter_t *filter) {
  if (filter == NULL) return false;
  if (femu_fs_query_leaf_kind(filter->kind)) {
    femu_slice_t path = filter->field_path;
    return femu_partition_unary_key(filter->kind == FEMU_FILTER_UNARY, path.len && fs_partition_key(path.ptr, path.len));
  }
  for (size_t i = 0U; i < filter->sub_count; i++) {
    if (fs_partition_has_unary_key(&filter->subfilters[i])) return true;
  }
  return false;
}

const char *femu_fs_partition_check_query(const femu_structured_query_t *sq,
                                          bool production_refusals,
                                          bool *out_split) {
  *out_split = false;
  uint32_t shape = femu_fs_partition_shape(sq->collection_id.len == 0U, sq->all_descendants, sq->has_limit,
                                            sq->offset, production_refusals, sq->select_present, sq->start_at.present,
                                            sq->end_at.present, sq->order_count);
  switch (shape) {
    case FEMU_FS_PARTITION_EMPTY: return NULL;
    case FEMU_FS_PARTITION_DIRECT_ONLY: return "Query must select all descendant collections.";
    case FEMU_FS_PARTITION_LIMIT: return "Query limit is not supported.";
    case FEMU_FS_PARTITION_OFFSET: return "Query offset is not supported.";
    case FEMU_FS_PARTITION_MASK: return "Property masks are not supported.";
    case FEMU_FS_PARTITION_START: return "Query start cursors are not supported.";
    case FEMU_FS_PARTITION_END: return "Query end cursors are not supported.";
    default: break;
  }
  for (size_t i = 0U; i < sq->order_count; i++) {
    femu_slice_t path = sq->order_by[i].field_path;
    if (!femu_fs_listing_key_order(path.len && fs_partition_key(path.ptr, path.len), sq->order_by[i].descending)) {
      return FS_PARTITION_SHAPE_REFUSAL;
    }
  }
  if (sq->where != NULL) return FS_PARTITION_SHAPE_REFUSAL;
  *out_split = true;
  return NULL;
}

/* The request a page token is bound to: the database, the group, the count, the read time asked
 * for, and the session (a token from before a reset or a wipe is refused). `version` is folded in
 * in big-endian order, so a token cannot be edited to read another snapshot. */
static uint64_t fs_partition_fingerprint(const femu_services_t *svc,
                                         femu_slice_t proj,
                                         femu_slice_t db,
                                         femu_slice_t collection_id,
                                         size_t count,
                                         bool has_read_time,
                                         femu_i128_t read_time) {
  char nums[96];
  int n = snprintf(nums, sizeof(nums), "%zu|%d|%lld|%llu", count, has_read_time ? 1 : 0,
                   (long long)read_time.hi, (unsigned long long)read_time.lo);
  uint64_t h = fs_fnv1a(0xCBF29CE484222325ULL, (const uint8_t *)"PartitionQuery", sizeof("PartitionQuery") - 1U);
  h = fs_fnv1a(h, proj.ptr, proj.len);
  h = fs_fnv1a(h, db.ptr, db.len);
  h = fs_fnv1a(h, collection_id.ptr, collection_id.len);
  h = fs_fnv1a(h, (const uint8_t *)nums, femu_fs_partition_text_len(n, sizeof(nums)));
  return fs_fnv1a_session(h, fs_database_generation(svc, proj, db));
}

/* One page of cursors: document names in key order, and the token of the next page (empty on the last). */
typedef struct {
  const femu_slice_t *names;
  size_t name_count;
  char next_token[96];
  size_t next_token_len;
} fs_partition_page_t;

/* The first non-key leaf in a kindless filter supplies the diagnostic. Field comparisons precede unary tests. */
static const femu_query_filter_t *fs_partition_non_key_filter(const femu_query_filter_t *filter) {
  if (filter == NULL) return NULL;
  if (femu_fs_query_leaf_kind(filter->kind)) {
    femu_slice_t path = filter->field_path;
    return path.len && fs_partition_key(path.ptr, path.len) ? NULL : filter;
  }

  const femu_query_filter_t *first = NULL;
  for (size_t i = 0U; i < filter->sub_count; i++) {
    const femu_query_filter_t *leaf = fs_partition_non_key_filter(&filter->subfilters[i]);
    if (leaf == NULL) continue;
    int cmp = first && leaf->kind == first->kind ? cmp_field_path_canonical(leaf->field_path, first->field_path) : 0;
    if (femu_fs_partition_prefer(first != NULL, leaf->kind, first ? first->kind : 0U, cmp)) first = leaf;
  }
  return first;
}

typedef struct {
  femu_slice_t field;
  size_t position;
} fs_partition_order_field_t;

static int fs_partition_field_cmp(const void *left, const void *right) {
  const fs_partition_order_field_t *a = left, *b = right;
  int diff = femu_slice_cmp(a->field, b->field);
  return diff != 0 ? diff : femu_fs_partition_index_cmp(a->position, b->position);
}

static femu_svc_err_t fs_partition_field_error(femu_services_t *svc, femu_arena_t *arena, const char *reason,
                                               femu_slice_t path) {
  femu_slice_t field;
  if (!canonical_field_path(path, arena, &field)) return FEMU_SVC_ERR_OOM;
  bool cut;
  int n = (int)femu_fs_echo_len(field.ptr, field.len, &cut);
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                         fs_fmt(arena, "%s%.*s%s", reason, n, (const char *)field.ptr, cut ? "..." : ""));
}

static femu_svc_err_t fs_partition_strict_order(femu_services_t *svc, femu_arena_t *arena, const femu_structured_query_t *sq) {
  if (fs_partition_has_unary_key(sq->where))
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "__key__ filter value must be a Key");
  if (sq->collection_id.len == 0U) {
    const femu_query_filter_t *filter = fs_partition_non_key_filter(sq->where);
    if (filter != NULL) return fs_partition_field_error(svc, arena, "kind is required for filter: ", filter->field_path);
    for (size_t i = 0U; i < sq->order_count; i++) {
      femu_slice_t path = sq->order_by[i].field_path;
      if (!femu_fs_listing_key_order(path.len && fs_partition_key(path.ptr, path.len), sq->order_by[i].descending))
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
    }
  }
  if (sq->order_count < 2U) return FEMU_SVC_OK;

  /* Select the first repeated clause in request order without a quadratic scan. */
  if (sq->order_count > SIZE_MAX / sizeof(fs_partition_order_field_t)) return FEMU_SVC_ERR_OOM;
  fs_partition_order_field_t *sorted = femu_arena_alloc(arena, sq->order_count * sizeof(*sorted));
  if (sorted == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < sq->order_count; i++) {
    femu_slice_t field = sq->order_by[i].field_path;
    if (memchr(field.ptr, '`', field.len) != NULL && !canonical_field_path(field, arena, &field)) return FEMU_SVC_ERR_OOM;
    sorted[i] = (fs_partition_order_field_t){field, i};
  }
  qsort(sorted, sq->order_count, sizeof(*sorted), fs_partition_field_cmp);
  size_t duplicate = sq->order_count;
  for (size_t i = 1U; i < sq->order_count; i++) {
    bool repeated = sorted[i].position < duplicate && femu_slice_eq(sorted[i - 1U].field, sorted[i].field);
    duplicate = femu_fs_partition_duplicate(duplicate, sorted[i].position, repeated);
  }
  if (duplicate == sq->order_count) return FEMU_SVC_OK;
  return fs_partition_field_error(svc, arena, "order by clause cannot contain duplicate fields ", sq->order_by[duplicate].field_path);
}

/* The rest of `local.rs` partition_query, shared by REST and gRPC: the query's shape, the page token, the version the
 * cuts are computed at, and the page. On a refusal with production's own text, returns INVALID_ARGUMENT (or
 * UNIMPLEMENTED for findNearest) with `*out_refusal` set; any other failure leaves it NULL. */
static femu_svc_err_t fs_partition_page(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_partition_req_t *req,
                                        const femu_structured_query_t *sq,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        fs_partition_page_t *out,
                                        const char **out_refusal) {
  memset(out, 0, sizeof(*out));
  *out_refusal = NULL;
  /* Both transports pass the ordinary query checks even when the partition would be empty. */
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, sq, proj, db);
  if (err != FEMU_SVC_OK) return err;
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    err = fs_partition_strict_order(svc, arena, sq);
    if (err != FEMU_SVC_OK) return err;
  }
  femu_query_order_t *orders;
  size_t order_count;
  err = fs_prepare_query_order(svc, proj, db, sq, arena, &orders, &order_count);
  if (err != FEMU_SVC_OK) return err;
  err = validate_structured_query_limits(svc, arena, sq, sq->order_count);
  if (err != FEMU_SVC_OK) return err;
  err = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
  if (err != FEMU_SVC_OK) return err;

  if (sq->find_nearest.present) {
    *out_refusal = "PartitionQuery does not support findNearest";
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  bool split = false;
  *out_refusal = femu_fs_partition_check_query(sq, svc->profile.kind == FEMU_PROFILE_STRICT, &split);
  if (*out_refusal != NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;

  uint64_t fingerprint = fs_partition_fingerprint(svc, proj, db, sq->collection_id, (size_t)req->count,
                                                  req->has_read_time, req->read_time);
  bool has_token_version = false;
  uint64_t token_version = 0U;
  uint64_t start = 0U;
  if (req->page_token.len > 0U) {
    uint64_t bound = 0U;
    size_t first_colon, second_colon;
    if (!femu_fs_partition_token(req->page_token.ptr, req->page_token.len, &first_colon, &second_colon, &token_version,
                                 &bound, &start)) {
      *out_refusal = "invalid page token";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (bound != femu_fs_fnv_word(fingerprint, token_version, false)) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    has_token_version = true;
  }
  /* New tokens pin a commit, so a write at the same clock instant cannot change a continuation. */
  femu_i128_t version_ns;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  if (has_token_version) {
    version_ns.hi = 0;
    version_ns.lo = token_version;
    if (femu_i128_cmp(version_ns, eff_firestore_now(svc, proj, db, now)) > 0) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    femu_svc_err_t rerr = lookup_read_time_tree(svc, proj, db, version_ns, &rtree);
    if (rerr != FEMU_SVC_OK) return rerr;
  } else {
    femu_i128_t at = req->has_read_time ? req->read_time : eff_firestore_now(svc, proj, db, now);
    femu_svc_err_t rerr = lookup_read_time_snapshot(svc, proj, db, at, &rtree, &version_ns);
    if (rerr != FEMU_SVC_OK) return rerr;
  }

  size_t *cuts = NULL;
  size_t cut_count = 0U;
  femu_slice_t *names = NULL;
  if (split) {
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t qerr =
        femu_fs_run_query_ex(svc, proj, db, sq, rtree, false, NULL, true, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
    if (dcnt > SIZE_MAX / sizeof(femu_slice_t)) return FEMU_SVC_ERR_OOM;
    names = (femu_slice_t *)femu_arena_alloc(arena, (dcnt > 0U ? dcnt : 1U) * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) names[i] = docs[i].name;
    femu_svc_err_t perr = femu_fs_partition_cursors(names, dcnt, (size_t)req->count, arena, &cuts, &cut_count);
    if (perr != FEMU_SVC_OK) return perr;
  }
  uint64_t page_end;
  if (!femu_fs_partition_page_end(start, cut_count, req->page_size > 0 ? (uint64_t)req->page_size : 0U, &page_end)) {
    *out_refusal = "invalid page_token";
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  size_t end = (size_t)page_end;
  if (end > (size_t)start) {
    femu_slice_t *page_names = (femu_slice_t *)femu_arena_alloc(arena, (end - (size_t)start) * sizeof(femu_slice_t));
    if (page_names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = (size_t)start; i < end; i++) page_names[i - (size_t)start] = names[cuts[i]];
    out->names = page_names;
    out->name_count = end - (size_t)start;
  }
  if (end < cut_count) {
    if (version_ns.hi != 0) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    int n = snprintf(out->next_token, sizeof(out->next_token), "%llu:%llu:%zu", (unsigned long long)version_ns.lo,
                     (unsigned long long)femu_fs_fnv_word(fingerprint, version_ns.lo, false), end);
    out->next_token_len = femu_fs_partition_text_len(n, sizeof(out->next_token));
  }
  return FEMU_SVC_OK;
}

#define FS_PARTITION_REFUSE(msg)                                                                              \
  return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", (msg), out_status, out_reason, \
                        out_content_type, out_body)

static bool fs_partition_parse_refusal(const femu_json_val_t *body,
                                       const femu_json_val_t *query,
                                       fs_rest_query_counts_t *counts,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_ct,
                                       femu_slice_t *out_body);

/* REST `:partitionQuery` on `parent_rel` (`rest/mod.rs` partition_query: the body is read whole, then
 * `local.rs` partition_query runs). */
static bool rest_partition_query(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 femu_slice_t parent_rel,
                                 const femu_json_val_t *parsed_body,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  static const char *const kKeys[] = {"structuredQuery", "partitionCount", "pageToken",
                                      "pageSize",        "readTime",       "requestOptions", "parent"};
  femu_json_val_t jbody = *parsed_body;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!strict && jbody.kind != FEMU_JSON_OBJECT) FS_PARTITION_REFUSE(kFsPayloadInvalid);
  if (strict && fs_reply_schema_refusal(&jbody, &kTcPartitionQuery, false, arena, out_status, out_reason, out_content_type, out_body)) return true;
  if (!strict && !fs_json_keys_within(&jbody, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    FS_PARTITION_REFUSE(kFsPayloadInvalid);
  }
  if (fs_owner_only_refuses(svc, proj, db, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);
  const femu_json_val_t *jsq = fs_rest_member(&jbody, "structuredQuery", "structured_query", strict);
  if (jsq == NULL) FS_PARTITION_REFUSE("Query is required.");
  fs_rest_query_counts_t counts;
  if (fs_partition_parse_refusal(&jbody, jsq, strict ? &counts : NULL, arena, out_status, out_reason, out_content_type, out_body)) return true;
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.parent_rel = parent_rel;
  req.has_query = true;
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  /* `partitionCount`: an int64, as a string or a number; absent is 0. */
  const femu_json_val_t *jcount = fs_rest_member(&jbody, "partitionCount", "partition_count", strict);
  uint32_t mode = femu_fs_partition_count_mode(jcount != NULL, strict, jcount && jcount->kind == FEMU_JSON_DOUBLE);
  if (mode == FEMU_FS_PARTITION_COUNT_REJECT ||
      (mode == FEMU_FS_PARTITION_COUNT_PARSE && !fs_tc_integer(jcount, INT64_MIN, INT64_MAX, &req.count))) {
    FS_PARTITION_REFUSE("partitionCount must be an integer");
  }
  const femu_json_val_t *jtok = fs_rest_member(&jbody, "pageToken", "page_token", strict);
  if (jtok && jtok->kind != FEMU_JSON_NULL) {
    if (jtok->kind != FEMU_JSON_STRING) FS_PARTITION_REFUSE("pageToken must be a string");
    req.page_token = jtok->u.str_val;
  }
  const femu_json_val_t *jsize = fs_rest_member(&jbody, "pageSize", "page_size", strict);
  if (jsize && !(strict ? fs_tc_integer(jsize, INT32_MIN, INT32_MAX, &req.page_size) : fs_json_int32(jsize, &req.page_size))) {
    FS_PARTITION_REFUSE("pageSize must be an int32");
  }
  const femu_json_val_t *jrt = fs_rest_member(&jbody, "readTime", "read_time", strict);
  if (jrt != NULL && jrt->kind != FEMU_JSON_NULL) {
    if (jrt->kind != FEMU_JSON_STRING ||
        femu_parse_rfc3339(jrt->u.str_val, &req.read_time, NULL) != FEMU_CLOCK_OK) {
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    req.has_read_time = true;
  }

  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) FS_PARTITION_REFUSE(refusal);
  /* Semantic errors follow the request preconditions. Index errors precede the partition shape and page token. */
  femu_structured_query_t sq;
  if (!parse_json_structured_query(jsq, strict, femu_slice_from_cstr(""), arena, strict ? &counts : NULL, &sq)) {
    if (s_fs_decode_detail) FS_PARTITION_REFUSE(s_fs_decode_detail);
    FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  uint32_t status = femu_fs_partition_refusal_status(refusal != NULL, err == FEMU_SVC_ERR_UNIMPLEMENTED);
  if (status == 501U) {
    return reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED", refusal, out_status, out_reason,
                          out_content_type, out_body);
  }
  if (status == 400U) FS_PARTITION_REFUSE(refusal);
  if (err != FEMU_SVC_OK) FS_LIST_FAIL(err);

  /* proto3 JSON: an empty list and a false `before` are left out. */
  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  (void)sbuf_put_byte(&rb, '{');
  if (page.name_count > 0U) {
    (void)sbuf_puts(&rb, "\"partitions\":[");
    for (size_t i = 0U; i < page.name_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_puts(&rb, "{\"values\":[{\"referenceValue\":");
      (void)sbuf_put_json_str(&rb, page.names[i]);
      (void)sbuf_puts(&rb, "}]}");
    }
    (void)sbuf_put_byte(&rb, ']');
  }
  if (page.next_token_len > 0U) {
    if (page.name_count > 0U) (void)sbuf_put_byte(&rb, ',');
    (void)sbuf_puts(&rb, "\"nextPageToken\":");
    (void)sbuf_put_json_str(&rb, femu_slice_from_bytes((const uint8_t *)page.next_token, page.next_token_len));
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

static bool encode_pb_write_result_msg(svc_buf_t *b, uint32_t field_no, const fs_staged_write_t *sw);

/* `BatchWrite` refuses a request as a whole when a write names a malformed document or another
 * database, or the same document as another write. */
static femu_svc_err_t fs_batch_write_check(femu_services_t *svc,
                                           femu_slice_t proj,
                                           femu_slice_t db,
                                           const fs_write_op_t *ops,
                                           size_t wcnt,
                                           femu_arena_t *arena,
                                           bool rest) {
  for (size_t i = 0U; i < wcnt; i++) {
    femu_doc_path_view_t vw;
    if (fs_parse_doc_name(arena, ops[i].doc_name, &vw) != FEMU_PATH_OK) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    uint32_t target = femu_fs_batch_target(femu_slice_eq(vw.project_id, proj), femu_slice_eq(vw.database_id, db), rest);
    if (target == 0U || fs_update_mask_refused(svc, arena, &ops[i].update_mask) ||
        !fs_mask_paths_are_valid(&ops[i].update_mask)) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (target == FEMU_FS_BATCH_GRPC_TRANSFORMS) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
  }
  /* "the same document cannot be written more than once in a single request". The reference sets
   * no limit on the number of writes (`local.rs` batch_write_with), so the names are sorted
   * rather than compared pairwise. */
  if (wcnt > 1U) {
    if (wcnt > SIZE_MAX / sizeof(femu_slice_t)) return FEMU_SVC_ERR_OOM;
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(arena, wcnt * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < wcnt; i++) names[i] = ops[i].doc_name;
    qsort(names, wcnt, sizeof(femu_slice_t), fs_slice_qsort_cmp);
    for (size_t i = 1U; i < wcnt; i++) {
      if (femu_slice_eq(names[i - 1U], names[i])) {
        const char *message = "the same document cannot be written more than once in a single request";
        return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message)
                    : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message);
      }
    }
  }
  return FEMU_SVC_OK;
}

/* Applies each write of a checked `BatchWrite` as its own commit, in order, and appends its
 * result and status to `results` and `statuses`: as JSON array elements (comma-separated), or as
 * `BatchWriteResponse` fields (`1: WriteResult`, `2: google.rpc.Status`) when `as_pb`. A write
 * that fails has an empty result and its code and message as status. */
static void fs_batch_write_apply(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 fs_write_op_t *ops,
                                 size_t wcnt,
                                 const femu_cel_auth_t *auth,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 bool as_pb,
                                 svc_buf_t *results,
                                 svc_buf_t *statuses) {
  for (size_t i = 0U; i < wcnt; i++) {
    if (i > 0U && !as_pb) {
      (void)sbuf_put_byte(results, ',');
      (void)sbuf_put_byte(statuses, ',');
    }
    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    svc->fs_err_detail = NULL;
    s_fs_map_detail = NULL;
    femu_svc_err_t werr = stage_write_batch(svc, FEMU_FS_ROUTE_BATCH_WRITE, proj, db, &ops[i], 1U, false, femu_slice_from_bytes(NULL, 0U),
                                            auth, admin_bypass, now, arena, &final_tree, &staged, &commit_ns,
                                            &has_mut, &matched_tx, NULL, !as_pb);
    /* A batch is not atomic and does not wait: a write refused for contention keeps ABORTED in its
     * status (reference `local.rs` batch_write). */
    svc->tx_wait_contended = false;
    if (werr == FEMU_SVC_OK) {
      /* The result is formatted before the tree is adopted: `staged` stays valid either way. */
      werr = try_commit_staged_write_batch(
          svc, proj, db, &final_tree, staged, 1U, auth, admin_bypass, has_mut, now, commit_ns, matched_tx);
    }
    uint32_t response = femu_fs_batch_response(werr == FEMU_SVC_OK, as_pb, svc->profile.kind == FEMU_PROFILE_EMULATOR,
                                               ops[i].precond.has_exists);
    if (response == FEMU_FS_BATCH_JSON_OK || response == FEMU_FS_BATCH_PROTO_OK) {
      if (response == FEMU_FS_BATCH_PROTO_OK) {
        if (!encode_pb_write_result_msg(results, 1U, &staged[0])) results->oom = true;
        (void)sbuf_put_tag_len(statuses, 2U, 0U);
      } else {
        fs_put_write_result_json(results, &staged[0]);
        (void)sbuf_puts(statuses, "{}");
      }
      continue;
    }
    const char *msg = "";
    uint32_t code = svc_err_to_grpc_code(svc, werr, &msg);
    if (response == FEMU_FS_BATCH_JSON_EXISTS) {
      const char *detail = fs_precond_message(werr, ops[i].doc_name, arena);
      if (detail) msg = detail;
    }
    if (response == FEMU_FS_BATCH_PROTO_ERROR) {
      size_t msg_len = strlen(msg);
      svc_buf_t st;
      sbuf_init(&st, arena, 16U + msg_len);
      (void)sbuf_put_varint(&st, 1U << 3);
      (void)sbuf_put_varint(&st, code);
      if (msg_len > 0U) {
        (void)sbuf_put_tag_len(&st, 2U, msg_len);
        (void)sbuf_put(&st, msg, msg_len);
      }
      (void)sbuf_put_tag_len(results, 1U, 0U);
      if (st.oom || !sbuf_put_tag_len(statuses, 2U, st.len) || !sbuf_put(statuses, st.buf, st.len)) {
        statuses->oom = true;
      }
      sbuf_free(&st);
    } else {
      char head[48];
      int hn = snprintf(head, sizeof(head), "{\"code\":%" PRIu32 ",\"message\":", code);
      (void)sbuf_puts(results, "{}");
      (void)sbuf_put(statuses, head, (size_t)hn);
      (void)sbuf_put_json_str(statuses, femu_slice_from_cstr(msg));
      (void)sbuf_put_byte(statuses, '}');
    }
  }
}

/* Only invoked for a malformed REST batch. Only the outer update.fields map uses source order. */
static const char *fs_batch_value_problem(const femu_json_val_t *value, size_t row, size_t field, femu_arena_t *arena) {
  const fs_json_value_path_t write = {.prefix = "writes", .index = row};
  const fs_json_value_path_t path = {.parent = &write, .prefix = "update.fields", .index = field, .entry = true};
  const femu_json_member_t *member;
  if (fs_effective_value_keys(value, &member) == 1U) {
    const femu_json_val_t *payload = member->value;
    bool object = payload->kind == FEMU_JSON_OBJECT;
    uint32_t kind = femu_fs_batch_payload(fs_value_key_is(member->key, "timestampValue"), payload->kind == FEMU_JSON_STRING,
                                         fs_value_key_is(member->key, "arrayValue"), object, object ? payload->u.object_val.count : 0U);
    if (kind == FEMU_FS_BATCH_TIMESTAMP && femu_fs_batch_zone_missing(payload->u.str_val.ptr, payload->u.str_val.len)) {
      return fs_value_zone_problem(arena, &path, NULL);
    }
    if (kind == FEMU_FS_BATCH_ARRAY) {
      const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr("values"));
      if (items && items->kind == FEMU_JSON_STRING) {
        return fs_json_value_refusal(arena, &path, "array_value.values", "type.googleapis.com/google.firestore.v1.Value",
                                FEMU_GOOGLE_JSON, items->u.str_val, NULL);
      }
    }
  }
  return fs_json_value_problem_ex(value, &path, arena, NULL, NULL);
}

static const char *fs_batch_write_problem(const femu_json_val_t *writes, femu_arena_t *arena) {
  for (size_t i = 0U; i < writes->u.array_val.count; ++i) {
    const femu_json_val_t *write = &writes->u.array_val.items[i];
    if (write->kind != FEMU_JSON_OBJECT) continue;
    const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    bool object = fields && fields->kind == FEMU_JSON_OBJECT;
    const size_t n = object ? fields->u.object_val.count : 0U;
    uint32_t scan = femu_fs_batch_scan(object, n);
    if (scan == 0U) continue;
    const femu_json_member_t *members = fields->u.object_val.members;
    if (scan == FEMU_FS_BATCH_SCAN_SORTED) {
      femu_json_member_t *ordered = femu_arena_calloc(arena, n, sizeof(*ordered));
      if (!ordered) return NULL;
      memcpy(ordered, members, n * sizeof(*ordered));
      qsort(ordered, n, sizeof(*ordered), femu_json_parsed_member_source_cmp);
      members = ordered;
    }
    for (size_t j = 0U; j < n; ++j) {
      const char *problem = fs_batch_value_problem(members[j].value, i, j, arena);
      if (problem || arena->allocation_failed) return problem;
    }
  }
  return NULL;
}

static femu_svc_err_t fs_rest_decode_writes(femu_services_t *svc, const femu_json_val_t *writes,
                                           const fs_write_op_t *ops, size_t count, femu_arena_t *arena) {
  for (size_t i = 0U; i < count; i++) {
    const char *problem = fs_rest_write_decode_problem(&ops[i], arena);
    uint32_t step = femu_fs_batch_decode_step(arena->allocation_failed, problem != NULL, ops[i].kind == FEMU_WOP_UPDATE);
    if (step == FEMU_FS_BATCH_CHECK_ROOT) {
      problem = fs_rest_stored_root_refusal(&writes->u.array_val.items[i], arena);
      step = femu_fs_batch_decode_step(arena->allocation_failed, problem != NULL, false);
    }
    if (step == FEMU_FS_BATCH_OUT_OF_MEMORY) return FEMU_SVC_ERR_OOM;
    if (step == FEMU_FS_BATCH_REPORT) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    const femu_svc_err_t mask_error = fs_rest_write_mask_check(svc, arena, &ops[i]);
    if (mask_error != FEMU_SVC_OK) return mask_error;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_rest_convert_write(femu_services_t *svc, const femu_json_val_t *writes, size_t index,
                                           fs_write_op_t *op, femu_arena_t *arena, femu_arena_t *conversion_arena,
                                           bool batch) {
  const bool temporary = conversion_arena != arena;
  const char *const saved_map_detail = s_fs_map_detail;
  const char *problem = NULL;
  bool oom = false;
  const bool converted = parse_json_write_op(&writes->u.array_val.items[index], index, conversion_arena, op, &oom, &problem);
  uint32_t action = femu_fs_batch_diagnostic(converted, oom, conversion_arena->allocation_failed, problem != NULL,
                                             temporary, batch);
  if (action == FEMU_FS_BATCH_COPY_DETAIL) {
    problem = fs_fmt(arena, "%s", problem);
  } else if (action == FEMU_FS_BATCH_INSPECT_VALUES || action == FEMU_FS_BATCH_INSPECT_WRITES) {
    problem = action == FEMU_FS_BATCH_INSPECT_VALUES ? fs_batch_write_problem(writes, arena)
                                                     : fs_writes_value_problem(writes, arena, &oom);
    if (femu_fs_batch_copy_map(temporary, problem != NULL, oom, s_fs_map_detail != NULL, s_fs_map_detail != saved_map_detail)) {
      problem = fs_fmt(arena, "%s", s_fs_map_detail);
    }
  }
  if (temporary) s_fs_map_detail = saved_map_detail;
  switch (femu_fs_batch_conversion(converted, oom, conversion_arena->allocation_failed, arena->allocation_failed, problem != NULL)) {
    case FEMU_FS_BATCH_OUT_OF_MEMORY: return FEMU_SVC_ERR_OOM;
    case FEMU_FS_BATCH_REPORT: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    case FEMU_FS_BATCH_REJECT: return FEMU_SVC_ERR_INVALID_ARGUMENT;
    default: return FEMU_SVC_OK;
  }
}

static femu_svc_err_t fs_rest_parse_writes(femu_services_t *svc, const femu_json_val_t *writes, fs_write_op_t *ops,
                                          size_t count, femu_arena_t *arena, bool batch) {
  femu_arena_t scratch;
  femu_arena_t *conversion_arena = arena;
  size_t decode_count = count;
  femu_svc_err_t error = FEMU_SVC_OK;
  for (size_t i = 0U; i < count; i++) {
    fs_write_op_t discarded;
    fs_write_op_t *op = i < decode_count ? &ops[i] : &discarded;
    error = fs_rest_convert_write(svc, writes, i, op, arena, conversion_arena, batch);
    if (error != FEMU_SVC_OK) break;
    if (conversion_arena != arena) {
      femu_arena_reset_state(&scratch);
      continue;
    }
    size_t keep = femu_fs_batch_decode_count(decode_count, i, op->kind == FEMU_WOP_NONE);
    if (keep < decode_count) {
      /* Later JSON refusals still take precedence, so convert the remaining rows without retaining their ASTs. */
      decode_count = keep;
      const size_t remaining = femu_fs_batch_scratch_limit(arena->max_total_bytes, arena->total_used);
      /* The original arena still permits allocation-free conversion at its limit. */
      if (remaining == 0U) continue;
      if (!femu_arena_init_bounded(&scratch, 0U, remaining)) return FEMU_SVC_ERR_OOM;
      conversion_arena = &scratch;
    }
  }
  if (conversion_arena != arena) femu_arena_destroy(&scratch);
  if (error != FEMU_SVC_OK) return error;
  for (size_t i = 0U; i < count && svc->profile.kind == FEMU_PROFILE_STRICT; i++) {
    const fs_json_value_path_t write = {.prefix = "writes", .index = i};
    bool oom = false;
    const char *problem = fs_document_typed_bytes_problem(femu_json_object_get(&writes->u.array_val.items[i], femu_slice_from_cstr("update")), &write, arena, &oom);
    if (oom) return FEMU_SVC_ERR_OOM;
    if (problem) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
  }
  return fs_rest_decode_writes(svc, writes, ops, decode_count, arena);
}

/* REST `:batchWrite`: every write is its own commit and reports its own status. A request that
 * does not decode, names a document twice or names another database is refused as a whole. */
static bool rest_batch_write(femu_services_t *svc,
                             femu_slice_t proj,
                             femu_slice_t db,
                             const femu_json_val_t *parsed_body,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  static const char *const kKeys[] = {"writes", "labels", "database"};
  femu_json_val_t jbody = *parsed_body;
  if (jbody.kind != FEMU_JSON_OBJECT) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  femu_slice_t unknown = {0};
  for (size_t i = 0U; i < jbody.u.object_val.count; i++) {
    femu_slice_t key = jbody.u.object_val.members[i].key;
    bool known = femu_slice_eq(key, femu_slice_from_cstr(kKeys[0])) ||
                 femu_slice_eq(key, femu_slice_from_cstr(kKeys[1])) ||
                 femu_slice_eq(key, femu_slice_from_cstr(kKeys[2]));
    int cmp = !known && unknown.ptr ? femu_slice_cmp(key, unknown) : 0;
    if (femu_fs_request_first_unknown(known, unknown.ptr != NULL, cmp)) unknown = key;
  }
  uint32_t issue = femu_fs_batch_unknown_kind(unknown.ptr != NULL, femu_slice_eq(unknown, femu_slice_from_cstr("transaction")));
  if (issue != 0U) {
    if (issue == 1U) {
      if (!atomic_flag_test_and_set(&fs_unknown_field_noted)) {
        fputs("note: firestore: unknown request field ", stderr);
        fs_rules_fput_quoted(stderr, "", unknown, femu_svc_log_prefix(true, unknown.len));
        fputc('\n', stderr);
      }
      fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsPayloadInvalid);
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_google_problem(&message, FEMU_GOOGLE_UNKNOWN, NULL, NULL, FEMU_GOOGLE_RAW, unknown);
    return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
  }
  if (fs_owner_only_refuses(svc, proj, db, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);

  const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
  if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;
  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    if (wcnt > SIZE_MAX / sizeof(fs_write_op_t)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
    ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
    if (ops == NULL) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  femu_svc_err_t parse_err = fs_rest_parse_writes(svc, jwrites, ops, wcnt, arena, true);
  if (parse_err != FEMU_SVC_OK) FS_LIST_FAIL(parse_err);
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, true);
  if (check_err != FEMU_SVC_OK) FS_LIST_FAIL(check_err);

  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 256U);
  sbuf_init(&statuses, arena, 256U);
  femu_fs_charge_cache_t cache = {0};
  femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
  femu_fs_charge_cache = &cache;
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, false, &results, &statuses);
  femu_fs_charge_cache = previous;
  femu_arena_destroy(&cache.arena);
  femu_slice_t results_sl;
  femu_slice_t statuses_sl;
  if (!sbuf_finish_arena(&results, &results_sl) || !sbuf_finish_arena(&statuses, &statuses_sl)) {
    FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  svc_buf_t rb;
  size_t capacity = (size_t)femu_fs_batch_response_capacity(results_sl.len, statuses_sl.len, SIZE_MAX);
  if (capacity == 0U) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  sbuf_init(&rb, arena, capacity);
  if (wcnt == 0U) {
    (void)sbuf_puts(&rb, "{}");
  } else {
    (void)sbuf_puts(&rb, "{\"writeResults\":[");
    (void)sbuf_put(&rb, results_sl.ptr, results_sl.len);
    (void)sbuf_puts(&rb, "],\"status\":[");
    (void)sbuf_put(&rb, statuses_sl.ptr, statuses_sl.len);
    (void)sbuf_puts(&rb, "]}");
  }
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

#undef FS_LIST_FAIL
