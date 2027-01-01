#include "femu_fs_wc_policy.h"

_Static_assert(FEMU_JSON_STRING == 4, "The WebChannel request policy uses the JSON string kind");

static bool wc_listen_known_keys(const femu_json_val_t *object, const char *const *known, size_t count) {
  /* Read the array once. CBMC 6.11 can lose a member pointer when the loop indexes through the JSON union. */
  const femu_json_member_t *members = object->u.object_val.members;
  size_t n = object->u.object_val.count;
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t key = members[i].key;
    size_t k = 0U;
    for (; k < count && !femu_slice_eq(key, femu_slice_from_cstr(known[k])); k++) {}
    if (k == count) return false;
  }
  return true;
}

static bool wc_listen_int32(const femu_json_val_t *value, int64_t *id) {
  bool present;
  return fs_json_query_count(value, &present, id) && femu_fs_int32_ok(*id);
}

/* The SDK sends an explicit ascending name order for a plain collection subscription. */
static bool wc_listen_message(svc_buf_t *out, uint32_t field, const svc_buf_t *message) {
  return !message->oom && sbuf_put_tag_len(out, field, message->len) && sbuf_put(out, message->buf, message->len);
}

/* Preserve absent operands and unknown enum numbers until the stream has admitted the target ID. */
static const char *wc_listen_filter(svc_buf_t *out, uint32_t tag, const femu_json_val_t *node, unsigned depth) {
  if (depth > FEMU_FS_FILTER_MAX_DEPTH || node->kind != FEMU_JSON_OBJECT || node->u.object_val.count > 1U) return kFsPayloadInvalid;
  const femu_json_val_t *composite = fs_jget(node, "compositeFilter");
  if (composite) {
    int64_t op = 0;
    const char *error = fs_rq_enum_number(fs_jget(composite, "op"), &kFsCompositeOperator,
                                          "unknown composite filter operator", kFsPayloadInvalid, false, false, &op);
    if (error) return error;
    const femu_json_val_t *children = fs_jget(composite, "filters");
    if ((op != 1 && op != 2) || !children || children->kind != FEMU_JSON_ARRAY || !children->u.array_val.count)
      return kFsPayloadInvalid;
    svc_buf_t body, wrapper;
    sbuf_init(&body, out->arena, 0U);
    sbuf_init(&wrapper, out->arena, 0U);
    bool ok = sbuf_put_byte(&body, 8U) && sbuf_put_varint(&body, (uint64_t)op);
    for (size_t i = 0; ok && !error && i < children->u.array_val.count; ++i)
      error = wc_listen_filter(&body, 2U, &children->u.array_val.items[i], depth + 1U);
    ok = ok && !error && wc_listen_message(&wrapper, 1U, &body) && wc_listen_message(out, tag, &wrapper);
    sbuf_free(&wrapper);
    sbuf_free(&body);
    return error ? error : ok ? NULL : kFsQueryOom;
  }
  const femu_json_val_t *operand = fs_jget(node, "fieldFilter");
  bool unary = !operand;
  if (unary) operand = fs_jget(node, "unaryFilter");
  if (!operand) return sbuf_put_tag_len(out, tag, 0U) ? NULL : kFsQueryOom;
  fs_rq_simple_filter_t decoded;
  const char *error = unary ? fs_rq_unary_filter(operand, false, &decoded)
                            : fs_rq_field_filter(operand, false, out->arena, &decoded);
  if (error) return error;
  svc_buf_t field, item, where;
  sbuf_init(&field, out->arena, 0U);
  sbuf_init(&item, out->arena, 0U);
  sbuf_init(&where, out->arena, 0U);
  uint32_t path_field, filter_field;
  uint8_t op_tag;
  femu_fs_wc_filter_tags(unary, &path_field, &op_tag, &filter_field);
  bool ok = true;
  if (decoded.path) {
    femu_slice_t path = decoded.path->u.str_val;
    ok = sbuf_put_tag_len(&item, 2U, path.len) && sbuf_put(&item, path.ptr, path.len) &&
         wc_listen_message(&field, path_field, &item);
  }
  ok = ok && sbuf_put_byte(&field, op_tag) && sbuf_put_varint(&field, (uint64_t)decoded.op);
  if (ok && decoded.has_value) {
    item.len = 0U;
    ok = encode_pb_value_mode(&item, &decoded.value, 0U, false) && wc_listen_message(&field, 3U, &item);
  }
  ok = ok && wc_listen_message(&where, filter_field, &field) && wc_listen_message(out, tag, &where);
  sbuf_free(&where);
  sbuf_free(&item);
  sbuf_free(&field);
  return ok ? NULL : kFsQueryOom;
}

/* Keep selector presence on the wire. The stream must decide parent and cardinality errors after ID admission. */
static uint32_t wc_listen_query_target(const femu_json_val_t *query, svc_buf_t *target, const char **error) {
  static const char *const keys[] = {"parent", "structuredQuery"};
  static const char *const clauses[] = {"select", "from", "orderBy", "where", "startAt", "endAt", "offset", "limit"};
  if (query->kind != FEMU_JSON_OBJECT) {
    *error = "query must be an object";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  if (!wc_listen_known_keys(query, keys, sizeof(keys) / sizeof(keys[0]))) {
    *error = kFsPayloadInvalid;
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *parent = fs_jget(query, "parent");
  const femu_json_val_t *sq = fs_jget(query, "structuredQuery");
  if (!fs_jnull(parent) && parent->kind != FEMU_JSON_STRING) {
    *error = "query.parent must be a string";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *from = fs_jget(sq, "from"), *orders = fs_jget(sq, "orderBy");
  const femu_json_val_t *where = fs_jget(sq, "where");
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  if (!fs_jnull(sq)) {
    if (sq->kind == FEMU_JSON_OBJECT && !wc_listen_known_keys(sq, clauses, sizeof(clauses) / sizeof(clauses[0])))
      return FEMU_GRPC_UNIMPLEMENTED;
    *error = fs_rq_from_order_select(sq, target->arena);
    if (*error) return *error == kFsQueryOom ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INVALID_ARGUMENT;
  }
  int64_t offset;
  if (!wc_listen_int32(fs_jget(sq, "offset"), &offset)) {
    *error = "offset must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *limit = fs_jnull(sq) ? NULL : fs_jget(sq, "limit");
  int64_t count;
  bool has_limit;
  if (!fs_json_query_count(limit, &has_limit, &count) || !femu_fs_int32_ok(count)) {
    *error = "limit must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  svc_buf_t qt, structured, selector;
  sbuf_init(&qt, target->arena, 0U);
  sbuf_init(&structured, target->arena, 0U);
  sbuf_init(&selector, target->arena, 0U);
  if (!fs_jnull(parent)) {
    (void)sbuf_put_tag_len(&qt, 1U, parent->u.str_val.len);
    (void)sbuf_put(&qt, parent->u.str_val.ptr, parent->u.str_val.len);
  }
  bool ok = !qt.oom;
  if (!fs_jnull(from)) {
    for (size_t i = 0U; ok && i < from->u.array_val.count; i++) {
      const femu_json_val_t *item = &from->u.array_val.items[i];
      const femu_json_val_t *id = fs_jget(item, "collectionId");
      const femu_json_val_t *all = fs_jget(item, "allDescendants");
      selector.len = 0U;
      if (!fs_jnull(id)) {
        (void)sbuf_put_tag_len(&selector, 2U, id->u.str_val.len);
        (void)sbuf_put(&selector, id->u.str_val.ptr, id->u.str_val.len);
      }
      if (!fs_jnull(all) && all->u.bool_val) {
        (void)sbuf_put_byte(&selector, 24U);
        (void)sbuf_put_byte(&selector, 1U);
      }
      ok = wc_listen_message(&structured, 2U, &selector);
    }
  }
  if (ok && !fs_jnull(where)) {
    *error = wc_listen_filter(&structured, 3U, where, 0U);
    ok = !*error;
  }
  if (!fs_jnull(orders)) {
    svc_buf_t order;
    sbuf_init(&order, target->arena, 0U);
    for (size_t i = 0; ok && i < orders->u.array_val.count; i++) {
      const femu_json_val_t *item = &orders->u.array_val.items[i];
      const femu_json_val_t *direction = fs_jget(item, "direction");
      const femu_json_val_t *field = fs_jget(item, "field");
      order.len = selector.len = 0U;
      if (!fs_jnull(field)) {
        const femu_json_val_t *path = fs_jget(field, "fieldPath");
        if (!fs_jnull(path)) {
          (void)sbuf_put_tag_len(&selector, 2U, path->u.str_val.len);
          (void)sbuf_put(&selector, path->u.str_val.ptr, path->u.str_val.len);
        }
        ok = wc_listen_message(&order, 1U, &selector);
      }
      bool numeric = !fs_jnull(direction) && direction->kind == FEMU_JSON_INT64;
      bool named = !numeric && !fs_jnull(direction) && femu_slice_eq(direction->u.str_val, femu_slice_from_cstr("DESCENDING"));
      uint8_t order_code = femu_fs_wc_direction(numeric, numeric ? direction->u.int64_val : 0LL, named);
      ok = ok && sbuf_put_byte(&order, 16U) && sbuf_put_byte(&order, order_code) &&
           wc_listen_message(&structured, 4U, &order);
    }
    sbuf_free(&order);
  }
  if (ok && has_limit) {
    selector.len = 0U;
    ok = sbuf_put_byte(&selector, 8U) && sbuf_put_varint(&selector, femu_fs_listen_varint((int32_t)count)) &&
         wc_listen_message(&structured, 5U, &selector);
  }
  if (ok && offset) ok = sbuf_put_byte(&structured, 48U) && sbuf_put_varint(&structured, femu_fs_listen_varint((int32_t)offset));
  const femu_json_val_t *select = fs_jget(sq, "select");
  if (ok && !fs_jnull(select)) {
    const femu_json_val_t *fields = fs_jget(select, "fields");
    svc_buf_t projection;
    sbuf_init(&projection, target->arena, 0U);
    for (size_t i = 0; ok && !fs_jnull(fields) && i < fields->u.array_val.count; ++i) {
      const femu_json_val_t *path = fs_jget(&fields->u.array_val.items[i], "fieldPath");
      selector.len = 0U;
      ok = path && sbuf_put_tag_len(&selector, 2U, path->u.str_val.len) &&
           sbuf_put(&selector, path->u.str_val.ptr, path->u.str_val.len) && wc_listen_message(&projection, 2U, &selector);
    }
    ok = ok && wc_listen_message(&structured, 1U, &projection);
    sbuf_free(&projection);
  }
  for (uint32_t tag = 7U; ok && tag <= 8U; ++tag) {
    const femu_json_val_t *cursor = fs_jget(sq, tag == 7U ? "startAt" : "endAt");
    if (fs_jnull(cursor)) continue;
    const femu_json_val_t *values = fs_jget(cursor, "values"), *before = fs_jget(cursor, "before");
    uint32_t shape = femu_fs_query_items(cursor->kind, true, values ? values->kind : FEMU_FS_Q_MISSING);
    if (shape == FEMU_FS_Q_BAD_OUTER) *error = "cursor must be an object";
    else if (shape == FEMU_FS_Q_BAD_INNER) *error = "cursor.values must be an array";
    else if (!fs_jnull(before) && before->kind != FEMU_JSON_BOOL) *error = "cursor.before must be a boolean";
    if (*error) {
      ok = false;
      break;
    }
    svc_buf_t body;
    sbuf_init(&body, target->arena, 0U);
    for (size_t i = 0; ok && !fs_jnull(values) && i < values->u.array_val.count; ++i) {
      femu_value_t value;
      selector.len = 0U;
      *error = fs_rq_decode_value(&values->u.array_val.items[i], target->arena, &value);
      ok = !*error && encode_pb_value_mode(&selector, &value, 0U, false) && wc_listen_message(&body, 1U, &selector);
    }
    if (ok && !fs_jnull(before) && before->u.bool_val) ok = sbuf_put_byte(&body, 16U) && sbuf_put_byte(&body, 1U);
    ok = ok && wc_listen_message(&structured, tag, &body);
    sbuf_free(&body);
  }
  if (ok && !fs_jnull(sq)) ok = wc_listen_message(&qt, 2U, &structured);
  if (ok) ok = wc_listen_message(target, 2U, &qt);
  sbuf_free(&selector);
  sbuf_free(&structured);
  sbuf_free(&qt);
  if (*error == kFsQueryJsonRefused) *error = s_fs_map_detail;
  if (*error && *error != kFsQueryOom) return FEMU_GRPC_INVALID_ARGUMENT;
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static uint32_t wc_listen_add_target(const femu_json_val_t *add, femu_arena_t *arena, svc_buf_t *target,
                                     const char **request_error) {
  if (add->kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
  static const char *const keys[] = {"documents", "targetId", "resumeToken", "query", "readTime", "once", "expectedCount"};
  if (!wc_listen_known_keys(add, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  const femu_json_val_t *doc = femu_json_object_get(add, femu_slice_from_cstr("documents"));
  const femu_json_val_t *query = femu_json_object_get(add, femu_slice_from_cstr("query"));
  uint32_t type = femu_fs_wc_target(!fs_jnull(doc), !fs_jnull(query));
  if (type == FEMU_FS_WC_CONFLICT) {
    *request_error = kFsPayloadInvalid;
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  if (type == FEMU_FS_WC_QUERY) {
    uint32_t status = wc_listen_query_target(query, target, request_error);
    if (status != FEMU_GRPC_OK) return status;
  }
  const femu_json_val_t *once = fs_jget(add, "once"), *time = fs_jget(add, "readTime");
  if (!fs_jnull(once) && once->kind != FEMU_JSON_BOOL) return FEMU_GRPC_INVALID_ARGUMENT;
  femu_i128_t instant;
  if (!fs_jnull(time) && (!fs_jnull(fs_jget(add, "resumeToken")) || time->kind != FEMU_JSON_STRING ||
                          femu_parse_rfc3339(time->u.str_val, &instant, NULL) != FEMU_CLOCK_OK))
    return FEMU_GRPC_INVALID_ARGUMENT;
  const femu_json_val_t *id = femu_json_object_get(add, femu_slice_from_cstr("targetId"));
  const femu_json_val_t *list = NULL;
  if (type == FEMU_FS_WC_DOCUMENTS) {
    bool object = doc->kind == FEMU_JSON_OBJECT;
    list = object ? femu_json_object_get(doc, femu_slice_from_cstr("documents")) : NULL;
    bool array = list && list->kind == FEMU_JSON_ARRAY;
    size_t count = array ? list->u.array_val.count : 0U;
    bool string = true;
    for (size_t i = 0; i < count; ++i)
      if (list->u.array_val.items[i].kind != FEMU_JSON_STRING) string = false;
    uint32_t status = femu_fs_wc_documents(object, object ? doc->u.object_val.count : 0U, array, count, string);
    if (status != FEMU_GRPC_OK) return status;
  }
  const femu_json_val_t *token = femu_json_object_get(add, femu_slice_from_cstr("resumeToken"));
  femu_slice_t raw_token = {0};
  bool has_token = token && token->kind != FEMU_JSON_NULL;
  if (has_token) {
    if (token->kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
    femu_crypto_err_t error = fs_json_bytes_decode(token->u.str_val, arena, &raw_token);
    uint32_t status = femu_fs_wc_decode(error == FEMU_CRYPTO_OK, error == FEMU_CRYPTO_ERR_OOM);
    if (status != FEMU_GRPC_OK) return status;
  }
  int64_t target_id;
  if (!wc_listen_int32(id, &target_id)) {
    *request_error = "targetId must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  int64_t expected_count;
  bool has_expected_count;
  if (!fs_json_query_count(fs_jget(add, "expectedCount"), &has_expected_count, &expected_count) ||
      !femu_fs_int32_ok(expected_count)) {
    *request_error = "expectedCount must be an int32";
    return FEMU_GRPC_INVALID_ARGUMENT;
  }
  bool ok = sbuf_put_byte(target, 40U) && sbuf_put_varint(target, femu_fs_listen_varint((int32_t)target_id));
  if (ok && type == FEMU_FS_WC_DOCUMENTS) {
    svc_buf_t documents;
    sbuf_init(&documents, arena, 128U);
    for (size_t i = 0; ok && i < list->u.array_val.count; ++i) {
      femu_slice_t name = list->u.array_val.items[i].u.str_val;
      ok = sbuf_put_tag_len(&documents, 2U, name.len) && sbuf_put(&documents, name.ptr, name.len);
    }
    ok = ok && wc_listen_message(target, 3U, &documents);
    sbuf_free(&documents);
  }
  if (ok && has_token)
    ok = sbuf_put_tag_len(target, 4U, raw_token.len) && sbuf_put(target, raw_token.ptr, raw_token.len);
  if (ok && !fs_jnull(once) && once->u.bool_val) ok = sbuf_put_byte(target, 48U) && sbuf_put_byte(target, 1U);
  if (ok && !fs_jnull(time)) ok = encode_pb_timestamp_msg(target, 11U, femu_services_i128_to_ts(instant));
  if (ok && has_expected_count) {
    svc_buf_t wrapper;
    sbuf_init(&wrapper, arena, 0U);
    ok = sbuf_put_byte(&wrapper, 8U) && sbuf_put_varint(&wrapper, femu_fs_listen_varint((int32_t)expected_count)) &&
         wc_listen_message(target, 12U, &wrapper);
    sbuf_free(&wrapper);
  }
  return ok ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

/* WebChannel carries the ProtoJSON form of a ListenRequest. Share the existing
 * protobuf stream and reject target or resume features this adapter cannot serve. */
uint32_t femu_services_wc_listen_request(femu_slice_t json, femu_arena_t *arena, femu_slice_t *out, femu_slice_t *project,
                                          const char **request_error) {
  *request_error = NULL;
  femu_json_val_t root;
  femu_json_err_t error = femu_json_parse(json, arena, &root);
  uint32_t decoded = femu_fs_wc_decode(error == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT, error == FEMU_JSON_ERR_OOM);
  if (decoded != FEMU_GRPC_OK) return decoded;
  static const char *const keys[] = {"database", "addTarget", "removeTarget", "labels", "requestOptions"};
  if (!wc_listen_known_keys(&root, keys, sizeof(keys) / sizeof(keys[0]))) return FEMU_GRPC_INVALID_ARGUMENT;
  if (fs_jget(&root, "requestOptions")) return FEMU_GRPC_UNIMPLEMENTED;
  const femu_json_val_t *labels = fs_jget(&root, "labels");
  if (labels) {
    if (labels->kind != FEMU_JSON_OBJECT) return FEMU_GRPC_INVALID_ARGUMENT;
    for (size_t i = 0; i < labels->u.object_val.count; ++i)
      if (labels->u.object_val.members[i].value->kind != FEMU_JSON_STRING) return FEMU_GRPC_INVALID_ARGUMENT;
  }
  const femu_json_val_t *db = femu_json_object_get(&root, femu_slice_from_cstr("database"));
  const femu_json_val_t *add = femu_json_object_get(&root, femu_slice_from_cstr("addTarget"));
  const femu_json_val_t *rem = femu_json_object_get(&root, femu_slice_from_cstr("removeTarget"));
  uint32_t arm = femu_fs_wc_request(db != NULL, db ? db->kind : FEMU_JSON_NULL, add != NULL, rem != NULL);
  if (!arm) return FEMU_GRPC_INVALID_ARGUMENT;
  *project = femu_slice_from_bytes(NULL, 0U);
  if (db && db->u.str_val.len) {
    femu_slice_t database;
    if (!parse_database_resource_name(db->u.str_val, project, &database)) return FEMU_GRPC_INVALID_ARGUMENT;
  }

  uint32_t status = FEMU_GRPC_OK;
  svc_buf_t request;
  sbuf_init(&request, arena, 128U);
  if (db && db->u.str_val.len) {
    (void)sbuf_put_tag_len(&request, 1U, db->u.str_val.len);
    (void)sbuf_put(&request, db->u.str_val.ptr, db->u.str_val.len);
  }
  if (arm == FEMU_FS_WC_REMOVE) {
    int64_t target_id;
    if (!wc_listen_int32(rem, &target_id)) {
      *request_error = "removeTarget must be an int32";
      status = FEMU_GRPC_INVALID_ARGUMENT;
    } else {
      (void)sbuf_put_byte(&request, 24U);
      (void)sbuf_put_varint(&request, femu_fs_listen_varint((int32_t)target_id));
    }
  } else {
    svc_buf_t target;
    sbuf_init(&target, arena, 128U);
    status = wc_listen_add_target(add, arena, &target, request_error);
    if (status == FEMU_GRPC_OK) {
      (void)sbuf_put_tag_len(&request, 2U, target.len);
      (void)sbuf_put(&request, target.buf, target.len);
    }
    sbuf_free(&target);
  }
  if (status != FEMU_GRPC_OK) {
    sbuf_free(&request);
    return status;
  }
  return sbuf_finish_arena(&request, out) ? FEMU_GRPC_OK : FEMU_GRPC_RESOURCE_EXHAUSTED;
}

static bool wc_json_int(svc_buf_t *b, int64_t value) {
  char text[32]; int n = snprintf(text, sizeof(text), "%" PRId64, value);
  size_t length = femu_fs_grpc_print_length(n, sizeof(text));
  return length != 0U && sbuf_put(b, text, length);
}

static bool wc_json_time(svc_buf_t *b, femu_slice_t pb) {
  femu_timestamp_t ts; char text[FEMU_RFC3339_MAX_BYTES];
  return pb_parse_timestamp_msg(pb, &ts) &&
    femu_format_rfc3339(femu_i128_from_sec_nanos(ts.seconds, ts.nanos), true, text, NULL) == FEMU_CLOCK_OK &&
    sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

/* One unframed ListenResponse as the single-element WebChannel payload. */
bool femu_services_wc_listen_response(femu_slice_t pb, bool strict, femu_arena_t *arena, femu_slice_t *out) {
  uint32_t pos = 0U; grpc_pb_field_t field;
  if (!grpc_pb_next_field(pb, &pos, &field) ||
      !femu_fs_wc_payload(field.number, field.wire_type, pos, pb.len)) return false;
  svc_buf_t b; sbuf_init(&b, arena, 256U);
  (void)sbuf_puts(&b, "[{");
  if (field.number == 2U) {
    femu_slice_t msg = field.bytes, token = femu_slice_from_bytes(NULL, 0U), time = token, cause = token;
    uint32_t p = 0U; uint64_t type = 0U; int32_t ids[128] = {0}; size_t count = 0U;
    bool has_cause = false, has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_target_change_field(f.number, f.wire_type);
      if (member == 1U) type = f.varint;
      else if (member == 2U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
      else if (member == 3U) { cause = f.bytes; has_cause = true; }
      else if (member == 4U) token = f.bytes;
      else if (member == 6U) { time = f.bytes; has_time = true; }
    }
    static const char *const names[] = {"NO_CHANGE", "ADD", "REMOVE", "CURRENT", "RESET"};
    bool show_type, show_count;
    if (!femu_fs_wc_defaults(type, sizeof(names) / sizeof(names[0]), count, strict, &show_type, &show_count)) goto fail;
    (void)sbuf_puts(&b, "\"targetChange\":{");
    bool comma = false;
    if (show_type) { (void)sbuf_puts(&b, "\"targetChangeType\":"); (void)sbuf_put_json_str(&b, femu_slice_from_cstr(names[type])); comma = true; }
    if (show_count) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']'); comma = true; }
    if (has_cause) {
      uint32_t cp = 0U; uint64_t code = 0U; femu_slice_t message = femu_slice_from_bytes(NULL, 0U);
      while (cp < cause.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(cause, &cp, &f)) goto fail; if (f.number == 1U && f.wire_type == 0U) code = f.varint; else if (f.number == 2U && f.wire_type == 2U) message = f.bytes; }
      if (comma) (void)sbuf_put_byte(&b, ',');
      (void)sbuf_puts(&b, "\"cause\":{\"code\":"); (void)wc_json_int(&b, femu_fs_pb_int32(code));
      (void)sbuf_puts(&b, ",\"message\":"); (void)sbuf_put_json_str(&b, message); (void)sbuf_put_byte(&b, '}'); comma = true;
    }
    if (token.len) { femu_slice_t encoded; if (femu_base64_std_encode(token, arena, &encoded) != FEMU_CRYPTO_OK) goto fail; if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"resumeToken\":"); (void)sbuf_put_json_str(&b, encoded); comma = true; }
    if (has_time) { if (comma) (void)sbuf_put_byte(&b, ','); (void)sbuf_puts(&b, "\"readTime\":"); if (!wc_json_time(&b, time)) goto fail; }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 3U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U); int32_t ids[128] = {0}, removed[128] = {0}; size_t count = 0U, removed_count = 0U;
    uint32_t p = 0U;
    while (p < msg.len) {
      grpc_pb_field_t f;
      if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_document_change_field(f.number, f.wire_type);
      if (member == 1U) doc = f.bytes;
      else if (member == 5U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      } else if (member == 6U) {
        if (!femu_fs_wc_append_id(removed, sizeof(removed) / sizeof(removed[0]), &removed_count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
    }
    femu_fs_doc_t d; memset(&d, 0, sizeof(d));
    if (!femu_fs_pb_to_doc_fields(doc, arena, &d.name, &d.fields_map)) goto fail;
    p = 0U; while (p < doc.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(doc, &p, &f)) goto fail; if (f.number == 3U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.create_time)) goto fail; if (f.number == 4U && f.wire_type == 2U && !pb_parse_timestamp_msg(f.bytes, &d.update_time)) goto fail; }
    femu_slice_t json; if (!femu_fs_doc_to_json(&d, NULL, arena, &json)) goto fail;
    (void)sbuf_puts(&b, "\"documentChange\":{\"document\":"); (void)sbuf_put(&b, json.ptr, json.len);
    (void)sbuf_puts(&b, ",\"targetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (removed_count > 0U || !strict) { (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<removed_count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, removed[i]); } (void)sbuf_put_byte(&b, ']'); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 4U || field.number == 6U) {
    femu_slice_t msg = field.bytes, doc = femu_slice_from_bytes(NULL, 0U), time = doc;
    int32_t ids[128] = {0}; size_t count = 0U; uint32_t p = 0U; bool has_time = false;
    while (p < msg.len) {
      grpc_pb_field_t f; if (!grpc_pb_next_field(msg, &p, &f)) goto fail;
      uint32_t member = femu_fs_grpc_removal_field(f.number, f.wire_type, field.number == 4U);
      if (member == 1U) doc = f.bytes;
      else if (member == 4U) { time = f.bytes; has_time = true; }
      else if (member != 0U) {
        if (!femu_fs_wc_append_id(ids, sizeof(ids) / sizeof(ids[0]), &count, (int32_t)femu_fs_pb_int32(f.varint))) goto fail;
      }
    }
    if (!doc.len) goto fail;
    (void)sbuf_puts(&b, field.number == 4U ? "\"documentDelete\":{\"document\":" : "\"documentRemove\":{\"document\":");
    (void)sbuf_put_json_str(&b, doc);
    if (field.number == 4U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_puts(&b, ",\"removedTargetIds\":["); for (size_t i=0; i<count; i++) { if (i) (void)sbuf_put_byte(&b, ','); (void)wc_json_int(&b, ids[i]); } (void)sbuf_put_byte(&b, ']');
    if (field.number == 6U) { (void)sbuf_puts(&b, ",\"readTime\":"); if (has_time) { if (!wc_json_time(&b, time)) goto fail; } else (void)sbuf_puts(&b, "null"); }
    (void)sbuf_put_byte(&b, '}');
  } else if (field.number == 5U) {
    uint32_t p = 0U; uint64_t id = 0U, count = 0U;
    while (p < field.bytes.len) { grpc_pb_field_t f; if (!grpc_pb_next_field(field.bytes, &p, &f)) goto fail; if (f.wire_type == 0U && f.number == 1U) id = f.varint; if (f.wire_type == 0U && f.number == 2U) count = f.varint; }
    (void)sbuf_puts(&b, "\"filter\":{\"targetId\":"); (void)wc_json_int(&b, femu_fs_pb_int32(id));
    (void)sbuf_puts(&b, ",\"count\":"); (void)wc_json_int(&b, femu_fs_pb_int32(count)); (void)sbuf_put_byte(&b, '}');
  } else goto fail;
  (void)sbuf_puts(&b, "}]");
  return sbuf_finish_arena(&b, out);
fail:
  sbuf_free(&b); return false;
}

size_t femu_services_active_listeners(const femu_services_t *svc, femu_slice_t project) {
  size_t count = 0;
  for (const femu_grpc_listen_stream_t *ls = svc->listeners; ls; ls = ls->next) {
    if (ls->bound_db && femu_slice_eq(project, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len))) count++;
  }
  return count;
}
