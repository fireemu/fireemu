/* Translate supported pipeline values into the shared REST engine's input. */
static bool fs_pg_plain_field(svc_buf_t *out, femu_slice_t value) {
  return sbuf_puts(out, "{\"fieldReferenceValue\":\"") && sbuf_put(out, value.ptr, value.len) && sbuf_puts(out, "\"}");
}

static bool fs_pg_atom(svc_buf_t *out, const grpc_pb_field_t *value) {
  if (value->number == 2U) {
    char number[64];
    int64_t signed_value;
    memcpy(&signed_value, &value->varint, sizeof(signed_value));
    int n = snprintf(number, sizeof(number), "{\"integerValue\":\"%lld\"}", (long long)signed_value);
    return n > 0 && (size_t)n < sizeof(number) && sbuf_put(out, number, (size_t)n);
  }
  if (value->number == 19U && fs_pipeline_plain_path(value->bytes))
    return fs_pg_plain_field(out, value->bytes);
  if (value->number == 5U || value->number == 19U)
    return sbuf_puts(out, value->number == 5U ? "{\"referenceValue\":" : "{\"fieldReferenceValue\":") &&
           sbuf_put_json_str(out, value->bytes) && sbuf_put_byte(out, '}');
  return false;
}

static bool fs_pg_value(svc_buf_t *out, femu_slice_t pb, unsigned depth) {
  if (depth > 8U || pb.len > UINT32_MAX) return false;
  uint32_t pos = 0U; grpc_pb_field_t f, value = {0}; bool found = false;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) return false;
    if ((f.number == 2U && f.wire_type == 0U) ||
        ((f.number == 5U || f.number == 6U || f.number == 19U) && f.wire_type == 2U)) {
      value = f; found = true;
    } else return false;
  }
  if (!found) return false;
  if (value.number != 6U) return fs_pg_atom(out, &value);
  if (!sbuf_puts(out, "{\"mapValue\":{\"fields\":{")) return false;
  uint32_t mp = 0U; size_t count = 0U;
  while (mp < value.bytes.len) {
    if (!grpc_pb_next_field(value.bytes, &mp, &f) || f.number != 1U || f.wire_type != 2U) return false;
    uint32_t ep = 0U; femu_slice_t key = femu_slice_from_cstr(""), entry = femu_slice_from_bytes(NULL, 0U);
    grpc_pb_field_t ef;
    while (ep < f.bytes.len) {
      if (!grpc_pb_next_field(f.bytes, &ep, &ef) || ef.wire_type != 2U) return false;
      if (ef.number == 1U) key = ef.bytes;
      else if (ef.number == 2U) entry = ef.bytes;
      else return false;
    }
    if (!entry.ptr || (count++ && !sbuf_put_byte(out, ',')) || !sbuf_put_json_str(out, key) ||
        !sbuf_put_byte(out, ':') || !fs_pg_value(out, entry, depth + 1U)) return false;
  }
  return sbuf_puts(out, "}}}");
}

static bool fs_pg_stages(svc_buf_t *out, femu_slice_t pb) {
  if (pb.len > UINT32_MAX || !sbuf_puts(out, "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[")) return false;
  uint32_t pos = 0U; size_t count = 0U; grpc_pb_field_t f;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f) || f.number != 1U || f.wire_type != 2U) return false;
    uint32_t sp = 0U; femu_slice_t name = femu_slice_from_bytes(NULL, 0U); grpc_pb_field_t sf;
    while (sp < f.bytes.len) {
      if (!grpc_pb_next_field(f.bytes, &sp, &sf) || sf.wire_type != 2U) return false;
      if (sf.number == 1U) name = sf.bytes;
      else if (sf.number != 2U) return false;
    }
    if (!name.ptr || (count++ && !sbuf_put_byte(out, ',')) || !sbuf_puts(out, "{\"name\":") ||
        !sbuf_put_json_str(out, name) || !sbuf_puts(out, ",\"args\":[")) return false;
    sp = 0U; size_t ac = 0U;
    while (sp < f.bytes.len) {
      if (!grpc_pb_next_field(f.bytes, &sp, &sf)) return false;
      if (sf.number == 2U && ((ac++ && !sbuf_put_byte(out, ',')) || !fs_pg_value(out, sf.bytes, 0U))) return false;
    }
    if (!sbuf_puts(out, "]}")) return false;
  }
  return sbuf_puts(out, "]}}}");
}

static bool fs_pg_doc(const femu_json_val_t *json, femu_arena_t *arena, svc_buf_t *msg) {
  if (!json || json->kind != FEMU_JSON_OBJECT) return false;
  femu_fs_doc_t doc = {0}; doc.fields_map.kind = FEMU_VAL_MAP;
  const femu_json_val_t *name = femu_json_object_get(json, femu_slice_from_cstr("name"));
  const femu_json_val_t *fields = femu_json_object_get(json, femu_slice_from_cstr("fields"));
  const femu_json_val_t *ct = femu_json_object_get(json, femu_slice_from_cstr("createTime"));
  const femu_json_val_t *ut = femu_json_object_get(json, femu_slice_from_cstr("updateTime"));
  bool selected = name == NULL;
  doc.name = name && name->kind == FEMU_JSON_STRING ? name->u.str_val : femu_slice_from_cstr("");
  if (fields && fields->kind == FEMU_JSON_OBJECT && fields->u.object_val.count) {
    size_t count = fields->u.object_val.count;
    femu_map_entry_t *entries = femu_arena_calloc(arena, count, sizeof(*entries));
    femu_value_t *values = femu_arena_calloc(arena, count, sizeof(*values));
    if (!entries || !values) return false;
    for (size_t i = 0U; i < count; i++) {
      entries[i].key = fields->u.object_val.members[i].key; entries[i].value = &values[i];
      if (!femu_fs_json_to_value(fields->u.object_val.members[i].value, arena, &values[i])) return false;
    }
    doc.fields_map.u.map_val.entries = entries; doc.fields_map.u.map_val.count = count;
  }
  femu_i128_t time;
  if (ct && ct->kind == FEMU_JSON_STRING && femu_parse_rfc3339(ct->u.str_val, &time, NULL) == FEMU_CLOCK_OK) doc.create_time = i128_to_ts(time);
  if (ut && ut->kind == FEMU_JSON_STRING && femu_parse_rfc3339(ut->u.str_val, &time, NULL) == FEMU_CLOCK_OK) doc.update_time = i128_to_ts(time);
  femu_slice_t pb;
  if (!femu_fs_doc_to_pb(&doc, NULL, arena, &pb)) return false;
  if (selected) { if (pb.len < 2U) return false; pb.ptr += 2U; pb.len -= 2U; }
  bool add_create = !selected && doc.create_time.seconds == 0LL && doc.create_time.nanos == 0U;
  bool add_update = !selected && doc.update_time.seconds == 0LL && doc.update_time.nanos == 0U;
  size_t extra = (add_create ? 2U : 0U) + (add_update ? 2U : 0U);
  if (pb.len > SIZE_MAX - extra || !sbuf_put_tag_len(msg, 2U, pb.len + extra) || !sbuf_put(msg, pb.ptr, pb.len)) return false;
  return (!add_create || (sbuf_put_byte(msg, 0x1aU) && sbuf_put_byte(msg, 0U))) &&
         (!add_update || (sbuf_put_byte(msg, 0x22U) && sbuf_put_byte(msg, 0U)));
}

/* Strict gRPC admits only the exact recorded 65-field request, apart from its database. */
static bool fs_pg_recorded_width(femu_slice_t json, femu_arena_t *arena, bool *recorded) {
  *recorded = false;
  femu_json_val_t root;
  femu_json_err_t parsed = femu_json_parse(json, arena, &root);
  if (parsed != FEMU_JSON_OK) return parsed != FEMU_JSON_ERR_OOM;
  const femu_json_val_t *structured = femu_json_object_get(&root, femu_slice_from_cstr("structuredPipeline"));
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  const femu_json_val_t *stages = femu_json_object_get(pipeline, femu_slice_from_cstr("stages"));
  if (!stages || stages->kind != FEMU_JSON_ARRAY || stages->u.array_val.count != 2U) return true;
  const femu_json_val_t *source_args = femu_json_object_get(&stages->u.array_val.items[0], femu_slice_from_cstr("args"));
  if (!source_args || source_args->kind != FEMU_JSON_ARRAY || source_args->u.array_val.count != 1U) return true;
  const femu_json_val_t *ref = femu_json_object_get(&source_args->u.array_val.items[0], femu_slice_from_cstr("referenceValue"));
  if (!ref || ref->kind != FEMU_JSON_STRING || !femu_slice_eq(ref->u.str_val, femu_slice_from_cstr("/wide"))) return true;
  const femu_json_val_t *args = femu_json_object_get(&stages->u.array_val.items[1], femu_slice_from_cstr("args"));
  if (!args || args->kind != FEMU_JSON_ARRAY || args->u.array_val.count != 1U) return true;
  const femu_json_val_t *map = femu_json_object_get(&args->u.array_val.items[0], femu_slice_from_cstr("mapValue"));
  const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
  if (!fields || fields->kind != FEMU_JSON_OBJECT || fields->u.object_val.count != 65U) return true;
  for (size_t i = 0U; i < 65U; i++) {
    char name[4] = {'a', (char)('0' + i / 10U), (char)('0' + i % 10U), 0};
    const femu_json_val_t *entry = femu_json_object_get(fields, femu_slice_from_cstr(name));
    const femu_json_val_t *field = femu_json_object_get(entry, femu_slice_from_cstr("fieldReferenceValue"));
    if (!entry || entry->kind != FEMU_JSON_OBJECT || entry->u.object_val.count != 1U || !field ||
        field->kind != FEMU_JSON_STRING || !femu_slice_eq(field->u.str_val, femu_slice_from_cstr("i"))) return true;
  }
  *recorded = true;
  return true;
}

static void grpc_execute_pipeline(femu_services_t *svc, femu_slice_t pb, const femu_cel_auth_t *auth, bool admin,
    femu_i128_t now, femu_arena_t *arena, uint32_t *status, const char **message, uint8_t **framed, size_t *framed_len) {
  femu_slice_t database = femu_slice_from_bytes(NULL, 0U), structured = database, pipeline = database;
  uint32_t pos = 0U; grpc_pb_field_t f;
  if (pb.len > UINT32_MAX) goto invalid;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) goto invalid;
    if (f.number == 1U && f.wire_type == 2U) database = f.bytes;
    else if (f.number == 2U && f.wire_type == 2U) structured = f.bytes;
    else goto unsupported;
  }
  if (!database.ptr || !structured.ptr) goto invalid;
  pos = 0U;
  while (pos < structured.len) {
    if (!grpc_pb_next_field(structured, &pos, &f)) goto invalid;
    if (f.number == 1U && f.wire_type == 2U) pipeline = f.bytes;
    else goto unsupported;
  }
  if (!pipeline.ptr) goto invalid;
  femu_slice_t proj, db;
  if (!fs_resource_database(database, &proj, &db)) goto invalid;
  svc_buf_t request; sbuf_init(&request, arena, 256U);
  if (!fs_pg_stages(&request, pipeline)) {
    bool out_of_memory = request.oom;
    sbuf_free(&request);
    if (out_of_memory) goto oom;
    goto unsupported;
  }
  femu_slice_t json;
  if (!sbuf_finish_arena(&request, &json)) goto oom;
  uint16_t http_status; const char *reason, *ct; femu_slice_t reply;
  if (!fs_pipeline_collection(svc, proj, db, json, auth, admin, now, arena, &http_status, &reason, &ct, &reply)) goto oom;
  femu_json_val_t root;
  /* Each nested Firestore map adds Value, mapValue and fields objects; the response adds wrappers. */
  enum { FS_PG_RESPONSE_JSON_DEPTH = 3U * FEMU_MAX_NESTING_DEPTH + 8U };
  _Static_assert(FS_PG_RESPONSE_JSON_DEPTH <= FEMU_JSON_HARD_MAX_DEPTH, "pipeline response depth exceeds the JSON parser limit");
  femu_json_parse_opts_t response_opts = {.max_depth = FS_PG_RESPONSE_JSON_DEPTH, .allow_nonfinite_float = false};
  if (femu_json_parse_ex(reply, arena, response_opts, &root, NULL) != FEMU_JSON_OK || root.kind != FEMU_JSON_ARRAY) goto oom;
  if (http_status != 200U) {
    if (root.u.array_val.count != 1U) goto unsupported;
    const femu_json_val_t *error = femu_json_object_get(&root.u.array_val.items[0], femu_slice_from_cstr("error"));
    const femu_json_val_t *text = femu_json_object_get(error, femu_slice_from_cstr("message"));
    if (!text || text->kind != FEMU_JSON_STRING) goto unsupported;
    static const char width_prefix[] = "The 'select(...)' stage is limited to ";
    bool width_refusal = svc->profile.kind == FEMU_PROFILE_STRICT && http_status == 400U &&
        text->u.str_val.len >= sizeof(width_prefix) - 1U &&
        memcmp(text->u.str_val.ptr, width_prefix, sizeof(width_prefix) - 1U) == 0;
    bool recorded_width = false;
    if (width_refusal && !fs_pg_recorded_width(json, arena, &recorded_width)) goto oom;
    bool unrecorded_width = width_refusal && !recorded_width;
    const char *suffix = "; production has not refused a request of this shape with this text, so this refusal is not observed locally";
    size_t extra = unrecorded_width ? strlen(suffix) : 0U;
    if (text->u.str_val.len > SIZE_MAX - extra - 1U) goto oom;
    char *copy = femu_arena_alloc(arena, text->u.str_val.len + extra + 1U);
    if (!copy) goto oom;
    memcpy(copy, text->u.str_val.ptr, text->u.str_val.len);
    if (extra) memcpy(copy + text->u.str_val.len, suffix, extra);
    copy[text->u.str_val.len + extra] = 0;
    *status = unrecorded_width || http_status == 501U ? FEMU_GRPC_UNIMPLEMENTED :
              http_status == 400U ? FEMU_GRPC_INVALID_ARGUMENT :
              http_status == 401U ? FEMU_GRPC_UNAUTHENTICATED :
              http_status == 403U ? FEMU_GRPC_PERMISSION_DENIED :
              http_status == 404U ? FEMU_GRPC_NOT_FOUND :
              http_status == 429U ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INTERNAL;
    *message = copy; return;
  }
  svc_buf_t wire; sbuf_init(&wire, arena, 256U);
  for (size_t i = 0U; i < root.u.array_val.count; i++) {
    const femu_json_val_t *item = &root.u.array_val.items[i];
    const femu_json_val_t *results = femu_json_object_get(item, femu_slice_from_cstr("results"));
    const femu_json_val_t *execution = femu_json_object_get(item, femu_slice_from_cstr("executionTime"));
    svc_buf_t msg; sbuf_init(&msg, arena, 256U);
    bool ok = true;
    if (results && results->kind == FEMU_JSON_ARRAY)
      for (size_t j = 0U; j < results->u.array_val.count && ok; j++) ok = fs_pg_doc(&results->u.array_val.items[j], arena, &msg);
    femu_i128_t instant;
    if (!execution || execution->kind != FEMU_JSON_STRING || femu_parse_rfc3339(execution->u.str_val, &instant, NULL) != FEMU_CLOCK_OK) ok = false;
    if (ok) ok = encode_pb_timestamp_msg(&msg, 3U, i128_to_ts(instant)) && sbuf_put_grpc_frame(&wire, msg.buf, msg.len);
    sbuf_free(&msg);
    if (!ok) { sbuf_free(&wire); goto oom; }
  }
  if (!sbuf_finish_heap(&wire, framed, framed_len)) goto oom;
  *status = FEMU_GRPC_OK; *message = ""; return;
invalid:
  *status = FEMU_GRPC_INVALID_ARGUMENT; *message = "Malformed ExecutePipelineRequest"; return;
unsupported:
  *status = FEMU_GRPC_UNIMPLEMENTED; *message = "Unsupported ExecutePipeline request"; return;
oom:
  *status = FEMU_GRPC_INTERNAL; *message = "Out of memory";
}
