/* --- Firestore JSON <-> `femu_value_t` Codec --- */

/* 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z (reference `value.rs`) */
#define FEMU_FS_MIN_TIMESTAMP_SECS (-62135596800LL)
#define FEMU_FS_MAX_TIMESTAMP_SECS 253402300799LL
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3 && FEMU_JSON_STRING == 4 &&
               FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6 && FEMU_MAX_NESTING_DEPTH == 20U,
               "JSON conversion discriminants changed");
_Static_assert(FEMU_CODEC_ERR_INVALID_VECTOR == 14 && FEMU_CODEC_ERR_MISSING_VALUE_TYPE == 8 && FEMU_CODEC_ERR_NESTING_DEPTH == 11,
               "Stored-value diagnostic codes changed");
_Static_assert(FEMU_JSON_UINT64 == 7 && FEMU_JSON_BOOL == 1 && FEMU_VAL_NULL == 0 && FEMU_VAL_BOOL == 1 &&
               FEMU_VAL_INT64 == 2 && FEMU_VAL_DOUBLE == 3 && FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_STRING == 5 && FEMU_VAL_ARRAY == 9 && FEMU_VAL_MAP == 11,
               "Legacy JSON kind mapping changed");
static const char kFsTimestampRange[] = "invalid value: timestamp: SecondsOutOfRange";
static void fs_put_rust_debug_str(svc_buf_t *b, femu_slice_t s);


static bool fs_rust_parse_int(femu_slice_t text, bool wide, int64_t *out);
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out);
static bool fs_tc_double_text(femu_slice_t text, double *out);
static const char *fs_fmt(femu_arena_t *arena, const char *fmt, ...) __attribute__((format(FEMU_PRINTF_FMT, 2, 3)));

/* A JSON conversion error precedes Firestore's map-key rules. Keep the protobuf path
 * on the stack and allocate only when rendering a diagnostic. */
typedef struct fs_json_value_path {
  const struct fs_json_value_path *parent;
  const char *prefix;
  size_t index;
  bool entry;
  femu_slice_t property;
  unsigned depth;
} fs_json_value_path_t;

static bool fs_json_value_path_write(femu_google_buf_t *buf, const fs_json_value_path_t *path) {
  return (!path->parent || fs_json_value_path_write(buf, path->parent)) &&
         femu_google_field(buf, femu_slice_from_cstr(path->prefix)) && (path->index == SIZE_MAX || femu_google_index(buf, path->index, path->entry));
}


static void fs_google_problem(svc_buf_t *buf, femu_google_form_t form, const char *path, const char *kind,
                              femu_google_quote_t mode, femu_slice_t value) {
  femu_slice_t text = femu_google_description(buf->arena, form, femu_slice_from_cstr(path), femu_slice_from_cstr(kind), mode, value);
  if (!text.ptr) buf->oom = true;
  else (void)sbuf_put(buf, text.ptr, text.len);
}

/* The bytes of a ProtoJSON `bytes` member: either alphabet, line breaks skipped, padding left out or complete. */
static femu_crypto_err_t fs_json_bytes_decode(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out) {
  if (!femu_fs_create_bytes_text(text.ptr, text.len)) return FEMU_CRYPTO_ERR_INVALID_BASE64;
  uint8_t *bytes = femu_arena_alloc(arena, (size_t)femu_svc_bytes_capacity(text.len));
  if (!bytes) return FEMU_CRYPTO_ERR_OOM;
  size_t written = femu_svc_unpack_bytes(text.ptr, text.len, bytes);
  *out = femu_slice_from_bytes(bytes, written);
  return FEMU_CRYPTO_OK;
}

static void fs_bytes_problem(svc_buf_t *buf, const char *path, femu_slice_t encoded) {
  fs_google_problem(buf, FEMU_GOOGLE_INVALID, path, "TYPE_BYTES", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Base64 decoding failed for "));
  (void)sbuf_put_json_str(buf, encoded);
}

static const char *fs_json_value_refusal(femu_arena_t *arena, const fs_json_value_path_t *path, const char *child,
                                    const char *kind, femu_google_quote_t mode, femu_slice_t value, bool *oom) {
  femu_google_buf_t b = {NULL, SIZE_MAX - 1, 0};
  if (!fs_json_value_path_write(&b, path) || (child && !femu_google_field(&b, femu_slice_from_cstr(child)))) goto fail;
  b.data = femu_arena_alloc(arena, (size_t)femu_svc_finish_size(false, b.len, SIZE_MAX));
  b.capacity = b.len;
  b.len = 0;
  if (!b.data || !fs_json_value_path_write(&b, path) || (child && !femu_google_field(&b, femu_slice_from_cstr(child)))) goto fail;
  femu_slice_t at = femu_slice_from_bytes((const uint8_t *)b.data, b.len);
  femu_slice_t msg = femu_google_description(arena, kind ? FEMU_GOOGLE_INVALID : FEMU_GOOGLE_UNKNOWN, at,
                                             femu_slice_from_cstr(kind), mode, value);
  if (msg.ptr) return (const char *)msg.ptr;
fail:
  if (oom) *oom = true;
  return NULL;
}

static const char *fs_value_zone_problem(femu_arena_t *arena, const fs_json_value_path_t *path, bool *oom) {
  return fs_json_value_refusal(arena, path, "timestamp_value", "type.googleapis.com/google.protobuf.Timestamp", FEMU_GOOGLE_LITERAL,
                          femu_slice_from_cstr("Field 'timestampValue', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."), oom);
}

static const char *fs_finish_value_problem(svc_buf_t *buf, bool *out_oom) {
  femu_slice_t message;
  if (sbuf_finish_arena(buf, &message)) return (const char *)message.ptr;
  if (out_oom) *out_oom = true;
  return NULL;
}

static const char *fs_json_unknown_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                 femu_slice_t key, bool *out_oom) {
  if (path) return fs_json_value_refusal(arena, path, NULL, NULL, FEMU_GOOGLE_JSON, key, out_oom);
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, "unknown value key ");
  fs_put_rust_debug_str(&buf, key);
  return fs_finish_value_problem(&buf, out_oom);
}

/* The instant a `timestampValue` names. Only the spelling `YYYY-MM-DDTHH:MM:60Z` carries a leap second into the next
 * minute, as production does; year 0000 and a range left by the carry keep the parser's refusal. */
static femu_clock_err_t fs_json_value_instant(femu_slice_t text, femu_i128_t *out, size_t *offset) {
  femu_clock_err_t error = femu_parse_rfc3339(text, out, offset);
  if (error == FEMU_CLOCK_OK || !femu_svc_leap_retry(text.ptr, text.len)) return error;
  uint8_t whole[20];
  femu_svc_before_leap(text.ptr, whole);
  femu_i128_t last;
  if (femu_parse_rfc3339(femu_slice_from_bytes(whole, sizeof(whole)), &last, NULL) != FEMU_CLOCK_OK) return error;
  int64_t next;
  if (!femu_svc_leap_carry(femu_services_i128_to_ts(last).seconds, &next)) return error;
  *out = femu_i128_from_sec_nanos(next, 0U);
  return FEMU_CLOCK_OK;
}

static const char *fs_json_timestamp_value_problem(femu_arena_t *arena, const fs_json_value_path_t *path,
                                                   const femu_json_val_t *value, bool *out_oom) {
  if (value->kind != FEMU_JSON_STRING) return "timestamp must be an RFC 3339 string";
  femu_slice_t input = value->u.str_val;
  femu_i128_t time;
  size_t offset = 0U;
  bool parsed = femu_parse_rfc3339(input, &time, &offset) == FEMU_CLOCK_OK;
  bool valid = parsed && femu_fs_timestamp_seconds_ok(femu_services_i128_to_ts(time).seconds);
  bool missing = !parsed && path && femu_fs_batch_zone_missing(input.ptr, input.len);
  uint32_t fault = femu_svc_timestamp_fault(parsed, valid, path != NULL, missing);
  if (fault == 0U) return NULL;
  if (fault == 1U) return kFsTimestampRange;
  if (fault == 2U) return fs_value_zone_problem(arena, path, out_oom);
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, "invalid timestamp ");
  fs_put_rust_debug_str(&buf, input);
  char suffix[96];
  (void)snprintf(suffix, sizeof(suffix), ": invalid RFC 3339 timestamp at byte %zu: expected %s",
                 offset, femu_rfc3339_expected(input, offset));
  (void)sbuf_puts(&buf, suffix);
  return fs_finish_value_problem(&buf, out_oom);
}

static const char *fs_json_geopoint_problem(const femu_json_val_t *value, femu_value_t *out) {
  if (value->kind != FEMU_JSON_OBJECT) return "geoPointValue must be an object";
  static const struct {
    const char *key;
    const char *type_problem;
    const char *range_problem;
    double bound;
  } coordinates[] = {
    {"latitude", "geoPointValue.latitude must be a number", "geoPointValue.latitude out of range", 90.0},
    {"longitude", "geoPointValue.longitude must be a number", "geoPointValue.longitude out of range", 180.0},
  };
  double numbers[2] = {0.0, 0.0};
  for (size_t i = 0U; i < sizeof(coordinates) / sizeof(coordinates[0]); i++) {
    const femu_json_val_t *item = femu_json_object_get(value, femu_slice_from_cstr(coordinates[i].key));
    if (!item) continue;
    uint32_t kind = femu_svc_json_number(item->kind, false);
    double number = kind == 1U ? (double)item->u.int64_val : kind == 2U ? item->u.double_val : 0.0;
    double bound = coordinates[i].bound;
    uint32_t problem = femu_svc_coordinate(kind, isfinite(number), number < -bound, number > bound);
    if (problem == 1U) return coordinates[i].type_problem;
    if (problem == 2U) return coordinates[i].range_problem;
    numbers[i] = number;
  }
  if (out) {
    out->kind = FEMU_VAL_GEOPOINT;
    out->u.geopoint_val.latitude = numbers[0];
    out->u.geopoint_val.longitude = numbers[1];
  }
  return NULL;
}

typedef struct {
  femu_slice_t text;
  uint32_t kind;
  bool timestamp_range;
} fs_stored_value_diagnostic_t;

static const char *fs_stored_reference_problem(fs_stored_value_diagnostic_t error, femu_arena_t *arena, bool *out_oom) {
  femu_slice_t reference = error.text;
  uint32_t message = femu_svc_reference_message(reference.len, error.kind);
  if (message == 0U) return NULL;
  bool has_pair = message == 2U;
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128U);
  (void)sbuf_puts(&buf, has_pair ? "Document parent name " : "Document name ");
  fs_put_rust_debug_str(&buf, reference);
  if (has_pair) {
    char suffix[64];
    (void)snprintf(suffix, sizeof(suffix), " lacks \"/\" at index %zu.", reference.len);
    (void)sbuf_puts(&buf, suffix);
  } else {
    (void)sbuf_puts(&buf,
        " is not a document path: projects/{project}/databases/{database}/documents/{collection}/{document}...");
  }
  return fs_finish_value_problem(&buf, out_oom);
}

/* The JSON name of a Value member that is spelled either way (ProtoJSON), or an empty slice for no member. */
static femu_slice_t fs_value_key(femu_slice_t key);

static bool fs_value_key_is(femu_slice_t key, const char *name) {
  const femu_slice_t found = fs_value_key(key);
  return femu_slice_eq(found, femu_slice_from_cstr(name));
}

/* Counts the members that are set. A null leaves a member out, but only one that Value has: a wrong name stays wrong. */
static size_t fs_effective_value_keys(const femu_json_val_t *value, const femu_json_member_t **only_out) {
  if (!value || value->kind != FEMU_JSON_OBJECT) return 0U;
  size_t count = 0U;
  const femu_json_member_t *only = NULL;
  for (size_t i = 0U; i < value->u.object_val.count; ++i) {
    const femu_json_member_t *m = &value->u.object_val.members[i];
    const bool json_null = m->value->kind == FEMU_JSON_NULL;
    const femu_slice_t name = fs_value_key(m->key);
    bool present = femu_fs_value_member_present(json_null, !name.len || femu_slice_eq(name, femu_slice_from_cstr("nullValue")));
    size_t next_count = count;
    uint32_t step = femu_tail_effective_key_step(present, count, SIZE_MAX, &next_count);
    if (step == 0U) continue;
    only = m;
    count = next_count;
  }
  if (only_out) *only_out = count == 1U ? only : NULL;
  return count;
}

/* The payload of a value that has only this member, in either spelling. */
static const femu_json_val_t *fs_value_payload(const femu_json_val_t *value, const char *name) {
  const femu_json_member_t *only = NULL;
  if (fs_effective_value_keys(value, &only) != 1U) return NULL;
  return fs_value_key_is(only->key, name) ? only->value : NULL;
}

/* A vector is one scalar despite the map and array used to encode it. */
static const femu_json_val_t *fs_vector_array_payload(const femu_json_val_t *fields) {
  bool is_obj = fields != NULL && fields->kind == FEMU_JSON_OBJECT;
  size_t fcnt = is_obj ? fields->u.object_val.count : 0U;
  const femu_json_val_t *name = is_obj && fcnt == 2U
      ? fs_value_payload(femu_json_object_get(fields, femu_slice_from_cstr("__type__")), "stringValue")
      : NULL;
  bool has_str = name != NULL && name->kind == FEMU_JSON_STRING;
  bool is_vec = has_str && femu_svc_vector_marker(name->u.str_val.ptr, name->u.str_val.len);
  if (!femu_tail_vector_sentinel_shape(is_obj, fcnt, has_str, is_vec)) return NULL;
  return fs_value_payload(femu_json_object_get(fields, femu_slice_from_cstr("value")), "arrayValue");
}

static const char *fs_json_bytes_refusal(femu_slice_t encoded, const fs_json_value_path_t *path, femu_arena_t *arena, bool *out_oom) {
  svc_buf_t detail;
  sbuf_init(&detail, arena, 128U);
  (void)sbuf_puts(&detail, "Base64 decoding failed for ");
  (void)sbuf_put_json_str(&detail, encoded);
  const char *text = fs_finish_value_problem(&detail, out_oom);
  if (!text) return NULL;
  return fs_json_value_refusal(arena, path, "bytes_value", "TYPE_BYTES", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(text), out_oom);
}

static const char *fs_json_value_problem_ex(const femu_json_val_t *v, const fs_json_value_path_t *path,
                                            femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  const femu_json_member_t *member = NULL;
  uint32_t header = femu_svc_value_header(v->kind, fs_effective_value_keys(v, &member));
  if (header == 1U) return "a value must be an object with exactly one *Value key";
  if (header == 2U) return "a value must have exactly one *Value key";
  const femu_json_val_t *payload = member->value;
  const femu_slice_t tag = fs_value_key(member->key);
  const uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  if (tag_kind == 3U) {
    uint32_t input = femu_svc_integer_input(payload->kind);
    bool parsed_ok = fs_tc_integer(payload, INT64_MIN, INT64_MAX, NULL);
    uint32_t prob = femu_tail_json_int_problem(input, parsed_ok, path != NULL);
    if (prob == 0U) return NULL;
    if (prob == 1U) return "integerValue must be an int64";
    if (prob == 2U) return "integerValue must be a string or number";
    if (prob == 3U) return fs_json_value_refusal(arena, path, "integer_value", "TYPE_INT64", FEMU_GOOGLE_JSON, payload->u.str_val, out_oom);
    svc_buf_t buf;
    sbuf_init(&buf, arena, 128U);
    (void)sbuf_puts(&buf, "integerValue ");
    (void)sbuf_put_json_str(&buf, payload->u.str_val);
    (void)sbuf_puts(&buf, " is not an int64");
    return fs_finish_value_problem(&buf, out_oom);
  }
  if (tag_kind == 7U) {
    bool valid = payload->kind == FEMU_JSON_STRING && femu_fs_create_bytes_text(payload->u.str_val.ptr, payload->u.str_val.len);
    uint32_t fault = femu_svc_bytes_fault(payload->kind, valid, path != NULL);
    if (fault == 0U) return NULL;
    if (fault == 1U) return "bytesValue must be a base64 string";
    if (fault == 2U) return "invalid base64";
    return fs_json_bytes_refusal(payload->u.str_val, path, arena, out_oom);
  }
  if (tag_kind == 2U)
    return payload->kind == FEMU_JSON_BOOL ? NULL : "booleanValue must be a boolean";
  if (tag_kind == 8U) {
    uint32_t ref_act = femu_tail_json_ref_defer_action(
        payload->kind, deferred != NULL,
        deferred ? femu_svc_deferred_kind(deferred->timestamp_range, deferred->kind) : 0U);
    if (ref_act == 1U) return "referenceValue must be a string";
    if (ref_act == 2U) {
      deferred->kind = fs_stored_reference_error(payload->u.str_val.ptr, payload->u.str_val.len);
      if (deferred->kind != 0U) deferred->text = payload->u.str_val;
    }
    return NULL;
  }
  if (tag_kind == 6U)
    return payload->kind == FEMU_JSON_STRING ? NULL : "stringValue must be a string";
  if (tag_kind == 5U) {
    femu_i128_t leap;
    bool vi_ok = payload->kind == FEMU_JSON_STRING && fs_json_value_instant(payload->u.str_val, &leap, NULL) == FEMU_CLOCK_OK;
    bool rfc_ok = vi_ok && femu_parse_rfc3339(payload->u.str_val, &leap, NULL) == FEMU_CLOCK_OK;
    if (femu_tail_json_ts_leap_action(payload->kind, vi_ok, rfc_ok) == 1U) return NULL;
    const char *problem = fs_json_timestamp_value_problem(arena, path, payload, out_oom);
    /* Syntax fails during JSON conversion. Range checks follow conversion of every write. */
    uint32_t action = femu_svc_defer_timestamp(deferred != NULL, problem == kFsTimestampRange, deferred ? deferred->kind : 0U);
    if (action == 2U) deferred->timestamp_range = true;
    return action == 0U ? problem : NULL;
  }
  if (tag_kind == 9U) return fs_json_geopoint_problem(payload, NULL);
  if (tag_kind == 1U)
    return fs_json_null_payload(payload->kind, payload->kind == FEMU_JSON_INT64 ? payload->u.int64_val : 0,
                                payload->kind == FEMU_JSON_STRING && femu_slice_eq(payload->u.str_val, femu_slice_from_cstr("NULL_VALUE"))) ? NULL : "nullValue must be null, a string, or an integer";
  if (tag_kind == 4U) {
    uint32_t dact = femu_tail_json_double_problem_action(payload->kind);
    if (dact == 1U || payload->kind == FEMU_JSON_UINT64) return NULL;
    if (dact == 0U) return "doubleValue must be a number";
    double parsed;
    if (fs_tc_double_text(payload->u.str_val, &parsed)) return NULL;
    svc_buf_t buf;
    sbuf_init(&buf, arena, 128U);
    (void)sbuf_puts(&buf, "doubleValue ");
    fs_put_rust_debug_str(&buf, payload->u.str_val);
    (void)sbuf_puts(&buf, " is not a number");
    return fs_finish_value_problem(&buf, out_oom);
  }
  bool map = tag_kind == 11U;
  const femu_json_val_t *items = (tag_kind == 10U || tag_kind == 11U) && payload->kind == FEMU_JSON_OBJECT
      ? femu_json_object_get(payload, femu_slice_from_cstr(map ? "fields" : "values"))
      : NULL;
  bool keys_ok = (tag_kind == 10U || tag_kind == 11U) && payload->kind == FEMU_JSON_OBJECT &&
                 femu_fs_json_container_keys(payload->u.object_val.count, items != NULL);
  uint32_t cdisp = femu_tail_json_container_dispatch(tag_kind, payload->kind, keys_ok);
  if (cdisp == 0U) return fs_json_unknown_value_problem(arena, path, member->key, out_oom);
  if (cdisp == 1U) return map ? "mapValue must be an object" : "arrayValue must be an object";
  if (cdisp == 2U) return "Payload isn't valid for request.";
  const femu_json_val_t *vector = map ? fs_vector_array_payload(items) : NULL;
  fs_json_value_path_t vector_field;
  const femu_json_val_t *vec_items = vector && vector->kind == FEMU_JSON_OBJECT
      ? femu_json_object_get(vector, femu_slice_from_cstr("values"))
      : NULL;
  bool vec_keys_ok = vector && vector->kind == FEMU_JSON_OBJECT &&
                     femu_fs_json_container_keys(vector->u.object_val.count, vec_items != NULL);
  uint32_t vunwrap = femu_tail_json_vector_unwrap(vector != NULL, vector ? vector->kind : 0U, vec_keys_ok);
  if (vunwrap == 1U) return "arrayValue must be an object";
  if (vunwrap == 2U) return "Payload isn't valid for request.";
  if (vunwrap == 3U) {
    items = vec_items;
    if (path) {
      vector_field = (fs_json_value_path_t){path, "map_value.fields", 1U, true, path->property, path->depth};
      path = &vector_field;
    }
    map = false;
  }
  if (path && femu_svc_json_too_deep(vector != NULL, path->property.ptr != NULL, path->depth)) {
    const char *message = fs_fmt(arena, "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum %u, got %u; property=%.*s",
                                 FEMU_MAX_NESTING_DEPTH, path->depth + 1U, (int)path->property.len,
                                 (const char *)path->property.ptr);
    if (!message && out_oom) *out_oom = true;
    return message;
  }
  uint32_t shape = femu_svc_json_items(map, items != NULL, items ? items->kind : 0U);
  if (shape == 0U) return NULL;
  if (shape == 2U) return map ? "fields must be an object" : "arrayValue.values must be an array";
  size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; i++) {
    fs_json_value_path_t nested;
    if (path) {
      uint32_t next_depth = path->depth;
      (void)femu_tail_json_child_depth(path->depth, vector != NULL, FEMU_MAX_NESTING_DEPTH, &next_depth);
      nested = (fs_json_value_path_t){path, map ? "map_value.fields" : "array_value.values", i, map,
                                      path->property, next_depth};
    }
    const femu_json_val_t *item = map ? items->u.object_val.members[i].value : &items->u.array_val.items[i];
    const char *message = fs_json_value_problem_ex(item, path ? &nested : NULL, arena, out_oom, deferred);
    if (message || (out_oom && *out_oom)) return message;
  }
  return NULL;
}

static const char *fs_document_value_problem(const femu_json_val_t *fields, const fs_json_value_path_t *write,
                                              femu_arena_t *arena, bool *out_oom, fs_stored_value_diagnostic_t *deferred) {
  if (femu_svc_json_items(true, fields != NULL, fields ? fields->kind : 0U) != 1U) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; i++) {
    fs_json_value_path_t field = {write, write ? "update.fields" : "document.fields", i, true,
                                  fields->u.object_val.members[i].key, 0U};
    const char *problem = fs_json_value_problem_ex(fields->u.object_val.members[i].value, &field, arena, out_oom, deferred);
    if (problem || (out_oom && *out_oom)) return problem;
  }
  return NULL;
}

/* The refusal of this request that names its field in a `BadRequest` detail, and the field. Cleared with the other
 * diagnostics of the request; the reply recognizes the refusal by its address. */
static _Thread_local struct { const char *message; femu_slice_t field; } s_fs_field_violation;

/* Production refuses two spellings of `bytesValue` the shared decoder reads: one with a line break, and one that mixes
 * the standard alphabet with the URL-safe one. Asked of what is written and of cursors, not of filters; recorded. */
static const char *fs_typed_bytes_problem(const femu_json_val_t *value, const fs_json_value_path_t *path, femu_arena_t *arena,
                                          bool *out_oom) {
  const femu_json_member_t *member = NULL;
  size_t ekeys = fs_effective_value_keys(value, &member);
  const femu_slice_t tag = ekeys == 1U ? fs_value_key(member->key) : femu_slice_from_bytes(NULL, 0U);
  uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  const femu_json_val_t *payload = ekeys == 1U ? member->value : NULL;
  uint32_t disp = femu_tail_typed_bytes_dispatch(ekeys, tag_kind, payload ? payload->kind : 0U);
  if (disp == 0U) return NULL;
  if (disp == 1U) {
    if (!femu_svc_typed_bytes_problem(payload->u.str_val.ptr, payload->u.str_val.len)) return NULL;
    /* Unlike the decoder's, this text repeats the value as it came, cut to 1,024 bytes. */
    femu_google_buf_t field = {NULL, SIZE_MAX - 1, 0};
    bool named = fs_json_value_path_write(&field, path) && femu_google_field(&field, femu_slice_from_cstr("bytes_value"));
    size_t alloc_sz = femu_tail_typed_bytes_alloc_size(named, field.len, SIZE_MAX);
    field.data = alloc_sz ? femu_arena_alloc(arena, alloc_sz) : NULL;
    field.capacity = field.len;
    field.len = 0U;
    if (field.data && fs_json_value_path_write(&field, path) && femu_google_field(&field, femu_slice_from_cstr("bytes_value"))) {
      bool cut;
      int n = (int)femu_fs_echo_len(payload->u.str_val.ptr, payload->u.str_val.len, &cut);
      const char *message = fs_fmt(arena, "Invalid value at '%.*s' (TYPE_BYTES), Base64 decoding failed for \"%.*s%s\"", (int)field.len,
                                   (const char *)field.data, n, (const char *)payload->u.str_val.ptr, cut ? "..." : "");
      if (message) {
        s_fs_field_violation.message = message;
        s_fs_field_violation.field = femu_slice_from_bytes((const uint8_t *)field.data, field.len);
        return message;
      }
    }
    *out_oom = true;
    return NULL;
  }
  const bool map = disp == 2U;
  const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr(map ? "fields" : "values"));
  if (!femu_tail_typed_bytes_items_ok(map, items != NULL, items ? items->kind : 0U)) return NULL;
  const size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; ++i) {
    const fs_json_value_path_t nested = {.parent = path, .prefix = map ? "map_value.fields" : "array_value.values", .index = i, .entry = map};
    const char *problem = fs_typed_bytes_problem(map ? items->u.object_val.members[i].value : &items->u.array_val.items[i], &nested, arena, out_oom);
    if (problem || *out_oom) return problem;
  }
  return NULL;
}

/* The same for a document's fields: of a create or a patch when `write` is NULL. */
static const char *fs_document_typed_bytes_problem(const femu_json_val_t *document, const fs_json_value_path_t *write,
                                                   femu_arena_t *arena, bool *out_oom) {
  const femu_json_val_t *fields = femu_json_object_get(document, femu_slice_from_cstr("fields"));
  if (femu_svc_json_items(true, fields != NULL, fields ? fields->kind : 0U) != 1U) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; ++i) {
    const fs_json_value_path_t field = {.parent = write, .prefix = write ? "update.fields" : "document.fields", .index = i, .entry = true};
    const char *problem = fs_typed_bytes_problem(fields->u.object_val.members[i].value, &field, arena, out_oom);
    if (problem || *out_oom) return problem;
  }
  return NULL;
}

static const char *fs_cursor_typed_bytes_problem(const femu_json_val_t *query, femu_arena_t *arena, bool *out_oom) {
  static const struct { const char *key, *path; } cursors[] = {{"startAt", "structured_query.start_at.values"}, {"endAt", "structured_query.end_at.values"}};
  for (size_t c = 0U; c < sizeof(cursors) / sizeof(*cursors); ++c) {
    const femu_json_val_t *values = femu_json_object_get(femu_json_object_get(query, femu_slice_from_cstr(cursors[c].key)), femu_slice_from_cstr("values"));
    if (femu_svc_json_items(false, values != NULL, values ? values->kind : 0U) != 1U) continue;
    for (size_t i = 0U; i < values->u.array_val.count; ++i) {
      const fs_json_value_path_t at = {.prefix = cursors[c].path, .index = i};
      const char *problem = fs_typed_bytes_problem(&values->u.array_val.items[i], &at, arena, out_oom);
      if (problem || *out_oom) return problem;
    }
  }
  return NULL;
}

static const char *fs_writes_value_problem(const femu_json_val_t *writes, femu_arena_t *arena, bool *out_oom) {
  fs_stored_value_diagnostic_t deferred = {0};
  for (size_t i = 0U; i < writes->u.array_val.count; i++) {
    const femu_json_val_t *update = femu_json_object_get(&writes->u.array_val.items[i], femu_slice_from_cstr("update"));
    if (!update) continue;
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    fs_json_value_path_t write = {.prefix = "writes", .index = i};
    const char *problem = fs_document_value_problem(fields, &write, arena, out_oom, &deferred);
    if (problem || *out_oom) return problem;
  }
  uint32_t detail = femu_svc_deferred_kind(deferred.timestamp_range, deferred.kind);
  if (detail == 1U) return kFsTimestampRange;
  return detail == 2U ? fs_stored_reference_problem(deferred, arena, out_oom) : NULL;
}

/* The dispatcher clears this request-arena diagnostic before each request, including each bidi message. */
static _Thread_local const char *s_fs_map_detail;

static void fs_map_key_refusal(femu_arena_t *arena, uint32_t reason, femu_slice_t key) {
  bool found = false;
  size_t idx = reason == 3U ? femu_svc_map_control(key.ptr, key.len, &found) : 0U;
  bool fail_alloc = reason == 4U && fs_fail_allocation(3);
  switch (femu_tail_map_key_refusal_action(reason, found, fail_alloc)) {
    case 1U: s_fs_map_detail = "invalid field path: field name __name__ is reserved"; break;
    case 2U: s_fs_map_detail = "Field __type__ must be a string; founds LONG."; break;
    case 3U: s_fs_map_detail = fs_fmt(arena, "invalid field path: control character at byte %zu", idx); break;
    case 4U: s_fs_map_detail = fs_fmt(arena, "field name '%.*s' is reserved.", (int)key.len, (const char *)key.ptr); break;
    case 5U: s_fs_map_detail = NULL; break;
    default: break;
  }
}

static femu_codec_err_t fs_decode_pb_value(femu_slice_t wire, femu_arena_t *arena, femu_value_t *out) {
  femu_map_key_error_t problem;
  femu_codec_err_t err = femu_pb_decode_firestore_value_ex(wire, arena, out, &problem);
  if (problem.reason) fs_map_key_refusal(arena, problem.reason, problem.key);
  uint32_t act = femu_tail_pb_decode_detail_action(problem.reason, s_fs_map_detail != NULL, femu_svc_codec_detail(err));
  if (act == 1U) return FEMU_CODEC_ERR_OOM;
  if (act == 2U) s_fs_map_detail = "invalid value: vector element is not a number";
  if (act == 3U) s_fs_map_detail = "invalid value: value without value_type";
  if (act == 4U)
    s_fs_map_detail = "invalid value: FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum 20, got 21";
  return err;
}

/* A value as Firestore stores it: timestamps lose what is below a microsecond, at any depth. The whole
 * tree is copied. False when the arena is exhausted. */
static bool fs_stored_value(const femu_value_t *value, femu_arena_t *arena, femu_value_t *out) {
  uint32_t mode = femu_svc_storage_walk(value->kind);
  *out = *value;
  if (mode == 1U) {
    uint32_t aligned = value->u.timestamp_val.nanos;
    if (value->u.timestamp_val.nanos < 1000000000U) {
      (void)femu_tail_timestamp_micros_split(value->u.timestamp_val.nanos, &aligned);
    } else {
      aligned = femu_svc_align_micros(value->u.timestamp_val.nanos);
    }
    out->u.timestamp_val.nanos = aligned;
  }
  size_t count = mode == 2U ? value->u.array_val.count : mode == 3U ? value->u.map_val.count : 0U;
  uint32_t plan = femu_tail_stored_container_alloc(mode, count, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
  if (plan == 3U) return false;
  if (plan == 1U) {
    femu_value_t *items = femu_arena_calloc(arena, count, sizeof(*items));
    if (!items) return false;
    for (size_t i = 0; i < count; ++i)
      if (!fs_stored_value(&value->u.array_val.items[i], arena, &items[i])) return false;
    out->u.array_val.items = items;
  } else if (mode == 2U) {
    out->u.array_val.items = NULL;
  }
  if (plan == 2U) {
    femu_map_entry_t *entries = femu_arena_calloc(arena, count, sizeof(*entries));
    femu_value_t *values = femu_arena_calloc(arena, count, sizeof(*values));
    if (!entries || !values) return false;
    for (size_t i = 0; i < count; ++i) {
      if (!fs_stored_value(value->u.map_val.entries[i].value, arena, &values[i])) return false;
      entries[i] = value->u.map_val.entries[i];
      entries[i].value = &values[i];
    }
    out->u.map_val.entries = entries;
  } else if (mode == 3U) {
    out->u.map_val.entries = NULL;
  }
  return true;
}

/* Whether fs_stored_value would change anything: most documents hold no such timestamp, and are not copied. */
static bool fs_below_micros(const femu_value_t *value) {
  uint32_t mode = femu_svc_storage_walk(value->kind);
  if (mode == 1U) {
    if (value->u.timestamp_val.nanos < 1000000000U) {
      uint32_t aligned = 0U;
      return femu_tail_timestamp_micros_split(value->u.timestamp_val.nanos, &aligned) != 0U;
    }
    return femu_fs_nanos_below_micros(value->u.timestamp_val.nanos);
  }
  if (mode == 2U)
    for (size_t i = 0; i < value->u.array_val.count; ++i)
      if (fs_below_micros(&value->u.array_val.items[i])) return true;
  if (mode == 3U)
    for (size_t i = 0; i < value->u.map_val.count; ++i)
      if (fs_below_micros(value->u.map_val.entries[i].value)) return true;
  return false;
}

static bool fs_cut_to_micros(femu_value_t *value, femu_arena_t *arena) {
  femu_value_t whole = *value;
  bool below = fs_below_micros(&whole);
  bool rewritten = below && fs_stored_value(&whole, arena, value);
  return femu_tail_cut_micros_action(below, rewritten) != 0U;
}

static bool json_to_value_depth(const femu_json_val_t *jv,
                                femu_arena_t *arena,
                                uint32_t depth,
                                femu_value_t *out_val,
                                bool *io_oom, bool tagged) {
  if (!femu_svc_typed_value(jv != NULL, jv ? jv->kind : 0U, depth)) {
    return false;
  }
  const femu_json_member_t *member;
  if (fs_effective_value_keys(jv, &member) != 1U) {
    return false;
  }
  memset(out_val, 0, sizeof(*out_val));
  femu_slice_t tag = fs_value_key(member->key);
  uint32_t tag_kind = tag.ptr ? femu_tail_value_tag_kind(tag.ptr, tag.len) : 0U;
  const femu_json_val_t *pay = member->value;

  if (tag_kind == 1U) {
    out_val->kind = FEMU_VAL_NULL;
    return fs_json_null_payload(pay->kind, pay->kind == FEMU_JSON_INT64 ? pay->u.int64_val : 0,
                                pay->kind == FEMU_JSON_STRING && femu_slice_eq(pay->u.str_val, femu_slice_from_cstr("NULL_VALUE")));
  }
  if (tag_kind == 2U) {
    if (pay->kind != FEMU_JSON_BOOL) return false;
    out_val->kind = FEMU_VAL_BOOL;
    out_val->u.bool_val = pay->u.bool_val;
    return true;
  }
  if (tag_kind == 3U) {
    int64_t iv = 0LL;
    if (!fs_tc_integer(pay, INT64_MIN, INT64_MAX, &iv)) return false;
    out_val->kind = FEMU_VAL_INT64;
    out_val->u.int64_val = iv;
    return true;
  }
  if (tag_kind == 4U) {
    double dv = 0.0;
    uint32_t dmode = femu_tail_json_decode_double_mode(femu_svc_json_number(pay->kind, true));
    if (pay->kind == FEMU_JSON_UINT64) dv = (double)pay->u.uint64_val;
    else if (dmode == 2U) dv = pay->u.double_val;
    else if (dmode == 1U) dv = (double)pay->u.int64_val;
    else if (dmode == 3U) {
      if (!fs_tc_double_text(pay->u.str_val, &dv)) return false;
    } else {
      return false;
    }
    out_val->kind = FEMU_VAL_DOUBLE;
    out_val->u.double_val = dv;
    return true;
  }
  if (tag_kind == 5U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_i128_t inst;
    if (fs_json_value_instant(pay->u.str_val, &inst, NULL) != FEMU_CLOCK_OK) return false;
    out_val->kind = FEMU_VAL_TIMESTAMP;
    out_val->u.timestamp_val = femu_services_i128_to_ts(inst);
    return true;
  }
  if (tag_kind == 6U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    out_val->kind = FEMU_VAL_STRING;
    out_val->u.slice_val = femu_svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (tag_kind == 7U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    femu_slice_t raw;
    femu_crypto_err_t cerr = fs_json_bytes_decode(pay->u.str_val, arena, &raw);
    if (cerr != FEMU_CRYPTO_OK) {
      if (cerr == FEMU_CRYPTO_ERR_OOM && io_oom != NULL) *io_oom = true;
      return false;
    }
    out_val->kind = FEMU_VAL_BYTES;
    out_val->u.slice_val = raw;
    return true;
  }
  if (tag_kind == 8U) {
    if (pay->kind != FEMU_JSON_STRING) return false;
    /* A filter may name anything; a write is refused where the document is checked (`fs_value_refusal`). */
    out_val->kind = FEMU_VAL_REFERENCE;
    out_val->u.slice_val = femu_svc_arena_dup(arena, pay->u.str_val);
    if (out_val->u.slice_val.ptr == NULL) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    return true;
  }
  if (tag_kind == 9U) {
    return fs_json_geopoint_problem(pay, out_val) == NULL;
  }
  if (tag_kind == 10U) {
    const femu_json_val_t *jvals = pay->kind == FEMU_JSON_OBJECT
        ? femu_json_object_get(pay, femu_slice_from_cstr("values"))
        : NULL;
    bool keys_ok = pay->kind == FEMU_JSON_OBJECT && femu_fs_json_container_keys(pay->u.object_val.count, jvals != NULL);
    if (femu_tail_json_decode_array_check(depth, FEMU_MAX_NESTING_DEPTH, pay->kind, keys_ok) != 0U) return false;
    uint32_t shape = femu_svc_json_items(false, jvals != NULL, jvals ? jvals->kind : 0U);
    if (shape == 0U) {
      out_val->kind = FEMU_VAL_ARRAY;
      return true;
    }
    if (shape != 1U) return false;
    size_t cnt = jvals->u.array_val.count;
    femu_value_t *items = NULL;
    uint32_t plan = femu_svc_collection_plan(cnt, false, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
    if (plan == 2U) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (plan == 1U) {
      items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (items == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        if (!json_to_value_depth(&jvals->u.array_val.items[i], arena, depth + 1U, &items[i], io_oom, tagged)) {
          return false;
        }
      }
    }
    out_val->kind = FEMU_VAL_ARRAY;
    out_val->u.array_val.items = items;
    out_val->u.array_val.count = cnt;
    return true;
  }
  if (tag_kind == 11U) {
    if (pay->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jfields = femu_json_object_get(pay, femu_slice_from_cstr("fields"));
    if (!femu_fs_json_container_keys(pay->u.object_val.count, jfields != NULL)) return false;
    uint32_t shape = femu_svc_map_payload(depth, jfields != NULL, jfields ? jfields->kind : 0U,
        jfields && jfields->kind == FEMU_JSON_OBJECT ? jfields->u.object_val.count : 0U);
    if (shape == 0U) return false;
    if (shape == 1U) {
      out_val->kind = FEMU_VAL_MAP;
      return true;
    }
    /* Check Vector sentinel `{"__type__":{"stringValue":"__vector__"},"value":{"arrayValue":...}}`
     * BEFORE `depth >= FEMU_MAX_NESTING_DEPTH` (`decode.rs:270-300`: Vector is a scalar value). */
    if (shape == 3U) {
      const femu_json_val_t *jt = femu_json_object_get(jfields, femu_slice_from_cstr("__type__"));
      const femu_json_val_t *jv_arr = femu_json_object_get(jfields, femu_slice_from_cstr("value"));
      femu_value_t tv, av;
      if (jt != NULL && jv_arr != NULL &&
          json_to_value_depth(jt, arena, 0U, &tv, io_oom, tagged) && tv.kind == FEMU_VAL_STRING &&
          femu_svc_vector_marker(tv.u.slice_val.ptr, tv.u.slice_val.len) &&
          json_to_value_depth(jv_arr, arena, 0U, &av, io_oom, tagged) && av.kind == FEMU_VAL_ARRAY) {
        size_t dcnt = av.u.array_val.count;
        /* The size and NaN are judged where the vector is used, as for protobuf: one write or one query fails. */
        uint32_t vplan = femu_tail_json_decode_vector_alloc(dcnt, SIZE_MAX / sizeof(double));
        if (vplan == 2U) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        double *dims = vplan == 1U ? (double *)femu_arena_alloc(arena, dcnt * sizeof(double)) : NULL;
        if (vplan == 1U && dims == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < dcnt; i++) {
          const femu_value_t *el = &av.u.array_val.items[i];
          uint32_t ek = femu_tail_json_decode_vector_elem(el->kind);
          if (ek == 1U) {
            dims[i] = el->u.double_val;
          } else if (ek == 2U) {
            dims[i] = (double)el->u.int64_val;
          } else {
            return false;
          }
        }
        out_val->kind = FEMU_VAL_VECTOR;
        out_val->u.vector_val.dims = dims;
        out_val->u.vector_val.count = dcnt;
        return true;
      }
      if (io_oom != NULL && *io_oom) return false;
    }
    if (depth >= FEMU_MAX_NESTING_DEPTH) return false;

    size_t cnt = jfields->u.object_val.count;
    femu_map_entry_t *ents = NULL;
    uint32_t plan = femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
    if (plan == 2U) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (plan == 1U) {
      ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
      if (ents == NULL || vs == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      for (size_t i = 0U; i < cnt; i++) {
        femu_slice_t k = jfields->u.object_val.members[i].key;
        const femu_json_val_t *child = jfields->u.object_val.members[i].value;
        const femu_json_member_t *only;
        bool integer = fs_effective_value_keys(child, &only) == 1U &&
                       fs_value_key_is(only->key, "integerValue");
        uint32_t reason = femu_fs_map_key_classify(k, integer);
        /* Only a stored map reserves the name. A pipeline literal may carry any string there. */
        reason = femu_svc_literal_key(reason, tagged, k.ptr, k.len);
        if (reason) {
          fs_map_key_refusal(arena, reason, k);
          if (!s_fs_map_detail && io_oom) *io_oom = true;
          return false;
        }
        if (!json_to_value_depth(jfields->u.object_val.members[i].value, arena, depth + 1U, &vs[i], io_oom, tagged)) {
          return false;
        }
        ents[i].key = femu_svc_arena_dup(arena, k);
        if (ents[i].key.ptr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        ents[i].value = &vs[i];
      }
    }
    out_val->kind = FEMU_VAL_MAP;
    out_val->u.map_val.entries = ents;
    out_val->u.map_val.count = cnt;
    return true;
  }
  return false;
}

static bool fs_pipeline_literal(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out, bool *io_oom) {
  const char *saved = s_fs_map_detail;
  bool ok = json_to_value_depth(jv, arena, 0U, out, io_oom, true);
  s_fs_map_detail = saved;
  bool cut_ok = !ok || fs_cut_to_micros(out, arena);
  return femu_tail_pipeline_literal_result(ok, cut_ok, *io_oom, io_oom);
}

bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val) {
  return json_to_value_depth(jv, arena, 0U, out_val, NULL, false);
}

static bool fs_output_tree(svc_buf_t *b, const femu_value_t *v, bool wire);

static bool write_value_json(svc_buf_t *b, const femu_value_t *fv) {
  switch (femu_tail_write_json_kind_dispatch(fv->kind)) {
    case 1U: /* FEMU_VAL_NULL */
      return sbuf_puts(b, "{\"nullValue\":null}");
    case 2U: /* FEMU_VAL_BOOL */
      return sbuf_puts(b, fv->u.bool_val ? "{\"booleanValue\":true}" : "{\"booleanValue\":false}");
    case 3U: { /* FEMU_VAL_INT64 */
      char tmp[64];
      int n = snprintf(tmp, sizeof(tmp), "{\"integerValue\":\"%" PRId64 "\"}", fv->u.int64_val);
      return sbuf_put(b, tmp, (size_t)n);
    }
    case 4U: { /* FEMU_VAL_DOUBLE */
      uint32_t form = femu_svc_double_form(isnan(fv->u.double_val), isinf(fv->u.double_val), signbit(fv->u.double_val));
      if (form == 1U) return sbuf_puts(b, "{\"doubleValue\":\"NaN\"}");
      if (form != 0U) {
        return sbuf_puts(b, form == 2U ? "{\"doubleValue\":\"-Infinity\"}"
                                                   : "{\"doubleValue\":\"Infinity\"}");
      }
      /* `rest/json.rs` value_to_json: `json!({"doubleValue": d})`, serde_json's shortest text. */
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = femu_json_format_f64(fv->u.double_val, num);
      return n > 0U && sbuf_puts(b, "{\"doubleValue\":") && sbuf_put(b, num, n) && sbuf_put_byte(b, '}');
    }
    case 5U: { /* FEMU_VAL_TIMESTAMP */
      char rfc[FEMU_RFC3339_MAX_BYTES];
      femu_i128_t inst = femu_i128_from_sec_nanos(fv->u.timestamp_val.seconds, fv->u.timestamp_val.nanos);
      if (femu_format_rfc3339(inst, true, rfc, NULL) != FEMU_CLOCK_OK) return false;
      return sbuf_puts(b, "{\"timestampValue\":\"") && sbuf_puts(b, rfc) && sbuf_puts(b, "\"}");
    }
    case 6U: /* FEMU_VAL_STRING */
      return sbuf_puts(b, "{\"stringValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case 7U: { /* FEMU_VAL_BYTES */
      femu_slice_t b64;
      if (femu_base64_std_encode(fv->u.slice_val, b->arena, &b64) != FEMU_CRYPTO_OK) return false;
      return sbuf_puts(b, "{\"bytesValue\":\"") &&
             sbuf_put(b, b64.ptr, b64.len) &&
             sbuf_puts(b, "\"}");
    }
    case 8U: /* FEMU_VAL_REFERENCE */
      return sbuf_puts(b, "{\"referenceValue\":") &&
             sbuf_put_json_str(b, fv->u.slice_val) &&
             sbuf_put_byte(b, '}');
    case 9U: { /* FEMU_VAL_GEOPOINT */
      /* `rest/json.rs` value_to_json: a coordinate whose bits are zero is left out, as proto3 JSON
       * leaves out a default value (`-0.0` is kept). */
      const double coords[2] = {fv->u.geopoint_val.latitude, fv->u.geopoint_val.longitude};
      static const char *const kNames[2] = {"\"latitude\":", "\"longitude\":"};
      if (!sbuf_puts(b, "{\"geoPointValue\":{")) return false;
      bool first = true;
      for (size_t c = 0U; c < 2U; c++) {
        uint32_t form = femu_svc_coordinate_form(coords[c] == 0.0, signbit(coords[c]), first);
        if (!form) continue;
        char num[FEMU_JSON_F64_MAX_BYTES];
        size_t n = femu_json_format_f64(coords[c], num);
        if (n == 0U || (form == 2U && !sbuf_put_byte(b, ',')) || !sbuf_puts(b, kNames[c]) || !sbuf_put(b, num, n)) {
          return false;
        }
        first = false;
      }
      return sbuf_puts(b, "}}");
    }
    case 10U: /* FEMU_VAL_ARRAY */
    case 12U: /* FEMU_VAL_MAP */
      return fs_output_tree(b, fv, false);
    case 11U: { /* FEMU_VAL_VECTOR */
      if (!sbuf_puts(b, "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[")) {
        return false;
      }
      for (size_t i = 0U;; i++) {
        uint32_t sep = femu_tail_write_json_vector_sep(i, fv->u.vector_val.count);
        if (sep == 0U) break;
        if (sep == 2U && !sbuf_put_byte(b, ',')) return false;
        const femu_value_t element = {.kind = FEMU_VAL_DOUBLE, .u.double_val = fv->u.vector_val.dims[i]};
        if (!write_value_json(b, &element)) return false;
      }
      return sbuf_puts(b, "]}}}}}") ;
    }
    default:
      return false;
  }
}

bool femu_fs_value_to_json(const femu_value_t *fv, femu_arena_t *arena, femu_slice_t *out_json) {
  if (fv == NULL || arena == NULL || out_json == NULL) return false;
  svc_buf_t b;
  sbuf_init(&b, arena, 128U);
  if (!write_value_json(&b, fv)) {
    sbuf_free(&b);
    return false;
  }
  return sbuf_finish_arena(&b, out_json);
}

/* Convert plain/legacy JSON value (from M3 `PUT` raw JSON) into `femu_value_t` */
static bool plain_json_to_fs_value_ex(const femu_json_val_t *jv,
                                      femu_arena_t *arena,
                                      femu_value_t *out,
                                      bool *io_oom) {
  memset(out, 0, sizeof(*out));
  uint32_t kind = femu_svc_plain_kind(jv->kind);
  if (kind > FEMU_VAL_MAP) return false;
  if (kind != FEMU_VAL_ARRAY && kind != FEMU_VAL_MAP) out->kind = (femu_val_kind_t)kind;
  switch (femu_tail_plain_json_dispatch(jv->kind)) {
    case 1U: /* FEMU_JSON_NULL */
      return true;
    case 2U: /* FEMU_JSON_BOOL */
      out->u.bool_val = jv->u.bool_val;
      return true;
    case 3U: /* FEMU_JSON_INT64 */
      out->u.int64_val = jv->u.int64_val;
      return true;
    case 8U: /* FEMU_JSON_UINT64 */
      out->u.double_val = (double)jv->u.uint64_val;
      return true;
    case 4U: /* FEMU_JSON_DOUBLE */
      out->u.double_val = jv->u.double_val;
      return true;
    case 5U: /* FEMU_JSON_STRING */
      out->u.slice_val = femu_svc_arena_dup(arena, jv->u.str_val);
      if (out->u.slice_val.ptr == NULL) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      return true;
    case 6U: { /* FEMU_JSON_ARRAY */
      size_t cnt = jv->u.array_val.count;
      femu_value_t *arr = NULL;
      uint32_t plan = femu_svc_collection_plan(cnt, false, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
      if (plan == 2U) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (plan == 1U) {
        arr = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (arr == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(&jv->u.array_val.items[i], arena, &arr[i], io_oom)) return false;
        }
      }
      out->kind = (femu_val_kind_t)kind;
      out->u.array_val.items = arr;
      out->u.array_val.count = cnt;
      return true;
    }
    case 7U: { /* FEMU_JSON_OBJECT */
      size_t cnt = jv->u.object_val.count;
      femu_map_entry_t *ents = NULL;
      uint32_t plan = femu_svc_collection_plan(cnt, true, SIZE_MAX / sizeof(femu_value_t), SIZE_MAX / sizeof(femu_map_entry_t));
      if (plan == 2U) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (plan == 1U) {
        ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
        femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
        if (ents == NULL || vs == NULL) {
          if (io_oom != NULL) *io_oom = true;
          return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
          if (!plain_json_to_fs_value_ex(jv->u.object_val.members[i].value, arena, &vs[i], io_oom)) return false;
          ents[i].key = femu_svc_arena_dup(arena, jv->u.object_val.members[i].key);
          if (ents[i].key.ptr == NULL) {
            if (io_oom != NULL) *io_oom = true;
            return false;
          }
          ents[i].value = &vs[i];
        }
      }
      out->kind = (femu_val_kind_t)kind;
      out->u.map_val.entries = ents;
      out->u.map_val.count = cnt;
      return true;
    }
    default:
      return false;
  }
}
