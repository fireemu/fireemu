#include "femu_fs_pipeline.h"
#include "femu_pipeline_value_wire.h"
#include "femu_pipeline_option_names.h"
#include "femu_pipeline_remove.h"
#include "femu_pipeline_sort_name.h"

/* Initial ExecutePipeline source: documents in the reference's CRC32 scan order. */
static int fs_pipeline_scan_cmp(const void *a, const void *b) {
  const femu_fs_doc_t *x = a, *y = b;
  size_t xi = femu_pipeline_last_segment(x->name.ptr, x->name.len);
  size_t yi = femu_pipeline_last_segment(y->name.ptr, y->name.len);
  uint32_t cx = femu_crc32_ieee(femu_slice_from_bytes(x->name.ptr + xi, x->name.len - xi));
  uint32_t cy = femu_crc32_ieee(femu_slice_from_bytes(y->name.ptr + yi, y->name.len - yi));
  if (cx != cy) return cx < cy ? -1 : 1;
  return femu_slice_cmp(x->name, y->name);
}

typedef struct {
  femu_slice_t field;
  bool descending;
  bool name;
} fs_pipeline_order_t;

typedef struct {
  femu_fs_doc_t doc;
  const fs_pipeline_order_t *orders;
  femu_slice_t *keys;
  size_t width;
  size_t ordinal;
} fs_pipeline_sort_item_t;

static int fs_pipeline_sort_cmp(const void *a, const void *b) {
  const fs_pipeline_sort_item_t *x = a, *y = b;
  for (size_t k = 0U; k < x->width; k++) {
    int order = femu_compare_order_keys(x->keys[k], y->keys[k]);
    if (order != 0) return femu_pipeline_stable_order(order, x->orders[k].descending, x->ordinal, y->ordinal);
  }
  return femu_pipeline_stable_order(0, false, x->ordinal, y->ordinal);
}

static bool fs_pipeline_encode_doc(const femu_fs_doc_t *doc, bool selected, svc_buf_t *b) {
  bool ok = selected || doc->name.len == 0U || (sbuf_put_tag_len(b, 1U, doc->name.len) && sbuf_put(b, doc->name.ptr, doc->name.len));
  for (size_t i = 0U; i < doc->fields_map.u.map_val.count && ok; i++)
    ok = encode_pb_map_entry_mode(b, doc->fields_map.u.map_val.entries[i].key, doc->fields_map.u.map_val.entries[i].value, 2U, 0U, true);
  if (ok && !selected)
    ok = encode_pb_timestamp_msg(b, 3U, doc->create_time) && encode_pb_timestamp_msg(b, 4U, doc->update_time);

  return ok;
}

static bool fs_pipeline_document_size(const femu_fs_doc_t *doc, bool selected, femu_arena_t *arena, size_t *size) {
  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  bool ok = fs_pipeline_encode_doc(doc, selected, &b) && !b.oom;
  if (ok) *size = b.len;
  sbuf_free(&b);
  return ok;
}

typedef struct {
  fs_json_read_kind_t kind;
  parsed_tx_opts_t options;
  femu_slice_t token;
  femu_timestamp_t stamp;
  bool commit;
} fs_pg_input_t;

struct femu_grpc_producer {
  /* Input is borrowed only during evaluation. Cancellation data lives until the first pull. */
  const fs_pg_input_t *input;
  femu_svc_err_t admission;
  femu_services_t *owner;
  femu_slice_t project, database;
  femu_i128_t opened;
  uint8_t token[FEMU_TX_TOKEN_BYTES];
  femu_arena_t arena;
  femu_cow_btree_t view;
  femu_fs_doc_t *docs;
  size_t count;
  size_t index;
  bool selected;
  bool emitted;
  femu_timestamp_t at;
};

static bool fs_pipeline_empty_options(const femu_json_val_t *object, size_t required) {
  if (!object || object->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *options = femu_json_object_get(object, femu_slice_from_cstr("options"));
  if (!options) return object->u.object_val.count == required;
  bool map = options->kind == FEMU_JSON_OBJECT;
  return object->u.object_val.count == required + 1U &&
         femu_pipeline_empty_map(options->kind == FEMU_JSON_NULL, map, map ? options->u.object_val.count : 0U);
}

static bool fs_pipeline_plain_path(femu_slice_t path) {
  if (!path.ptr || path.len == 0U) return false;
  size_t start = 0U;
  for (size_t i = 0U; i <= path.len; i++) {
    if (i == path.len || path.ptr[i] == '.') {
      if (!femu_pipeline_plain_name(path.ptr + start, i - start)) return false;
      start = i + 1U;
    }
  }
  return true;
}

static bool fs_pipeline_width_recorded(const femu_json_val_t *fields, const femu_json_val_t *stages) {
  if (fields->u.object_val.count != 65U || stages->u.array_val.count != 2U) return false;
  for (size_t i = 0U; i < fields->u.object_val.count; i++) {
    const femu_json_member_t *entry = &fields->u.object_val.members[i];
    if (!femu_pipeline_plain_name(entry->key.ptr, entry->key.len) || !entry->value ||
        entry->value->kind != FEMU_JSON_OBJECT || entry->value->u.object_val.count != 1U) return false;
    const femu_json_val_t *field = femu_json_object_get(entry->value, femu_slice_from_cstr("fieldReferenceValue"));
    if (!field || field->kind != FEMU_JSON_STRING || !fs_pipeline_plain_path(field->u.str_val)) return false;
  }
  return true;
}

static bool fs_pipeline_sort_refusal_recorded(const femu_json_val_t *stages, const femu_json_val_t *param) {
  if (stages->u.array_val.count != 3U) return false;
  const femu_json_val_t *function = femu_json_object_get(param, femu_slice_from_cstr("functionValue"));
  const femu_json_val_t *name = femu_json_object_get(function, femu_slice_from_cstr("name"));
  const femu_json_val_t *args = femu_json_object_get(function, femu_slice_from_cstr("args"));
  if (!fs_pipeline_empty_options(function, 2U) ||
      !name || name->kind != FEMU_JSON_STRING || !femu_slice_eq(name->u.str_val, femu_slice_from_cstr("ascending")) ||
      !args || args->kind != FEMU_JSON_ARRAY || args->u.array_val.count != 1U) return false;
  const femu_json_val_t *operand = &args->u.array_val.items[0];
  const femu_json_val_t *field = femu_json_object_get(operand, femu_slice_from_cstr("fieldReferenceValue"));
  if (operand->kind != FEMU_JSON_OBJECT || operand->u.object_val.count != 1U || !field ||
      field->kind != FEMU_JSON_STRING || !fs_pipeline_plain_path(field->u.str_val)) return false;
  const femu_json_val_t *next = &stages->u.array_val.items[2];
  const femu_json_val_t *next_name = femu_json_object_get(next, femu_slice_from_cstr("name"));
  const femu_json_val_t *next_args = femu_json_object_get(next, femu_slice_from_cstr("args"));
  if (!fs_pipeline_empty_options(next, 2U) || !next_name ||
      next_name->kind != FEMU_JSON_STRING || !femu_slice_eq(next_name->u.str_val, femu_slice_from_cstr("limit")) ||
      !next_args || next_args->kind != FEMU_JSON_ARRAY || next_args->u.array_val.count != 1U) return false;
  const femu_json_val_t *arg = &next_args->u.array_val.items[0];
  const femu_json_val_t *str = femu_json_object_get(arg, femu_slice_from_cstr("stringValue"));
  return arg->kind == FEMU_JSON_OBJECT && arg->u.object_val.count == 1U && str && str->kind == FEMU_JSON_STRING;
}

static bool fs_pipeline_error(femu_services_t *svc, femu_arena_t *arena, femu_slice_t message,
    femu_slice_t overlap, bool strict_refusal, const char *suffix, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  svc_buf_t text, b;
  sbuf_init(&text, arena, 256U);
  if (overlap.len == 0U) (void)sbuf_put(&text, message.ptr, message.len);
  else {
    (void)sbuf_puts(&text, "The request is invalid because the 'select(...)' stage is attempting to set a parent document and one of its child fields simultaneously. In this case the parent document reference of '");
    (void)sbuf_put(&text, overlap.ptr, overlap.len);
    (void)sbuf_puts(&text, "' overlaps with a child field already being configured in this stage.\n\nTo fix this issue, either set only the parent document reference, or explicitly set all the child fields individually.");
  }
  if (suffix) (void)sbuf_puts(&text, suffix);
  femu_slice_t msg;
  if (!sbuf_finish_arena(&text, &msg))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  sbuf_init(&b, arena, 512U);
  (void)sbuf_puts(&b, strict_refusal ? "[{\"error\":{\"code\":501,\"message\":" :
                                    "[{\"error\":{\"code\":400,\"message\":");
  (void)sbuf_put_json_str(&b, msg);
  (void)sbuf_puts(&b, strict_refusal ? ",\"status\":\"UNIMPLEMENTED\"" : ",\"status\":\"INVALID_ARGUMENT\"");
  if (overlap.len != 0U) {
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"firestore.googleapis.com\",\"metadata\":{\"field\":");
    (void)sbuf_put_json_str(&b, overlap);
    (void)sbuf_puts(&b, "},\"reason\":\"OVERLAPPING_PROPERTY_PATHS\"}]");
  }
  (void)sbuf_puts(&b, "}}]");
  if (!sbuf_finish_arena(&b, out))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *status = strict_refusal ? 501U : 400U;
  *reason = strict_refusal ? "Not Implemented" : "Bad Request"; *ct = "application/json";
  return true;
}

static bool fs_pipeline_invalid(femu_services_t *svc, femu_arena_t *arena, femu_slice_t message,
    femu_slice_t overlap, bool unobserved, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  bool strict = unobserved && svc->profile.kind == FEMU_PROFILE_STRICT;
  const char *suffix = strict ? "; production has not refused a request of this shape with this text, so this refusal is not observed locally" : NULL;
  return fs_pipeline_error(svc, arena, message, overlap, strict, suffix, status, reason, ct, out);
}

typedef struct {
  uint64_t start, end;
} fs_pipeline_window_t;

/* Offsets are relative to the previous stage. A sort starts a new window. */
static void fs_pipeline_apply_window(fs_pipeline_window_t window, femu_fs_doc_t **docs, size_t *count) {
  if (window.end < *count) *count = (size_t)window.end;
  if (window.start >= *count) {
    *count = 0U;
    return;
  }
  *docs += (size_t)window.start;
  *count -= (size_t)window.start;
}

/* Validate the entire stage even when an earlier window yields no documents. */
static bool fs_pipeline_remove_valid(const femu_json_val_t *params) {
  for (size_t i = 0U; i < params->u.array_val.count; i++) {
    const femu_json_val_t *arg = &params->u.array_val.items[i];
    const femu_json_val_t *field = femu_json_object_get(arg, femu_slice_from_cstr("fieldReferenceValue"));
    if (arg->kind != FEMU_JSON_OBJECT || arg->u.object_val.count != 1U || !field ||
        field->kind != FEMU_JSON_STRING || !fs_field_path_is_valid(field->u.str_val) ||
        memchr(field->u.str_val.ptr, '\\', field->u.str_val.len)) return false;
    femu_slice_t segments[32];
    if (!femu_pipeline_remove_target(split_field_path(field->u.str_val, segments), false)) return false;
  }
  return params->u.array_val.count != 0U;
}

static bool fs_pipeline_remove_field(femu_fs_doc_t *doc, femu_slice_t path, femu_arena_t *arena) {
  femu_slice_t segments[32];
  size_t depth = split_field_path(path, segments);
  bool name = depth && femu_slice_eq(segments[0], femu_slice_from_cstr("__name__"));
  switch (femu_pipeline_remove_target(depth, name)) {
    case 2U: doc->name = femu_slice_from_cstr(""); return true;
    case 1U: return map_set_path(&doc->fields_map, segments, depth, NULL, arena);
    default: return false;
  }
}

typedef struct {
  const femu_json_val_t *stages;
  size_t sort;
  size_t select;
  bool has_removals;
} fs_pipeline_plan_t;

/* Deletion preserves cardinality, so each window can run first. Sorting must see exactly the earlier deletions. */
static bool fs_pipeline_apply_removals(const fs_pipeline_plan_t *plan, bool before, femu_fs_doc_t *docs,
                                       size_t count, femu_arena_t *arena) {
  /* Borrow the validated stages for both passes. No second index or fixed stage limit is needed. */
  for (size_t i = 1U; i < plan->stages->u.array_val.count; i++) {
    if (!femu_pipeline_remove_due(i, plan->sort, before)) continue;
    const femu_json_val_t *step = &plan->stages->u.array_val.items[i];
    const femu_json_val_t *op = femu_json_object_get(step, femu_slice_from_cstr("name"));
    if (!femu_slice_eq(op->u.str_val, femu_slice_from_cstr("remove_fields"))) continue;
    const femu_json_val_t *params = femu_json_object_get(step, femu_slice_from_cstr("args"));
    for (size_t j = 0U; j < params->u.array_val.count; j++) {
      const femu_json_val_t *arg = &params->u.array_val.items[j];
      const femu_json_val_t *field = femu_json_object_get(arg, femu_slice_from_cstr("fieldReferenceValue"));
      for (size_t k = 0U; k < count; k++)
        if (!fs_pipeline_remove_field(&docs[k], field->u.str_val, arena)) return false;
    }
  }
  return true;
}

/* Resolve every source against the original row before publishing any aliases. */
static femu_svc_err_t fs_pipeline_project(femu_fs_doc_t *doc, const femu_json_val_t *selection, femu_arena_t *arena) {
  femu_value_t fields = {.kind = FEMU_VAL_MAP};
  for (size_t j = 0U; j < selection->u.object_val.count; j++) {
    const femu_json_member_t *entry = &selection->u.object_val.members[j];
    const femu_json_val_t *source = femu_json_object_get(entry->value, femu_slice_from_cstr("fieldReferenceValue"));
    const femu_value_t *value = lookup_field_path(&doc->fields_map, source->u.str_val);
    femu_slice_t segments[32];
    size_t parts = split_field_path(entry->key, segments);
    if (parts == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (value != NULL) {
      if (!map_set_path(&fields, segments, parts, value, arena)) return FEMU_SVC_ERR_OOM;
    } else if (parts > 1U) {
      const femu_value_t empty = {.kind = FEMU_VAL_MAP};
      if (!map_set_path(&fields, segments, parts, &empty, arena) || !map_set_path(&fields, segments, parts, NULL, arena)) return FEMU_SVC_ERR_OOM;
    }
  }
  *doc = (femu_fs_doc_t){.fields_map = fields};
  return FEMU_SVC_OK;
}

static bool fs_pipeline_json_time(svc_buf_t *b, femu_timestamp_t ts) {
  char text[FEMU_RFC3339_MAX_BYTES];
  return femu_format_rfc3339(femu_i128_from_sec_nanos(ts.seconds, ts.nanos), true, text, NULL) == FEMU_CLOCK_OK &&
         sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

/* The recorded root-member diagnostic is specific to a collection-only pipeline.
 * The reference records the name of the additional key, but not its value. */
static bool fs_pipeline_recorded_member(const femu_json_val_t *root, const femu_json_val_t *stages) {
  if (root->u.object_val.count != 2U || !femu_json_object_get(root, femu_slice_from_cstr("bogus")) ||
      !stages || stages->kind != FEMU_JSON_ARRAY || stages->u.array_val.count != 1U) return false;
  const femu_json_val_t *structured = femu_json_object_get(root, femu_slice_from_cstr("structuredPipeline"));
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  if (!fs_pipeline_empty_options(structured, 1U) || !pipeline || pipeline->kind != FEMU_JSON_OBJECT ||
      pipeline->u.object_val.count != 1U) return false;
  const femu_json_val_t *step = &stages->u.array_val.items[0];
  const femu_json_val_t *name = femu_json_object_get(step, femu_slice_from_cstr("name"));
  const femu_json_val_t *args = femu_json_object_get(step, femu_slice_from_cstr("args"));
  if (!fs_pipeline_empty_options(step, 2U) || !name || name->kind != FEMU_JSON_STRING ||
      !femu_slice_eq(name->u.str_val, femu_slice_from_cstr("collection")) ||
      !args || args->kind != FEMU_JSON_ARRAY || args->u.array_val.count != 1U) return false;
  const femu_json_val_t *arg = &args->u.array_val.items[0];
  const femu_json_val_t *ref = femu_json_object_get(arg, femu_slice_from_cstr("referenceValue"));
  return ref && ref->kind == FEMU_JSON_STRING && arg->u.object_val.count == 1U;
}

/* Check malformed envelopes against the same schema as the REST query transcoder.
 * A recorded refusal includes the entire BadRequest. Other strict errors carry only the description. */
static bool fs_pipeline_wire_error(femu_services_t *svc, femu_arena_t *arena, const femu_json_val_t *root,
                                   const femu_json_val_t *stages, uint16_t *status, const char **reason,
                                   const char **ct, femu_slice_t *out) {
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool recorded = strict && root->kind == FEMU_JSON_OBJECT && fs_pipeline_recorded_member(root, stages);
  bool unobserved = femu_pipeline_envelope_status(strict, recorded) == 501U;
  if (strict && !unobserved)
    return fs_reply_schema_refusal(root, &kTcExecutePipeline, true, arena, status, reason, ct, out);
  fs_tc_checker_t *c = femu_arena_alloc(arena, sizeof(*c));
  if (!c) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *c = (fs_tc_checker_t){.arena = arena};
  fs_tc_root(c, &kTcExecutePipeline, root);
  if (c->oom) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  if (!c->count) return false;
  femu_slice_t message = femu_slice_from_cstr(kFsPayloadInvalid);
  if (unobserved && !fs_tc_descriptions(c, &message))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  return fs_pipeline_invalid(svc, arena, message, femu_slice_from_cstr(""), unobserved,
                             status, reason, ct, out);
}

static const femu_json_val_t *fs_pipeline_member(const femu_json_val_t *object, const char *json, const char *proto) {
  const femu_json_val_t *v = femu_json_object_get(object, femu_slice_from_cstr(json));
  const femu_json_val_t *alias = proto ? femu_json_object_get(object, femu_slice_from_cstr(proto)) : NULL;
  switch (femu_pipeline_option_spelling(v && v->kind != FEMU_JSON_NULL, alias && alias->kind != FEMU_JSON_NULL)) {
    case 1U: return v;
    case 2U: return alias;
    default: return NULL;
  }
}

/* Pipeline literal bytes use the emulator alphabet and padding rules, distinct from transaction tokens.
 * Check the entire normalized request before converting selectors or individual expressions. */
static bool fs_pipeline_bytes_problem(const femu_json_val_t *value) {
  if (value->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < value->u.object_val.count; ++i) {
      const femu_json_member_t *member = &value->u.object_val.members[i];
      const femu_json_val_t *item = member->value;
      if (item->kind == FEMU_JSON_STRING &&
          (femu_slice_eq(member->key, femu_slice_from_cstr("bytesValue")) ||
           femu_slice_eq(member->key, femu_slice_from_cstr("bytes_value"))) &&
          !femu_pipeline_bytes_valid(item->u.str_val.ptr, item->u.str_val.len)) return true;
      if (fs_pipeline_bytes_problem(item)) return true;
    }
  } else if (value->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < value->u.array_val.count; ++i)
      if (fs_pipeline_bytes_problem(&value->u.array_val.items[i])) return true;
  }
  return false;
}

static const char *fs_pipeline_transaction_problem(const femu_json_val_t *options, femu_arena_t *arena, bool *oom) {
  const femu_json_val_t *ro = fs_pipeline_member(options, "readOnly", "read_only");
  const femu_json_val_t *rw = fs_pipeline_member(options, "readWrite", "read_write");
  const femu_json_val_t *stamp = fs_pipeline_member(ro, "readTime", "read_time");
  if (stamp) return fs_json_timestamp_value_problem(arena, NULL, stamp, oom);
  const femu_json_val_t *retry = fs_pipeline_member(rw, "retryTransaction", "retry_transaction");
  if (retry && retry->kind == FEMU_JSON_STRING && !femu_fs_create_bytes_valid(retry->u.str_val)) {
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_bytes_problem(&message, "new_transaction.read_write.retry_transaction", retry->u.str_val);
    return fs_finish_value_problem(&message, oom);
  }
  return NULL;
}

/* In ExecutePipeline JSON, Rust's transcoder drops null fields before decoding, so null lat/lng act as omitted 0. */
static const char *fs_pipeline_geopoint_problem(const femu_json_val_t *value) {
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
  for (size_t i = 0U; i < sizeof(coordinates) / sizeof(coordinates[0]); i++) {
    const femu_json_val_t *item = femu_json_object_get(value, femu_slice_from_cstr(coordinates[i].key));
    if (!item || item->kind == FEMU_JSON_NULL) continue;
    double number;
    if (item->kind == FEMU_JSON_INT64) number = (double)item->u.int64_val;
    else if (item->kind == FEMU_JSON_DOUBLE) number = item->u.double_val;
    else return coordinates[i].type_problem;
    if (!isfinite(number) || number < -coordinates[i].bound || number > coordinates[i].bound)
      return coordinates[i].range_problem;
  }
  return NULL;
}

static const char *fs_pipeline_options_problem(const femu_json_val_t *object, femu_arena_t *arena, bool *oom);
static const char *fs_pipeline_stage_args_problem(const femu_json_val_t *stage, femu_arena_t *arena, bool *oom);

/* Count effective Value discriminator keys after Rust-style null stripping (nullValue itself remains significant). */
static size_t fs_pipeline_effective_value_keys(const femu_json_val_t *value, const femu_json_member_t **only_out) {
  if (!value || value->kind != FEMU_JSON_OBJECT) return 0U;
  size_t count = 0U;
  const femu_json_member_t *only = NULL;
  for (size_t i = 0U; i < value->u.object_val.count; ++i) {
    const femu_json_member_t *m = &value->u.object_val.members[i];
    if (m->value->kind == FEMU_JSON_NULL &&
        !femu_slice_eq(m->key, femu_slice_from_cstr("nullValue")) &&
        !femu_slice_eq(m->key, femu_slice_from_cstr("null_value"))) {
      continue;
    }
    only = m;
    count++;
  }
  if (only_out) *only_out = count == 1U ? only : NULL;
  return count;
}

/* The transcoder leaves the shape of each Value map entry to the expression decoder.
 * A map field name is user data, even when it happens to spell a Value discriminator. */
static const char *fs_pipeline_value_problem(const femu_json_val_t *value, femu_arena_t *arena, bool *oom) {
  const femu_json_member_t *member = NULL;
  if (value->kind != FEMU_JSON_OBJECT)
    return fs_json_value_problem_ex(value, NULL, arena, oom, NULL);
  if (fs_pipeline_effective_value_keys(value, &member) != 1U)
    return "a value must have exactly one *Value key";
  const femu_json_val_t *point = fs_pipeline_member(value, "geoPointValue", "geo_point_value");
  if (point) return fs_pipeline_geopoint_problem(point);
  const femu_json_val_t *stamp = fs_pipeline_member(value, "timestampValue", "timestamp_value");
  if (stamp) return fs_json_timestamp_value_problem(arena, NULL, stamp, oom);
  const femu_json_val_t *fn_val = fs_pipeline_member(value, "functionValue", "function_value");
  if (fn_val && fn_val->kind == FEMU_JSON_OBJECT) {
    const char *error = fs_pipeline_stage_args_problem(fn_val, arena, oom);
    if (error || *oom) return error;
    return fs_pipeline_options_problem(fn_val, arena, oom);
  }
  const femu_json_val_t *pipe_val = fs_pipeline_member(value, "pipelineValue", "pipeline_value");
  if (pipe_val && pipe_val->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *nested = fs_pipeline_member(pipe_val, "stages", NULL);
    if (nested && nested->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < nested->u.array_val.count; ++i) {
        const char *error = fs_pipeline_stage_args_problem(&nested->u.array_val.items[i], arena, oom);
        if (error || *oom) return error;
        error = fs_pipeline_options_problem(&nested->u.array_val.items[i], arena, oom);
        if (error || *oom) return error;
      }
    }
    return NULL;
  }
  const femu_json_val_t *map = fs_pipeline_member(value, "mapValue", "map_value");
  const femu_json_val_t *array = fs_pipeline_member(value, "arrayValue", "array_value");
  const femu_json_val_t *items = map ? fs_pipeline_member(map, "fields", NULL) : fs_pipeline_member(array, "values", NULL);
  if (!items || items->kind != (map ? FEMU_JSON_OBJECT : FEMU_JSON_ARRAY)) return NULL;
  size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *entry = map ? items->u.object_val.members[i].value : &items->u.array_val.items[i];
    const char *error = fs_pipeline_value_problem(entry, arena, oom);
    if (error || *oom) return error;
  }
  return NULL;
}

static const char *fs_pipeline_stage_args_problem(const femu_json_val_t *stage, femu_arena_t *arena, bool *oom) {
  const femu_json_val_t *args = fs_pipeline_member(stage, "args", NULL);
  if (!args || args->kind != FEMU_JSON_ARRAY) return NULL;
  for (size_t i = 0U; i < args->u.array_val.count; ++i) {
    const char *error = fs_pipeline_value_problem(&args->u.array_val.items[i], arena, oom);
    if (error || *oom) return error;
  }
  return NULL;
}

static const char *fs_pipeline_options_problem(const femu_json_val_t *object, femu_arena_t *arena, bool *oom) {
  const femu_json_val_t *options = fs_pipeline_member(object, "options", NULL);
  if (!options || options->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < options->u.object_val.count; ++i) {
    const char *error = fs_pipeline_value_problem(options->u.object_val.members[i].value, arena, oom);
    if (error || *oom) return error;
  }
  return NULL;
}

/* The JSON parser sorts object keys in the same UTF-8 order as stage validation.
 * A structured map may contain a valid index_mode alongside the offending name. */
static const femu_json_member_t *fs_pipeline_bad_option(const femu_json_val_t *options, bool structured) {
  if (!options || options->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < options->u.object_val.count; ++i) {
    const femu_json_member_t *entry = &options->u.object_val.members[i];
    if (structured) {
      const femu_json_val_t *text = fs_pipeline_member(entry->value, "stringValue", "string_value");
      if (femu_pipeline_index_mode(femu_slice_eq(entry->key, femu_slice_from_cstr("index_mode")),
                                   text && text->kind == FEMU_JSON_STRING)) continue;
    }
    return entry;
  }
  return NULL;
}

static bool fs_pipeline_option_refusal(femu_services_t *svc, femu_arena_t *arena, const femu_json_member_t *bad,
    const femu_json_val_t *stage_name, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  svc_buf_t message;
  sbuf_init(&message, arena, 128U);
  uint32_t refusal = 0U;
  if (stage_name) {
    femu_slice_t stage = stage_name->u.str_val;
    bool unsupported = femu_slice_eq(stage, femu_slice_from_cstr("sort")) ||
                       femu_slice_eq(stage, femu_slice_from_cstr("remove_fields"));
    refusal = femu_pipeline_stage_option_refusal(svc->profile.kind == FEMU_PROFILE_STRICT, unsupported);
    (void)sbuf_puts(&message, refusal == 1U ? "pipeline stage " : "stage ");
    fs_put_rust_debug_str(&message, stage);
    if (refusal == 1U) {
      (void)sbuf_puts(&message, " is unsupported locally");
    } else {
      (void)sbuf_puts(&message, ": option ");
      fs_put_rust_debug_str(&message, bad->key);
      (void)sbuf_puts(&message, ": no such option");
    }
  } else {
    (void)sbuf_puts(&message, "pipeline option ");
    fs_put_rust_debug_str(&message, bad->key);
    (void)sbuf_puts(&message, " is not one of index_mode (a string)");
  }
  femu_slice_t text;
  if (!sbuf_finish_arena(&message, &text))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  if (!stage_name)
    return fs_pipeline_invalid(svc, arena, text, femu_slice_from_cstr(""), true, status, reason, ct, out);
  return fs_pipeline_error(svc, arena, text, femu_slice_from_cstr(""), refusal != 0U,
                           refusal == 2U ? "; this text is not observed locally" : NULL, status, reason, ct, out);
}

/* The schema accepts exactly the native booleans and their lowercase JSON strings. */
static bool fs_pipeline_commit_enabled(const femu_json_val_t *value) {
  if (!value) return false;
  if (value->kind == FEMU_JSON_BOOL) return value->u.bool_val;
  return value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, femu_slice_from_cstr("true"));
}

static bool parse_database_resource_name(femu_slice_t db_res, femu_slice_t *out_proj, femu_slice_t *out_db);

static const char kPipelineEmptyEmulator[] = "a pipeline needs at least an input stage";
static const char kPipelineEmptyStrict[] = "a pipeline needs at least an input stage; this text is not observed locally";

typedef struct {
  uint8_t minted[FEMU_TX_TOKEN_BYTES];
  femu_slice_t token;
  femu_tx_entry_t *entry;
  bool owned;
  bool commit;
} fs_pipeline_tx_t;

/* Acquire only after the full pipeline has been validated. Keep the raw token until the response is complete. */
static femu_svc_err_t fs_pipeline_acquire(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    const femu_json_val_t *existing, const femu_json_val_t *options, bool admin, femu_i128_t now,
    femu_arena_t *arena, fs_pipeline_tx_t *tx, const femu_cow_btree_t **view, femu_i128_t *instant) {
  if (existing) {
    if (existing->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    femu_svc_err_t err = fs_decode_rest_transaction(svc, existing->u.str_val, arena, &tx->token);
    if (err != FEMU_SVC_OK) return err;
  } else {
    const femu_json_val_t *ro = fs_pipeline_member(options, "readOnly", "read_only");
    const femu_json_val_t *rw = fs_pipeline_member(options, "readWrite", "read_write");
    const femu_json_val_t *at = fs_pipeline_member(ro, "readTime", "read_time");
    const femu_json_val_t *retry = fs_pipeline_member(rw, "retryTransaction", "retry_transaction");
    femu_i128_t stamp = now;
    femu_slice_t retry_token = {0};
    if (at && (at->kind != FEMU_JSON_STRING || femu_parse_rfc3339(at->u.str_val, &stamp, NULL) != FEMU_CLOCK_OK))
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (retry) {
      if (retry->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      femu_svc_err_t err = fs_decode_rest_transaction(svc, retry->u.str_val, arena, &retry_token);
      if (err != FEMU_SVC_OK) return err;
    }
    femu_svc_err_t err = tx_begin(svc, admin, ro != NULL, proj, db, rw == NULL, at != NULL, stamp, retry_token, now, tx->minted);
    if (err != FEMU_SVC_OK) return err;
    tx->owned = true;
    tx->token = femu_slice_from_bytes(tx->minted, sizeof(tx->minted));
  }
  femu_svc_err_t err = tx_touch_for_read(svc, proj, db, tx->token, now, &tx->entry, view, instant);
  if (err == FEMU_SVC_ERR_ABORTED) return fs_record_error(svc, err, kFsTxGone);
  return err;
}

static femu_svc_err_t fs_pg_acquire(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    const fs_pg_input_t *input, bool admin, femu_i128_t now, fs_pipeline_tx_t *tx,
    const femu_cow_btree_t **view, femu_i128_t *instant);

static femu_svc_err_t fs_pipeline_order_rows(femu_fs_doc_t *docs, size_t count, fs_pipeline_order_t *orders,
    size_t width, const femu_json_val_t *selection, femu_arena_t *arena) {
  if (count < 2U) return FEMU_SVC_OK;
  fs_pipeline_sort_item_t *items = femu_arena_calloc(arena, count, sizeof(*items));
  if (items == NULL) return FEMU_SVC_ERR_OOM;
  const femu_value_t null_value = {.kind = FEMU_VAL_NULL};
  for (size_t i = 0U; i < count; i++) {
    if (selection) {
      femu_svc_err_t err = fs_pipeline_project(&docs[i], selection, arena);
      if (err != FEMU_SVC_OK) return err;
    }
    items[i].doc = docs[i];
    items[i].ordinal = i;
    items[i].orders = orders;
    items[i].width = width;
    items[i].keys = femu_arena_calloc(arena, width, sizeof(*items[i].keys));
    if (!items[i].keys) return FEMU_SVC_ERR_OOM;
    for (size_t k = 0U; k < width; k++) {
      if (orders[k].name) {
        /* A single collection shares every path segment except the document ID. */
        items[i].keys[k] = docs[i].name;
        continue;
      }
      const femu_value_t *value = lookup_field_path(&docs[i].fields_map, orders[k].field);
      femu_codec_err_t result = femu_encode_order_key(value != NULL ? value : &null_value, arena, &items[i].keys[k]);
      if (result != FEMU_CODEC_OK)
        return result == FEMU_CODEC_ERR_OOM ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  qsort(items, count, sizeof(*items), fs_pipeline_sort_cmp);
  for (size_t i = 0U; i < count; i++) docs[i] = items[i].doc;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_pipeline_order_stage(femu_fs_doc_t *docs, size_t count,
    const femu_json_val_t *args, femu_arena_t *arena) {
  size_t width = args->u.array_val.count;
  fs_pipeline_order_t *orders = femu_arena_calloc(arena, width, sizeof(*orders));
  if (!orders) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0; i < width; ++i) {
    const femu_json_val_t *map = fs_pipeline_member(&args->u.array_val.items[i], "mapValue", NULL);
    const femu_json_val_t *fields = fs_pipeline_member(map, "fields", NULL);
    const femu_json_val_t *expr = fs_pipeline_member(fields, "expression", NULL);
    const femu_json_val_t *path = fs_pipeline_member(expr, "fieldReferenceValue", NULL);
    const femu_json_val_t *dir = fs_pipeline_member(fields, "direction", NULL);
    const femu_json_val_t *v = fs_pipeline_member(dir, "stringValue", NULL);
    if (!path || path->kind != FEMU_JSON_STRING || !fs_field_path_is_valid(path->u.str_val) ||
        !v || v->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    orders[i].field = path->u.str_val;
    orders[i].name = femu_slice_eq(path->u.str_val, femu_slice_from_cstr("__name__"));
    orders[i].descending = femu_slice_eq(v->u.str_val, femu_slice_from_cstr("descending"));
    if (!orders[i].descending && !femu_slice_eq(v->u.str_val, femu_slice_from_cstr("ascending")))
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  return fs_pipeline_order_rows(docs, count, orders, width, NULL, arena);
}

static femu_svc_err_t fs_pipeline_assign(femu_value_t *map, femu_slice_t path,
    const femu_value_t *value, femu_arena_t *arena) {
  femu_slice_t parts[32];
  if (!fs_field_path_is_valid(path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  size_t depth = split_field_path(path, parts);
  if (!depth) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  return map_set_path(map, parts, depth, value, arena) ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

typedef struct {
  femu_services_t *svc;
  femu_slice_t proj, db;
  const femu_cow_btree_t *view;
  const femu_cel_auth_t *auth;
  bool admin;
  femu_i128_t now;
  femu_arena_t *arena;
  fs_pipeline_tx_t *tx;
} fs_pipeline_source_t;

static femu_svc_err_t fs_pipeline_scan(void *context, femu_slice_t collection, femu_fs_doc_t **docs, size_t *count) {
  fs_pipeline_source_t *src = context;
  femu_structured_query_t q = {.parent_doc = femu_slice_from_cstr(""), .collection_id = collection};
  femu_svc_err_t err = femu_fs_run_query_ex(src->svc, src->proj, src->db, &q, src->view, true, false,
      src->auth, src->admin, src->now, src->arena, docs, count, NULL);
  if (err != FEMU_SVC_OK) return err;
  if (src->tx->entry && !tx_record_query_read(src->svc, src->tx->entry, src->proj, src->db, &q, src->now, src->arena))
    return FEMU_SVC_ERR_OOM;
  if (*count > 1U) qsort(*docs, *count, sizeof(**docs), fs_pipeline_scan_cmp);
  return FEMU_SVC_OK;
}

static bool fs_pipeline_evaluate(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t body, const femu_json_val_t *parsed_body, const femu_cel_auth_t *auth, bool admin, femu_i128_t now, femu_arena_t *arena,
    uint16_t *status, const char **reason, const char **ct, femu_slice_t *out, femu_grpc_producer_t *producer, fs_pipeline_tx_t *tx) {
  if (fs_owner_only_refuses(svc, admin))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_PERMISSION_DENIED, arena, status, reason, ct, out);
  femu_json_val_t root;
  if (parsed_body != NULL) {
    root = *parsed_body;
  } else {
    femu_json_err_t je = femu_json_parse(body, arena, &root);
    if (je != FEMU_JSON_OK)
      return reply_svc_err_stream(svc, je == FEMU_JSON_ERR_OOM ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                                  arena, status, reason, ct, out);
  }
  const femu_json_val_t *structured = fs_pipeline_member(&root, "structuredPipeline", "structured_pipeline");
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  const femu_json_val_t *stages = femu_json_object_get(pipeline, femu_slice_from_cstr("stages"));
  if (fs_pipeline_wire_error(svc, arena, &root, stages, status, reason, ct, out)) return true;
  if (producer && producer->input->kind == FS_READ_TIME && producer->input->commit)
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("auto_commit_transaction requires a transaction or new_transaction consistency selector"),
                               femu_slice_from_cstr(""), true, status, reason, ct, out);
  if (!producer && fs_pipeline_bytes_problem(&root))
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(kFsPayloadInvalid), femu_slice_from_cstr(""), true,
                               status, reason, ct, out);
  size_t stage_count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0U;
  const femu_json_val_t *read_time = NULL, *existing = NULL, *options_tx = NULL;
  const femu_json_val_t *options = fs_pipeline_member(structured, "options", NULL);
  bool has_options = !producer && options && options->kind == FEMU_JSON_OBJECT && options->u.object_val.count > 0U;
  bool valid_structure = (has_options || fs_pipeline_empty_options(structured, 1U)) && pipeline && pipeline->kind == FEMU_JSON_OBJECT &&
                         pipeline->u.object_val.count == (stages ? 1U : 0U) &&
                         (!stages || stages->kind == FEMU_JSON_ARRAY || stages->kind == FEMU_JSON_NULL);
  bool oom = false;
  const char *problem = NULL;
  for (size_t i = 0U; i < stage_count && !problem && !oom; ++i) {
    problem = fs_pipeline_stage_args_problem(&stages->u.array_val.items[i], arena, &oom);
    if (!problem && !oom) problem = fs_pipeline_options_problem(&stages->u.array_val.items[i], arena, &oom);
  }
  if (!problem && !oom) problem = fs_pipeline_options_problem(structured, arena, &oom);
  if (oom) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  bool invalid_database = !producer && !fs_database_id_is_valid(db);
  if (has_options || problem || !valid_structure || root.kind != FEMU_JSON_OBJECT || root.u.object_val.count != 1U || invalid_database) {
    const femu_json_val_t *database = fs_pipeline_member(&root, "database", NULL);
    const femu_json_val_t *commit = fs_pipeline_member(&root, "autoCommitTransaction", "auto_commit_transaction");
    existing = fs_pipeline_member(&root, "transaction", NULL);
    options_tx = fs_pipeline_member(&root, "newTransaction", "new_transaction");
    tx->commit = fs_pipeline_commit_enabled(commit);
    read_time = fs_pipeline_member(&root, "readTime", "read_time");
    femu_slice_t project_id, database_id;
    bool matches = !database || (database->kind == FEMU_JSON_STRING &&
        parse_database_resource_name(database->u.str_val, &project_id, &database_id) &&
        femu_slice_eq(project_id, proj) && femu_slice_eq(database_id, db));
    if (matches && !producer) {
      if (!problem && existing && existing->kind == FEMU_JSON_STRING && !femu_fs_create_bytes_valid(existing->u.str_val))
        problem = "invalid base64";
      if (!problem && options_tx) problem = fs_pipeline_transaction_problem(options_tx, arena, &oom);
      if (!problem && read_time) problem = fs_json_timestamp_value_problem(arena, NULL, read_time, &oom);
      if (oom) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
    }
    if (matches && problem)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(problem), femu_slice_from_cstr(""), true,
                                 status, reason, ct, out);
    if (matches && invalid_database) {
      svc_buf_t resource, message;
      femu_slice_t name, text;
      sbuf_init(&resource, arena, 128U);
      (void)sbuf_puts(&resource, "projects/");
      (void)sbuf_put(&resource, proj.ptr, proj.len);
      (void)sbuf_puts(&resource, "/databases/");
      (void)sbuf_put(&resource, db.ptr, db.len);
      if (!sbuf_finish_arena(&resource, &name)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      sbuf_init(&message, arena, 128U);
      (void)sbuf_puts(&message, "database ");
      fs_put_rust_debug_str(&message, name);
      (void)sbuf_puts(&message, " must be projects/{project}/databases/{database}");
      if (!sbuf_finish_arena(&message, &text)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      return fs_pipeline_invalid(svc, arena, text, femu_slice_from_cstr(""), true, status, reason, ct, out);
    }
    switch (femu_pipeline_option_error(matches, existing || options_tx, tx->commit)) {
      case 1U: {
        const char *message = fs_fmt(arena, "database must be \"projects/%.*s/databases/%.*s\", the database the URL names",
                                     (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
        if (!message) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), true, status, reason, ct, out);
      }
      case 2U:
        if (producer) return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
        if (existing && existing->kind == FEMU_JSON_STRING && existing->u.str_val.len == 0U)
          return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("transaction must not be empty"),
                                     femu_slice_from_cstr(""), true, status, reason, ct, out);
        break;
      case 3U:
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("auto_commit_transaction requires a transaction or new_transaction consistency selector"),
                                   femu_slice_from_cstr(""), true, status, reason, ct, out);
    }
    if (!structured)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("Pipeline cannot be empty."), femu_slice_from_cstr(""), false,
                                 status, reason, ct, out);
    if (has_options) {
      const femu_json_member_t *bad = fs_pipeline_bad_option(options, true);
      if (bad) return fs_pipeline_option_refusal(svc, arena, bad, NULL, status, reason, ct, out);
    }
    if (!pipeline || pipeline->kind == FEMU_JSON_NULL)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("structured_pipeline requires a pipeline"), femu_slice_from_cstr(""), true,
                                 status, reason, ct, out);
    if (!valid_structure)
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
  }
  uint32_t source_status = femu_pipeline_source_status(stage_count, svc->profile.kind == FEMU_PROFILE_STRICT);
  if (source_status != 0U) {
    const char *message = source_status == 501U ? kPipelineEmptyStrict : kPipelineEmptyEmulator;
    return fs_pipeline_error(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), source_status == 501U, NULL,
                             status, reason, ct, out);
  }
  const femu_json_val_t *stage = &stages->u.array_val.items[0];
  const femu_json_val_t *name = femu_json_object_get(stage, femu_slice_from_cstr("name"));
  const femu_json_val_t *args = femu_json_object_get(stage, femu_slice_from_cstr("args"));
  if (!name || name->kind != FEMU_JSON_STRING || !femu_slice_eq(name->u.str_val, femu_slice_from_cstr("collection")) ||
      !args || args->kind != FEMU_JSON_ARRAY || args->u.array_val.count != 1U)
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
  const femu_json_val_t *arg = &args->u.array_val.items[0];
  const femu_json_val_t *ref = femu_json_object_get(arg, femu_slice_from_cstr("referenceValue"));
  if (arg->kind != FEMU_JSON_OBJECT || fs_pipeline_effective_value_keys(arg, NULL) != 1U || !ref || ref->kind != FEMU_JSON_STRING ||
      ref->u.str_val.len < 2U || ref->u.str_val.ptr[0] != '/' || memchr(ref->u.str_val.ptr + 1U, '/', ref->u.str_val.len - 1U))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, status, reason, ct, out);
  if (!fs_pipeline_empty_options(stage, 2U)) {
    const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(stage, "options", NULL), false);
    if (!producer && bad) return fs_pipeline_option_refusal(svc, arena, bad, name, status, reason, ct, out);
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
  }
  fs_pipeline_window_t before = {0U, UINT64_MAX}, after = {0U, UINT64_MAX};
  fs_pipeline_plan_t plan = {.stages = stages};
  fs_pipeline_order_t *orders = NULL;
  size_t width = 0U;
  const femu_json_val_t *selection = NULL;
  bool extended = femu_pipeline_extended(stages);
  for (size_t i = 1U; i < stages->u.array_val.count; i++) {
    const femu_json_val_t *step = &stages->u.array_val.items[i];
    const femu_json_val_t *op = femu_json_object_get(step, femu_slice_from_cstr("name"));
    const femu_json_val_t *params = femu_json_object_get(step, femu_slice_from_cstr("args"));
    if (extended && op && op->kind == FEMU_JSON_STRING &&
        (femu_slice_eq(op->u.str_val, femu_slice_from_cstr("search")) ||
         femu_slice_eq(op->u.str_val, femu_slice_from_cstr("find_nearest")) ||
         femu_slice_eq(op->u.str_val, femu_slice_from_cstr("unnest")))) continue;
    if (!op || op->kind != FEMU_JSON_STRING || !params || params->kind != FEMU_JSON_ARRAY)
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
    if (!fs_pipeline_empty_options(step, 2U)) {
      const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(step, "options", NULL), false);
      /* Only check options after the transform has the expected argument count. */
      static const char *const unary[] = {"where", "select", "limit", "offset", "add_fields", "distinct"};
      if (!producer && bad) {
        size_t count = params->u.array_val.count;
        bool variadic = femu_slice_eq(op->u.str_val, femu_slice_from_cstr("sort")) ||
                        femu_slice_eq(op->u.str_val, femu_slice_from_cstr("remove_fields"));
        bool eligible = (variadic && count > 0U) ||
                        (count == 2U && femu_slice_eq(op->u.str_val, femu_slice_from_cstr("aggregate")));
        for (size_t j = 0U; count == 1U && !eligible && j < sizeof(unary) / sizeof(unary[0]); ++j)
          eligible = femu_slice_eq(op->u.str_val, femu_slice_from_cstr(unary[j]));
        if (eligible) return fs_pipeline_option_refusal(svc, arena, bad, op, status, reason, ct, out);
      }
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
    }
    if (extended) continue;
    if (femu_slice_eq(op->u.str_val, femu_slice_from_cstr("remove_fields"))) {
      if (selection || !fs_pipeline_remove_valid(params))
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
      plan.has_removals = true;
      continue;
    }
    bool sorting = femu_slice_eq(op->u.str_val, femu_slice_from_cstr("sort")) && !plan.sort;
    if (!femu_pipeline_stage_arity(sorting, params->u.array_val.count))
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
    const femu_json_val_t *param = &params->u.array_val.items[0];
    bool offset = femu_slice_eq(op->u.str_val, femu_slice_from_cstr("offset"));
    if (offset || femu_slice_eq(op->u.str_val, femu_slice_from_cstr("limit"))) {
      const femu_json_val_t *number = femu_json_object_get(param, femu_slice_from_cstr("integerValue"));
      int64_t n = 0;
      if (param->kind != FEMU_JSON_OBJECT || fs_pipeline_effective_value_keys(param, NULL) != 1U || !number ||
          !((number->kind == FEMU_JSON_INT64 && (n = number->u.int64_val, true)) ||
            (number->kind == FEMU_JSON_STRING && parse_i64_decimal_slice(number->u.str_val, &n))))
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, status, reason, ct, out);
      if (n < 0) {
        char message[128];
        int written = snprintf(message, sizeof(message), "The '%s(...)' cannot have a negative value: %lld",
                               offset ? "offset" : "limit", (long long)n);
        if (written < 0 || (size_t)written >= sizeof(message))
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
        bool unrecorded = n != -1 || i != 1U || stages->u.array_val.count != 2U;
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), unrecorded, status, reason, ct, out);
      }
      fs_pipeline_window_t *window = plan.sort ? &after : &before;
      uint64_t boundary = femu_pipeline_boundary(window->start, window->end, (uint64_t)n);
      if (offset) window->start = boundary;
      else window->end = boundary;
    } else if (femu_slice_eq(op->u.str_val, femu_slice_from_cstr("select")) && selection == NULL && !plan.has_removals) {
      const femu_json_val_t *map = femu_json_object_get(param, femu_slice_from_cstr("mapValue"));
      const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
      if (param->kind != FEMU_JSON_OBJECT || fs_pipeline_effective_value_keys(param, NULL) != 1U ||
          !map || map->kind != FEMU_JSON_OBJECT || map->u.object_val.count != 1U ||
          !fields || fields->kind != FEMU_JSON_OBJECT)
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
      if (fields->u.object_val.count > 64U) {
        char message[128];
        int n = snprintf(message, sizeof(message), "The 'select(...)' stage is limited to 64 fields but this stage has %zu.", fields->u.object_val.count);
        if (n < 0 || (size_t)n >= sizeof(message))
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), !fs_pipeline_width_recorded(fields, stages), status, reason, ct, out);
      }
      if (fields->u.object_val.count == 0U) {
        bool empty_then_limit = false;
        if (i == 1U && stages->u.array_val.count == 3U) {
          const femu_json_val_t *next = &stages->u.array_val.items[2];
          const femu_json_val_t *next_name = femu_json_object_get(next, femu_slice_from_cstr("name"));
          const femu_json_val_t *next_args = femu_json_object_get(next, femu_slice_from_cstr("args"));
          if (fs_pipeline_empty_options(next, 2U) && next_name &&
              next_name->kind == FEMU_JSON_STRING && femu_slice_eq(next_name->u.str_val, femu_slice_from_cstr("limit")) &&
              next_args && next_args->kind == FEMU_JSON_ARRAY && next_args->u.array_val.count == 1U) {
            const femu_json_val_t *arg = &next_args->u.array_val.items[0];
            const femu_json_val_t *integer = femu_json_object_get(arg, femu_slice_from_cstr("integerValue"));
            int64_t limit_value = 0;
            empty_then_limit = arg->kind == FEMU_JSON_OBJECT && arg->u.object_val.count == 1U && integer &&
                (integer->kind == FEMU_JSON_INT64 || (integer->kind == FEMU_JSON_STRING && parse_i64_decimal_slice(integer->u.str_val, &limit_value)));
          }
        }
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("The 'select(...)' stage requires at least one field."), femu_slice_from_cstr(""), empty_then_limit, status, reason, ct, out);
      }
      for (size_t j = 0U; j < fields->u.object_val.count; j++) {
        const femu_json_member_t *entry = &fields->u.object_val.members[j];
        const femu_json_val_t *value = femu_json_object_get(entry->value, femu_slice_from_cstr("fieldReferenceValue"));
        femu_slice_t path[32];
        size_t depth = split_field_path(entry->key, path);
        for (size_t k = 0U; k < j; k++) {
          femu_slice_t other[32];
          size_t other_depth = split_field_path(fields->u.object_val.members[k].key, other);
          size_t shared = depth < other_depth ? depth : other_depth;
          size_t n = 0U;
          while (n < shared && femu_slice_eq(path[n], other[n])) n++;
          if (shared != 0U && n == shared)
            return fs_pipeline_invalid(svc, arena, (femu_slice_t){0}, entry->key, false, status, reason, ct, out);
        }
        if (entry->value->kind != FEMU_JSON_OBJECT || entry->value->u.object_val.count != 1U ||
            !value || value->kind != FEMU_JSON_STRING || !fs_field_path_is_valid(entry->key) ||
            !fs_field_path_is_valid(value->u.str_val) || femu_slice_eq(entry->key, femu_slice_from_cstr("__name__")) ||
            femu_slice_eq(value->u.str_val, femu_slice_from_cstr("__name__")))
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
      }
      selection = fields;
      plan.select = i;
    } else if (sorting) {
      width = params->u.array_val.count;
      orders = femu_arena_calloc(arena, width, sizeof(*orders));
      if (!orders) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      for (size_t k = 0U; k < width; k++) {
        fs_pipeline_order_t *order = &orders[k];
        param = &params->u.array_val.items[k];
        if (param->kind == FEMU_JSON_OBJECT && param->u.object_val.count == 1U &&
            femu_json_object_get(param, femu_slice_from_cstr("functionValue")) != NULL) {
          char message[128];
          int n = snprintf(message, sizeof(message), "Expected ordering[%zu] to be MAP_VALUE, but was FUNCTION_VALUE.", k);
          if (n < 0 || (size_t)n >= sizeof(message))
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
          return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""),
                                     width != 1U || !fs_pipeline_sort_refusal_recorded(stages, param), status, reason, ct, out);
        }
        const femu_json_val_t *map = femu_json_object_get(param, femu_slice_from_cstr("mapValue"));
        const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
        const femu_json_val_t *direction = femu_json_object_get(fields, femu_slice_from_cstr("direction"));
        const femu_json_val_t *expression = femu_json_object_get(fields, femu_slice_from_cstr("expression"));
        const femu_json_val_t *dir_value = femu_json_object_get(direction, femu_slice_from_cstr("stringValue"));
        const femu_json_val_t *field = femu_json_object_get(expression, femu_slice_from_cstr("fieldReferenceValue"));
        if (param->kind != FEMU_JSON_OBJECT || param->u.object_val.count != 1U || !map || map->kind != FEMU_JSON_OBJECT ||
            map->u.object_val.count != 1U || !fields || fields->kind != FEMU_JSON_OBJECT || fields->u.object_val.count != 2U ||
            !direction || direction->kind != FEMU_JSON_OBJECT || direction->u.object_val.count != 1U ||
            !dir_value || dir_value->kind != FEMU_JSON_STRING || !expression || expression->kind != FEMU_JSON_OBJECT ||
            expression->u.object_val.count != 1U || !field || field->kind != FEMU_JSON_STRING ||
            !fs_field_path_is_valid(field->u.str_val))
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, status, reason, ct, out);
        if (femu_slice_eq(dir_value->u.str_val, femu_slice_from_cstr("descending"))) order->descending = true;
        else if (!femu_slice_eq(dir_value->u.str_val, femu_slice_from_cstr("ascending")))
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, status, reason, ct, out);
        order->field = field->u.str_val;
        order->name = cmp_field_path_canonical(order->field, femu_slice_from_cstr("__name__")) == 0;
      }
      plan.sort = i;
    } else return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
  }
  if (has_options)
    return fs_pipeline_error(svc, arena, femu_slice_from_cstr("pipeline options are unsupported locally"),
                             femu_slice_from_cstr(""), true, NULL, status, reason, ct, out);
  bool live = false;
  femu_svc_err_t admission = producer && svc->profile.kind != FEMU_PROFILE_STRICT
      ? fs_admin_refusal(svc, proj, db, arena, &live) : fs_admit_database(svc, proj, db, arena);
  if (admission != FEMU_SVC_OK) {
    if (producer) producer->admission = admission;
    return reply_svc_err_stream(svc, admission, arena, status, reason, ct, out);
  }
  femu_slice_t collection = femu_slice_from_bytes(ref->u.str_val.ptr + 1U, ref->u.str_val.len - 1U);
  femu_fs_doc_t *docs = NULL;
  size_t count = 0U;
  const femu_cow_btree_t *view = NULL;
  femu_i128_t instant = eff_firestore_now(svc, proj, db, now);
  if (producer && producer->input->kind != FS_READ_LATEST) {
    femu_svc_err_t err = fs_pg_acquire(svc, proj, db, producer->input, admin, now, tx, &view, &instant);
    if (err == FEMU_SVC_ERR_INVALID_ARGUMENT && producer->input->kind == FS_READ_TIME && svc->fs_err_detail)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(svc->fs_err_detail), femu_slice_from_cstr(""), true,
                                 status, reason, ct, out);
    if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  } else if (existing || options_tx) {
    femu_svc_err_t err = fs_pipeline_acquire(svc, proj, db, existing, options_tx, admin, now, arena, tx, &view, &instant);
    if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  } else if (read_time) {
    if (read_time->kind != FEMU_JSON_STRING || femu_parse_rfc3339(read_time->u.str_val, &instant, NULL) != FEMU_CLOCK_OK)
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, status, reason, ct, out);
    femu_svc_err_t read_error = resolve_read_time_tree(svc, proj, db, instant, now, &view);
    if (read_error == FEMU_SVC_ERR_INVALID_ARGUMENT && svc->fs_err_detail)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(svc->fs_err_detail), femu_slice_from_cstr(""), true,
                                 status, reason, ct, out);
    if (read_error != FEMU_SVC_OK) return reply_svc_err_stream(svc, read_error, arena, status, reason, ct, out);
  }
  if (producer) {
    /* Auto-commit may close the transaction before the transport pulls any frame. */
    femu_btree_fork_view(view ? view : svc->firestore_store, &producer->view);
    view = &producer->view;
  }
  fs_pipeline_source_t source = {svc, proj, db, view, auth, admin, now, arena, tx};
  femu_svc_err_t err = fs_pipeline_scan(&source, collection, &docs, &count);
  if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  bool derived = selection != NULL;
  uint64_t expression_rng = svc->fs_expression_requests++;
  if (extended) {
    const char *detail = NULL;
    femu_pipeline_env_t env = {
      .now = i128_to_ts(now), .daemon_seed = svc->fs_sample_seed_set ? svc->fs_sample_seed : 42,
      .expression_rng = &expression_rng, .sample_requests = &svc->fs_sample_requests, .detail = &detail,
      .arena = arena, .source = &source, .indexes = svc->fs_text_indexes,
      .lexical_note_pending = &svc->fs_lexical_note_pending,
      .project = proj, .database = db, .collection = collection, .production_exact = svc->profile.production_exact,
      .strict = svc->profile.kind == FEMU_PROFILE_STRICT,
      .scan = fs_pipeline_scan, .lookup = lookup_field_path, .assign = fs_pipeline_assign,
      .remove = fs_pipeline_remove_field, .sort = fs_pipeline_order_stage, .literal = fs_json_to_value_ex
    };
    err = femu_pipeline_transform(&env, stages, &docs, &count, &derived);
    if (detail && err == FEMU_SVC_ERR_UNIMPLEMENTED)
      return fs_pipeline_error(svc, arena, femu_slice_from_cstr(detail), femu_slice_from_cstr(""), true, NULL, status, reason, ct, out);
    if (detail && err == FEMU_SVC_ERR_INVALID_ARGUMENT) {
      static const char coercion[] = "Cannot coerce Float64 (";
      bool unobserved = strncmp(detail, coercion, sizeof(coercion) - 1) == 0;
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(detail), femu_slice_from_cstr(""), unobserved, status, reason, ct, out);
    }
    if (err == FEMU_SVC_ERR_FAILED_PRECONDITION) {
      svc->fs_err_detail_code = err;
      svc->fs_err_detail = "FS_TEXT_INDEX: a READY collection text index is required";
      if (producer) producer->admission = err;
    }
    if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  }
  fs_pipeline_apply_window(before, &docs, &count);
  if (plan.sort && plan.has_removals && !fs_pipeline_apply_removals(&plan, true, docs, count, arena))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  /* Sort on the materialized map so both ancestors and descendants of aliases are visible. */
  bool projected = femu_pipeline_project_before_sort(plan.select, plan.sort, count);
  if (plan.sort && count > 1U) {
    err = fs_pipeline_order_rows(docs, count, orders, width, projected ? selection : NULL, arena);
    if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  }
  fs_pipeline_apply_window(after, &docs, &count);
  if (plan.has_removals && !fs_pipeline_apply_removals(&plan, false, docs, count, arena))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  char at[FEMU_RFC3339_MAX_BYTES];
  if (!producer && femu_format_rfc3339(instant, true, at, NULL) != FEMU_CLOCK_OK)
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  svc_buf_t b;
  sbuf_init(&b, arena, 0U);
  if (!producer) {
    (void)sbuf_puts(&b, "[{");
    if (femu_pipeline_transaction_action(tx->owned, tx->commit, true) == 1U) {
      femu_slice_t encoded;
      if (femu_base64_std_encode(tx->token, arena, &encoded) != FEMU_CRYPTO_OK) {
        sbuf_free(&b);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      }
      (void)sbuf_puts(&b, "\"transaction\":");
      (void)sbuf_put_json_str(&b, encoded);
      (void)sbuf_put_byte(&b, ',');
    }
  }
  size_t batch_count = 0U;
  uint64_t batch_bytes = 0U;
  for (size_t i = 0U; i < count; i++) {
    femu_fs_doc_t encoded_doc = docs[i];
    femu_value_t fields = {.kind = FEMU_VAL_MAP};
    if (extended || plan.has_removals) {
      fields = encoded_doc.fields_map;
    } else if (selection != NULL) {
      if (!projected) {
        err = fs_pipeline_project(&encoded_doc, selection, arena);
        if (err != FEMU_SVC_OK) { sbuf_free(&b); return reply_svc_err_stream(svc, err, arena, status, reason, ct, out); }
      }
      fields = encoded_doc.fields_map;
    }
    if (producer) {
      docs[i] = encoded_doc;
      continue;
    }
    size_t pb_size;
    if (!fs_pipeline_document_size(&encoded_doc, derived, arena, &pb_size)) {
      sbuf_free(&b); return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
    }
    uint64_t weight = femu_pipeline_sat_add((uint64_t)pb_size, 11U);
    if (femu_pipeline_batch_cut(batch_bytes, weight, batch_count > 0U)) {
      (void)sbuf_puts(&b, "],\"executionTime\":\"");
      (void)sbuf_puts(&b, at);
      (void)sbuf_puts(&b, "\"},{");
      batch_count = 0U; batch_bytes = 0U;
    }
    if (batch_count == 0U) (void)sbuf_puts(&b, "\"results\":[");
    else (void)sbuf_put_byte(&b, ',');
    batch_bytes = femu_pipeline_sat_add(batch_bytes, weight);
    batch_count++;
    if (encoded_doc.name.len != 0U) {
      femu_slice_t doc;
      if (!femu_fs_doc_to_json(&encoded_doc, NULL, arena, &doc)) { sbuf_free(&b); return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out); }
      (void)sbuf_put(&b, doc.ptr, doc.len);
    } else {
      (void)sbuf_put_byte(&b, '{');
      if (fields.u.map_val.count > 0U) {
        (void)sbuf_puts(&b, "\"fields\":{");
        for (size_t j = 0U; j < fields.u.map_val.count; j++) {
          if (j > 0U) (void)sbuf_put_byte(&b, ',');
          (void)sbuf_put_json_str(&b, fields.u.map_val.entries[j].key);
          (void)sbuf_put_byte(&b, ':');
          if (!write_value_json(&b, fields.u.map_val.entries[j].value)) b.oom = true;
        }
        (void)sbuf_put_byte(&b, '}');
      }
      if (!derived) {
        if (fields.u.map_val.count > 0U) (void)sbuf_put_byte(&b, ',');
        if (!sbuf_puts(&b, "\"createTime\":") || !fs_pipeline_json_time(&b, encoded_doc.create_time) ||
            !sbuf_puts(&b, ",\"updateTime\":") || !fs_pipeline_json_time(&b, encoded_doc.update_time)) b.oom = true;
      }
      (void)sbuf_put_byte(&b, '}');
    }
  }
  if (producer) {
    sbuf_free(&b);
    producer->docs = docs;
    producer->count = count;
    producer->selected = derived;
    producer->at = i128_to_ts(instant);
    *status = 200U;
    return true;
  }
  if (count > 0U) (void)sbuf_puts(&b, "],");
  (void)sbuf_puts(&b, "\"executionTime\":\"");
  (void)sbuf_puts(&b, at);
  (void)sbuf_puts(&b, "\"}]");
  if (!sbuf_finish_arena(&b, out)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *status = 200U; *reason = "OK"; *ct = "application/json";
  return true;
}


/* Commit through the ordinary zero-write commit path only once the complete answer fits.
 * A failure before handoff releases only the transaction this request opened. */
static bool fs_pipeline_collection(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t body, const femu_json_val_t *parsed_body, const femu_cel_auth_t *auth, bool admin, femu_i128_t now, femu_arena_t *arena,
    uint16_t *status, const char **reason, const char **ct, femu_slice_t *out, femu_grpc_producer_t *producer) {
  fs_pipeline_tx_t tx = {0};
  bool ok = fs_pipeline_evaluate(svc, proj, db, body, parsed_body, auth, admin, now, arena, status, reason, ct, out, producer, &tx);
  if (!tx.token.len) return ok;
  uint32_t action = femu_pipeline_transaction_action(tx.owned, tx.commit, ok && *status == 200U);
  if (action == 1U && producer) {
    producer->owner = svc;
    producer->opened = now;
    memcpy(producer->token, tx.minted, sizeof(tx.minted));
  }
  if (action == 2U) {
    femu_cow_btree_t tree;
    fs_staged_write_t *writes;
    femu_i128_t commit_ns = now;
    bool mutated;
    femu_tx_entry_t *entry;
    femu_svc_err_t err = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT, proj, db, NULL, 0U, true, tx.token,
                                           auth, admin, now, arena, &tree, &writes, &commit_ns, &mutated, &entry, NULL, true);
    if (err == FEMU_SVC_OK)
      err = try_commit_staged_write_batch(svc, proj, db, &tree, writes, 0U, auth, admin, mutated, commit_ns, entry);
    if (err == FEMU_SVC_OK) return ok;
    ok = reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
    action = femu_pipeline_transaction_action(tx.owned, tx.commit, false);
  }
  if (action == 3U) (void)tx_rollback(svc, proj, db, tx.token, now);
  return ok;
}
