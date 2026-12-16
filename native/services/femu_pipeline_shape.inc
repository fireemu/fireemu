#include "femu_pipeline_shapes.inc"

/* Every descent consumes a token from a finite recording. The final NULL is never consumed. */
typedef struct {
  const char *const *next;
  bool grpc;
} fs_shape_cursor_t;

static bool fs_shape_take(fs_shape_cursor_t *cursor, femu_slice_t text) {
  if (!*cursor->next || !femu_slice_eq(text, femu_slice_from_cstr(*cursor->next))) return false;
  ++cursor->next;
  return true;
}

static bool fs_shape_name(fs_shape_cursor_t *cursor, femu_slice_t text, bool path) {
  if (path ? fs_pipeline_plain_path(text) : femu_pipeline_plain_name(text.ptr, text.len))
    return fs_shape_take(cursor, femu_slice_from_cstr("*"));
  const char *token = *cursor->next;
  if (!token || *token != '=' || !femu_slice_eq(text, femu_slice_from_cstr(token + 1))) return false;
  ++cursor->next;
  return true;
}

static bool fs_shape_call(fs_shape_cursor_t *cursor, const femu_json_val_t *call);

static bool fs_shape_value(fs_shape_cursor_t *cursor, const femu_json_val_t *value) {
  const char *kind = *cursor->next;
  if (!kind || value->kind != FEMU_JSON_OBJECT || value->u.object_val.count != 1U) return false;
  const femu_json_val_t *inner = femu_pipeline_get(value, kind);
  if (!inner) return false;
  ++cursor->next;
  if (!strcmp(kind, "fieldReferenceValue"))
    return inner->kind == FEMU_JSON_STRING && fs_shape_name(cursor, inner->u.str_val, true);
  if (!strcmp(kind, "functionValue")) return fs_shape_call(cursor, inner);
  if (!strcmp(kind, "arrayValue")) {
    const femu_json_val_t *items = fs_jget(inner, "values");
    if (items && items->kind != FEMU_JSON_ARRAY) return false;
    for (size_t i = 0; items && i < items->u.array_val.count; ++i)
      if (!fs_shape_value(cursor, &items->u.array_val.items[i])) return false;
    return fs_shape_take(cursor, femu_slice_from_cstr("]"));
  }
  if (!strcmp(kind, "mapValue")) {
    const femu_json_val_t *fields = fs_jget(inner, "fields");
    if (fields && fields->kind != FEMU_JSON_OBJECT) return false;
    size_t count = fields ? fields->u.object_val.count : 0;
    /* Protobuf maps lose wire order. REST keeps the original order in the parsed member nodes. */
    femu_json_member_t entries[FS_SHAPE_MAX_FIELDS];
    if (count > FS_SHAPE_MAX_FIELDS || (cursor->grpc && count > 1)) return false;
    if (count) memcpy(entries, fields->u.object_val.members, count * sizeof(*entries));
    for (size_t i = 0; count > 1 && i < count; ++i)
      if (((const femu_json_obj_node_t *)entries[i].value)->repeated) return false;
    if (count > 1) qsort(entries, count, sizeof(*entries), femu_json_parsed_member_source_cmp);
    for (size_t i = 0; i < count; ++i)
      if (!fs_shape_name(cursor, entries[i].key, false) || !fs_shape_value(cursor, entries[i].value)) return false;
    return fs_shape_take(cursor, femu_slice_from_cstr("}"));
  }
  return true;
}

static bool fs_shape_call(fs_shape_cursor_t *cursor, const femu_json_val_t *call) {
  const femu_json_val_t *name = fs_jget(call, "name"), *args = fs_jget(call, "args"), *options = fs_jget(call, "options");
  if (call->kind != FEMU_JSON_OBJECT || call->u.object_val.count != 1U + !!args + !!options) return false;
  if (!name || name->kind != FEMU_JSON_STRING || !fs_shape_take(cursor, name->u.str_val)) return false;
  if (options && (options->kind != FEMU_JSON_OBJECT || options->u.object_val.count)) return false;
  if (args && args->kind != FEMU_JSON_ARRAY) return false;
  for (size_t i = 0; args && i < args->u.array_val.count; ++i)
    if (!fs_shape_value(cursor, &args->u.array_val.items[i])) return false;
  return fs_shape_take(cursor, femu_slice_from_cstr(")"));
}

/* A missing message requests the recorded diagnostic for an unknown function. */
static const char *fs_shape_match(const femu_json_val_t *root, const char *message, bool grpc) {
  if (!root) return NULL;
  const femu_json_val_t *structured = fs_pipeline_member(root, "structuredPipeline", "structured_pipeline");
  const femu_json_val_t *pipeline = fs_jget(structured, "pipeline"), *stages = fs_jget(pipeline, "stages");
  const femu_json_val_t *options = fs_jget(structured, "options");
  if (!stages || stages->kind != FEMU_JSON_ARRAY || pipeline->u.object_val.count != 1U ||
      (options && options->kind != FEMU_JSON_OBJECT) || !fs_pipeline_empty_options(structured, 1U) ||
      root->u.object_val.count != (fs_jget(root, "database") ? 2U : 1U)) return NULL;
  for (size_t i = 0; i < sizeof(fs_recorded_shapes)/sizeof(*fs_recorded_shapes); ++i) {
    const char *candidate = fs_recorded_shapes[i].message;
    if (message ? strcmp(message, candidate) != 0 :
        !strstr(candidate, "does not exist") && !strstr(candidate, "only be used in the search")) continue;
    fs_shape_cursor_t cursor = {fs_recorded_shapes[i].tokens, grpc};
    size_t j = 0;
    while (j < stages->u.array_val.count && fs_shape_call(&cursor, &stages->u.array_val.items[j])) ++j;
    if (j == stages->u.array_val.count && !*cursor.next) return candidate;
  }
  return NULL;
}

static bool fs_shape_recorded(const femu_json_val_t *root, const char *message, bool grpc) {
  return fs_shape_match(root, message, grpc) != NULL;
}
