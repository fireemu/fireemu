#include "femu_pipeline_shape_decisions.h"
#include "femu_pipeline_shapes.inc"
#include "femu_pipeline_refusals.inc"
#include "femu_svc_same.h"

/* Every descent consumes a token from a finite recording. The final NULL is never consumed. */
typedef struct {
  const char *const *next;
  bool grpc;
} fs_shape_cursor_t;

static bool fs_shape_take(fs_shape_cursor_t *cursor, femu_slice_t text) {
  const char *token = *cursor->next;
  if (!token || !femu_svc_same(text.ptr, text.len, (const uint8_t *)token, strlen(token))) return false;
  ++cursor->next;
  return true;
}

static bool fs_exact_text(fs_shape_cursor_t *cursor, femu_slice_t text, bool any_word);

static bool fs_shape_name(fs_shape_cursor_t *cursor, femu_slice_t text, bool path) {
  if (path ? fs_pipeline_plain_path(text) : femu_pipeline_plain_name(text.ptr, text.len))
    return fs_shape_take(cursor, femu_slice_from_cstr("*"));
  return fs_exact_text(cursor, text, false);
}

static bool fs_shape_call(fs_shape_cursor_t *cursor, const femu_json_val_t *call);

static bool fs_shape_value(fs_shape_cursor_t *cursor, const femu_json_val_t *value) {
  const char *kind = *cursor->next;
  bool object = value->kind == FEMU_JSON_OBJECT;
  if (!femu_shape_singleton(kind != NULL, object, object ? value->u.object_val.count : 0U)) return false;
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
    if (!femu_shape_map_fits(count, cursor->grpc, FS_SHAPE_MAX_FIELDS)) return false;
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
  bool object = call->kind == FEMU_JSON_OBJECT;
  bool bogus = fs_jget(call, "bogus") != NULL;
  if (!femu_shape_call_fields(object, object ? call->u.object_val.count - (size_t)bogus : 0U, args != NULL, options != NULL)) return false;
  if (!name || name->kind != FEMU_JSON_STRING || !fs_shape_take(cursor, name->u.str_val)) return false;
  bool map = options && options->kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *index = map ? fs_jget(options, "index_field") : NULL;
  if (!femu_shape_args(options != NULL, map, map ? options->u.object_val.count - (size_t)(index != NULL) : 0U, args != NULL,
                       args && args->kind == FEMU_JSON_ARRAY)) return false;
  for (size_t i = 0; args && i < args->u.array_val.count; ++i)
    if (!fs_shape_value(cursor, &args->u.array_val.items[i])) return false;
  if (bogus && !fs_shape_take(cursor, femu_slice_from_cstr("+bogus"))) return false;
  if (index && (!femu_pipeline_get(index, "fieldReferenceValue") ||
                !fs_shape_take(cursor, femu_slice_from_cstr("+index_field")))) return false;
  return fs_shape_take(cursor, femu_slice_from_cstr(")"));
}

static bool fs_exact_text(fs_shape_cursor_t *cursor, femu_slice_t text, bool any_word) {
  const char *token = *cursor->next;
  if (!token) return false;
  bool literal = *token == '=';
  bool same = femu_shape_text(any_word, *token == '*' && !token[1], literal,
                              literal && femu_slice_eq(text, femu_slice_from_cstr(token + 1)), text.len);
  if (same) ++cursor->next;
  return same;
}

/* A search option counts as written, unlike the shape of other stages. Parsed members are sorted by key. */
static bool fs_exact_value(fs_shape_cursor_t *cursor, const femu_json_val_t *value) {
  const char *kind = *cursor->next;
  bool object = value->kind == FEMU_JSON_OBJECT;
  if (!femu_shape_singleton(kind != NULL, object, object ? value->u.object_val.count : 0U)) return false;
  const femu_json_val_t *inner = femu_pipeline_get(value, kind);
  if (!inner) return false;
  ++cursor->next;
  bool call = !strcmp(kind, "functionValue"), array = !strcmp(kind, "arrayValue");
  if (call || array) {
    const femu_json_val_t *name = fs_jget(inner, "name"), *items = fs_jget(inner, call ? "args" : "values");
    const femu_json_val_t *options = call ? fs_jget(inner, "options") : NULL;
    if (call && (!name || name->kind != FEMU_JSON_STRING || !fs_shape_take(cursor, name->u.str_val))) return false;
    bool map = options && options->kind == FEMU_JSON_OBJECT;
    if (!femu_shape_args(options != NULL, map, map ? options->u.object_val.count : 0U, items != NULL,
                         items && items->kind == FEMU_JSON_ARRAY)) return false;
    for (size_t i = 0; items && i < items->u.array_val.count; ++i)
      if (!fs_exact_value(cursor, &items->u.array_val.items[i])) return false;
    return fs_shape_take(cursor, femu_slice_from_cstr(call ? ")" : "]"));
  }
  if (!strcmp(kind, "mapValue")) {
    const femu_json_val_t *fields = fs_jget(inner, "fields");
    if (fields && fields->kind != FEMU_JSON_OBJECT) return false;
    for (size_t i = 0; fields && i < fields->u.object_val.count; ++i)
      if (!fs_exact_text(cursor, fields->u.object_val.members[i].key, false) ||
          !fs_exact_value(cursor, fields->u.object_val.members[i].value)) return false;
    return fs_shape_take(cursor, femu_slice_from_cstr("}"));
  }
  if (inner->kind == FEMU_JSON_INT64) {
    char digits[24];
    (void)snprintf(digits, sizeof(digits), "%lld", (long long)inner->u.int64_val);
    return fs_exact_text(cursor, femu_slice_from_cstr(digits), false);
  }
  return inner->kind == FEMU_JSON_STRING && fs_exact_text(cursor, inner->u.str_val, true);
}

/* Whether production refused this search of one collection with this text, over this transport. */
static bool fs_search_recorded(const femu_json_val_t *stages, const char *message, bool grpc) {
  if (stages->u.array_val.count != 2U) return false;
  const femu_json_val_t *source = &stages->u.array_val.items[0], *search = &stages->u.array_val.items[1];
  const femu_json_val_t *args = fs_jget(source, "args"), *name = fs_jget(source, "name"), *unused = fs_jget(search, "args");
  const femu_json_val_t *options = fs_jget(search, "options");
  bool collection = name && name->kind == FEMU_JSON_STRING && femu_slice_eq(name->u.str_val, femu_slice_from_cstr("collection"));
  bool array = args && args->kind == FEMU_JSON_ARRAY, extra = unused && unused->kind == FEMU_JSON_ARRAY;
  if (!femu_shape_search_args(collection, array, array ? args->u.array_val.count : 0U, fs_pipeline_empty_options(source, 2U),
                              options && options->kind == FEMU_JSON_OBJECT, unused != NULL, extra,
                              extra ? unused->u.array_val.count : 0U)) return false;
  const femu_json_val_t *path = femu_pipeline_get(args->u.array_val.items, "referenceValue");
  if (!path || path->kind != FEMU_JSON_STRING || !path->u.str_val.len || path->u.str_val.ptr[0] != '/') return false;
  femu_slice_t id = femu_slice_from_bytes(path->u.str_val.ptr + 1, path->u.str_val.len - 1U);
  if (!id.len || memchr(id.ptr, '/', id.len) || femu_firestore_validate_id(id) != FEMU_PATH_OK) return false;
  for (size_t i = 0; i < sizeof(fs_recorded_searches) / sizeof(*fs_recorded_searches); ++i) {
    if (fs_recorded_searches[i].grpc != grpc || strcmp(message, fs_recorded_searches[i].message)) continue;
    fs_shape_cursor_t cursor = {fs_recorded_searches[i].tokens, grpc};
    size_t j = 0;
    while (j < options->u.object_val.count && fs_exact_text(&cursor, options->u.object_val.members[j].key, false) &&
           fs_exact_value(&cursor, options->u.object_val.members[j].value)) ++j;
    if (j == options->u.object_val.count && fs_shape_take(&cursor, femu_slice_from_cstr("}"))) return true;
  }
  return false;
}

/* Without a message, look up registry and accumulator diagnostics by call shape. */
static const char *fs_shape_match(const femu_json_val_t *root, const char *message, bool grpc) {
  if (!root) return NULL;
  const femu_json_val_t *structured = fs_pipeline_member(root, "structuredPipeline", "structured_pipeline");
  const femu_json_val_t *pipeline = fs_jget(structured, "pipeline"), *stages = fs_jget(pipeline, "stages");
  const femu_json_val_t *options = fs_jget(structured, "options");
  bool array = stages && stages->kind == FEMU_JSON_ARRAY;
  if (!femu_shape_envelope(array, array ? pipeline->u.object_val.count : 0U, !options || options->kind == FEMU_JSON_OBJECT,
                           fs_pipeline_empty_options(structured, 1U), array ? root->u.object_val.count : 0U,
                           fs_jget(root, "database") != NULL)) return NULL;
  if (message && fs_search_recorded(stages, message, grpc)) return message;
  const size_t base = sizeof(fs_recorded_shapes) / sizeof(*fs_recorded_shapes);
  for (size_t i = 0; i < base + sizeof(fs_extra_shapes) / sizeof(*fs_extra_shapes); ++i) {
    const char *candidate = i < base ? fs_recorded_shapes[i].message : fs_extra_shapes[i-base].message;
    bool arity = !message && strstr(candidate, "The function '") &&
                 (strstr(candidate, " takes [") || strstr(candidate, " does not accept "));
    bool scalar = !message && !strcmp(candidate, "Field references are only allowed in a scalar expression.");
    if (!femu_shape_candidate(message != NULL, message && !strcmp(message, candidate),
                              arity || (!message && strstr(candidate, "does not exist")),
                              scalar || (!message && strstr(candidate, "only be used in the search")))) continue;
    fs_shape_cursor_t cursor = {i < base ? fs_recorded_shapes[i].tokens : fs_extra_shapes[i-base].tokens, grpc};
    size_t j = 0;
    while (j < stages->u.array_val.count && fs_shape_call(&cursor, &stages->u.array_val.items[j])) ++j;
    if (j == stages->u.array_val.count && !*cursor.next) return candidate;
  }
  return NULL;
}

static bool fs_shape_recorded(const femu_json_val_t *root, const char *message, bool grpc) {
  return fs_shape_match(root, message, grpc) != NULL;
}
