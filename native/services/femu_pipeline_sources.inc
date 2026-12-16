#include <limits.h>

/* Source diagnostics count UTF-16 units, while identifier limits count UTF-8 bytes. */
static size_t fs_source_units(femu_slice_t s) {
  size_t units = 0;
  for (size_t i = 0; i < s.len; ++i)
    if ((s.ptr[i] & 0xc0) != 0x80) units += s.ptr[i] >= 0xf0 ? 2U : 1U;
  return units;
}

static bool fs_source_reserved(femu_slice_t id) {
  return id.len >= 4 && !memcmp(id.ptr, "__", 2) && !memcmp(id.ptr + id.len - 2, "__", 2);
}

static bool fs_source_invalid(fs_check_t *c, const char *text) {
  return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
}

static bool fs_source_path(fs_check_t *c, femu_slice_t path, bool collection) {
  const char *label = collection ? "Collection name" : "Document path name";
  const char *s = path.len ? (const char *)path.ptr : "";
  int n = (int)path.len;
  if (!collection && path.len && s[n - 1] == '/')
    return fs_source_invalid(c, fs_fmt(c->arena, "Document path name \"%.*s\" %s", n, s,
        n == 1 ? "is invalid: Omit trailing \"/\"." : "has invalid trailing \"/\"."));
  if (!n || *s != '/')
    return fs_source_invalid(c, fs_fmt(c->arena, "%s \"%.*s\" lacks \"/\" at index 0.", label, n, s));
  size_t start = 1, units = 1, segments = 0;
  bool empty = false;
  const char *large = NULL;
  for (size_t i = 1; i <= path.len; ++i) {
    if (i < path.len && s[i] != '/') continue;
    femu_slice_t id = femu_slice_from_bytes(path.ptr + start, i - start);
    bool kind = segments++ % 2 == 0;
    const char *what = kind ? "collection" : "resource";
    if (!id.len && i < path.len) empty = true;
    if (collection && empty)
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" lacks a %s id at index %zu.", n, s, what, units));
    if (collection && (fs_stage_is(id, ".") || fs_stage_is(id, "..")))
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" contains a %s id \"%.*s\" at index %zu.",
                                         n, s, what, (int)id.len, s + start, units));
    if (collection && id.len > 4 && fs_source_reserved(id))
      return fs_source_invalid(c, fs_fmt(c->arena, "%s id \"%.*s\" is invalid because it is reserved.",
                                         kind ? "Collection" : "Resource", (int)id.len, s + start));
    if (!large && id.len > 1500) large = kind ? "The kind / collection group can be at most 1,500 bytes." :
                                                "Path element can be at most 1,500 bytes.";
    units += fs_source_units(id) + 1;
    start = i + 1;
  }
  if (s[n - 1] == '/')
    return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" has invalid trailing \"/\".", n, s));
  if (empty || (segments % 2 != 0) != collection)
    return fs_source_invalid(c, fs_fmt(c->arena, "%s \"%.*s\" lacks \"/\" at index %zu.", label, n, s, units - 1));
  if (collection && segments / 2 > 100) return fs_source_invalid(c, "A key path cannot have more than 100 elements.");
  return collection && large && fs_source_invalid(c, large);
}

static bool fs_source_group_id(fs_check_t *c, femu_slice_t id) {
  if (!id.len) return fs_source_invalid(c, "The kind / collection group cannot be empty.");
  if (memchr(id.ptr, '/', id.len) || fs_source_reserved(id))
    return fs_source_invalid(c, fs_fmt(c->arena, "Collection id \"%.*s\" is invalid because it %s.", (int)id.len,
        (const char *)id.ptr, memchr(id.ptr, '/', id.len) ? "contains \"/\"" : "is reserved"));
  return false;
}

static bool fs_source_nested_reference(fs_check_t *c, femu_slice_t path) {
  const char *s = path.len ? (const char *)path.ptr : "";
  if (*s == '/')
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent \"%.*s\" not recognized.", (int)path.len, s));
  if (path.len < 8 || memcmp(s, "projects", 8))
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent name \"%.*s\" lacks \"projects\" at index 0.", (int)path.len, s));
  if (path.len == 8 || s[8] != '/')
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent name \"%.*s\" lacks \"/\" at index 8.", (int)path.len, s));
  const char *root = fs_fmt(c->arena, "projects/%.*s/databases/%.*s/documents",
      (int)c->project.len, (const char *)c->project.ptr, (int)c->database.len, (const char *)c->database.ptr);
  if (!root) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  size_t len = strlen(root);
  bool inside = path.len >= len && !memcmp(s, root, len) && (path.len == len || s[len] == '/');
  size_t start = len + 1, count = 0;
  for (size_t i = start; inside && i <= path.len; ++i) {
    if (i != path.len && s[i] != '/') continue;
    if (fs_source_reserved(femu_slice_from_bytes(path.ptr + start, i - start))) inside = false;
    ++count;
    start = i + 1;
  }
  return (!inside || count / 2 > 100) && fs_check_unsupported(c,
      "a reference that names no document of the request's database, longer than 100 key path elements or with a reserved-looking id is not observed locally");
}

/* In a strict nested pipeline only the first collection argument is exempt from literal validation. */
static bool fs_source_literals(fs_check_t *c, const femu_json_val_t *items, size_t count, bool nested, bool collection) {
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *v = fs_value_payload(items + i, "referenceValue");
    bool ref = v != NULL;
    if (!v) v = fs_value_payload(items + i, "stringValue");
    if (!v || v->kind != FEMU_JSON_STRING) continue;
    femu_slice_t path = v->u.str_val;
    if (path.len > INT_MAX) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    for (size_t j = 0; j < path.len; ++j)
      if (fs_field_control_at(path, j)) return fs_source_invalid(c, "Invalid control character in pipeline input.");
    if (nested && c->strict && ref && !(collection && !i) && fs_source_nested_reference(c, path)) return true;
  }
  return false;
}

static bool fs_source_arguments(fs_check_t *c, const femu_json_val_t *items, size_t n, bool group, bool collection) {
  for (size_t i = 0; i < n; ++i) {
    bool id = group && i == 1;
    const femu_json_val_t *v = fs_value_payload(items + i, id ? "stringValue" : "referenceValue");
    if (!v || v->kind != FEMU_JSON_STRING) {
      const char *field = collection ? "collection_name" : id ? "collection_id" : group ? "ancestor" : fs_fmt(c->arena, "paths[%zu]", i);
      if (!field) return fs_check_error(c, FEMU_SVC_ERR_OOM);
      return fs_source_invalid(c, fs_fmt(c->arena, "Expected %s to be %s_VALUE, but was %s_VALUE.", field,
          id ? "STRING" : "REFERENCE", fs_stage_kind(items + i, true)));
    }
  }
  for (size_t i = 0; i < n; ++i) {
    if (group && i == 1) return fs_source_group_id(c, fs_value_payload(items + i, "stringValue")->u.str_val);
    femu_slice_t path = fs_value_payload(items + i, "referenceValue")->u.str_val;
    if ((!group || path.len) && fs_source_path(c, path, collection)) return true;
    for (size_t j = 0; j < i; ++j)
      if (femu_slice_eq(path, fs_value_payload(items + j, "referenceValue")->u.str_val))
        return fs_source_invalid(c, fs_fmt(c->arena, "Duplicate path '%.*s' specified in document stage.", (int)path.len, (const char *)path.ptr));
  }
  return false;
}

static bool fs_source_registry(fs_check_t *c, const femu_json_val_t *stage, const femu_json_val_t *op,
                               bool collection, bool database, size_t n) {
  if ((collection && n != 1) || (database && n)) {
    if (database && !c->strict) return fs_check_unsupported(c, "pipeline stage \"database\" is unsupported locally");
    const char *msg = fs_fmt(c->arena, "stage \"%s\" takes %u argument(s), got %zu", database ? "database" : "collection",
                             database ? 0U : 1U, n);
    if (!msg) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_pipeline_error(c->svc, c->arena, femu_slice_from_cstr(msg), (femu_slice_t){0}, c->strict,
        c->strict ? "; this text is not observed locally" : NULL, c->status, c->reason, c->ct, c->out);
  }
  if (fs_pipeline_empty_options(stage, fs_jget(stage, "args") ? 2U : 1U)) return false;
  const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(stage, "options", NULL), false);
  if (!bad) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  if (!collection && !c->strict) return fs_check_unsupported(c, database ? "pipeline stage \"database\" is unsupported locally" :
      fs_stage_is(op->u.str_val, "documents") ? "pipeline stage \"documents\" is unsupported locally" :
                                              "pipeline stage \"collection_group\" is unsupported locally");
  return fs_pipeline_option_refusal(c->svc, c->arena, bad, op, c->status, c->reason, c->ct, c->out);
}

static bool fs_check_source(fs_check_t *c, const femu_json_val_t *stages, unsigned depth) {
  const femu_json_val_t *stage = stages->u.array_val.items;
  const femu_json_val_t *op = fs_jget(stage, "name"), *args = fs_pipeline_member(stage, "args", NULL);
  if (!op || op->kind != FEMU_JSON_STRING || !fs_is_source(op->u.str_val) || (args && args->kind != FEMU_JSON_ARRAY))
    return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  bool collection = fs_stage_is(op->u.str_val, "collection"), group = fs_stage_is(op->u.str_val, "collection_group");
  bool database = fs_stage_is(op->u.str_val, "database"), documents = fs_stage_is(op->u.str_val, "documents");
  size_t n = args ? args->u.array_val.count : 0;
  const femu_json_val_t *items = args ? args->u.array_val.items : NULL;
  if (fs_source_literals(c, items, n, depth != 0, collection)) return true;
  if (collection && n == 1 && fs_source_arguments(c, items, n, false, true)) return true;
  for (size_t i = 1; i < stages->u.array_val.count; ++i)
    if (fs_check_late_source(c, stage + i)) return true;
  if (group && n != 2)
    return fs_source_invalid(c, fs_fmt(c->arena, "Stage 'collection_group(ancestor: Path, collection_id: String)' takes [2..2] argument(s), received %zu.", n));
  if (documents && !n)
    return fs_source_invalid(c, "Stage 'documents(paths: Path*)' takes [1..+∞) argument(s), received 0.");
  for (size_t i = 1; i < stages->u.array_val.count; ++i)
    if (fs_check_signature(c, stage + i, depth ? 0 : stages->u.array_val.count)) return true;
  if (fs_source_registry(c, stage, op, collection, database, n)) return true;
  if ((documents || group) && fs_source_arguments(c, items, n, group, false)) return true;
  if (documents && c->strict) {
    for (size_t i = 0; i < n; ++i) {
      femu_slice_t path = fs_value_payload(items + i, "referenceValue")->u.str_val;
      size_t last = femu_pipeline_last_segment(path.ptr, path.len);
      if (memchr(path.ptr + 1, '/', last - 2))
        return fs_check_unsupported(c, "a documents reference of this form is not observed locally");
    }
  }
  return false;
}

static bool fs_source_plan(fs_check_t *c, const femu_json_val_t *stages, unsigned depth) {
  const femu_json_val_t *stage = stages->u.array_val.items;
  femu_slice_t name = fs_jget(stage, "name")->u.str_val;
  bool search = false, unions = fs_has_union(stages);
  for (size_t i = 1; i < stages->u.array_val.count; ++i)
    if (fs_stage_is(fs_jget(stage + i, "name")->u.str_val, "search")) {
      if (!fs_jget(fs_jget(stage + i, "options"), "query"))
        return fs_source_invalid(c, "FS_TEXT_QUERY: search requires query");
      search = true;
    }
  if (fs_stage_is(name, "database") && (search || unions))
    return fs_check_unsupported(c, "database input with search or union is unsupported locally");
  if (depth && (fs_stage_is(name, "documents") || search))
    return fs_check_unsupported(c, "union child input is not a supported collection");
  if (depth && fs_stage_is(name, "collection_group"))
    return fs_check_unsupported(c, "union collection group input is unobserved");
  if (unions && (fs_stage_is(name, "documents") || search))
    return fs_check_unsupported(c, "union parent input is not a supported collection");
  if (!depth && c->selector && (fs_stage_is(name, "database") || unions || search))
    return fs_check_unsupported(c, "pipeline consistency is unsupported for this input");
  if (fs_stage_is(name, "collection_group")) {
    femu_slice_t id = fs_value_payload(fs_jget(stage, "args")->u.array_val.items + 1, "stringValue")->u.str_val;
    if (id.len > 1500) return fs_source_invalid(c, "The query kind is longer than 1500 bytes.");
    if (fs_stage_is(id, ".") || fs_stage_is(id, ".."))
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection id \"%.*s\" is invalid because it is reserved.", (int)id.len, (const char *)id.ptr));
  }
  return false;
}
