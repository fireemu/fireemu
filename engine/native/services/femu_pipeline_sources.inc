#include <limits.h>

#include "femu_fs_utf16.h"
#include "femu_fs_ids.h"
#include "femu_pipeline_source_decisions.h"

/* Source diagnostics count UTF-16 units (femu_fs_utf16_units), while identifier limits count UTF-8 bytes. */

static bool fs_source_invalid(fs_check_t *c, const char *text) {
  return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
}

static bool fs_source_path(fs_check_t *c, femu_slice_t path, bool collection) {
  const char *label = collection ? "Collection name" : "Document path name";
  const char *s = path.len ? (const char *)path.ptr : "";
  int n = (int)path.len;
  uint32_t problem = femu_src_path_start((const uint8_t *)s, path.len, collection);
  if (problem == 1U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Document path name \"%.*s\" %s", n, s,
        n == 1 ? "is invalid: Omit trailing \"/\"." : "has invalid trailing \"/\"."));
  if (problem == 2U)
    return fs_source_invalid(c, fs_fmt(c->arena, "%s \"%.*s\" lacks \"/\" at index 0.", label, n, s));
  size_t start = 1, units = 1, segments = 0;
  bool empty = false;
  const char *large = NULL;
  while (start <= path.len) {
    size_t i = femu_svc_find(path.ptr, start, path.len, '/');
    femu_slice_t id = femu_slice_from_bytes(path.ptr + start, i - start);
    bool kind = femu_fs_document_segment_is_collection(segments++);
    const char *what = kind ? "collection" : "resource";
    if (!id.len && i < path.len) empty = true;
    uint64_t numeric_key;
    bool reserved = collection && femu_fs_reserved_name(id.ptr, id.len) && (kind || !femu_ok_numeric_id(id.ptr, id.len, &numeric_key));
    problem = femu_src_segment(collection, empty, collection && femu_fs_dot_name(id.ptr, id.len),
                               reserved, id.len);
    if (problem == 1U)
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" lacks a %s id at index %zu.", n, s, what, units));
    if (problem == 2U)
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" contains a %s id \"%.*s\" at index %zu.",
                                         n, s, what, (int)id.len, s + start, units));
    if (problem == 3U)
      return fs_source_invalid(c, fs_fmt(c->arena, "%s id \"%.*s\" is invalid because it is reserved.",
                                         kind ? "Collection" : "Resource", (int)id.len, s + start));
    if (!large && id.len > 1500) large = kind ? "The kind / collection group can be at most 1,500 bytes." :
                                                "Path element can be at most 1,500 bytes.";
    units += (size_t)femu_fs_utf16_units(id.ptr, id.len) + 1;
    start = i + 1;
  }
  problem = femu_src_path_end(collection, s[n - 1] == '/', empty, segments, large != NULL);
  if (problem == 1U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Collection name \"%.*s\" has invalid trailing \"/\".", n, s));
  if (problem == 2U)
    return fs_source_invalid(c, fs_fmt(c->arena, "%s \"%.*s\" lacks \"/\" at index %zu.", label, n, s, units - 1));
  if (problem == 3U) return fs_source_invalid(c, "A key path cannot have more than 100 elements.");
  return problem == 4U && fs_source_invalid(c, large);
}

/* "____" passes the path check, as in the reference, and is refused when the id is read: the last one first. */
static bool fs_source_ids(fs_check_t *c, femu_slice_t path) {
  size_t last = femu_svc_after_last(path.ptr, 0U, path.len, '/');
  if (path.len - last == 4U && femu_fs_reserved_name(path.ptr + last, 4U))
    return fs_source_invalid(c, "identifier matches reserved pattern __.*__");
  for (size_t start = 1, segment = 0; start < last; ++segment) {
    size_t at = femu_svc_find(path.ptr, start, last, '/');
    if (at - start == 4U && femu_fs_reserved_name(path.ptr + start, 4U))
      return fs_source_invalid(c, fs_fmt(c->arena, "segment %zu: identifier matches reserved pattern __.*__", segment));
    start = at + 1;
  }
  return false;
}

static bool fs_source_group_id(fs_check_t *c, femu_slice_t id) {
  uint32_t problem = femu_src_group_error(id.len, id.len && femu_fs_slash_at(id.ptr, id.len) < id.len,
                                           id.len && femu_fs_reserved_name(id.ptr, id.len));
  if (problem == 1U) return fs_source_invalid(c, "The kind / collection group cannot be empty.");
  if (problem)
    return fs_source_invalid(c, fs_fmt(c->arena, "Collection id \"%.*s\" is invalid because it %s.", (int)id.len,
        (const char *)id.ptr, problem == 2U ? "contains \"/\"" : "is reserved"));
  return false;
}

static bool fs_source_nested_reference(fs_check_t *c, femu_slice_t path) {
  const char *s = path.len ? (const char *)path.ptr : "";
  uint32_t problem = femu_src_nested_problem(*s == '/', path.len >= 8 && !memcmp(s, "projects", 8),
                                              path.len > 8 && s[8] == '/');
  if (problem == 1U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent \"%.*s\" not recognized.", (int)path.len, s));
  if (problem == 2U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent name \"%.*s\" lacks \"projects\" at index 0.", (int)path.len, s));
  if (problem == 3U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Document parent name \"%.*s\" lacks \"/\" at index 8.", (int)path.len, s));
  static const char kDocuments[] = "/documents";
  femu_slice_t project, database;
  bool inside = fs_resource_database(path, &project, &database) && femu_slice_eq(project, c->project) &&
                femu_slice_eq(database, c->database);
  size_t at = inside ? (size_t)(database.ptr - path.ptr) + database.len : 0, len = at + sizeof(kDocuments) - 1;
  inside = inside && path.len >= len && !memcmp(s + at, kDocuments, sizeof(kDocuments) - 1) &&
           (path.len == len || s[len] == '/');
  size_t start = len + 1, count = 0;
  while (inside && start <= path.len) {
    size_t i = femu_svc_find(path.ptr, start, path.len, '/');
    if (femu_fs_reserved_name(path.ptr + start, i - start)) inside = false;
    ++count;
    start = i + 1;
  }
  return !femu_src_nested_supported(inside, count) && fs_check_unsupported(c,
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
      if (femu_fs_fp_control_at(path.ptr, path.len, j)) return fs_source_invalid(c, "Invalid control character in pipeline input.");
    if (femu_src_check_literal(nested, c->strict, ref, collection, i) && fs_source_nested_reference(c, path)) return true;
  }
  return false;
}

typedef struct {
  femu_slice_t path;
  size_t at;
} fs_source_path_t;

static int fs_source_path_cmp(const void *a, const void *b) {
  const fs_source_path_t *x = a, *y = b;
  int order = femu_slice_cmp(x->path, y->path);
  return order ? order : femu_pipeline_stable_order(0, false, x->at, y->at);
}

/* The first argument that repeats an earlier one, or `n`. All are references. */
static bool fs_source_repeated(femu_arena_t *arena, const femu_json_val_t *items, size_t n, size_t *out) {
  fs_source_path_t *paths = femu_arena_calloc(arena, n, sizeof(*paths));
  if (!paths) return false;
  for (size_t i = 0; i < n; ++i) paths[i] = (fs_source_path_t){fs_value_payload(items + i, "referenceValue")->u.str_val, i};
  qsort(paths, n, sizeof(*paths), fs_source_path_cmp);
  *out = n;
  for (size_t i = 1; i < n; ++i)
    *out = femu_src_duplicate(femu_slice_eq(paths[i].path, paths[i - 1].path), paths[i].at, *out);
  return true;
}

/* The types of the arguments. */
static bool fs_source_types(fs_check_t *c, const femu_json_val_t *items, size_t n, bool group, bool collection) {
  for (size_t i = 0; i < n; ++i) {
    uint32_t role = femu_src_argument(group, collection, i);
    bool id = role == 2U;
    const femu_json_val_t *v = fs_value_payload(items + i, id ? "stringValue" : "referenceValue");
    if (!v || v->kind != FEMU_JSON_STRING) {
      const char *field = role == 1U ? "collection_name" : id ? "collection_id" : role == 3U ? "ancestor" : fs_fmt(c->arena, "paths[%zu]", i);
      if (!field) return fs_check_error(c, FEMU_SVC_ERR_OOM);
      return fs_source_invalid(c, fs_fmt(c->arena, "Expected %s to be %s_VALUE, but was %s_VALUE.", field,
          id ? "STRING" : "REFERENCE", fs_stage_kind(items + i, true)));
    }
  }
  return false;
}

/* The paths and the collection id, of arguments whose types are right. */
static bool fs_source_paths(fs_check_t *c, const femu_json_val_t *items, size_t n, bool group, bool collection) {
  size_t repeated = n;
  if (!group && n > 1 && !fs_source_repeated(c->arena, items, n, &repeated)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  for (size_t i = 0; i < n; ++i) {
    uint32_t role = femu_src_argument(group, collection, i);
    femu_slice_t path = fs_value_payload(items + i, role == 2U ? "stringValue" : "referenceValue")->u.str_val;
    uint32_t action = femu_src_path_action(role, path.len);
    if (action == 2U) return fs_source_group_id(c, path);
    if (action == 1U && fs_source_path(c, path, collection)) return true;
    if (repeated == i)
      return fs_source_invalid(c, fs_fmt(c->arena, "Duplicate path '%.*s' specified in document stage.", (int)path.len, (const char *)path.ptr));
  }
  return false;
}

static bool fs_source_registry(fs_check_t *c, const femu_json_val_t *stage, const femu_json_val_t *op,
                               bool collection, bool database, size_t n) {
  uint32_t problem = femu_src_registry_arity(collection, database, c->strict, n);
  if (problem) {
    if (problem == 2U) return fs_check_unsupported(c, "pipeline stage \"database\" is unsupported locally");
    const char *msg = fs_fmt(c->arena, "stage \"%s\" takes %u argument(s), got %zu", database ? "database" : "collection",
                             database ? 0U : 1U, n);
    if (!msg) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_pipeline_error(c->svc, c->arena, femu_slice_from_cstr(msg), (femu_slice_t){0}, c->strict && !c->grpc,
        c->strict && !c->grpc ? "; this text is not observed locally" : NULL, c->status, c->reason, c->ct, c->out);
  }
  if (fs_pipeline_empty_options(stage, fs_jget(stage, "args") ? 2U : 1U)) return false;
  const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(stage, "options", NULL));
  if (!bad) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  if (!collection && !c->strict) return fs_check_unsupported(c, database ? "pipeline stage \"database\" is unsupported locally" :
      fs_stage_is(op->u.str_val, "documents") ? "pipeline stage \"documents\" is unsupported locally" :
                                              "pipeline stage \"collection_group\" is unsupported locally");
  return fs_pipeline_option_refusal(c->svc, c->arena, bad, op, c->grpc, c->status, c->reason, c->ct, c->out);
}

static bool fs_check_source(fs_check_t *c, const femu_json_val_t *stages, unsigned depth) {
  const femu_json_val_t *stage = stages->u.array_val.items;
  const femu_json_val_t *op = fs_jget(stage, "name"), *args = fs_pipeline_member(stage, "args", NULL);
  if (!op || op->kind != FEMU_JSON_STRING || !fs_is_source(op->u.str_val.ptr, op->u.str_val.len) || (args && args->kind != FEMU_JSON_ARRAY))
    return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  bool collection = fs_stage_is(op->u.str_val, "collection"), group = fs_stage_is(op->u.str_val, "collection_group");
  bool database = fs_stage_is(op->u.str_val, "database"), documents = fs_stage_is(op->u.str_val, "documents");
  size_t n = args ? args->u.array_val.count : 0;
  const femu_json_val_t *items = args ? args->u.array_val.items : NULL;
  if (fs_source_literals(c, items, n, depth != 0, collection)) return true;
  if (collection && n == 1 && (fs_source_types(c, items, n, false, true) || fs_source_paths(c, items, n, false, true)))
    return true;
  for (size_t i = 1; i < stages->u.array_val.count; ++i)
    if (fs_check_late_source(c, stage + i)) return true;
  uint32_t arity = femu_src_early_arity(group, documents, n);
  if (arity == 1U)
    return fs_source_invalid(c, fs_fmt(c->arena, "Stage 'collection_group(ancestor: Path, collection_id: String)' takes [2..2] argument(s), received %zu.", n));
  if (arity == 2U)
    return fs_source_invalid(c, "Stage 'documents(paths: Path*)' takes [1..+∞) argument(s), received 0.");
  if ((documents || group) && fs_source_types(c, items, n, group, false)) return true;
  char message[128];
  for (size_t i = 1; i < stages->u.array_val.count; ++i) {
    if (femu_src_check_ids(collection, n, depth != 0) && fs_limit_type_recorded(stage + i, c->root, c->grpc, message) &&
        fs_source_ids(c, fs_value_payload(items, "referenceValue")->u.str_val)) return true;
    if (fs_check_signature(c, stage + i, depth ? 0 : stages->u.array_val.count)) return true;
  }
  if (fs_source_registry(c, stage, op, collection, database, n)) return true;
  return false;
}

/* The reference opens the source only once it knows every later stage. */
static bool fs_check_source_input(fs_check_t *c, const femu_json_val_t *stage) {
  const femu_json_val_t *args = fs_pipeline_member(stage, "args", NULL);
  femu_slice_t name = fs_jget(stage, "name")->u.str_val;
  bool collection = fs_stage_is(name, "collection"), group = fs_stage_is(name, "collection_group");
  bool documents = fs_stage_is(name, "documents");
  size_t n = args ? args->u.array_val.count : 0;
  const femu_json_val_t *items = args ? args->u.array_val.items : NULL;
  if (collection && fs_source_ids(c, fs_value_payload(items, "referenceValue")->u.str_val)) return true;
  uint32_t refs = femu_src_read_refs(documents, group, c->strict);
  if (refs && fs_source_paths(c, items, n, group, false)) return true;
  if (refs == 2U) {
    for (size_t i = 0; i < n; ++i) {
      femu_slice_t path = fs_value_payload(items + i, "referenceValue")->u.str_val;
      size_t last = femu_svc_after_last(path.ptr, 0U, path.len, '/');
      if (last > 2U && femu_svc_find(path.ptr, 1U, last - 1U, '/') < last - 1U)
        return fs_check_unsupported(c, "a documents reference of this form is not observed locally");
    }
  }
  return false;
}

static bool fs_source_plan(fs_check_t *c, const femu_json_val_t *stages, unsigned depth) {
  const femu_json_val_t *stage = stages->u.array_val.items;
  femu_slice_t name = fs_jget(stage, "name")->u.str_val;
  bool unions = fs_has_union(stages);
  /* The walk of the stages has refused a search in any other place. */
  bool search = stages->u.array_val.count > 1 && fs_stage_is(fs_jget(stage + 1, "name")->u.str_val, "search");
  bool group = fs_stage_is(name, "collection_group");
  /* Both collection branches record their reads in the same delete transaction. */
  bool delete_union = c->transaction && c->deleting && unions && !search && fs_stage_is(name, "collection");
  uint32_t problem = femu_src_plan(fs_stage_is(name, "database"), fs_stage_is(name, "documents"), group,
                                   depth != 0, search, unions, c->selector && !delete_union);
  if (problem == 1U)
    return fs_check_unsupported(c, "database input with search or union is unsupported locally");
  if (problem == 2U)
    return fs_check_unsupported(c, "union child input is not a supported collection");
  if (problem == 3U)
    return fs_check_unsupported(c, "union collection group input is unobserved");
  if (problem == 4U)
    return fs_check_unsupported(c, "pipeline consistency is unsupported for this input");
  if (problem == 5U)
    return fs_check_unsupported(c, "union parent input is not a supported collection");
  if (group) {
    femu_slice_t id = fs_value_payload(fs_jget(stage, "args")->u.array_val.items + 1, "stringValue")->u.str_val;
    if (id.len > 1500) return fs_source_invalid(c, "The query kind is longer than 1500 bytes.");
    if (femu_fs_dot_name(id.ptr, id.len))
      return fs_source_invalid(c, fs_fmt(c->arena, "Collection id \"%.*s\" is invalid because it is reserved.", (int)id.len, (const char *)id.ptr));
  }
  return false;
}
