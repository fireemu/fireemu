/* Validation of a list of pipeline stages. The outer request and every union branch take the same path. */

#include "femu_pipeline_group_decisions.h"
#include "femu_pipeline_alias_decisions.h"
#include "femu_pipeline_check_decisions.h"
#include "femu_pipeline_spelling_decisions.h"
#include "femu_pipeline_unquote_decisions.h"

_Static_assert(FEMU_PIPELINE_UNION_DEPTH == 32, "The union budget must agree with femu_check_union_take.");

/* The reference bounds of a union: nested levels, and stages over the whole request. */
enum { FS_UNION_MAX_STAGES = 256 };

static const char kSortArity[] = "Stage 'sort(ordering: Order*)' takes [1..+∞) argument(s), received 0.";

typedef struct fs_check {
  femu_services_t *svc;
  femu_arena_t *arena;
  const femu_json_val_t *root; /* matched against the recorded requests; NULL when no recording can match */
  femu_slice_t project, database;
  bool grpc, strict, selector, transaction, existing_dml, deleting, dropped_name, in_array;
  const femu_json_val_t *terminal;
  femu_scalar_plan_t *scalars;
  bool in_scalar;
  bool negative; /* the last refusal is a negative count, which an empty map precedes */
  const fs_pipeline_order_t **sorts;
  const fs_alias_scope_t *variables;
  uint16_t *status;
  const char **reason, **ct;
  femu_slice_t *out;
} fs_check_t;

static bool fs_check_stages(fs_check_t *c, const femu_json_val_t *stages, unsigned depth);

/* Refusals answered only after the argument checks of every later stage. A name precedes an empty map. */
typedef struct {
  femu_slice_t name, empty;
} fs_check_later_t;

typedef struct {
  femu_slice_t key;
  const femu_json_val_t *value;
  femu_slice_t *path;
  size_t depth;
  bool too_long;
} fs_alias_t;

typedef struct {
  fs_alias_t *items;
  size_t count;
} fs_aliases_t;

static bool fs_check_error(fs_check_t *c, femu_svc_err_t err) {
  return reply_svc_err_stream(c->svc, err, c->arena, c->status, c->reason, c->ct, c->out);
}

/* `message` as the recordings spell it: the request's own database stands for the recorded one. A text naming another
 * database traces to no recording: NULL. */
static const char *fs_check_recorded_text(fs_check_t *c, femu_slice_t message) {
  static const char kProjects[] = "projects/", kOwn[] = "projects/~/databases/~";
  const char *text = (const char *)message.ptr, *found = strstr(text, kProjects);
  if (!found) return text;
  const char *own = fs_fmt(c->arena, "projects/%.*s/databases/%.*s", (int)c->project.len, (const char *)c->project.ptr,
                           (int)c->database.len, (const char *)c->database.ptr);
  size_t own_len = own ? strlen(own) : 0, used = 0;
  /* Both ids have a byte at least, so no replacement is longer than what it replaces. */
  char *out = own_len >= sizeof(kOwn) - 1U && message.len < SIZE_MAX ? femu_arena_alloc(c->arena, message.len + 1U) : NULL;
  if (!out) return NULL;
  for (; found; found = strstr(text, kProjects)) {
    if (strncmp(found, own, own_len) || !femu_alias_db_terminator((uint8_t)found[own_len])) return NULL;
    size_t prefix = (size_t)(found - text);
    if (!femu_alias_rewrite_fits(used, prefix, sizeof(kOwn) - 1U, message.len)) return NULL;
    memcpy(out + used, text, prefix);
    used += prefix;
    memcpy(out + used, kOwn, sizeof(kOwn) - 1U);
    used += sizeof(kOwn) - 1U;
    text = found + own_len;
  }
  size_t suffix = strlen(text);
  if (!femu_alias_rewrite_fits(used, suffix, 0U, message.len)) return NULL;
  memcpy(out + used, text, suffix + 1U);
  return out;
}

/* The REST compatibility envelope distinguishes recorded diagnostics. */
static bool fs_check_refuse(fs_check_t *c, femu_slice_t message, femu_slice_t field) {
  if (c->grpc) return fs_pipeline_invalid(c->svc, c->arena, message, field, false, c->status, c->reason, c->ct, c->out);
  const char *text = message.len && femu_svc_find(message.ptr, 0U, message.len, 0U) == message.len ? fs_check_recorded_text(c, message) : NULL;
  bool recorded = text && fs_shape_recorded(c->root, text, c->grpc);
  return fs_pipeline_invalid(c->svc, c->arena, message, field, !recorded, c->status, c->reason, c->ct, c->out);
}

/* Both profiles refuse what the product does not run. */
static bool fs_check_unsupported(fs_check_t *c, const char *message) {
  return fs_pipeline_error(c->svc, c->arena, femu_slice_from_cstr(message), (femu_slice_t){0}, true, NULL,
                           c->status, c->reason, c->ct, c->out);
}

/* Join up to three texts. The result is followed by a NUL. */
static bool fs_check_text(fs_check_t *c, const char *before, femu_slice_t middle, const char *after, femu_slice_t *out) {
  svc_buf_t text;
  sbuf_init(&text, c->arena, 256);
  (void)sbuf_puts(&text, before);
  (void)sbuf_put(&text, middle.ptr, middle.len);
  (void)sbuf_puts(&text, after);
  return sbuf_finish_arena(&text, out);
}

static const femu_json_val_t *fs_alias_fields(const femu_json_val_t *step, size_t arg) {
  const femu_json_val_t *args = fs_jget(step, "args");
  bool array = args && args->kind == FEMU_JSON_ARRAY;
  if (!femu_alias_argument(args != NULL, array, array ? args->u.array_val.count : 0U, arg)) return NULL;
  const femu_json_val_t *fields = fs_jget(fs_value_payload(&args->u.array_val.items[arg], "mapValue"), "fields");
  return fields && fields->kind == FEMU_JSON_OBJECT ? fields : NULL;
}

/* Compile each scalar independently so repeated evaluations restart the inner sort cursor. */
static femu_svc_err_t fs_check_scalar(const femu_json_val_t *fn, const femu_json_val_t *args, femu_arena_t *arena,
    femu_slice_t *message, fs_operand_check_t *check, const fs_alias_scope_t *scope) {
  bool array = fs_stage_is(fs_jget(fn, "name")->u.str_val, "array");
  const femu_json_val_t *pipeline = args && args->kind == FEMU_JSON_ARRAY && args->u.array_val.count == 1U ?
      fs_value_payload(args->u.array_val.items, "pipelineValue") : NULL;
  const femu_json_val_t *stages = fs_jget(pipeline, "stages");
  if (!check->pipeline || check->pipeline->in_scalar || !fs_pipeline_empty_options(fn, 2U) ||
      !stages || stages->kind != FEMU_JSON_ARRAY || stages->u.array_val.count < 2U) {
    *message = femu_slice_from_cstr(array ? "array requires a non-nested pipeline with a source and a select, without function options" :
        "scalar requires a non-nested pipeline with a source and a single-field select, without function options");
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  const femu_json_val_t *steps = stages->u.array_val.items;
  size_t count = stages->u.array_val.count;
  const femu_json_val_t *source = fs_jget(steps, "name");
  if (!source || source->kind != FEMU_JSON_STRING ||
      (!fs_stage_is(source->u.str_val, "collection") && !fs_stage_is(source->u.str_val, "collection_group"))) {
    *message = femu_slice_from_cstr(array ? "array requires a collection or collection_group source" :
        "scalar requires a collection or collection_group source");
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  for (size_t i = 1; i < count; ++i) {
    const femu_json_val_t *op = fs_jget(steps + i, "name"), *args = fs_jget(steps + i, "args");
    femu_slice_t name = op && op->kind == FEMU_JSON_STRING ? op->u.str_val : (femu_slice_t){0};
    const femu_json_val_t *fields = fs_alias_fields(steps + i, 0);
    bool filter = fs_stage_is(name, "where") || fs_stage_is(name, "limit") || fs_stage_is(name, "offset");
    size_t width = fields ? fields->u.object_val.count : 0U;
    if (!femu_group_scalar_stage(i + 1U == count, fs_stage_is(name, "select"), filter, fs_stage_is(name, "sort"),
                                 args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0U,
                                 array && width ? 1U : width)) {
      *message = femu_slice_from_cstr(array ? "array supports where, sort, limit and offset followed by a select" :
        "scalar supports where, sort, limit and offset followed by a single-field select");
      return FEMU_SVC_ERR_UNIMPLEMENTED;
    }
  }
  femu_scalar_plan_t *plan = femu_arena_calloc(arena, 1, sizeof(*plan));
  if (!plan) return FEMU_SVC_ERR_OOM;
  fs_check_t inner = *check->pipeline;
  inner.in_scalar = true;
  inner.in_array = array;
  inner.variables = scope;
  inner.sorts = &plan->orders;
  inner.root = NULL;
  if (fs_check_stages(&inner, stages, 0)) {
    check->answered = true;
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  plan->stages = stages;
  plan->next = check->pipeline->scalars;
  check->pipeline->scalars = plan;
  return FEMU_SVC_OK;
}

static bool fs_name_selection_recorded(const femu_json_val_t *fields) {
  size_t identities = 0;
  bool plain = true;
  for (size_t i = 0; i < fields->u.object_val.count; ++i) {
    const femu_json_member_t *item = &fields->u.object_val.members[i];
    const femu_json_val_t *ref = fs_value_payload(item->value, "fieldReferenceValue");
    if (!ref || ref->kind != FEMU_JSON_STRING) { plain = false; continue; }
    femu_slice_t key = item->key, value = ref->u.str_val;
    uint32_t identity = femu_alias_identity(femu_alias_name_kind(key.ptr, key.len), femu_alias_name_kind(value.ptr, value.len),
                                             fields->u.object_val.count);
    if (identity > 1U) return identity == 2U;
    if (identity) ++identities;
    plain = plain && femu_fs_segment_simple(key.ptr, key.len) && femu_fs_segment_simple(value.ptr, value.len);
  }
  return femu_alias_recorded(identities, plain);
}

static bool fs_check_too_long(fs_check_t *c, femu_slice_t path) {
  uint8_t *bytes = fs_fail_allocation(14) ? NULL : femu_arena_alloc(c->arena, path.len);
  if (!bytes) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  femu_slice_t field = femu_slice_from_bytes(bytes, fs_unquote_path(path.ptr, path.len, bytes)), message;
  if (!fs_check_text(c, "The field reference '", field, "' is longer than 1500 bytes.", &message))
    return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, field);
}

/* Decode one alias. The reserved names and the length are the caller's to refuse. */
static bool fs_read_alias(fs_check_t *c, femu_slice_t key, const femu_json_val_t *value, fs_alias_t *out) {
  fs_fp_fault_t fault;
  bool valid = fs_field_path_scan(key, &fault, false);
  *out = (fs_alias_t){.key = key, .value = value};
  uint32_t problem = femu_alias_fault(valid, fault.kind == FS_FP_EMPTY, fault.kind == FS_FP_RESERVED,
                                       fault.kind == FS_FP_TOO_LONG, fault.kind == FS_FP_SEGMENT_TOO_LONG);
  if (problem == 1U) return fs_check_refuse(c, femu_slice_from_cstr("Invalid empty property path string."), (femu_slice_t){0});
  if (problem == 2U) {
    if (memchr(key.ptr, 0, key.len)) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    const char *message = fs_property_path_grammar_error(c->arena, key, false);
    if (!message) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_check_refuse(c, femu_slice_from_cstr(message), (femu_slice_t){0});
  }
  uint8_t *bytes = femu_arena_alloc(c->arena, key.len);
  femu_slice_t parts[FS_PIPELINE_PATH_PARTS];
  if (!bytes || !fs_pipeline_split(key, parts, &out->depth, c->arena)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  out->too_long = fs_unquote_path(key.ptr, key.len, bytes) >= FEMU_MAX_FIELD_PATH_BYTES;
  out->path = femu_arena_calloc(c->arena, out->depth, sizeof(*parts));
  if (!out->path) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  memcpy(out->path, parts, out->depth * sizeof(*parts));
  return false;
}

static int fs_member_key_cmp(const void *a, const void *b) {
  return femu_slice_cmp(((const femu_json_member_t *)a)->key, ((const femu_json_member_t *)b)->key);
}

static int fs_alias_key_cmp(const void *a, const void *b) {
  return femu_slice_cmp(((const fs_alias_t *)a)->key, ((const fs_alias_t *)b)->key);
}

static int fs_alias_path_cmp(const void *a, const void *b) {
  const fs_alias_t *x = a, *y = b;
  size_t shared = femu_alias_shared_count(x->depth, y->depth);
  for (size_t i = 0; i < shared; ++i) {
    int order = femu_slice_cmp(x->path[i], y->path[i]);
    if (order) return order;
  }
  return femu_pipeline_stable_order(0, false, x->depth, y->depth);
}

/* Read every alias of a stage in the order the request wrote them. A decoded protobuf map has no order: use the keys. */
static bool fs_read_aliases(fs_check_t *c, const femu_json_val_t *step, bool select, fs_aliases_t *out) {
  const femu_json_val_t *maps[2] = {fs_alias_fields(step, 0), fs_alias_fields(step, 1)};
  size_t first = maps[0] ? maps[0]->u.object_val.count : 0U;
  size_t second = maps[1] ? maps[1]->u.object_val.count : 0U;
  size_t total = femu_alias_combined(first, second, SIZE_MAX);
  *out = (fs_aliases_t){0};
  if (!total) return (first || second) && fs_check_error(c, FEMU_SVC_ERR_OOM);
  fs_alias_t *items = femu_arena_calloc(c->arena, total, sizeof(*items));
  femu_json_member_t *members = femu_arena_calloc(c->arena, total, sizeof(*members));
  if (!items || !members) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  for (size_t m = 0, at = 0; m < 2; ++m) {
    size_t count = maps[m] ? maps[m]->u.object_val.count : 0U;
    if (count == 0U) continue; /* an empty map has no members to copy */
    memcpy(members + at, maps[m]->u.object_val.members, count * sizeof(*members));
    qsort(members + at, count, sizeof(*members), c->grpc ? fs_member_key_cmp : femu_json_parsed_member_source_cmp);
    at += count;
  }
  for (size_t i = 0; i < total; ++i) {
    if (fs_read_alias(c, members[i].key, members[i].value, &items[i])) return true;
    if (select && items[i].too_long) return fs_check_too_long(c, items[i].key);
  }
  *out = (fs_aliases_t){items, total};
  return false;
}

/* The refusal of an alias whose first segment is reserved, or an empty text. */
static bool fs_reserved_alias(fs_check_t *c, femu_slice_t stage, const fs_alias_t *alias, femu_slice_t *message) {
  femu_slice_t first = alias->path[0];
  *message = (femu_slice_t){0};
  if (!femu_fs_reserved_name(first.ptr, first.len)) return true;
  const char *before = fs_fmt(c->arena, "Stage '%.*s': field name '", (int)stage.len, (const char *)stage.ptr);
  return before && fs_check_text(c, before, first, femu_alias_name_kind(first.ptr, first.len) == 1U ?
      "' is reserved and can not be overwritten." : "' is reserved.", message);
}

static bool fs_check_nested_alias(fs_check_t *c, femu_slice_t alias) {
  femu_slice_t message;
  if (!fs_check_text(c, "The nested field reference '", alias, "' is not supported in its current use case.\n\n"
      "Certain stages like `aggregate(...)` or `unnest(...)` only support assigning to top-level fields. "
      "This means you cannot use an alias like 'foo.bar' to assign the result to a nested field. "
      "If you want to use an alias that has a dot in it, escape the path with backticks, like `foo.bar`.\n\n"
      "Depending on the SDK, this can be done like so:`.distinct(field(\"address.city\").as(\"`address.city`\"))`", &message))
    return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, alias);
}

static bool fs_check_overlap(fs_check_t *c, const char *stage, femu_slice_t child) {
  const char *before = fs_fmt(c->arena, "The request is invalid because the '%s(...)' stage is attempting to set a parent document and one of its child fields simultaneously. In this case the parent document reference of '", stage);
  femu_slice_t message;
  if (!before || !fs_check_text(c, before, child, "' overlaps with a child field already being configured in this stage.\n\nTo fix this issue, either set only the parent document reference, or explicitly set all the child fields individually.", &message))
    return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, child);
}

static bool fs_alias_overlaps(const fs_alias_t *a, const fs_alias_t *b) {
  size_t shared = femu_alias_shared_count(a->depth, b->depth), n = 0;
  while (n < shared && femu_slice_eq(a->path[n], b->path[n])) ++n;
  return n == shared;
}

static bool fs_check_same_alias(fs_check_t *c, const fs_alias_t *first, const fs_alias_t *second) {
  if (femu_alias_quote_conflict(c->strict, first->depth, first->key.len && first->key.ptr[0] == '`', second->key.len && second->key.ptr[0] == '`'))
    return fs_pipeline_internal(c->status, c->reason, c->ct, c->out);
  svc_buf_t text;
  sbuf_init(&text, c->arena, 128);
  (void)sbuf_puts(&text, "select aliases ");
  fs_put_rust_debug_str(&text, first->key);
  (void)sbuf_puts(&text, " and ");
  fs_put_rust_debug_str(&text, second->key);
  (void)sbuf_puts(&text, " set the same field");
  femu_slice_t message;
  if (!sbuf_finish_arena(&text, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, (femu_slice_t){0});
}

/* The checks of a select that follow those of its values. */
static bool fs_check_select_names(fs_check_t *c, fs_aliases_t *aliases, fs_check_later_t *later) {
  for (size_t i = 0; i < aliases->count; ++i) {
    const fs_alias_t *alias = &aliases->items[i];
    if (alias->depth == 1U) {
      femu_slice_t key = alias->path[0];
      const femu_json_val_t *ref = fs_value_payload(alias->value, "fieldReferenceValue");
      uint32_t kind = ref && ref->kind == FEMU_JSON_STRING ? femu_alias_name_kind(ref->u.str_val.ptr, ref->u.str_val.len) : 0U;
      if (femu_alias_name_assignment(true, alias->depth, femu_alias_name_kind(key.ptr, key.len), kind)) continue;
    }
    femu_slice_t message;
    if (!fs_reserved_alias(c, femu_slice_from_cstr("select"), alias, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (!message.len) continue;
    if (!later->name.len) later->name = message;
    return false;
  }
  if (c->grpc && aliases->count) qsort(aliases->items, aliases->count, sizeof(*aliases->items), fs_alias_path_cmp);
  for (size_t i = 0; i < aliases->count; ++i)
    for (size_t j = 0; j < i; ++j) {
      const fs_alias_t *first = &aliases->items[j], *second = &aliases->items[i];
      uint32_t conflict = femu_alias_overlap(fs_alias_overlaps(first, second), first->depth, second->depth);
      if (!conflict) continue;
      return conflict == 1U ? fs_check_same_alias(c, first, second) : fs_check_overlap(c, "select", second->key);
    }
  return false;
}

/* The checks of a select that precede those of its values. An empty one has no aliases left to check. */
static bool fs_check_select(fs_check_t *c, const femu_json_val_t *stages, const femu_json_val_t *step,
    fs_aliases_t *aliases, fs_check_later_t *later) {
  const femu_json_val_t *param = fs_jget(step, "args")->u.array_val.items, *map = fs_value_payload(param, "mapValue");
  const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
  bool object = map->kind == FEMU_JSON_OBJECT, listed = fields && fields->kind == FEMU_JSON_OBJECT;
  uint32_t shape = femu_alias_select_shape(object, object ? map->u.object_val.count : 0U, listed, listed ? fields->u.object_val.count : 0U);
  if (!shape) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  if (shape == 1U) {
    if (!later->empty.len) later->empty = femu_slice_from_cstr("The 'select(...)' stage requires at least one field.");
    return false;
  }
  if (shape == 2U) {
    char message[128];
    snprintf(message, sizeof(message), "The 'select(...)' stage is limited to 64 fields but this stage has %zu.", fields->u.object_val.count);
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(message), (femu_slice_t){0},
                               !c->grpc && (!c->root || !fs_pipeline_width_recorded(fields, stages)), c->status, c->reason, c->ct, c->out);
  }
  if (c->existing_dml && !c->in_scalar) {
    bool named = false;
    for (size_t i = 0; i < fields->u.object_val.count; ++i) {
      const femu_json_member_t *item = &fields->u.object_val.members[i];
      const femu_json_val_t *ref = fs_value_payload(item->value, "fieldReferenceValue");
      if (femu_alias_name_kind(item->key.ptr, item->key.len) && ref && ref->kind == FEMU_JSON_STRING &&
          femu_alias_name_kind(ref->u.str_val.ptr, ref->u.str_val.len)) named = true;
    }
    if (!named) c->dropped_name = true;
  }
  if (c->strict && !c->in_array && !fs_name_selection_recorded(fields))
    return fs_check_unsupported(c, "selecting __name__ as itself, other than alone, is not observed locally");
  return fs_read_aliases(c, step, true, aliases);
}

/* An aggregate may not give one name to an accumulator and to a group. */
static bool fs_check_shared_names(fs_check_t *c, const femu_json_val_t *step, const fs_aliases_t *sorted) {
  const femu_json_val_t *left = fs_alias_fields(step, 0), *right = fs_alias_fields(step, 1);
  if (!left || !right) return false;
  svc_buf_t text;
  sbuf_init(&text, c->arena, 128);
  (void)sbuf_puts(&text, "The 'aggregate(...)' stage cannot have overlapping field names: [");
  bool shared = false;
  for (size_t i = 1; i < sorted->count; ++i) {
    uint32_t action = femu_alias_shared(femu_slice_eq(sorted->items[i - 1].key, sorted->items[i].key), shared);
    if (!action) continue;
    if (action == 2U) (void)sbuf_puts(&text, ", ");
    (void)sbuf_put(&text, sorted->items[i].key.ptr, sorted->items[i].key.len);
    shared = true;
  }
  if (!shared) {
    sbuf_free(&text);
    return false;
  }
  (void)sbuf_puts(&text, "]");
  femu_slice_t message;
  if (!sbuf_finish_arena(&text, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, (femu_slice_t){0});
}

/* add_fields, distinct and aggregate: each name's grammar, then the reserved names, the nested or shared ones, the length, and an empty map. */
static bool fs_check_alias_stage(fs_check_t *c, const femu_json_val_t *step, femu_slice_t op,
    fs_aliases_t *aliases, fs_check_later_t *later) {
  if (fs_read_aliases(c, step, false, aliases)) return true;
  for (size_t i = 0; i < aliases->count; ++i) {
    const fs_alias_t *alias = &aliases->items[i];
    const femu_json_val_t *ref = fs_value_payload(alias->value, "fieldReferenceValue");
    /* Assigning the document name to itself overwrites nothing. */
    uint32_t kind = ref && ref->kind == FEMU_JSON_STRING ? femu_alias_name_kind(ref->u.str_val.ptr, ref->u.str_val.len) : 0U;
    if (femu_alias_name_assignment(false, alias->depth, femu_alias_name_kind(alias->key.ptr, alias->key.len), kind)) continue;
    femu_slice_t message;
    if (!fs_reserved_alias(c, op, alias, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (message.len) return fs_check_refuse(c, message, (femu_slice_t){0});
  }
  bool add = fs_stage_is(op, "add_fields"), aggregate = fs_stage_is(op, "aggregate");
  uint32_t action = femu_alias_add_action(add, aggregate, aliases->count);
  if (action) {
    fs_aliases_t sorted = {femu_arena_calloc(c->arena, aliases->count, sizeof(fs_alias_t)), aliases->count};
    if (!sorted.items) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    memcpy(sorted.items, aliases->items, aliases->count * sizeof(*sorted.items));
    qsort(sorted.items, sorted.count, sizeof(*sorted.items), fs_alias_key_cmp);
    for (size_t i = 0; i < sorted.count; ++i)
      if (sorted.items[i].depth > 1) return fs_check_nested_alias(c, sorted.items[i].key);
    if (action == 2U && fs_check_shared_names(c, step, &sorted)) return true;
  }
  for (size_t i = 0; i < aliases->count; ++i)
    if (aliases->items[i].too_long) return fs_check_too_long(c, aliases->items[i].key);
  const femu_json_val_t *fields = fs_alias_fields(step, 0);
  uint32_t empty = femu_alias_empty(later->empty.len != 0U, !fields || !fields->u.object_val.count, add, aggregate);
  if (empty)
    later->empty = femu_slice_from_cstr(empty == 1U ? "The 'add_fields(...)' stage requires at least one field." :
        empty == 2U ? "The 'aggregate(...)' stage requires at least one accumulator." : "The 'distinct(...)' stage requires at least one field.");
  return false;
}

/* The canonical spelling quotes every segment that is not an identifier. */
static bool fs_canonical_path(const fs_alias_t *alias, femu_arena_t *arena, femu_slice_t *out) {
  svc_buf_t text;
  sbuf_init(&text, arena, 128);
  for (size_t i = 0; i < alias->depth; ++i) {
    femu_slice_t part = alias->path[i];
    if (i) (void)sbuf_put_byte(&text, '.');
    if (femu_fs_segment_simple(part.ptr, part.len)) {
      (void)sbuf_put(&text, part.ptr, part.len);
      continue;
    }
    (void)sbuf_put_byte(&text, '`');
    for (size_t j = 0; j < part.len; ++j) {
      if (femu_fs_segment_escape(part.ptr[j])) (void)sbuf_put_byte(&text, '\\');
      (void)sbuf_put_byte(&text, part.ptr[j]);
    }
    (void)sbuf_put_byte(&text, '`');
  }
  return sbuf_finish_arena(&text, out);
}

static bool fs_check_added_names(fs_check_t *c, const fs_aliases_t *aliases) {
  for (size_t i = 0; i < aliases->count; ++i)
    for (size_t j = 0; j < i; ++j) {
      const fs_alias_t *first = &aliases->items[j], *second = &aliases->items[i];
      if (!femu_alias_overlap(fs_alias_overlaps(first, second), first->depth, second->depth)) continue;
      femu_slice_t child;
      if (!fs_canonical_path(&aliases->items[i], c->arena, &child)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
      return fs_check_overlap(c, "add_fields", child);
    }
  return false;
}

static bool fs_check_unnest(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *args = fs_jget(step, "args");
  const femu_json_val_t *name = fs_value_payload(&args->u.array_val.items[1], "fieldReferenceValue");
  if (!name || name->kind != FEMU_JSON_STRING) return false;
  fs_alias_t alias, index;
  if (fs_read_alias(c, name->u.str_val, NULL, &alias)) return true;
  if (alias.too_long) return fs_check_too_long(c, alias.key);
  femu_slice_t message;
  if (!fs_reserved_alias(c, femu_slice_from_cstr("unnest"), &alias, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  uint32_t problem = femu_alias_unnest_problem(message.len != 0U, alias.depth);
  if (problem == 1U) return fs_check_refuse(c, message, (femu_slice_t){0});
  if (problem == 2U) return fs_check_nested_alias(c, alias.key);
  const femu_json_val_t *option = fs_jget(fs_jget(step, "options"), "index_field");
  name = option ? fs_value_payload(option, "fieldReferenceValue") : NULL;
  if (!name || name->kind != FEMU_JSON_STRING) return false;
  if (fs_read_alias(c, name->u.str_val, NULL, &index)) return true;
  if (index.too_long) return fs_check_too_long(c, index.key);
  if (!fs_reserved_alias(c, femu_slice_from_cstr("unnest"), &index, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  bool overlaps = !message.len && index.depth == 1U && fs_alias_overlaps(&alias, &index);
  uint32_t collision = femu_alias_index_problem(message.len != 0U, index.depth, overlaps);
  if (collision == 1U) return fs_check_unsupported(c, "unnest index field path is unobserved");
  if (!collision) return false;
  svc_buf_t text;
  sbuf_init(&text, c->arena, 128);
  (void)sbuf_puts(&text, "Index field `");
  (void)sbuf_put(&text, index.key.ptr, index.key.len);
  (void)sbuf_puts(&text, "` cannot be the same name as the alias `");
  (void)sbuf_put(&text, alias.key.ptr, alias.key.len);
  (void)sbuf_puts(&text, "`.");
  if (!sbuf_finish_arena(&text, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, (femu_slice_t){0});
}

static bool fs_check_count(fs_check_t *c, const femu_json_val_t *step, femu_slice_t op) {
  const femu_json_val_t *arg = fs_jget(step, "args")->u.array_val.items, *number = fs_value_payload(arg, "integerValue");
  int64_t n = 0;
  bool parsed = number && ((number->kind == FEMU_JSON_INT64 && (n = number->u.int64_val, true)) ||
                            (number->kind == FEMU_JSON_STRING && femu_svc_request_integer(number->u.str_val.ptr, number->u.str_val.len, &n)));
  uint32_t problem = femu_check_count_problem(number != NULL, parsed, n);
  if (problem == 1U) {
    const char *text = fs_fmt(c->arena, "Expected %.*s to be INTEGER_VALUE, but was %s_VALUE.", (int)op.len, (const char *)op.ptr, fs_stage_kind(arg, true));
    return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
  }
  if (problem == 2U) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (!problem) return false;
  char message[128];
  femu_format_bounded(message, sizeof(message), "The '%.*s(...)' cannot have a negative value: %lld", (int)op.len, (const char *)op.ptr, (long long)n);
  c->negative = true;
  return fs_check_refuse(c, femu_slice_from_cstr(message), (femu_slice_t){0});
}

static bool fs_check_operands(fs_check_t *c, const femu_json_val_t *step, femu_slice_t op) {
  femu_slice_t message = {0};
  fs_operand_check_t check = {.pipeline = c, .destination = fs_stage_is(op, "remove_fields"),
                              .variables = c->variables, .strict = c->strict, .grpc = c->grpc, .production_exact = c->svc->profile.production_exact};
  femu_svc_err_t error = fs_prepare_expressions(step, c->arena, c->strict, &c->sorts, &message, &check);
  if (check.answered) return true;
  if (fs_stage_is(op, "aggregate") && error == FEMU_SVC_OK) {
    const char *candidate = fs_shape_match(c->root, NULL, c->grpc);
    if (candidate) return fs_check_refuse(c, femu_slice_from_cstr(candidate), (femu_slice_t){0});
  }
  if (fs_stage_is(message, FEMU_GEO_PLACEMENT) || (message.len >= 13 && !memcmp(message.ptr, "FS_GEO_QUERY:", 13)) ||
      fs_stage_is(message, "Expressions can be at most 32 levels deep.") ||
      fs_stage_is(message, "Values can be at most 20 levels deep."))
    return fs_pipeline_invalid(c->svc, c->arena, message, (femu_slice_t){0}, false, c->status, c->reason, c->ct, c->out);
  femu_slice_t wrong_type = check.wrong_type;
  if (wrong_type.len && fs_shape_recorded(c->root, "The 'select(...)' stage requires at least one field.", c->grpc))
    return false;
  if (femu_check_detail(error == FEMU_SVC_ERR_INVALID_ARGUMENT, wrong_type.len != 0U, message.ptr != NULL, message.len) &&
      fs_shape_recorded(c->root, (const char *)message.ptr, c->grpc))
    return fs_pipeline_error_detail(c->svc, c->arena, message, wrong_type, (femu_slice_t){0}, false, NULL, false, c->status, c->reason, c->ct, c->out);
  uint32_t status = femu_check_operand_status(error == FEMU_SVC_OK, error == FEMU_SVC_ERR_OOM, error == FEMU_SVC_ERR_UNIMPLEMENTED);
  if (!status) return false;
  if (status == 1U) return fs_check_error(c, error);
  if (status == 2U) {
    const char *candidate = fs_shape_match(c->root, NULL, c->grpc);
    if (candidate)
      return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(candidate), (femu_slice_t){0}, false, c->status, c->reason, c->ct, c->out);
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, true, NULL, c->status, c->reason, c->ct, c->out);
  }
  if (fs_stage_is(message, "An internal error occurred.")) return fs_pipeline_internal(c->status, c->reason, c->ct, c->out);
  if (!c->grpc && femu_check_unrecorded(c->strict, message.len >= 11U && !memcmp(message.ptr, "field path ", 11U),
                            fs_stage_is(op, "remove_fields"), message.len >= 10U && !memcmp(message.ptr, "function \"", 10U)))
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, true, "; this text is not observed locally",
                             c->status, c->reason, c->ct, c->out);
  return fs_check_refuse(c, message, (femu_slice_t){0});
}

/* Only check options after the transform has the expected argument count. */
static bool fs_check_options(fs_check_t *c, const femu_json_val_t *step, const femu_json_val_t *op, size_t count) {
  if (fs_pipeline_empty_options(step, 2U)) return false;
  const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(step, "options", NULL));
  static const char *const unary[] = {"where", "select", "limit", "offset", "add_fields", "distinct"};
  if (bad) {
    bool variadic = fs_stage_is(op->u.str_val, "sort") || fs_stage_is(op->u.str_val, "remove_fields");
    bool single = false;
    for (size_t j = 0U; count == 1U && !variadic && !single && j < sizeof(unary) / sizeof(unary[0]); ++j)
      single = fs_stage_is(op->u.str_val, unary[j]);
    if (femu_check_option_arity(variadic, fs_stage_is(op->u.str_val, "aggregate"), single, count))
      return fs_pipeline_option_refusal(c->svc, c->arena, bad, op, c->grpc, c->status, c->reason, c->ct, c->out);
  }
  return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
}


/* A branch holds only stages that map one input row, or that apply once to its whole output. */
static bool fs_check_union(fs_check_t *c, const femu_json_val_t *step, unsigned depth) {
  static const char *const local[] = {"where", "select", "union", "limit", "offset", "sort"};
  const femu_json_val_t *stages = fs_jget(fs_value_payload(fs_jget(step, "args")->u.array_val.items, "pipelineValue"), "stages");
  size_t count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0;
  if (!count) return fs_check_refuse(c, femu_slice_from_cstr("The 'union(...)' stage must have at least one stage."), (femu_slice_t){0});
  const fs_alias_scope_t *outer = c->variables;
  c->variables = NULL;
  if (fs_check_stages(c, stages, depth + 1)) return true;
  c->variables = outer;
  for (size_t i = 1; i < count; ++i) {
    const femu_json_val_t *op = fs_jget(&stages->u.array_val.items[i], "name");
    bool found = false;
    for (size_t j = 0; !found && j < sizeof(local) / sizeof(*local); ++j)
      found = femu_svc_same(op->u.str_val.ptr, op->u.str_val.len, (const uint8_t *)local[j], strlen(local[j]));
    if (!found) return fs_check_unsupported(c, "union child contains a non-row-local stage");
  }
  return false;
}

/* A source that names documents may not follow another stage. This precedes every other check of the list. */
static bool fs_check_late_source(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *op = fs_jget(step, "name");
  if (!op || op->kind != FEMU_JSON_STRING) return false;
  femu_slice_t name = op->u.str_val;
  if (!femu_svc_same(name.ptr, name.len, (const uint8_t *)"collection_group", sizeof("collection_group") - 1U) &&
      !femu_svc_same(name.ptr, name.len, (const uint8_t *)"documents", sizeof("documents") - 1U)) return false;
  return fs_check_refuse(c, femu_slice_from_cstr("The last stage of a pipeline query must be a transform or output stage."), (femu_slice_t){0});
}

static bool fs_check_signature(fs_check_t *c, const femu_json_val_t *step, size_t stage_count) {
  const femu_json_val_t *op = fs_jget(step, "name"), *args = fs_jget(step, "args");
  femu_slice_t name = op && op->kind == FEMU_JSON_STRING ? op->u.str_val : (femu_slice_t){0};
  if (femu_dml_reject(c->existing_dml, c->transaction,
      fs_stage_is(name, "unnest") || fs_stage_is(name, "aggregate") || fs_stage_is(name, "union") ||
      fs_stage_is(name, "distinct") || fs_stage_is(name, "search") || fs_stage_is(name, "subquery")))
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(kDmlNonlinear), (femu_slice_t){0},
                               false, c->status, c->reason, c->ct, c->out);
  bool array = args && args->kind == FEMU_JSON_ARRAY;
  if (femu_check_sort_arity(op && op->kind == FEMU_JSON_STRING && fs_stage_is(op->u.str_val, "sort"),
                            args != NULL, args && args->kind == FEMU_JSON_NULL, array, array ? args->u.array_val.count : 0U))
    return fs_check_refuse(c, femu_slice_from_cstr(kSortArity), (femu_slice_t){0});
  if (op && op->kind == FEMU_JSON_STRING && fs_stage_is(op->u.str_val, "aggregate")) {
    const char *candidate = fs_shape_match(c->root, NULL, c->grpc);
    if (candidate && strstr(candidate, "does not exist")) return fs_check_refuse(c, femu_slice_from_cstr(candidate), (femu_slice_t){0});
  }
  return fs_stage_problem(c->svc, c->arena, step, true, stage_count, c->root, c->grpc, c->status, c->reason, c->ct, c->out);
}

/* The registry's checks: the stage exists, follows the source, and has the registered arguments and options. */
static bool fs_check_registry(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  if (!femu_check_registry_input(step->kind == FEMU_JSON_OBJECT, op != NULL, op && op->kind == FEMU_JSON_NULL, op && op->kind == FEMU_JSON_STRING))
    return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  femu_slice_t name = op && op->kind == FEMU_JSON_STRING ? op->u.str_val : (femu_slice_t){0};
  if (fs_stage_is(name, "join"))
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr("Unsupported stage: join"), (femu_slice_t){0},
                               false, c->status, c->reason, c->ct, c->out);
  static const char *const official[] = {"insert", "upsert", "literals"};
  bool listed = false;
  for (size_t i = 0; !listed && i < sizeof(official) / sizeof(*official); ++i)
    listed = fs_stage_is(name, official[i]);
  uint32_t error = femu_check_registry_error(listed, fs_stage_is(name, "update") || fs_stage_is(name, "delete"), fs_is_source(name.ptr, name.len));
  if (error) {
    const char *before = error == 1U ? "unknown pipeline stage \"" : "stage \"";
    const char *after = error == 1U ? "\"" :
        error == 2U ? "\" writes results back; write stages are declared unsupported (FS-PIPE-WRITE-0)" :
                      "\": an input stage (collection, collection_group, database, documents) must come first and only first";
    femu_slice_t message;
    if (!fs_check_text(c, before, name, after, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (error != 3U) return fs_check_unsupported(c, (const char *)message.ptr);
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, c->strict && !c->grpc, c->strict && !c->grpc ? "; this text is not observed locally" : NULL,
                             c->status, c->reason, c->ct, c->out);
  }
  if (!fs_stage_is(name, "sort") && !fs_stage_lookup(name)) {
    const char *text = femu_pipeline_suffix(c->arena, "Unsupported stage: ", name);
    if (text && femu_check_window_unsupported(c->strict, c->grpc, fs_stage_is(name, "add_window_fields")))
      return fs_check_unsupported(c, text);
    return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
  }
  if (fs_stage_problem(c->svc, c->arena, step, false, 0, c->root, c->grpc, c->status, c->reason, c->ct, c->out)) return true;
  if (femu_check_option_mode(fs_stage_is(name, "search"), fs_stage_is(name, "find_nearest"), fs_stage_is(name, "unnest"))) return false;
  if (!params || params->kind != FEMU_JSON_ARRAY) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  return fs_check_options(c, step, op, params->u.array_val.count);
}

/* The distance field is a field reference and not an alias, so it takes the checks of one. */
static bool fs_check_distance_field(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *field = fs_jget(fs_jget(step, "options"), "distance_field");
  if (!field || !fs_value_payload(field, "fieldReferenceValue")) return false;
  femu_slice_t message = {0};
  fs_operand_check_t check = {.destination = true, .strict = c->strict, .grpc = c->grpc, .production_exact = c->svc->profile.production_exact};
  femu_svc_err_t err = fs_decode_operand(field, c->arena, &message, &check, NULL, 0, false);
  uint32_t problem = femu_check_distance_error(err == FEMU_SVC_OK, message.len);
  if (!problem) return false;
  return problem == 1U ? fs_check_refuse(c, message, (femu_slice_t){0}) : fs_check_error(c, err);
}

static bool fs_check_stage(fs_check_t *c, const femu_json_val_t *stages, size_t i, unsigned depth, fs_check_later_t *later) {
  const femu_json_val_t *step = &stages->u.array_val.items[i];
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  femu_slice_t name = op->u.str_val;
  /* The other options of these two are part of the query and are checked with it. */
  if (fs_stage_is(name, "search")) {
    uint32_t action = femu_check_search_action(i, i == 1U && fs_jget(fs_jget(step, "options"), "query") != NULL);
    if (action == 1U) return fs_check_unsupported(c, "search must occur once immediately after collection");
    return action == 2U &&
           fs_check_refuse(c, femu_slice_from_cstr("FS_TEXT_QUERY: search requires query"), (femu_slice_t){0});
  }
  if (fs_stage_is(name, "find_nearest")) return fs_check_distance_field(c, step);
  bool select = fs_stage_is(name, "select"), names = fs_is_alias_stage(name.ptr, name.len);
  fs_aliases_t aliases = {0};
  if (select && fs_check_select(c, stages, step, &aliases, later)) return true;
  if (names && fs_check_alias_stage(c, step, name, &aliases, later)) return true;
  if (fs_stage_is(name, "unnest") && fs_check_unnest(c, step)) return true;
  if (fs_check_operands(c, step, name)) return true;
  if (fs_stage_is(name, "aggregate") || fs_stage_is(name, "distinct")) {
    c->variables = NULL;
    if (c->existing_dml && !c->in_scalar) c->dropped_name = true;
  }
  if (fs_stage_is(name, "let")) {
    const femu_json_val_t *fields = fs_alias_fields(step, 0);
    if (!fields || !fields->u.object_val.count || !femu_group_projection(true, fields->u.object_val.count)) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    for (size_t j = 0; j < fields->u.object_val.count; ++j) {
      fs_alias_scope_t *variable = femu_arena_calloc(c->arena, 1, sizeof(*variable));
      if (!variable) return fs_check_error(c, FEMU_SVC_ERR_OOM);
      *variable = (fs_alias_scope_t){c->variables, fields->u.object_val.members[j].key};
      c->variables = variable;
    }
  }
  uint32_t group = femu_check_stage_group(select, fs_stage_is(name, "add_fields"), fs_stage_is(name, "remove_fields"),
      fs_stage_is(name, "replace_with") && params->u.array_val.count == 2U, fs_stage_is(name, "limit") || fs_stage_is(name, "offset"),
      fs_stage_is(name, "union"));
  if (group == 1U) return fs_check_select_names(c, &aliases, later);
  if (group == 2U) return fs_check_added_names(c, &aliases);
  if (group == 3U) {
    if (!fs_pipeline_remove_valid(params)) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
    if (c->existing_dml && !c->in_scalar) {
      for (size_t i = 0; i < params->u.array_val.count; ++i) {
        const femu_json_val_t *field = femu_pipeline_get(params->u.array_val.items + i, "fieldReferenceValue");
        if (femu_alias_name_kind(field->u.str_val.ptr, field->u.str_val.len)) c->dropped_name = true;
      }
    }
    return false;
  }
  if (c->deleting && fs_stage_is(name, "replace_with")) {
    const femu_json_val_t *mode = group == 4U ? fs_value_payload(&params->u.array_val.items[1], "stringValue") : NULL;
    if (!mode || (mode->kind == FEMU_JSON_STRING && fs_stage_is(mode->u.str_val, "full_replace"))) c->dropped_name = true;
  }
  if (group == 4U) {
    const femu_json_val_t *mode = fs_value_payload(&params->u.array_val.items[1], "stringValue");
    bool string = mode && mode->kind == FEMU_JSON_STRING;
    if (femu_check_replace_mode(string, string && fs_stage_is(mode->u.str_val, "merge_prefer_nest"),
                               string && fs_stage_is(mode->u.str_val, "merge_prefer_parent")))
      return fs_check_unsupported(c, "replace_with mode is not observed locally");
  }
  if (group == 5U) return fs_check_count(c, step, name);
  return group == 6U && fs_check_union(c, step, depth);
}

/* A stage the product does not run ends the walk, but the argument errors of the stages after it precede that answer. */
static bool fs_check_rest(fs_check_t *c, const femu_json_val_t *step, fs_check_later_t *later) {
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  bool array = params && params->kind == FEMU_JSON_ARRAY;
  if (!femu_check_has_arguments(op != NULL, op && op->kind == FEMU_JSON_STRING, params != NULL, array,
                                array ? params->u.array_val.count : 0U)) return false;
  femu_slice_t name = op->u.str_val;
  fs_aliases_t aliases;
  uint32_t action = femu_check_rest_action(fs_stage_is(name, "limit") || fs_stage_is(name, "offset"),
                                            fs_is_alias_stage(name.ptr, name.len), fs_stage_is(name, "select"));
  if (action == 1U) return fs_check_count(c, step, name);
  if (action == 2U) return fs_check_alias_stage(c, step, name, &aliases, later);
  if (!action) return false;
  if (fs_read_aliases(c, step, true, &aliases)) return true;
  for (size_t i = 0; i < aliases.count; ++i) {
    femu_slice_t message;
    if (!fs_reserved_alias(c, name, &aliases.items[i], &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (message.len) return fs_check_refuse(c, message, (femu_slice_t){0});
  }
  const femu_json_val_t *fields = fs_alias_fields(step, 0);
  if ((!fields || !fields->u.object_val.count) && !later->empty.len)
    later->empty = femu_slice_from_cstr("The 'select(...)' stage requires at least one field.");
  return false;
}

static bool fs_union_fits(const femu_json_val_t *stages, unsigned depth, size_t *left) {
  size_t count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0;
  if (!femu_check_union_take(depth, count, left)) return false;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *step = &stages->u.array_val.items[i], *op = fs_jget(step, "name"), *args = fs_jget(step, "args");
    if (!op || op->kind != FEMU_JSON_STRING || !fs_stage_is(op->u.str_val, "union") ||
        !args || args->kind != FEMU_JSON_ARRAY || !args->u.array_val.count) continue;
    if (!fs_union_fits(fs_jget(fs_value_payload(args->u.array_val.items, "pipelineValue"), "stages"), depth + 1, left)) return false;
  }
  return true;
}

static bool fs_has_union(const femu_json_val_t *stages) {
  for (size_t i = 0; i < stages->u.array_val.count; ++i) {
    const femu_json_val_t *op = fs_jget(&stages->u.array_val.items[i], "name");
    if (op && op->kind == FEMU_JSON_STRING &&
        femu_svc_same(op->u.str_val.ptr, op->u.str_val.len, (const uint8_t *)"union", sizeof("union") - 1U)) return true;
  }
  return false;
}

#include "femu_pipeline_sources.inc"

/* Reply with the first refusal of the stages after the source, or return false. */
static bool fs_check_stages(fs_check_t *c, const femu_json_val_t *stages, unsigned depth) {
  size_t count = stages->u.array_val.count, left = FS_UNION_MAX_STAGES;
  const femu_json_val_t *steps = stages->u.array_val.items;
  if (fs_check_source(c, stages, depth)) return true;
  if (!depth && fs_has_union(stages) && !fs_union_fits(stages, 0, &left))
    return fs_check_unsupported(c, "union nesting or plan size exceeds the local execution bound");
  for (size_t i = 1; i < count; ++i)
    if (fs_check_registry(c, &steps[i])) return true;
  if (fs_check_source_input(c, &steps[0])) return true;
  fs_check_later_t later = {0};
  bool refused = false;
  c->negative = false;
  size_t at = 1;
  for (; at < count; ++at)
    if ((refused = fs_check_stage(c, stages, at, depth, &later))) break;
  if (femu_check_later_stages(refused, c->strict, refused && !c->strict ? *c->status : 0U)) {
    while (++at < count) if (fs_check_rest(c, &steps[at], &later)) break;
  }
  femu_slice_t message = later.name.len ? later.name : later.empty;
  bool replaced = femu_check_deferred(message.len != 0U, refused, c->negative, c->strict,
                                      message.len && refused && !c->negative && !c->strict ? *c->status : 0U);
  if (replaced) c->negative = false; /* an outer pipeline sees only the refusal that is answered */
  if (replaced) return fs_check_refuse(c, message, (femu_slice_t){0});
  if (!refused && !depth && !c->in_scalar && c->terminal) {
    if (c->dropped_name)
      return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(kDmlMissingName), (femu_slice_t){0},
                                 false, c->status, c->reason, c->ct, c->out);
    if (!c->deleting && fs_check_operands(c, c->terminal, femu_slice_from_cstr("update"))) return true;
  }
  if (!refused && femu_dml_reject(c->existing_dml, c->transaction, c->scalars != NULL))
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(kDmlNonlinear), (femu_slice_t){0},
                               false, c->status, c->reason, c->ct, c->out);
  return refused || fs_source_plan(c, stages, depth);
}

/* A checked pipeline of windows, removals, one selection and one ordering runs without a stage loop. */
static void fs_pipeline_make_plan(fs_pipeline_plan_t *plan, fs_pipeline_window_t *before, fs_pipeline_window_t *after) {
  const femu_json_val_t *stages = plan->stages;
  for (size_t i = 1; i < stages->u.array_val.count; ++i) {
    const femu_json_val_t *step = &stages->u.array_val.items[i];
    femu_slice_t op = fs_jget(step, "name")->u.str_val;
    uint32_t action = femu_check_window_action(fs_stage_is(op, "select"), fs_stage_is(op, "sort"),
                                                 fs_stage_is(op, "remove_fields"), fs_stage_is(op, "offset"));
    if (action == 1U) plan->select = i;
    else if (action == 2U) plan->sort = i;
    else if (action == 3U) plan->has_removals = true;
    else {
      const femu_json_val_t *number = fs_value_payload(fs_jget(step, "args")->u.array_val.items, "integerValue");
      int64_t n = number->u.int64_val;
      if (number->kind == FEMU_JSON_STRING) (void)femu_svc_request_integer(number->u.str_val.ptr, number->u.str_val.len, &n);
      fs_pipeline_window_t *window = plan->sort ? after : before;
      uint64_t boundary = femu_pipeline_boundary(window->start, window->end, (uint64_t)n);
      if (action == 4U) window->start = boundary;
      else window->end = boundary;
    }
  }
}
