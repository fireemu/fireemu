/* Validation of a list of pipeline stages. The outer request and every union branch take the same path. */

/* The reference bounds of a union: nested levels, and stages over the whole request. */
enum { FS_UNION_MAX_STAGES = 256 };

static const char kSortArity[] = "Stage 'sort(ordering: Order*)' takes [1..+∞) argument(s), received 0.";

typedef struct {
  femu_services_t *svc;
  femu_arena_t *arena;
  const femu_json_val_t *root; /* matched against the recorded requests; NULL when no recording can match */
  femu_slice_t project, database;
  bool grpc, strict, selector;
  bool negative; /* the last refusal is a negative count, which an empty map precedes */
  const fs_pipeline_order_t **sorts;
  uint16_t *status;
  const char **reason, **ct;
  femu_slice_t *out;
} fs_check_t;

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
  char *out = own_len >= sizeof(kOwn) - 1U ? femu_arena_alloc(c->arena, message.len + 1U) : NULL;
  if (!out) return NULL;
  for (; found; found = strstr(text, kProjects)) {
    if (strncmp(found, own, own_len) || !strchr("/\" ", found[own_len])) return NULL;
    memcpy(out + used, text, (size_t)(found - text));
    used += (size_t)(found - text);
    memcpy(out + used, kOwn, sizeof(kOwn) - 1U);
    used += sizeof(kOwn) - 1U;
    text = found + own_len;
  }
  memcpy(out + used, text, strlen(text) + 1U);
  return out;
}

/* Strict answers a refusal only where production was recorded giving it. */
static bool fs_check_refuse(fs_check_t *c, femu_slice_t message, femu_slice_t field) {
  const char *text = message.len && !memchr(message.ptr, 0, message.len) ? fs_check_recorded_text(c, message) : NULL;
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
  if (!args || args->kind != FEMU_JSON_ARRAY || arg >= args->u.array_val.count) return NULL;
  const femu_json_val_t *fields = fs_jget(fs_value_payload(&args->u.array_val.items[arg], "mapValue"), "fields");
  return fields && fields->kind == FEMU_JSON_OBJECT ? fields : NULL;
}

static bool fs_identifier(femu_slice_t name) {
  for (size_t i = 0; i < name.len; ++i) {
    uint8_t c = name.ptr[i];
    bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    if (!letter && (!i || c < '0' || c > '9')) return false;
  }
  return name.len != 0;
}

static bool fs_name_selection_recorded(const femu_json_val_t *fields) {
  size_t identities = 0;
  bool plain = true;
  for (size_t i = 0; i < fields->u.object_val.count; ++i) {
    const femu_json_member_t *item = &fields->u.object_val.members[i];
    const femu_json_val_t *ref = fs_value_payload(item->value, "fieldReferenceValue");
    if (!ref || ref->kind != FEMU_JSON_STRING) { plain = false; continue; }
    femu_slice_t key = item->key, value = ref->u.str_val;
    bool k = fs_stage_is(key, "__name__"), v = fs_stage_is(value, "__name__");
    if ((k || fs_stage_is(key, "`__name__`")) && (v || fs_stage_is(value, "`__name__`"))) {
      if (fields->u.object_val.count == 1) return k || v;
      ++identities;
    }
    plain = plain && fs_identifier(key) && fs_identifier(value);
  }
  return !identities || (identities == 1 && plain);
}

static bool fs_document_name(const femu_json_val_t *value) {
  const femu_json_val_t *ref = fs_value_payload(value, "fieldReferenceValue");
  return ref && ref->kind == FEMU_JSON_STRING && (fs_stage_is(ref->u.str_val, "__name__") || fs_stage_is(ref->u.str_val, "`__name__`"));
}

/* The alias without its quotes and escapes. `out` has room for the alias. */
static size_t fs_unquote_path(femu_slice_t path, uint8_t *out) {
  size_t size = 0;
  for (size_t i = 0; i < path.len; ++i) {
    if (path.ptr[i] == '`') continue;
    if (path.ptr[i] == '\\' && i + 1 < path.len) ++i;
    out[size++] = path.ptr[i];
  }
  return size;
}

static bool fs_check_too_long(fs_check_t *c, femu_slice_t path) {
  uint8_t *bytes = fs_fail_allocation(14) ? NULL : femu_arena_alloc(c->arena, path.len);
  if (!bytes) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  femu_slice_t field = femu_slice_from_bytes(bytes, fs_unquote_path(path, bytes)), message;
  if (!fs_check_text(c, "The field reference '", field, "' is longer than 1500 bytes.", &message))
    return fs_check_error(c, FEMU_SVC_ERR_OOM);
  return fs_check_refuse(c, message, field);
}

/* Decode one alias. The reserved names and the length are the caller's to refuse. */
static bool fs_read_alias(fs_check_t *c, femu_slice_t key, const femu_json_val_t *value, fs_alias_t *out) {
  fs_fp_fault_t fault;
  bool valid = fs_field_path_scan(key, &fault, false);
  *out = (fs_alias_t){.key = key, .value = value};
  if (fault.kind == FS_FP_EMPTY) return fs_check_refuse(c, femu_slice_from_cstr("Invalid empty property path string."), (femu_slice_t){0});
  if (!valid && fault.kind != FS_FP_RESERVED && fault.kind != FS_FP_TOO_LONG && fault.kind != FS_FP_SEGMENT_TOO_LONG) {
    if (memchr(key.ptr, 0, key.len)) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    const char *message = fs_property_path_grammar_error(c->arena, key, false);
    if (!message) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_check_refuse(c, femu_slice_from_cstr(message), (femu_slice_t){0});
  }
  uint8_t *bytes = femu_arena_alloc(c->arena, key.len);
  femu_slice_t parts[FS_PIPELINE_PATH_PARTS];
  if (!bytes || !fs_pipeline_split(key, parts, &out->depth, c->arena)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  out->too_long = fs_unquote_path(key, bytes) >= FEMU_MAX_FIELD_PATH_BYTES;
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
  for (size_t i = 0; i < x->depth && i < y->depth; ++i) {
    int order = femu_slice_cmp(x->path[i], y->path[i]);
    if (order) return order;
  }
  return (x->depth > y->depth) - (x->depth < y->depth);
}

/* Read every alias of a stage in the order the request wrote them. A decoded protobuf map has no order: use the keys. */
static bool fs_read_aliases(fs_check_t *c, const femu_json_val_t *step, bool select, fs_aliases_t *out) {
  const femu_json_val_t *maps[2] = {fs_alias_fields(step, 0), fs_alias_fields(step, 1)};
  size_t total = (maps[0] ? maps[0]->u.object_val.count : 0U) + (maps[1] ? maps[1]->u.object_val.count : 0U);
  *out = (fs_aliases_t){0};
  if (!total) return false;
  fs_alias_t *items = femu_arena_calloc(c->arena, total, sizeof(*items));
  femu_json_member_t *members = femu_arena_calloc(c->arena, total, sizeof(*members));
  if (!items || !members) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  for (size_t m = 0, at = 0; m < 2; ++m) {
    if (!maps[m]) continue;
    size_t count = maps[m]->u.object_val.count;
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
  if (first.len < 4 || memcmp(first.ptr, "__", 2) || memcmp(first.ptr + first.len - 2, "__", 2)) return true;
  const char *before = fs_fmt(c->arena, "Stage '%.*s': field name '", (int)stage.len, (const char *)stage.ptr);
  return before && fs_check_text(c, before, first, fs_stage_is(first, "__name__") ?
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
  size_t shared = a->depth < b->depth ? a->depth : b->depth, n = 0;
  while (n < shared && femu_slice_eq(a->path[n], b->path[n])) ++n;
  return n == shared;
}

static bool fs_check_same_alias(fs_check_t *c, const fs_alias_t *first, const fs_alias_t *second) {
  if (c->strict && first->depth == 1 && (first->key.ptr[0] == '`') != (second->key.ptr[0] == '`'))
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
    if (alias->depth == 1 && fs_stage_is(alias->path[0], "__name__") && fs_document_name(alias->value)) continue;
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
      if (!fs_alias_overlaps(first, second)) continue;
      return first->depth == second->depth ? fs_check_same_alias(c, first, second) : fs_check_overlap(c, "select", second->key);
    }
  return false;
}

static bool fs_select_is_empty(const femu_json_val_t *step) {
  const femu_json_val_t *fields = fs_alias_fields(step, 0);
  return !fields || !fields->u.object_val.count;
}

/* The checks of a select that precede those of its values. An empty one has no aliases left to check. */
static bool fs_check_select(fs_check_t *c, const femu_json_val_t *stages, const femu_json_val_t *step,
    fs_aliases_t *aliases, fs_check_later_t *later) {
  const femu_json_val_t *param = fs_jget(step, "args")->u.array_val.items, *map = fs_value_payload(param, "mapValue");
  const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
  if (map->kind != FEMU_JSON_OBJECT || map->u.object_val.count > 1U ||
      (map->u.object_val.count && (!fields || fields->kind != FEMU_JSON_OBJECT)))
    return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  if (fs_select_is_empty(step)) {
    if (!later->empty.len) later->empty = femu_slice_from_cstr("The 'select(...)' stage requires at least one field.");
    return false;
  }
  if (fields->u.object_val.count > 64U) {
    char message[128];
    snprintf(message, sizeof(message), "The 'select(...)' stage is limited to 64 fields but this stage has %zu.", fields->u.object_val.count);
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(message), (femu_slice_t){0},
                               !c->root || !fs_pipeline_width_recorded(fields, stages), c->status, c->reason, c->ct, c->out);
  }
  if (c->strict && !fs_name_selection_recorded(fields))
    return fs_check_unsupported(c, "selecting __name__ as itself, other than alone, is not observed locally");
  return fs_read_aliases(c, step, true, aliases);
}

static bool fs_is_alias_stage(femu_slice_t op) {
  return fs_stage_is(op, "add_fields") || fs_stage_is(op, "distinct") || fs_stage_is(op, "aggregate");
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
    if (!femu_slice_eq(sorted->items[i - 1].key, sorted->items[i].key)) continue;
    if (shared) (void)sbuf_puts(&text, ", ");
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
    if (fs_stage_is(alias->key, "__name__") && ref && ref->kind == FEMU_JSON_STRING && fs_stage_is(ref->u.str_val, "__name__")) continue;
    femu_slice_t message;
    if (!fs_reserved_alias(c, op, alias, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (message.len) return fs_check_refuse(c, message, (femu_slice_t){0});
  }
  bool add = fs_stage_is(op, "add_fields"), aggregate = fs_stage_is(op, "aggregate");
  if (!add && aliases->count) {
    fs_aliases_t sorted = {femu_arena_calloc(c->arena, aliases->count, sizeof(fs_alias_t)), aliases->count};
    if (!sorted.items) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    memcpy(sorted.items, aliases->items, aliases->count * sizeof(*sorted.items));
    qsort(sorted.items, sorted.count, sizeof(*sorted.items), fs_alias_key_cmp);
    for (size_t i = 0; i < sorted.count; ++i)
      if (sorted.items[i].depth > 1) return fs_check_nested_alias(c, sorted.items[i].key);
    if (aggregate && fs_check_shared_names(c, step, &sorted)) return true;
  }
  for (size_t i = 0; i < aliases->count; ++i)
    if (aliases->items[i].too_long) return fs_check_too_long(c, aliases->items[i].key);
  if (!later->empty.len && fs_select_is_empty(step))
    later->empty = femu_slice_from_cstr(add ? "The 'add_fields(...)' stage requires at least one field." :
        aggregate ? "The 'aggregate(...)' stage requires at least one accumulator." : "The 'distinct(...)' stage requires at least one field.");
  return false;
}

/* The canonical spelling quotes every segment that is not an identifier. */
static bool fs_canonical_path(const fs_alias_t *alias, femu_arena_t *arena, femu_slice_t *out) {
  svc_buf_t text;
  sbuf_init(&text, arena, 128);
  for (size_t i = 0; i < alias->depth; ++i) {
    femu_slice_t part = alias->path[i];
    if (i) (void)sbuf_put_byte(&text, '.');
    if (fs_identifier(part)) {
      (void)sbuf_put(&text, part.ptr, part.len);
      continue;
    }
    (void)sbuf_put_byte(&text, '`');
    for (size_t j = 0; j < part.len; ++j) {
      if (part.ptr[j] == '`' || part.ptr[j] == '\\') (void)sbuf_put_byte(&text, '\\');
      (void)sbuf_put_byte(&text, part.ptr[j]);
    }
    (void)sbuf_put_byte(&text, '`');
  }
  return sbuf_finish_arena(&text, out);
}

static bool fs_check_added_names(fs_check_t *c, const fs_aliases_t *aliases) {
  for (size_t i = 0; i < aliases->count; ++i)
    for (size_t j = 0; j < i; ++j) {
      if (!fs_alias_overlaps(&aliases->items[j], &aliases->items[i])) continue;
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
  if (message.len) return fs_check_refuse(c, message, (femu_slice_t){0});
  if (alias.depth != 1) return fs_check_nested_alias(c, alias.key);
  const femu_json_val_t *option = fs_jget(fs_jget(step, "options"), "index_field");
  name = option ? fs_value_payload(option, "fieldReferenceValue") : NULL;
  if (!name || name->kind != FEMU_JSON_STRING) return false;
  if (fs_read_alias(c, name->u.str_val, NULL, &index)) return true;
  if (index.too_long) return fs_check_too_long(c, index.key);
  if (!fs_reserved_alias(c, femu_slice_from_cstr("unnest"), &index, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  if (message.len || index.depth != 1) return fs_check_unsupported(c, "unnest index field path is unobserved");
  if (!fs_alias_overlaps(&alias, &index)) return false;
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
  if (!number) {
    const char *text = fs_fmt(c->arena, "Expected %.*s to be INTEGER_VALUE, but was %s_VALUE.", (int)op.len, (const char *)op.ptr, fs_stage_kind(arg, true));
    return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
  }
  if (!((number->kind == FEMU_JSON_INT64 && (n = number->u.int64_val, true)) ||
                   (number->kind == FEMU_JSON_STRING && parse_i64_decimal_slice(number->u.str_val, &n))))
    return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (n >= 0) return false;
  char message[128];
  snprintf(message, sizeof(message), "The '%.*s(...)' cannot have a negative value: %lld", (int)op.len, (const char *)op.ptr, (long long)n);
  c->negative = true;
  return fs_check_refuse(c, femu_slice_from_cstr(message), (femu_slice_t){0});
}

static bool fs_check_operands(fs_check_t *c, const femu_json_val_t *step, femu_slice_t op) {
  femu_slice_t message = {0};
  fs_operand_check_t check = {.strict = c->strict, .grpc = c->grpc};
  femu_svc_err_t error = fs_prepare_expressions(step, c->arena, c->strict, &c->sorts, &message, &check);
  femu_slice_t wrong_type = check.wrong_type;
  if (error == FEMU_SVC_ERR_INVALID_ARGUMENT && wrong_type.len && message.ptr && message.len &&
      fs_shape_recorded(c->root, (const char *)message.ptr, c->grpc))
    return fs_pipeline_error_detail(c->svc, c->arena, message, wrong_type, (femu_slice_t){0}, false, NULL, c->status, c->reason, c->ct, c->out);
  if (error == FEMU_SVC_OK) return false;
  if (error == FEMU_SVC_ERR_OOM) return fs_check_error(c, error);
  if (error == FEMU_SVC_ERR_UNIMPLEMENTED) {
    const char *candidate = fs_shape_match(c->root, NULL, c->grpc);
    if (candidate)
      return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(candidate), (femu_slice_t){0}, false, c->status, c->reason, c->ct, c->out);
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, true, NULL, c->status, c->reason, c->ct, c->out);
  }
  if (fs_stage_is(message, "An internal error occurred.")) return fs_pipeline_internal(c->status, c->reason, c->ct, c->out);
  if (c->strict && ((message.len >= 11 && !memcmp(message.ptr, "field path ", 11) && !fs_stage_is(op, "remove_fields")) ||
                    (message.len >= 10 && !memcmp(message.ptr, "function \"", 10))))
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, true, "; this text is not observed locally",
                             c->status, c->reason, c->ct, c->out);
  return fs_check_refuse(c, message, (femu_slice_t){0});
}

/* Only check options after the transform has the expected argument count. */
static bool fs_check_options(fs_check_t *c, const femu_json_val_t *step, const femu_json_val_t *op, size_t count) {
  if (fs_pipeline_empty_options(step, 2U)) return false;
  const femu_json_member_t *bad = fs_pipeline_bad_option(fs_pipeline_member(step, "options", NULL), false);
  static const char *const unary[] = {"where", "select", "limit", "offset", "add_fields", "distinct"};
  if (bad) {
    bool variadic = fs_stage_is(op->u.str_val, "sort") || fs_stage_is(op->u.str_val, "remove_fields");
    bool eligible = (variadic && count > 0U) || (count == 2U && fs_stage_is(op->u.str_val, "aggregate"));
    for (size_t j = 0U; count == 1U && !eligible && j < sizeof(unary) / sizeof(unary[0]); ++j)
      eligible = fs_stage_is(op->u.str_val, unary[j]);
    if (eligible) return fs_pipeline_option_refusal(c->svc, c->arena, bad, op, c->status, c->reason, c->ct, c->out);
  }
  return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
}

static bool fs_check_stages(fs_check_t *c, const femu_json_val_t *stages, unsigned depth);

/* A branch holds only stages that map one input row, or that apply once to its whole output. */
static bool fs_check_union(fs_check_t *c, const femu_json_val_t *step, unsigned depth) {
  static const char *const local[] = {"where", "select", "union", "limit", "offset", "sort"};
  const femu_json_val_t *stages = fs_jget(fs_value_payload(fs_jget(step, "args")->u.array_val.items, "pipelineValue"), "stages");
  size_t count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0;
  if (!count) return fs_check_refuse(c, femu_slice_from_cstr("The 'union(...)' stage must have at least one stage."), (femu_slice_t){0});
  if (fs_check_stages(c, stages, depth + 1)) return true;
  for (size_t i = 1; i < count; ++i) {
    const femu_json_val_t *op = fs_jget(&stages->u.array_val.items[i], "name");
    bool found = false;
    for (size_t j = 0; j < sizeof(local) / sizeof(*local); ++j) found = found || fs_stage_is(op->u.str_val, local[j]);
    if (!found) return fs_check_unsupported(c, "union child contains a non-row-local stage");
  }
  return false;
}

static bool fs_is_source(femu_slice_t op) {
  return fs_stage_is(op, "collection") || fs_stage_is(op, "database") || fs_stage_is(op, "collection_group") || fs_stage_is(op, "documents");
}

/* A source that names documents may not follow another stage. This precedes every other check of the list. */
static bool fs_check_late_source(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *op = fs_jget(step, "name");
  if (!op || op->kind != FEMU_JSON_STRING || !(fs_stage_is(op->u.str_val, "collection_group") || fs_stage_is(op->u.str_val, "documents"))) return false;
  return fs_check_refuse(c, femu_slice_from_cstr("The last stage of a pipeline query must be a transform or output stage."), (femu_slice_t){0});
}

static bool fs_check_signature(fs_check_t *c, const femu_json_val_t *step, size_t stage_count) {
  const femu_json_val_t *op = fs_jget(step, "name"), *args = fs_jget(step, "args");
  if (op && op->kind == FEMU_JSON_STRING && fs_stage_is(op->u.str_val, "sort") &&
      (!args || args->kind == FEMU_JSON_NULL || (args->kind == FEMU_JSON_ARRAY && !args->u.array_val.count)))
    return fs_check_refuse(c, femu_slice_from_cstr(kSortArity), (femu_slice_t){0});
  return fs_stage_problem(c->svc, c->arena, step, true, stage_count, c->root, c->grpc, c->status, c->reason, c->ct, c->out);
}

/* The registry's checks: the stage exists, follows the source, and has the registered arguments and options. */
static bool fs_check_registry(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  if (step->kind != FEMU_JSON_OBJECT || (op && op->kind != FEMU_JSON_NULL && op->kind != FEMU_JSON_STRING))
    return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  femu_slice_t name = op && op->kind == FEMU_JSON_STRING ? op->u.str_val : (femu_slice_t){0};
  static const char *const official[] = {"let", "insert", "upsert", "literals"};
  const char *before = NULL, *after = NULL;
  for (size_t i = 0; i < sizeof(official) / sizeof(*official); ++i)
    if (fs_stage_is(name, official[i])) { before = "unknown pipeline stage \""; after = "\""; }
  if (fs_stage_is(name, "update") || fs_stage_is(name, "delete")) {
    before = "stage \"";
    after = "\" writes results back; write stages are declared unsupported (FS-PIPE-WRITE-0)";
  }
  bool source = fs_is_source(name);
  if (source) {
    before = "stage \"";
    after = "\": an input stage (collection, collection_group, database, documents) must come first and only first";
  }
  femu_slice_t message;
  if (before) {
    if (!fs_check_text(c, before, name, after, &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (!source) return fs_check_unsupported(c, (const char *)message.ptr);
    return fs_pipeline_error(c->svc, c->arena, message, (femu_slice_t){0}, c->strict, c->strict ? "; this text is not observed locally" : NULL,
                             c->status, c->reason, c->ct, c->out);
  }
  if (!fs_stage_is(name, "sort") && !fs_stage_lookup(name)) {
    const char *text = femu_pipeline_suffix(c->arena, "Unsupported stage: ", name);
    return text ? fs_check_refuse(c, femu_slice_from_cstr(text), (femu_slice_t){0}) : fs_check_error(c, FEMU_SVC_ERR_OOM);
  }
  if (fs_stage_problem(c->svc, c->arena, step, false, 0, c->root, c->grpc, c->status, c->reason, c->ct, c->out)) return true;
  if (fs_stage_is(name, "search") || fs_stage_is(name, "find_nearest") || fs_stage_is(name, "unnest")) return false;
  if (!params || params->kind != FEMU_JSON_ARRAY) return fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  return fs_check_options(c, step, op, params->u.array_val.count);
}

/* The distance field is a field reference and not an alias, so it takes the checks of one. */
static bool fs_check_distance_field(fs_check_t *c, const femu_json_val_t *step) {
  const femu_json_val_t *field = fs_jget(fs_jget(step, "options"), "distance_field");
  if (!field || !fs_value_payload(field, "fieldReferenceValue")) return false;
  femu_slice_t message = {0};
  fs_operand_check_t check = {.strict = c->strict, .grpc = c->grpc};
  femu_svc_err_t err = fs_decode_operand(field, c->arena, &message, &check, NULL, 0, false);
  if (err == FEMU_SVC_OK) return false;
  return message.len ? fs_check_refuse(c, message, (femu_slice_t){0}) : fs_check_error(c, err);
}

static bool fs_check_stage(fs_check_t *c, const femu_json_val_t *stages, size_t i, unsigned depth, fs_check_later_t *later) {
  const femu_json_val_t *step = &stages->u.array_val.items[i];
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  femu_slice_t name = op->u.str_val;
  /* The other options of these two are part of the query and are checked with it. */
  if (fs_stage_is(name, "search")) {
    if (i != 1) return fs_check_unsupported(c, "search must occur once immediately after collection");
    return !fs_jget(fs_jget(step, "options"), "query") &&
           fs_check_refuse(c, femu_slice_from_cstr("FS_TEXT_QUERY: search requires query"), (femu_slice_t){0});
  }
  if (fs_stage_is(name, "find_nearest")) return fs_check_distance_field(c, step);
  bool select = fs_stage_is(name, "select"), names = fs_is_alias_stage(name);
  fs_aliases_t aliases = {0};
  if (select && fs_check_select(c, stages, step, &aliases, later)) return true;
  if (names && fs_check_alias_stage(c, step, name, &aliases, later)) return true;
  if (fs_stage_is(name, "unnest") && fs_check_unnest(c, step)) return true;
  if (fs_check_operands(c, step, name)) return true;
  if (select) return fs_check_select_names(c, &aliases, later);
  if (fs_stage_is(name, "add_fields")) return fs_check_added_names(c, &aliases);
  if (fs_stage_is(name, "remove_fields"))
    return !fs_pipeline_remove_valid(params) && fs_check_error(c, FEMU_SVC_ERR_UNIMPLEMENTED);
  if (fs_stage_is(name, "replace_with") && params->u.array_val.count == 2U) {
    const femu_json_val_t *mode = fs_value_payload(&params->u.array_val.items[1], "stringValue");
    if (mode && mode->kind == FEMU_JSON_STRING && (fs_stage_is(mode->u.str_val, "merge_prefer_nest") || fs_stage_is(mode->u.str_val, "merge_prefer_parent")))
      return fs_check_unsupported(c, "replace_with mode is not observed locally");
  }
  if (fs_stage_is(name, "limit") || fs_stage_is(name, "offset"))
    return fs_check_count(c, step, name);
  return fs_stage_is(name, "union") && fs_check_union(c, step, depth);
}

/* A stage the product does not run ends the walk, but the argument errors of the stages after it precede that answer. */
static bool fs_check_rest(fs_check_t *c, const femu_json_val_t *step, fs_check_later_t *later) {
  const femu_json_val_t *op = fs_jget(step, "name"), *params = fs_jget(step, "args");
  if (!op || op->kind != FEMU_JSON_STRING || !params || params->kind != FEMU_JSON_ARRAY || !params->u.array_val.count) return false;
  femu_slice_t name = op->u.str_val;
  fs_aliases_t aliases;
  if (fs_stage_is(name, "limit") || fs_stage_is(name, "offset")) return fs_check_count(c, step, name);
  if (fs_is_alias_stage(name)) return fs_check_alias_stage(c, step, name, &aliases, later);
  if (!fs_stage_is(name, "select")) return false;
  if (fs_read_aliases(c, step, true, &aliases)) return true;
  for (size_t i = 0; i < aliases.count; ++i) {
    femu_slice_t message;
    if (!fs_reserved_alias(c, name, &aliases.items[i], &message)) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    if (message.len) return fs_check_refuse(c, message, (femu_slice_t){0});
  }
  if (fs_select_is_empty(step) && !later->empty.len)
    later->empty = femu_slice_from_cstr("The 'select(...)' stage requires at least one field.");
  return false;
}

static bool fs_union_fits(const femu_json_val_t *stages, unsigned depth, size_t *left) {
  size_t count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0;
  if (depth > FEMU_PIPELINE_UNION_DEPTH || count > *left) return false;
  *left -= count;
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
    if (op && op->kind == FEMU_JSON_STRING && fs_stage_is(op->u.str_val, "union")) return true;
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
  if (refused && !c->strict && *c->status == 501U) {
    while (++at < count) if (fs_check_rest(c, &steps[at], &later)) break;
  }
  femu_slice_t message = later.name.len ? later.name : later.empty;
  bool replaced = message.len && (!refused || c->negative || (!c->strict && *c->status == 501U));
  if (replaced) c->negative = false; /* an outer pipeline sees only the refusal that is answered */
  if (replaced) return fs_check_refuse(c, message, (femu_slice_t){0});
  return refused || fs_source_plan(c, stages, depth);
}

/* A checked pipeline of windows, removals, one selection and one ordering runs without a stage loop. */
static void fs_pipeline_make_plan(fs_pipeline_plan_t *plan, fs_pipeline_window_t *before, fs_pipeline_window_t *after) {
  const femu_json_val_t *stages = plan->stages;
  for (size_t i = 1; i < stages->u.array_val.count; ++i) {
    const femu_json_val_t *step = &stages->u.array_val.items[i];
    femu_slice_t op = fs_jget(step, "name")->u.str_val;
    if (fs_stage_is(op, "select")) plan->select = i;
    else if (fs_stage_is(op, "sort")) plan->sort = i;
    else if (fs_stage_is(op, "remove_fields")) plan->has_removals = true;
    else {
      const femu_json_val_t *number = fs_value_payload(fs_jget(step, "args")->u.array_val.items, "integerValue");
      int64_t n = number->u.int64_val;
      if (number->kind == FEMU_JSON_STRING) (void)parse_i64_decimal_slice(number->u.str_val, &n);
      fs_pipeline_window_t *window = plan->sort ? after : before;
      uint64_t boundary = femu_pipeline_boundary(window->start, window->end, (uint64_t)n);
      if (fs_stage_is(op, "offset")) window->start = boundary;
      else window->end = boundary;
    }
  }
}
