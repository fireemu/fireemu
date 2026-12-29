/* Compatibility regressions for the fourth strict Firestore unit. The first part ports the reference's planner tests
   `crates/fireemu-core-firestore/tests/index_merge_lean_corpus.rs` and `index_missing_report.rs` onto
   `femu_fs_index_plan`; the corpora under test/data/firestore are copies of the reference's
   `tests/fixtures/lean-index-merge.corpus`, `index-merge-obs2-p1.tsv` and `index-merge-obs2-merges.tsv`.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_4 and in
   test/suites/47-strict-firestore-4.suite.
   The second part covers the Rules compiler: a `match` or `service` body holds any number of statements. */

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_4(X) \
  X(test_strict_firestore_4_index_merge_lean_corpus) \
  X(test_strict_firestore_4_index_merge_rows) \
  X(test_strict_firestore_4_index_merge_obs2) \
  X(test_strict_firestore_4_index_prefix_rows) \
  X(test_strict_firestore_4_index_prefix_pict) \
  X(test_strict_firestore_4_index_merge_order_pict) \
  X(test_strict_firestore_4_index_merge_exhausted_arena) \
  X(test_strict_firestore_4_index_merge_order_documents) \
  X(test_strict_firestore_4_index_member_position) \
  X(test_strict_firestore_4_index_missing_report) \
  X(test_strict_firestore_4_index_properties) \
  X(test_strict_firestore_4_rules_many_siblings) \
  X(test_strict_firestore_4_session_signed_tokens) \
  X(test_strict_firestore_4_rules_before_preconditions) \
  X(test_strict_firestore_4_document_name_refusals) \
  X(test_strict_firestore_4_value_limit_refusals) \
  X(test_strict_firestore_4_limit_wording_edges) \
  X(test_strict_firestore_4_update_mask_path_bytes) \
  X(test_strict_firestore_4_batch_write_texts) \
  X(test_strict_firestore_4_index_link_shapes) \
  X(test_strict_firestore_4_index_canonical_filters) \
  X(test_strict_firestore_4_index_canonical_order) \
  X(test_strict_firestore_4_rules_query_in) \
  X(test_strict_firestore_4_rules_query_null) \
  X(test_strict_firestore_4_rest_credentials_missing) \
  X(test_strict_firestore_4_edition_hint_grpc) \
  X(test_strict_firestore_4_rules_list_budget) \
  X(test_strict_firestore_4_rules_budget_then_true) \
  X(test_strict_firestore_4_rules_query_in_pairwise)

/* --- A text form of index sets, queries and decisions (the corpus's own notation) --- */

static char *sf4_dup(femu_arena_t *a, const char *s, size_t n) {
  char *d = (char *)femu_arena_alloc(a, n + 1U);
  CHECK(d != NULL);
  memcpy(d, s, n);
  d[n] = '\0';
  return d;
}

/* Splits `s` in place at every `sep`; returns the number of parts (at most `cap`). */
static size_t sf4_split(char *s, char sep, char **parts, size_t cap) {
  size_t n = 0U;
  parts[n++] = s;
  for (char *p = s; *p != '\0'; p++) {
    if (*p == sep && n < cap) {
      *p = '\0';
      parts[n++] = p + 1;
    }
  }
  return n;
}

static femu_fs_index_mode_t sf4_mode(const char *tag, uint32_t *dimension) {
  *dimension = 0U;
  if (strcmp(tag, "asc") == 0) return FEMU_FS_INDEX_ASCENDING;
  if (strcmp(tag, "desc") == 0) return FEMU_FS_INDEX_DESCENDING;
  if (strcmp(tag, "contains") == 0) return FEMU_FS_INDEX_CONTAINS;
  CHECK(strncmp(tag, "vector", 6U) == 0);
  *dimension = (uint32_t)strtoul(tag + 6, NULL, 10);
  return FEMU_FS_INDEX_VECTOR;
}

/* `<collection> <C|G> <field>:<mode>,...` */
static femu_fs_index_def_t *sf4_index(femu_arena_t *a, const char *text) {
  char *copy = sf4_dup(a, text, strlen(text));
  char *w[3];
  size_t nw = sf4_split(copy, ' ', w, 3U);
  CHECK(nw >= 2U && (strcmp(w[1], "C") == 0 || strcmp(w[1], "G") == 0));
  femu_fs_index_def_t *d = (femu_fs_index_def_t *)femu_arena_alloc(a, sizeof(*d));
  CHECK(d != NULL);
  memset(d, 0, sizeof(*d));
  d->collection_group = w[0];
  d->collection_group_scope = w[1][0] == 'G';
  if (nw == 3U && w[2][0] != '\0') {
    char *f[FEMU_FS_INDEX_MAX_FIELDS];
    size_t nf = sf4_split(w[2], ',', f, FEMU_FS_INDEX_MAX_FIELDS);
    d->fields = (femu_fs_index_field_t *)femu_arena_alloc(a, nf * sizeof(femu_fs_index_field_t));
    CHECK(d->fields != NULL);
    for (size_t i = 0U; i < nf; i++) {
      char *colon = strrchr(f[i], ':');
      CHECK(colon != NULL);
      *colon = '\0';
      d->fields[i].path = f[i];
      d->fields[i].mode = sf4_mode(colon + 1, &d->fields[i].dimension);
    }
    d->field_count = nf;
  }
  return d;
}

typedef struct {
  const femu_fs_index_def_t **comp;
  size_t ncomp, comp_cap;
  femu_fs_field_override_t *over;
  size_t nover, over_cap;
} sf4_set_t;

static femu_fs_index_set_t sf4_set_view(const sf4_set_t *s) {
  femu_fs_index_set_t v = {s->comp, s->ncomp, s->over, s->nover};
  return v;
}

static void sf4_set_add_composite(femu_arena_t *a, sf4_set_t *s, const femu_fs_index_def_t *d) {
  if (s->ncomp == s->comp_cap) {
    size_t cap = s->comp_cap == 0U ? 8U : s->comp_cap * 2U;
    const femu_fs_index_def_t **grown = (const femu_fs_index_def_t **)femu_arena_alloc(a, cap * sizeof(*grown));
    CHECK(grown != NULL);
    if (s->ncomp > 0U) memcpy(grown, s->comp, s->ncomp * sizeof(*grown));
    s->comp = grown;
    s->comp_cap = cap;
  }
  s->comp[s->ncomp++] = d;
}

/* `-` (no automatic index) or `<C|G>:<mode>,...`; `field` "" is the collection's default. */
static void sf4_set_add_override(femu_arena_t *a, sf4_set_t *s, const char *collection, const char *field, const char *modes) {
  if (s->nover == s->over_cap) {
    size_t cap = s->over_cap == 0U ? 8U : s->over_cap * 2U;
    femu_fs_field_override_t *grown = (femu_fs_field_override_t *)femu_arena_alloc(a, cap * sizeof(*grown));
    CHECK(grown != NULL);
    if (s->nover > 0U) memcpy(grown, s->over, s->nover * sizeof(*grown));
    s->over = grown;
    s->over_cap = cap;
  }
  femu_fs_field_override_t *o = &s->over[s->nover++];
  o->collection_group = sf4_dup(a, collection, strlen(collection));
  o->field = sf4_dup(a, field, strlen(field));
  o->mode_count = 0U;
  o->modes = NULL;
  if (strcmp(modes, "-") == 0) return;
  char *copy = sf4_dup(a, modes, strlen(modes));
  char *m[8];
  size_t nm = sf4_split(copy, ',', m, 8U);
  femu_fs_sf_mode_t *list = (femu_fs_sf_mode_t *)femu_arena_alloc(a, nm * sizeof(*list));
  CHECK(list != NULL);
  for (size_t i = 0U; i < nm; i++) {
    CHECK((m[i][0] == 'C' || m[i][0] == 'G') && m[i][1] == ':');
    list[i].group = m[i][0] == 'G';
    list[i].mode = sf4_mode(m[i] + 2, &list[i].dimension);
  }
  o->mode_count = nm;
  o->modes = list;
}

/* One line of a corpus config: `default <collection> <modes>`, `override <collection> <field> <modes>` or
 * `composite <index>`. */
static void sf4_set_line(femu_arena_t *a, sf4_set_t *s, const char *line) {
  if (strncmp(line, "composite ", 10U) == 0) {
    sf4_set_add_composite(a, s, sf4_index(a, line + 10));
    return;
  }
  char *copy = sf4_dup(a, line, strlen(line));
  char *w[4];
  size_t nw = sf4_split(copy, ' ', w, 4U);
  if (strcmp(w[0], "default") == 0) {
    CHECK(nw == 3U);
    sf4_set_add_override(a, s, w[1], "", w[2]);
  } else {
    CHECK(strcmp(w[0], "override") == 0 && nw == 4U);
    sf4_set_add_override(a, s, w[1], w[2], w[3]);
  }
}

/* A set written on one line: config lines joined by `;`, or `-` for the builtin set. */
static void sf4_set_parse(femu_arena_t *a, sf4_set_t *s, const char *text) {
  memset(s, 0, sizeof(*s));
  if (strcmp(text, "-") == 0 || text[0] == '\0') return;
  char *copy = sf4_dup(a, text, strlen(text));
  char *lines[32];
  size_t n = sf4_split(copy, ';', lines, 32U);
  for (size_t i = 0U; i < n; i++) sf4_set_line(a, s, lines[i]);
}

static femu_value_t sf4_int(int64_t v) {
  femu_value_t out;
  memset(&out, 0, sizeof(out));
  out.kind = FEMU_VAL_INT64;
  out.u.int64_val = v;
  return out;
}

/* `[first, first + 1, ...]` of `n` integers. */
static femu_value_t sf4_ints(femu_arena_t *a, int64_t first, size_t n) {
  femu_value_t *items = (femu_value_t *)femu_arena_alloc(a, n * sizeof(femu_value_t));
  CHECK(items != NULL);
  for (size_t i = 0U; i < n; i++) items[i] = sf4_int(first + (int64_t)i);
  femu_value_t out;
  memset(&out, 0, sizeof(out));
  out.kind = FEMU_VAL_ARRAY;
  out.u.array_val.items = items;
  out.u.array_val.count = n;
  return out;
}

/* One filter `<kind>:<field>` on `collection`. A kind may end in the integer it compares (`eq2:a`; 1 when absent); a
 * filter on `__name__` compares a document of the collection instead. */
static void sf4_atom(femu_arena_t *a, const char *kind, const char *field, const char *collection, femu_query_filter_t *out) {
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_FILTER_FIELD;
  out->field_path = femu_slice_from_cstr(sf4_dup(a, field, strlen(field)));
  bool name = strcmp(field, "__name__") == 0;
  char base[16];
  size_t bn = strcspn(kind, "0123456789");
  int64_t n = kind[bn] != '\0' ? (int64_t)strtol(kind + bn, NULL, 10) : 1;
  static const char *const k_fixed[] = {"eqarr2", "in1", "in2", "any2"};
  for (size_t i = 0U; i < sizeof(k_fixed) / sizeof(k_fixed[0]); i++) {
    if (strcmp(kind, k_fixed[i]) == 0) bn = strlen(kind);
  }
  CHECK(bn < sizeof(base));
  memcpy(base, kind, bn);
  base[bn] = '\0';
  femu_value_t scalar = sf4_int(n);
  if (name) {
    char ref[256];
    int len = snprintf(ref, sizeof(ref), "projects/demo-app/databases/(default)/documents/%s/d1", collection);
    scalar.kind = FEMU_VAL_REFERENCE;
    scalar.u.slice_val = femu_slice_from_cstr(sf4_dup(a, ref, (size_t)len));
  }
  out->value = scalar;
  if (strcmp(base, "eq") == 0) {
    out->fop = FEMU_QOP_EQUAL;
  } else if (strcmp(base, "ne") == 0) {
    out->fop = FEMU_QOP_NOT_EQUAL;
  } else if (strcmp(base, "gt") == 0) {
    out->fop = FEMU_QOP_GREATER_THAN;
  } else if (strcmp(base, "lt") == 0) {
    out->fop = FEMU_QOP_LESS_THAN;
  } else if (strcmp(base, "le") == 0) {
    out->fop = FEMU_QOP_LESS_THAN_OR_EQUAL;
  } else if (strcmp(base, "contains") == 0) {
    out->fop = FEMU_QOP_ARRAY_CONTAINS;
  } else if (strcmp(base, "isnull") == 0 || strcmp(base, "isnan") == 0) {
    out->kind = FEMU_FILTER_UNARY;
    out->uop = base[2] == 'n' && base[3] == 'u' ? FEMU_UOP_IS_NULL : FEMU_UOP_IS_NAN;
  } else if (strcmp(base, "containsnull") == 0) {
    out->fop = FEMU_QOP_ARRAY_CONTAINS;
    out->value.kind = FEMU_VAL_NULL;
  } else if (strcmp(base, "eqnull") == 0) {
    out->fop = FEMU_QOP_EQUAL;
    out->value.kind = FEMU_VAL_NULL;
  } else if (strcmp(base, "eqnan") == 0) {
    out->fop = FEMU_QOP_EQUAL;
    out->value.kind = FEMU_VAL_DOUBLE;
    out->value.u.double_val = (double)NAN;
  } else if (strcmp(base, "eqarr") == 0) {
    out->fop = FEMU_QOP_EQUAL;
    out->value = sf4_ints(a, n, 1U);
  } else if (strcmp(base, "eqarr2") == 0) {
    out->fop = FEMU_QOP_EQUAL;
    out->value = sf4_ints(a, 1, 2U);
  } else if (strcmp(base, "containsany") == 0) {
    out->fop = FEMU_QOP_ARRAY_CONTAINS_ANY;
    out->value = sf4_ints(a, n, 1U);
  } else if (strcmp(base, "any2") == 0) {
    out->fop = FEMU_QOP_ARRAY_CONTAINS_ANY;
    out->value = sf4_ints(a, 1, 2U);
  } else if (strcmp(base, "in1") == 0) {
    out->fop = FEMU_QOP_IN;
    out->value = sf4_ints(a, 1, 1U);
  } else if (strcmp(base, "in2") == 0) {
    out->fop = FEMU_QOP_IN;
    out->value = sf4_ints(a, 0, 2U);
  } else {
    CHECK(strcmp(base, "inpair") == 0);
    out->fop = FEMU_QOP_IN;
    out->value = sf4_ints(a, n, 2U);
  }
}

#define SF4_MAX_LIST 128U

static const char *sf4_filter_list(femu_arena_t *a, const char *p, const char *collection, femu_query_filter_t **items, size_t *count);

/* One filter expression at `p`: `and(...)`, `or(...)` or an atom; returns the text after it. */
static const char *sf4_filter_expr(femu_arena_t *a, const char *p, const char *collection, femu_query_filter_t *out) {
  bool is_and = strncmp(p, "and(", 4U) == 0;
  bool is_or = strncmp(p, "or(", 3U) == 0;
  if (is_and || is_or) {
    memset(out, 0, sizeof(*out));
    out->kind = is_and ? FEMU_FILTER_AND : FEMU_FILTER_OR;
    femu_query_filter_t *kids = NULL;
    size_t n = 0U;
    p = sf4_filter_list(a, p + (is_and ? 4 : 3), collection, &kids, &n);
    CHECK(*p == ')');
    out->subfilters = kids;
    out->sub_count = n;
    return p + 1;
  }
  size_t len = strcspn(p, ",)");
  char atom[96];
  CHECK(len < sizeof(atom));
  memcpy(atom, p, len);
  atom[len] = '\0';
  char *colon = strchr(atom, ':');
  CHECK(colon != NULL);
  *colon = '\0';
  sf4_atom(a, atom, colon + 1, collection, out);
  return p + len;
}

/* A comma separated list of expressions up to `)` or the end of the text. */
static const char *sf4_filter_list(femu_arena_t *a, const char *p, const char *collection, femu_query_filter_t **items, size_t *count) {
  femu_query_filter_t *list = (femu_query_filter_t *)femu_arena_alloc(a, SF4_MAX_LIST * sizeof(femu_query_filter_t));
  CHECK(list != NULL);
  size_t n = 0U;
  while (*p != '\0' && *p != ')') {
    CHECK(n < SF4_MAX_LIST);
    p = sf4_filter_expr(a, p, collection, &list[n++]);
    if (*p == ',') p++;
  }
  *items = list;
  *count = n;
  return p;
}

typedef struct {
  femu_structured_query_t q;
  bool aggregation;
  femu_aggregation_t agg;
} sf4_query_t;

/* `<collection> <C|G>|<filters>|<orders>|<aggregation>|<vector field>`: the filters are a list (none, the one filter, or
 * their conjunction: the reference's `build_query`), the orders `<field>:<asc|desc>,...`, the aggregation `count`,
 * `count1` (capped at one) or `sum:<field>`; a vector field adds a two-dimensional nearest-neighbour search. A
 * collection `-` is the kindless query over every document. */
static void sf4_query_parse(femu_arena_t *a, sf4_query_t *out, const char *text) {
  memset(out, 0, sizeof(*out));
  char *copy = sf4_dup(a, text, strlen(text));
  char *part[5] = {NULL, NULL, NULL, NULL, NULL};
  size_t np = sf4_split(copy, '|', part, 5U);
  char *scope = strchr(part[0], ' ');
  CHECK(scope != NULL && (scope[1] == 'C' || scope[1] == 'G') && scope[2] == '\0');
  *scope = '\0';
  const char *collection = part[0];
  out->q.all_descendants = scope[1] == 'G';
  if (strcmp(collection, "-") != 0) out->q.collection_id = femu_slice_from_cstr(collection);
  if (np > 1U && part[1][0] != '\0') {
    femu_query_filter_t *items = NULL;
    size_t n = 0U;
    const char *end = sf4_filter_list(a, part[1], collection, &items, &n);
    CHECK(*end == '\0' && n > 0U);
    if (n == 1U) {
      out->q.where = &items[0];
    } else {
      femu_query_filter_t *conj = (femu_query_filter_t *)femu_arena_alloc(a, sizeof(*conj));
      CHECK(conj != NULL);
      memset(conj, 0, sizeof(*conj));
      conj->kind = FEMU_FILTER_AND;
      conj->subfilters = items;
      conj->sub_count = n;
      out->q.where = conj;
    }
  }
  if (np > 2U && part[2][0] != '\0') {
    char *o[8];
    size_t no = sf4_split(part[2], ',', o, 8U);
    femu_query_order_t *orders = (femu_query_order_t *)femu_arena_alloc(a, no * sizeof(*orders));
    CHECK(orders != NULL);
    for (size_t i = 0U; i < no; i++) {
      char *colon = strrchr(o[i], ':');
      CHECK(colon != NULL && (strcmp(colon + 1, "asc") == 0 || strcmp(colon + 1, "desc") == 0));
      *colon = '\0';
      orders[i].field_path = femu_slice_from_cstr(o[i]);
      orders[i].descending = colon[1] == 'd';
    }
    out->q.order_by = orders;
    out->q.order_count = no;
  }
  if (np > 3U && part[3][0] != '\0') {
    out->aggregation = true;
    out->agg.alias = femu_slice_from_cstr("x");
    if (strncmp(part[3], "sum:", 4U) == 0) {
      out->agg.op = FEMU_AGG_SUM;
      out->agg.field_path = femu_slice_from_cstr(part[3] + 4);
    } else {
      CHECK(strcmp(part[3], "count") == 0 || strcmp(part[3], "count1") == 0);
      out->agg.op = FEMU_AGG_COUNT;
      out->agg.has_up_to = part[3][5] == '1';
      out->agg.up_to = 1;
    }
  }
  if (np > 4U && part[4][0] != '\0') {
    static const double k_vector[2] = {0.0, 1.0};
    out->q.find_nearest.present = true;
    out->q.find_nearest.vector_field = femu_slice_from_cstr(part[4]);
    out->q.find_nearest.query_dims = k_vector;
    out->q.find_nearest.query_dim_count = 2U;
    out->q.find_nearest.measure = FEMU_DIST_COSINE;
    out->q.find_nearest.limit = 5U;
  }
}

static femu_fs_index_policy_t sf4_policy(const char *name) {
  if (strcmp(name, "production") == 0) return FEMU_FS_INDEX_POLICY_PRODUCTION;
  if (strcmp(name, "report") == 0) return FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT;
  CHECK(strcmp(name, "emulator") == 0);
  return FEMU_FS_INDEX_POLICY_EMULATOR;
}

static size_t sf4_put(char *out, size_t cap, size_t n, const char *s) {
  size_t len = strlen(s);
  CHECK(n + len < cap);
  memcpy(out + n, s, len + 1U);
  return n + len;
}

/* The reference test's `render_index`. */
static size_t sf4_render_index(const femu_fs_index_def_t *d, char *out, size_t cap, size_t n) {
  n = sf4_put(out, cap, n, d->collection_group);
  n = sf4_put(out, cap, n, d->collection_group_scope ? " G " : " C ");
  for (size_t i = 0U; i < d->field_count; i++) {
    if (i > 0U) n = sf4_put(out, cap, n, ",");
    n = sf4_put(out, cap, n, d->fields[i].path);
    femu_fs_index_mode_t m = d->fields[i].mode;
    n = sf4_put(out, cap, n,
                m == FEMU_FS_INDEX_ASCENDING ? ":asc"
                : m == FEMU_FS_INDEX_DESCENDING ? ":desc" : m == FEMU_FS_INDEX_CONTAINS ? ":contains" : ":vector");
  }
  return n;
}

static size_t sf4_render_scan(const femu_fs_planned_scan_t *scan, char *out, size_t cap, size_t n) {
  for (size_t i = 0U; i < scan->count; i++) {
    if (i > 0U) n = sf4_put(out, cap, n, " ; ");
    n = sf4_render_index(&scan->indexes[i], out, cap, n);
  }
  return n;
}

/* The reference's `IndexDecision` as its test renders it (`render_decision`): the first merged disjunct of a merge,
 * else the first disjunct's index (`decide_with_requirements`). */
static void sf4_render(const femu_fs_plan_t *p, char *out, size_t cap) {
  size_t n = 0U;
  out[0] = '\0';
  switch (p->kind) {
    case FEMU_FS_PLAN_USE_INDEX:
      CHECK(p->scan_count > 0U && !p->scans[0].merge);
      n = sf4_put(out, cap, n, "use ");
      (void)sf4_render_scan(&p->scans[0], out, cap, n);
      break;
    case FEMU_FS_PLAN_MERGE: {
      n = sf4_put(out, cap, n, "merge ");
      size_t at = 0U;
      while (at < p->scan_count && !p->scans[at].merge) at++;
      CHECK(at < p->scan_count);
      (void)sf4_render_scan(&p->scans[at], out, cap, n);
      break;
    }
    case FEMU_FS_PLAN_MISSING:
      n = sf4_put(out, cap, n, "missing ");
      (void)sf4_render_index(&p->requirement, out, cap, n);
      break;
    case FEMU_FS_PLAN_ASSUMED:
      n = sf4_put(out, cap, n, "assumed ");
      (void)sf4_render_index(&p->requirement, out, cap, n);
      break;
    case FEMU_FS_PLAN_KINDLESS:
      (void)sf4_put(out, cap, n, "kindless");
      break;
    default:
      (void)sf4_put(out, cap, n, "unplanned");
      break;
  }
}

/* The whole plan: the decision, every disjunct's scan and every missing index. */
static void sf4_render_full(const femu_fs_plan_t *p, char *out, size_t cap) {
  sf4_render(p, out, cap);
  size_t n = strlen(out);
  for (size_t i = 0U; i < p->scan_count; i++) {
    n = sf4_put(out, cap, n, p->scans[i].merge ? " | merge " : " | index ");
    n = sf4_render_scan(&p->scans[i], out, cap, n);
  }
  for (size_t i = 0U; i < p->missing_count; i++) {
    n = sf4_put(out, cap, n, " | lacks ");
    n = sf4_render_index(&p->missing[i], out, cap, n);
  }
}

static void sf4_plan(femu_arena_t *a, const sf4_set_t *set, const sf4_query_t *q, femu_fs_index_policy_t policy, femu_fs_plan_t *plan) {
  femu_fs_index_set_t view = sf4_set_view(set);
  CHECK(femu_fs_index_plan(&q->q, q->aggregation, &q->agg, q->aggregation ? 1U : 0U, &view, policy, a, plan));
}

/* Plans `query` against `set` and renders the decision. */
static void sf4_decide(femu_arena_t *a, const char *set_text, const char *query_text, const char *policy, char *out, size_t cap) {
  sf4_set_t set;
  sf4_query_t q;
  femu_fs_plan_t plan;
  sf4_set_parse(a, &set, set_text);
  sf4_query_parse(a, &q, query_text);
  sf4_plan(a, &set, &q, sf4_policy(policy), &plan);
  sf4_render(&plan, out, cap);
}

static bool sf4_starts(const char *s, const char *prefix) { return strncmp(s, prefix, strlen(prefix)) == 0; }

/* `want` is a whole decision, or only its kind (`missing`, `use`, `merge`, `assumed`), `served` (one index or a merge)
 * or `!missing`. */
static bool sf4_matches(const char *want, const char *got) {
  if (strchr(want, ' ') != NULL) return strcmp(want, got) == 0;
  if (strcmp(want, "served") == 0) return sf4_starts(got, "use ") || sf4_starts(got, "merge ");
  if (strcmp(want, "!missing") == 0) return !sf4_starts(got, "missing ");
  size_t n = strlen(want);
  return strncmp(got, want, n) == 0 && got[n] == ' ';
}

/* --- The Lean corpus (`every_corpus_case_matches_the_lean_model` and its companions) --- */

typedef struct {
  char number[16];
  char label[256];
  size_t config;
  char collection[32];
  bool group;
  char source[16];
  char policy[16];
  bool enterprise;
  size_t nfilter;
  char filter_kind[128][16];
  char filter_field[128][32];
  char orders[128];
  bool has_production;
  bool production_served;
  char expect[4096];
  char base[4096];
  char guard[16];
} sf4_case_t;

static void sf4_copy(char *dst, size_t cap, const char *src) {
  size_t n = strlen(src);
  CHECK(n < cap);
  memcpy(dst, src, n + 1U);
}

/* The corpus case as a query text (`corpus_decision`): the plain filters; `sharedArray` compares the array field with
 * an array; `in1` and `or2` rewrite the one equality as a one-value `in` and as a disjunction of two values. */
static void sf4_case_query(const sf4_case_t *c, char *out, size_t cap) {
  size_t n = 0U;
  n = sf4_put(out, cap, n, c->collection);
  n = sf4_put(out, cap, n, c->group ? " G|" : " C|");
  bool plain = c->source[0] == '\0' || strcmp(c->source, "count") == 0 || strcmp(c->source, "sharedArray") == 0;
  if (plain) {
    for (size_t i = 0U; i < c->nfilter; i++) {
      if (i > 0U) n = sf4_put(out, cap, n, ",");
      bool shared = strcmp(c->source, "sharedArray") == 0 && strcmp(c->filter_kind[i], "eq") == 0 &&
                    strcmp(c->filter_field[i], "tags") == 0;
      n = sf4_put(out, cap, n, shared ? "eqarr" : c->filter_kind[i]);
      n = sf4_put(out, cap, n, ":");
      n = sf4_put(out, cap, n, c->filter_field[i]);
    }
  } else {
    CHECK(c->nfilter == 1U && strcmp(c->filter_kind[0], "eq") == 0);
    if (strcmp(c->source, "in1") == 0) {
      n = sf4_put(out, cap, n, "in1:");
      n = sf4_put(out, cap, n, c->filter_field[0]);
    } else {
      CHECK(strcmp(c->source, "or2") == 0);
      n = sf4_put(out, cap, n, "or(eq0:");
      n = sf4_put(out, cap, n, c->filter_field[0]);
      n = sf4_put(out, cap, n, ",eq1:");
      n = sf4_put(out, cap, n, c->filter_field[0]);
      n = sf4_put(out, cap, n, ")");
    }
  }
  n = sf4_put(out, cap, n, "|");
  n = sf4_put(out, cap, n, c->orders);
  if (strcmp(c->source, "count") == 0) (void)sf4_put(out, cap, n, "|count");
}

/* Reference `tests/index_merge_lean_corpus.rs`: `every_corpus_case_matches_the_lean_model`,
 * `every_corpus_case_without_a_guard_matches_the_base_model`, `every_recorded_production_verdict_matches_the_planner`
 * and `the_corpus_covers_every_decision_kind_and_merge_shape`. The Enterprise cases are counted and skipped: this
 * implementation plans the Standard edition only. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_lean_corpus(void) {
  FILE *fp = fopen("test/data/firestore/lean-index-merge.corpus", "r");
  CHECK(fp != NULL);
  femu_arena_t corpus;
  CHECK(femu_arena_init(&corpus, 1U << 20));
  size_t nconfig = 0U, config_cap = 8192U;
  sf4_set_t *configs = (sf4_set_t *)femu_arena_alloc(&corpus, config_cap * sizeof(sf4_set_t));
  CHECK(configs != NULL);
  bool in_config = false, in_case = false;
  static sf4_case_t c;
  size_t cases = 0U, planned = 0U, enterprise = 0U, failures = 0U, production_rows = 0U, pict_rows = 0U;
  size_t kinds[4] = {0U, 0U, 0U, 0U}; /* use, merge, missing, assumed */
  size_t fullscan = 0U;
  size_t guards[9] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
  static const char *const k_guards[9] = {"none", "a", "b", "c", "reverse", "shared", "carrier", "groupOrdered", "arrayFirst"};
  bool contains_member = false, desc_member = false, ordered_member = false, array_member = false, three_members = false;
  char *line = NULL;
  size_t cap = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (line[0] == '#' || line[0] == '\0') continue;
    char *rest = strchr(line, ' ');
    if (rest != NULL) {
      *rest = '\0';
      rest++;
    } else {
      rest = line + strlen(line);
    }
    const char *head = line;
    if (in_config) {
      if (strcmp(head, "endconfig") == 0) {
        in_config = false;
        nconfig++;
      } else {
        rest[-1] = ' ';
        sf4_set_line(&corpus, &configs[nconfig], line);
      }
      continue;
    }
    if (strcmp(head, "config") == 0) {
      CHECK((size_t)strtoul(rest, NULL, 10) == nconfig && nconfig < config_cap);
      memset(&configs[nconfig], 0, sizeof(sf4_set_t));
      in_config = true;
      continue;
    }
    if (strcmp(head, "case") == 0) {
      CHECK(!in_case);
      memset(&c, 0, sizeof(c));
      char *label = strchr(rest, ' ');
      CHECK(label != NULL);
      *label = '\0';
      sf4_copy(c.number, sizeof(c.number), rest);
      sf4_copy(c.label, sizeof(c.label), label + 1);
      in_case = true;
      continue;
    }
    CHECK(in_case);
    if (strcmp(head, "uses") == 0) {
      c.config = (size_t)strtoul(rest, NULL, 10);
    } else if (strcmp(head, "query") == 0) {
      char *g = strchr(rest, ' ');
      CHECK(g != NULL);
      *g = '\0';
      sf4_copy(c.collection, sizeof(c.collection), rest);
      c.group = strcmp(g + 1, "G") == 0;
    } else if (strcmp(head, "source") == 0) {
      sf4_copy(c.source, sizeof(c.source), rest);
    } else if (strcmp(head, "ctx") == 0) {
      char *e = strchr(rest, ' ');
      CHECK(e != NULL);
      *e = '\0';
      sf4_copy(c.policy, sizeof(c.policy), rest);
      c.enterprise = strcmp(e + 1, "enterprise") == 0;
      CHECK(c.enterprise || strcmp(e + 1, "standard") == 0);
    } else if (strcmp(head, "filter") == 0) {
      char *f = strchr(rest, ' ');
      CHECK(f != NULL && c.nfilter < 128U);
      *f = '\0';
      sf4_copy(c.filter_kind[c.nfilter], sizeof(c.filter_kind[0]), rest);
      sf4_copy(c.filter_field[c.nfilter], sizeof(c.filter_field[0]), f + 1);
      c.nfilter++;
    } else if (strcmp(head, "order") == 0) {
      char *d = strchr(rest, ' ');
      CHECK(d != NULL);
      *d = ':';
      size_t n = strlen(c.orders);
      if (n > 0U) n = sf4_put(c.orders, sizeof(c.orders), n, ",");
      (void)sf4_put(c.orders, sizeof(c.orders), n, rest);
    } else if (strcmp(head, "production") == 0) {
      c.has_production = true;
      c.production_served = sf4_starts(rest, "served ");
      CHECK(c.production_served || sf4_starts(rest, "refused "));
    } else if (strcmp(head, "expect") == 0) {
      sf4_copy(c.expect, sizeof(c.expect), rest);
    } else if (strcmp(head, "base") == 0) {
      sf4_copy(c.base, sizeof(c.base), rest);
    } else if (strcmp(head, "guard") == 0) {
      sf4_copy(c.guard, sizeof(c.guard), rest);
    } else {
      CHECK(strcmp(head, "end") == 0);
      in_case = false;
      cases++;
      CHECK(c.config < nconfig && c.expect[0] != '\0' && c.base[0] != '\0');
      size_t g = 0U;
      while (g < 9U && strcmp(c.guard, k_guards[g]) != 0) g++;
      CHECK(g < 9U);
      guards[g]++;
      /* `head_eq_base_outside_guards`: a guard changes the base answer, and fires on Standard under the production
       * rules only; without one the answer is the base model's. */
      if (g == 0U) {
        CHECK(strcmp(c.expect, c.base) == 0);
      } else {
        CHECK(strcmp(c.expect, c.base) != 0 && !c.enterprise && strcmp(c.policy, "emulator") != 0);
        CHECK(!c.group || g == 1U || g == 2U || g == 3U || g == 8U);
      }
      if (sf4_starts(c.label, "pict/")) pict_rows++;
      if (sf4_starts(c.expect, "fullscan ")) fullscan++;
      if (sf4_starts(c.expect, "merge ")) {
        contains_member |= strstr(c.expect, "tags:contains,__name__:asc") != NULL;
        desc_member |= strstr(c.expect, ",__name__:desc") != NULL;
        ordered_member |= strstr(c.expect, ",e:asc") != NULL;
        const char *second = strstr(c.expect, " ; ");
        array_member |= second != NULL && strstr(c.expect, "tags:contains,a:asc,e:asc") != NULL;
        three_members |= second != NULL && strstr(second + 3, " ; ") != NULL;
      }
      if (c.enterprise) {
        enterprise++;
        CHECK(!c.has_production);
        continue;
      }
      planned++;
      femu_arena_t a;
      CHECK(femu_arena_init(&a, 65536U));
      char query[8192], got[8192];
      sf4_case_query(&c, query, sizeof(query));
      sf4_query_t q;
      femu_fs_plan_t plan;
      sf4_query_parse(&a, &q, query);
      sf4_plan(&a, &configs[c.config], &q, sf4_policy(c.policy), &plan);
      sf4_render(&plan, got, sizeof(got));
      if (plan.kind == FEMU_FS_PLAN_USE_INDEX) kinds[0]++;
      if (plan.kind == FEMU_FS_PLAN_MERGE) kinds[1]++;
      if (plan.kind == FEMU_FS_PLAN_MISSING) kinds[2]++;
      if (plan.kind == FEMU_FS_PLAN_ASSUMED) kinds[3]++;
      bool ok = strcmp(got, c.expect) == 0;
      if (c.has_production) {
        production_rows++;
        ok = ok && sf4_matches("served", got) == c.production_served;
      }
      if (!ok) {
        if (failures < 20U) {
          fprintf(stderr, "corpus case %s %s (%s):\n  lean: %s\n  c:    %s\n", c.number, c.label, query, c.expect, got);
        }
        failures++;
      }
      femu_arena_destroy(&a);
    }
  }
  free(line);
  fclose(fp);
  femu_arena_destroy(&corpus);
  CHECK(!in_config && !in_case);
  CHECK(failures == 0U);
  CHECK(nconfig == 4250U && cases == 7250U && enterprise == 655U && planned == 6595U);
  CHECK(production_rows == 261U && pict_rows == 105U);
  CHECK(kinds[0] > 0U && kinds[1] > 0U && kinds[2] > 0U && kinds[3] > 0U && fullscan > 0U);
  for (size_t g = 0U; g < 9U; g++) CHECK(guards[g] > 0U);
  CHECK(contains_member && desc_member && ordered_member && array_member && three_members);
}

/* --- The reference's unit tests of the recorded merge boundaries, one row each --- */

typedef struct {
  const char *set;
  const char *query;
  const char *policy;
  const char *expect;
} sf4_row_t;

/* The recorded F2 set (only the collection-scoped `a ASC`) and F1 set (`a` and `tags` exempt, `(a ASC, tags CONTAINS)`
 * configured). */
#define SF4_F2 "override qx a C:asc"
#define SF4_EX_A_TAGS "override qx a -;override qx tags -"
#define SF4_F1 SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains"
#define SF4_Q_F1 "eq:a,eq:b,contains:tags"
#define SF4_M_F1 "merge qx C a:asc,tags:contains ; qx C b:asc,__name__:asc"
#define SF4_M_F3 "merge qx C tags:contains,__name__:desc ; qx C a:desc,__name__:desc"
#define SF4_GROUP_F1 SF4_EX_A_TAGS ";override qx b C:asc,G:asc;composite qx G a:asc,tags:contains"
#define SF4_TWO SF4_F1 ";composite qx C b:asc,tags:contains;override qx b -"
#define SF4_M_TWO "merge qx C b:asc,tags:contains ; qx C a:asc,tags:contains"
#define SF4_WIDE_Q "qx C|eq:a,eq:b,eq:c,contains:tags|__name__:desc"
#define SF4_WIDE_EQ_FIRST "missing qx C a:asc,b:asc,c:asc,tags:contains,__name__:desc"
#define SF4_GROUP_ORDERED "override qx a -;composite qx G a:asc,__name__:desc"
#define SF4_DESC_PREFIX SF4_EX_A_TAGS ";composite qx C a:desc,tags:contains"
#define SF4_MIXED_PREFIX SF4_F1 ";composite qx C a:desc,tags:contains"

static const sf4_row_t k_sf4_rows[] = {
    /* the_index_merge_observation_verdicts */
    {SF4_F1, "qx C|" SF4_Q_F1, "production", SF4_M_F1},
    {SF4_F1 ";override qx b -", "qx C|eq:a,contains:tags", "production", "use qx C a:asc,tags:contains"},
    {SF4_F2, "qx C|eq:a|__name__:desc", "production", "missing qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a,eq:b|__name__:desc", "production", "missing"},
    {SF4_F2, "qx C|eq:a|__name__:asc", "production", "use qx C a:asc,__name__:asc"},
    {"-", "qx C|contains:tags|__name__:desc", "production", "use"},
    {"-", "qx C|eq:a,contains:tags|__name__:desc", "production", SF4_M_F3},
    /* With `__name__` alone in the order, a composite carrying the array field joins only in the recorded shapes. With an
     * ordered field it joins like any other (2026-12-24, c_merge_two_composites_order_desc; was a refusal without a
     * recording). */
    {SF4_F1, "qx C|" SF4_Q_F1 "|__name__:desc", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,e:asc;composite qx C b:asc,e:asc", "qx C|" SF4_Q_F1 "|e:asc",
     "production", "merge qx C a:asc,tags:contains,e:asc ; qx C b:asc,e:asc"},
    /* the_disabled_name_direction_refusal_is_production_only */
    {SF4_F2, "qx C|eq:a|__name__:desc", "report", "assumed qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a|__name__:desc", "emulator", "use qx C a:asc,__name__:desc"},
    {"override qx a C:desc", "qx C|eq:a", "production", "missing qx C a:asc,__name__:asc"},
    {"override qx a C:desc", "qx C|eq:a|__name__:asc", "production", "missing qx C a:asc,__name__:asc"},
    {"override qx a C:desc", "qx C|eq:a", "emulator", "use qx C a:desc,__name__:asc"},
    {"override qx a C:desc", "qx C|eq:a|__name__:asc", "emulator", "use qx C a:desc,__name__:asc"},
    /* a_composite_repeating_a_field_is_a_one_member_merge */
    {"default qx -;composite qx C a:asc,a:asc,b:asc", "qx C|eq:a,eq:b", "production", "merge qx C a:asc,a:asc,b:asc"},
    {"default qx -;composite qx C a:asc,a:asc", "qx C|eq:a", "production", "missing"},
    /* merge_members_follow_composite_insertion_order */
    {"composite qx C a:asc,e:asc;composite qx C a:desc,e:asc;composite qx C b:asc,e:asc", "qx C|eq:a,eq:b|e:asc",
     "production", "merge qx C a:asc,e:asc ; qx C b:asc,e:asc"},
    {"composite qx C a:desc,e:asc;composite qx C a:asc,e:asc;composite qx C b:asc,e:asc", "qx C|eq:a,eq:b|e:asc",
     "production", "merge qx C a:desc,e:asc ; qx C b:asc,e:asc"},
    /* observation_2a_p5_uses_separate_shared_path_members_when_available */
    {"override qx tags C:contains;override qx a C:asc", "qx C|eq:a,eqarr:tags,contains:tags|__name__:asc", "production",
     "missing qx C tags:contains,a:asc,tags:asc,__name__:asc"},
    {"override qx tags C:contains;override qx a C:asc", "qx C|eqarr:tags,contains:tags|__name__:asc", "production",
     "missing qx C tags:contains,tags:asc,__name__:asc"},
    {"override qx tags C:contains;override qx a C:desc", "qx C|eq:a,eqarr:tags,contains:tags|__name__:asc", "production",
     "missing qx C tags:contains,a:asc,tags:asc,__name__:asc"},
    {"override qx tags C:contains;override qx a C:desc", "qx C|eqarr:tags,contains:tags|__name__:asc", "production",
     "missing qx C tags:contains,tags:asc,__name__:asc"},
    {"override qx tags C:contains;override qx a C:desc", "qx C|eqarr:tags,contains:tags", "production",
     "use qx C tags:contains,__name__:asc"},
    {"override qx tags C:contains;override qx a C:desc", "qx C|eqarr:tags,contains:tags|__name__:asc", "emulator",
     "use qx C tags:contains,__name__:asc"},
    {"override qx a C:desc;override qx tags C:contains", "qx C|eq:a,eqarr:tags,contains:tags|__name__:desc", "production",
     "missing"},
    {"-", "qx C|eq:a,eqarr:tags,contains:tags|__name__:asc", "production",
     "merge qx C tags:contains,__name__:asc ; qx C a:asc,__name__:asc ; qx C tags:asc,__name__:asc"},
    {"-", "qx C|eq:a,eqarr:tags,contains:tags|__name__:desc", "production",
     "merge qx C tags:contains,__name__:desc ; qx C a:desc,__name__:desc ; qx C tags:desc,__name__:desc"},
    {SF4_F1, "qx C|eq:a,eq:b,eqarr:tags,contains:tags", "production", "missing"},
    /* observation_2a_p1_refuses_group_and_equality_orders_under_production_rules */
    {"override qx a G:asc", "qx G|eq:a|__name__:desc", "production", "missing qx G a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a|a:desc", "production", "missing qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a|a:asc,__name__:desc", "production", "missing qx C a:asc,__name__:desc"},
    /* the_merges_keep_their_recorded_boundaries_and_member_order */
    {SF4_GROUP_F1, "qx G|" SF4_Q_F1, "production", "merge qx G a:asc,tags:contains ; qx G b:asc,__name__:asc"},
    {SF4_GROUP_F1, "qx G|" SF4_Q_F1 "|__name__:desc", "production",
     "missing qx G tags:contains,a:asc,b:asc,__name__:desc"},
    {SF4_GROUP_F1, "qx G|" SF4_Q_F1 "||count", "production", "missing"},
    {"-", "qx C|eq:a,any2:tags|__name__:desc", "production", "missing"},
    {"-", "qx C|eq:a,eq:b,eq:c,contains:tags|__name__:desc", "production",
     "merge qx C tags:contains,__name__:desc ; qx C a:desc,__name__:desc ; qx C b:desc,__name__:desc ; qx C "
     "c:desc,__name__:desc"},
    {"-", "qx C|eq:a,contains:tags", "production", "merge qx C a:asc,__name__:asc ; qx C tags:contains,__name__:asc"},
    /* the_single_equality_refusal_tests_the_whole_query: the neighbours of the recorded query keep the base answer */
    {SF4_F2, "qx C|isnan:a|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eqnull:a|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eqnan:a|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a,eq2:a|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a,eq:__name__|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|eq:a,lt:__name__|__name__:desc", "production", "use qx C a:asc,__name__:desc"},
    {SF4_F2, "qx C|or(eq:a,eq:b)|__name__:desc", "production", "served"},
    {SF4_F2, "qx C|eq:a|__name__:desc|count", "production", "missing qx C a:asc,__name__:desc"},
    /* the_single_equality_refusal_keeps_the_plan_when_a_composite_serves */
    {SF4_F2 ";composite qx C a:desc,__name__:desc", "qx C|eq:a|__name__:desc", "production",
     "use qx C a:asc,__name__:desc"},
    /* merge_b_keeps_to_the_recorded_query */
    {SF4_F1, "qx C|eq:a,eq:b,any2:tags", "production", "missing"},
    {SF4_F1, "qx C|or(and(" SF4_Q_F1 "),eq:c)", "production", "missing"},
    {SF4_F1, "qx C|" SF4_Q_F1 "||count1", "production", "missing"},
    {SF4_F1, "qx C|" SF4_Q_F1 "|__name__:asc|count", "production", "missing"},
    {SF4_F1, "qx C|eq:a,eq:b,containsany:tags|__name__:asc", "production", "missing"},
    {SF4_F1 ";override qx b -;composite qx C b:asc,__name__:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,e:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {"override qx tags -;composite qx C tags:contains", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_F1, "qx C|" SF4_Q_F1, "production", "merge"},
    /* merge_a_keeps_to_the_recorded_query */
    {"override qx a -;composite qx C a:asc,__name__:desc", "qx C|eq:a,contains:tags|__name__:desc", "production",
     "merge qx C tags:contains,__name__:desc ; qx C a:asc,__name__:desc"},
    {"override qx a -;composite qx C a:asc,__name__:desc", "qx C|eq:a,contains:tags|__name__:asc", "production",
     "missing qx C tags:contains,a:asc,__name__:asc"},
    {"override qx a -;composite qx C a:asc,__name__:desc", "qx C|eq:a,containsany:tags|__name__:desc", "production",
     "missing qx C a:asc,tags:contains,__name__:desc"},
    {"-", "qx C|or(and(eq:a,contains:tags),eq:b)|__name__:desc", "production", "missing"},
    {"-", "qx C|eq:a,contains:tags,eq:__name__|__name__:desc", "production", "missing"},
    {"-", "qx C|eq:a,contains:tags,eq2:a|__name__:desc", "production", "missing"},
    {"-", "qx C|eq:a,contains:tags|__name__:desc", "production", "merge"},
    /* the_canonical_forms_of_the_recorded_queries_reach_the_overrides, the_probed_canonical_forms_reach_the_overrides */
    {SF4_F2, "qx C|eq:a,eq:a|__name__:desc", "production", "missing"},
    {SF4_F2, "qx C|or(eq:a)|__name__:desc", "production", "missing"},
    {SF4_F1, "qx C|" SF4_Q_F1 "|__name__:asc", "production", SF4_M_F1},
    {SF4_F2, "qx C|and(eq:a,eq:a)|__name__:desc", "production", "missing"},
    {SF4_F2, "qx C|or(eq:a,eq:a)|__name__:desc", "production", "missing"},
    {SF4_F2, "qx C|and(and(eq:a))|__name__:desc", "production", "missing"},
    {SF4_F2, "qx C|and(eq:a,and())|__name__:desc", "production", "missing"},
    {"-", "qx C|or(and(eq:a,contains:tags))|__name__:desc", "production", SF4_M_F3},
    {"-", "qx C|and(eq:a,eq:a,contains:tags)|__name__:desc", "production", SF4_M_F3},
    {SF4_F1, "qx C|or(and(" SF4_Q_F1 "))", "production", SF4_M_F1},
    /* observation_2a_p6_enabling_contains_preserves_the_carrier_merge */
    {"override qx a -;override qx tags C:contains;composite qx C a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     SF4_M_F1},
    /* merge_b_serves_with_two_collection_carriers_or_one_group_carrier */
    {SF4_GROUP_F1, "qx C|" SF4_Q_F1, "production", "served"},
    {SF4_GROUP_F1, "qx C|" SF4_Q_F1 "||count", "production", "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    {"override qx tags -;override qx b C:asc,G:asc;composite qx G a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    {"override qx a -;override qx b C:asc,G:asc;composite qx G a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    {SF4_F1 ";composite qx C b:asc,tags:contains", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_TWO, "qx C|" SF4_Q_F1, "production", SF4_M_TWO},
    {SF4_TWO, "qx C|" SF4_Q_F1 "||count", "production", SF4_M_TWO},
    {SF4_TWO, "qx C|" SF4_Q_F1, "report", SF4_M_TWO},
    {SF4_TWO, "qx C|" SF4_Q_F1 "||count", "report", SF4_M_TWO},
    {SF4_TWO, "qx C|" SF4_Q_F1 "|__name__:desc", "production", "missing"},
    {SF4_TWO, "qx C|eq:a,eq:b,containsany:tags", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,b:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     "use qx C a:asc,b:asc,tags:contains"},
    /* collection_members_do_not_serve_the_group_merge */
    {SF4_F1, "qx G|" SF4_Q_F1, "production", "missing"},
    {"-", "qx G|eq:a,contains:tags|__name__:desc", "production", "missing"},
    /* merge_b_prefers_the_descending_prefix_and_requires_its_name_direction */
    {SF4_DESC_PREFIX, "qx C|" SF4_Q_F1, "production",
     "merge qx C a:desc,tags:contains,__name__:asc ; qx C b:asc,__name__:asc"},
    {SF4_DESC_PREFIX, "qx C|" SF4_Q_F1 "||count", "production", "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    {SF4_DESC_PREFIX, "qx C|eq:a,contains:tags|__name__:desc", "production",
     "missing qx C tags:contains,a:asc,__name__:desc"},
    {SF4_DESC_PREFIX, "qx C|eq:a,contains:tags|__name__:desc", "emulator", "use"},
    {SF4_DESC_PREFIX, "qx C|" SF4_Q_F1 "|__name__:desc", "production", "missing"},
    {SF4_MIXED_PREFIX, "qx C|" SF4_Q_F1, "production",
     "merge qx C a:desc,tags:contains,__name__:asc ; qx C b:asc,__name__:asc"},
    {SF4_MIXED_PREFIX, "qx C|" SF4_Q_F1 "||count", "production", SF4_M_F1},
    {SF4_MIXED_PREFIX, "qx C|eq:a,contains:tags|__name__:desc", "production",
     "missing qx C tags:contains,a:asc,__name__:desc"},
    {SF4_MIXED_PREFIX, "qx C|eq:a,contains:tags|__name__:desc", "emulator", "use"},
    {SF4_MIXED_PREFIX, "qx C|" SF4_Q_F1 "|__name__:desc", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,__name__:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx C a:asc,tags:contains,__name__:asc ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,__name__:desc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:desc,tags:contains,__name__:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    /* merge_b_accepted_generalisations_are_pinned */
    {"override qx a -;override qx tags C:asc,C:desc;composite qx C a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     SF4_M_F1},
    {"override qx a -;override qx tags G:contains;composite qx C a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     SF4_M_F1},
    {SF4_EX_A_TAGS ";composite qx C a:asc,b:asc,tags:contains", "qx C|" SF4_Q_F1 ",eq:c", "production",
     "merge qx C a:asc,b:asc,tags:contains ; qx C c:asc,__name__:asc"},
    /* group_ordered_composite_refuses_only_the_recorded_collection_reads */
    {SF4_GROUP_ORDERED, "qx C|eq:a|__name__:desc", "production", "missing qx C a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx C|eq:a|__name__:desc", "emulator", "use qx G a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx G|eq:a|__name__:desc", "production", "use qx G a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx C|eq:a|__name__:desc|count", "production", "use qx G a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx C||a:asc,__name__:desc", "production", "missing qx C a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx C||a:asc,__name__:desc", "emulator", "use qx G a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx G||a:asc,__name__:desc", "production", "use qx G a:asc,__name__:desc"},
    {SF4_GROUP_ORDERED, "qx C||a:asc,__name__:desc|count", "production", "use qx G a:asc,__name__:desc"},
    /* wide_carrier_refusal_suggests_the_array_field_first */
    {"override qx a -;override qx b -;override qx tags -;composite qx C a:asc,b:asc,tags:contains", SF4_WIDE_Q,
     "production", "missing qx C tags:contains,a:asc,b:asc,c:asc,__name__:desc"},
    {"override qx a -;override qx b -;override qx tags -;composite qx C a:asc,b:asc,tags:contains", SF4_WIDE_Q "|count1",
     "production", SF4_WIDE_EQ_FIRST},
    /* shared_ascending_refusal_is_collection_only_and_ignores_unrelated_composites */
    {"override qx tags C:contains,G:contains;composite qx C a:asc,b:asc", "qx C|eqarr:tags,contains:tags|__name__:asc",
     "production", "missing qx C tags:contains,tags:asc,__name__:asc"},
    {"override qx tags C:contains,G:contains;composite qx C a:asc,b:asc", "qx G|eqarr:tags,contains:tags|__name__:asc",
     "production", "use qx G tags:contains,__name__:asc"},
    /* shared_ascending_refusal_leaves_a_count_at_its_base_answer */
    {"override qx tags C:contains", "qx C|eqarr:tags,contains:tags|__name__:asc", "production", "missing"},
    {"override qx tags C:contains", "qx C|eqarr:tags,contains:tags|__name__:asc|count", "production", "!missing"},
    /* descending_member_refusal_requires_a_read_and_both_exemptions */
    {SF4_DESC_PREFIX, "qx C|eq:a,contains:tags|__name__:desc|count", "production", "use qx C a:desc,tags:contains"},
    {"override qx a -;override qx tags C:contains;composite qx C a:desc,tags:contains",
     "qx C|eq:a,contains:tags|__name__:desc", "production", "use qx C a:desc,tags:contains"},
    /* unordered_pair_carrier_excludes_counts_with_singleton_array_contains_any */
    {"override qx a -;composite qx C a:asc,tags:contains", "qx C|eq:a,eq:b,containsany:tags||count", "production",
     "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    /* group_carrier_with_a_descending_alternative_keeps_the_base_refusal */
    {"composite qx G a:asc,tags:contains;composite qx G a:desc,tags:contains;override qx b G:asc", "qx G|" SF4_Q_F1,
     "production", "missing qx G a:asc,b:asc,tags:contains,__name__:asc"},
    /* another_collection_id_preserves_the_recorded_group_plan */
    {"composite qx G a:asc,tags:contains;composite other G c:asc,e:asc;" SF4_EX_A_TAGS ";override qx b C:asc,G:asc",
     "qx G|" SF4_Q_F1, "production", "merge qx G a:asc,tags:contains ; qx G b:asc,__name__:asc"},
    /* extra_group_carrier_with_an_unnamed_suffix_refuses_q9_and_q11 */
    {"composite qx G a:asc,tags:contains;composite qx G b:asc,tags:contains,c:asc;" SF4_EX_A_TAGS
     ";override qx b C:asc,G:asc",
     "qx G|" SF4_Q_F1, "production", "missing qx G a:asc,b:asc,tags:contains,__name__:asc"},
    {"composite qx G a:asc,tags:contains;composite qx G b:asc,tags:contains,c:asc;" SF4_EX_A_TAGS
     ";override qx b C:asc,G:asc",
     "qx C|" SF4_Q_F1, "production", "missing qx C a:asc,b:asc,tags:contains,__name__:asc"},
    /* shared_path_with_builtin_equality_modes_keeps_the_base_merge */
    {"override qx tags C:contains", "qx C|eq:a,eqarr2:tags,contains:tags|__name__:asc", "production",
     "merge qx C a:asc,__name__:asc ; qx C tags:contains,__name__:asc"},
    /* reverse_automatic_array_first_requires_a_missing_plan */
    {"override qx a -;composite qx C a:asc,__name__:desc;composite qx C a:asc,tags:contains,__name__:asc",
     "qx C|eq:a,contains:tags|__name__:asc", "production", "use qx C a:asc,tags:contains,__name__:asc"},
    /* wide_carrier_array_first_checks_member_mode_prefix_and_remainder */
    {"override qx a -;override qx b -;override qx tags -;composite qx C a:asc,b:asc,tags:asc", SF4_WIDE_Q, "production",
     SF4_WIDE_EQ_FIRST},
    {"override qx a -;override qx b -;override qx tags -;composite qx C a:asc,tags:contains", SF4_WIDE_Q, "production",
     SF4_WIDE_EQ_FIRST},
    {"override qx a -;override qx b -;override qx tags -;composite qx C a:desc,b:asc,tags:contains", SF4_WIDE_Q,
     "production", SF4_WIDE_EQ_FIRST},
    {"override qx b -;override qx tags -;composite qx C a:asc,b:asc,tags:contains", SF4_WIDE_Q, "production",
     SF4_WIDE_EQ_FIRST},
    {"override qx a -;override qx b -;override qx c -;override qx tags -;composite qx C a:asc,b:asc,tags:contains",
     SF4_WIDE_Q, "production", SF4_WIDE_EQ_FIRST},
    /* group_pair_array_first_requires_a_missing_plan */
    {"override qx b G:asc;composite qx G a:asc,tags:contains;composite qx G a:asc,b:asc,tags:contains,__name__:desc",
     "qx G|" SF4_Q_F1 "|__name__:desc", "production", "use qx G a:asc,b:asc,tags:contains,__name__:desc"},
    /* index_missing_report.rs: report_mode_serves_a_query_production_refuses_and_names_the_same_index,
     * report_mode_keeps_production_merges_where_the_emulator_policy_assumes */
    {"-", "tasks C|eq:done,gt:owner", "production", "missing tasks C done:asc,owner:asc,__name__:asc"},
    {"-", "tasks C|eq:done,gt:owner", "report", "assumed tasks C done:asc,owner:asc,__name__:asc"},
    {"-", "tasks C|eq:state,eq:owner", "report", "merge"},
    {"-", "tasks C|eq:state,eq:owner", "emulator", "assumed"},
};

/* Reference `tests/index_merge_lean_corpus.rs`, the unit tests after the corpus (the recorded production verdicts
 * F1/F2/F3, observation 2a, rulings 9 to 13), and the first two tests of `index_missing_report.rs`. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_rows(void) {
  size_t failures = 0U;
  for (size_t i = 0U; i < sizeof(k_sf4_rows) / sizeof(k_sf4_rows[0]); i++) {
    const sf4_row_t *r = &k_sf4_rows[i];
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    char got[1024];
    sf4_decide(&a, r->set, r->query, r->policy, got, sizeof(got));
    if (!sf4_matches(r->expect, got)) {
      fprintf(stderr, "index row %zu [%s] %s (%s):\n  want: %s\n  got:  %s\n", i, r->set, r->query, r->policy, r->expect, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  CHECK(failures == 0U);

  /* merge_b_prefers_the_descending_prefix_and_requires_its_name_direction: once a composite serves the reversed
   * query alone, production answers what the emulator policy answered before it was added. */
  static const char *const k_sets[2] = {SF4_DESC_PREFIX, SF4_MIXED_PREFIX};
  for (size_t i = 0U; i < 2U; i++) {
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    char base[1024], got[1024], extended[512];
    sf4_decide(&a, k_sets[i], "qx C|eq:a,contains:tags|__name__:desc", "emulator", base, sizeof(base));
    snprintf(extended, sizeof(extended), "%s;composite qx C a:desc,tags:contains,__name__:desc", k_sets[i]);
    sf4_decide(&a, extended, "qx C|eq:a,contains:tags|__name__:desc", "production", got, sizeof(got));
    CHECK(sf4_starts(base, "use ") && strcmp(base, got) == 0);
    femu_arena_destroy(&a);
  }
}

/* --- The position of the array field, and of the equality fields, within an index's prefix --- */

#define SF4_POSTS "default qx -;composite qx C "
#define SF4_POSTS_Q(member) "qx C|" member ",eq:owner|createdAt:desc"
#define SF4_VEC(filters) "qx C|" filters "|||emb"
#define SF4_ORDERED_Q(member) "qx C|" member ",eq:a,eq:b|createdAt:desc"
#define SF4_REST_B "composite qx C b:asc,createdAt:desc"

/* An index serves the equalities and the array field in any order of its prefix. Every automatic index is disabled where
 * the composite must decide alone. */
static const sf4_row_t k_sf4_prefix_rows[] = {
    /* the reported query: the array field first, in the middle, last */
    {SF4_POSTS "tags:contains,owner:asc,createdAt:desc", SF4_POSTS_Q("any2:tags"), "production",
     "use qx C tags:contains,owner:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production",
     "use qx C tags:contains,owner:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "report", "use"},
    {SF4_POSTS "owner:asc,tags:contains,createdAt:desc", SF4_POSTS_Q("any2:tags"), "production",
     "use qx C owner:asc,tags:contains,createdAt:desc"},
    {SF4_POSTS "owner:asc,tags:contains,a:desc,createdAt:desc", SF4_POSTS_Q("eq:a,contains:tags"), "production",
     "use qx C owner:asc,tags:contains,a:desc,createdAt:desc"},
    /* the array field after an ordered field, twice, not asked for, absent, or another one */
    {SF4_POSTS "owner:asc,createdAt:desc,tags:contains", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,owner:asc,tags:contains,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,tags:contains,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,owner:asc,createdAt:desc", "qx C|eq:owner|createdAt:desc", "production", "missing"},
    {SF4_POSTS "owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "labels:contains,owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:asc,owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    /* a repeated equality, an equality the query lacks, a missing equality, the other direction */
    {SF4_POSTS "tags:contains,owner:asc,owner:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,owner:asc,owner:asc,createdAt:desc", SF4_POSTS_Q("eq:a,contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,createdAt:desc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,owner:asc,createdAt:asc", SF4_POSTS_Q("contains:tags"), "production", "missing"},
    /* an equality on the array field itself: the ordered and the contains entry are two fields */
    {SF4_POSTS "tags:contains,tags:asc,e:asc", "qx C|eqarr:tags,contains:tags|e:asc", "production",
     "use qx C tags:contains,tags:asc,e:asc"},
    {SF4_POSTS "tags:contains,tags:contains,e:asc", "qx C|eqarr:tags,contains:tags|e:asc", "production", "missing"},
    /* scopes */
    {"default qx -;composite qx G tags:contains,owner:asc,createdAt:desc", "qx G|contains:tags,eq:owner|createdAt:desc",
     "production", "use qx G tags:contains,owner:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,owner:asc,createdAt:desc", "qx G|contains:tags,eq:owner|createdAt:desc", "production", "missing"},
    /* the index a recorded console link names (the array field first) serves its query once created */
    {SF4_DESC_PREFIX ";composite qx C tags:contains,a:asc,__name__:desc", "qx C|eq:a,contains:tags|__name__:desc", "production",
     "use"},
    {"override qx a -;composite qx C a:asc,__name__:desc;composite qx C tags:contains,a:asc,__name__:asc",
     "qx C|eq:a,contains:tags|__name__:asc", "production", "use qx C tags:contains,a:asc,__name__:asc"},
    {SF4_GROUP_F1 ";composite qx G tags:contains,a:asc,b:asc,__name__:desc", "qx G|" SF4_Q_F1 "|__name__:desc", "production",
     "use qx G tags:contains,a:asc,b:asc,__name__:desc"},
    /* the implied `__name__` follows an ordered last field, and is ascending after the array field */
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc", "qx C|eq:a,contains:tags", "production",
     "use qx C tags:contains,a:asc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc", "qx C|eq:a,contains:tags|__name__:desc", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:desc", "qx C|eq:a,contains:tags|__name__:desc", "production",
     "use qx C tags:contains,a:desc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:desc", "qx C|eq:a,contains:tags", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:desc,__name__:asc", "qx C|eq:a,contains:tags", "production",
     "use qx C tags:contains,a:desc,__name__:asc"},
    {SF4_EX_A_TAGS ";override qx b -;composite qx C a:desc,tags:contains,b:asc", "qx C|" SF4_Q_F1, "production",
     "use qx C a:desc,tags:contains,b:asc"},
    /* the recorded carrier merges do not depend on where the carrier holds the array field */
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx C tags:contains,a:asc ; qx C b:asc,__name__:asc"},
    {"composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx C tags:contains,a:asc ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1 "||count", "production",
     "merge qx C tags:contains,a:asc ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc,__name__:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx C tags:contains,a:asc,__name__:asc ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,b:asc", "qx C|" SF4_Q_F1 ",eq:c", "production",
     "merge qx C a:asc,tags:contains,b:asc ; qx C c:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";override qx b -;composite qx C tags:contains,a:asc;composite qx C tags:contains,b:asc", "qx C|" SF4_Q_F1,
     "production", "merge qx C tags:contains,b:asc ; qx C tags:contains,a:asc"},
    {SF4_EX_A_TAGS ";override qx b -;composite qx C a:asc,tags:contains;composite qx C tags:contains,b:asc", "qx C|" SF4_Q_F1,
     "production", "merge qx C tags:contains,b:asc ; qx C a:asc,tags:contains"},
    {SF4_EX_A_TAGS ";override qx b C:asc,G:asc;composite qx G tags:contains,a:asc", "qx G|" SF4_Q_F1, "production",
     "merge qx G tags:contains,a:asc ; qx G b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";override qx b C:asc,G:asc;composite qx G tags:contains,a:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx G tags:contains,a:asc ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1 "|__name__:desc", "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:desc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc,e:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";override qx b -;composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    /* a carrier of the recorded form keeps serving next to one that holds the array field first, whatever their order */
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains;composite qx C tags:contains,a:asc", "qx C|" SF4_Q_F1, "production",
     "merge qx C a:asc,tags:contains ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,b:asc;composite qx C a:asc,tags:contains", "qx C|" SF4_Q_F1, "production",
     "merge qx C a:asc,tags:contains ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains;composite qx C tags:contains,b:desc", "qx C|" SF4_Q_F1, "production",
     "merge qx C a:asc,tags:contains ; qx C b:asc,__name__:asc"},
    {SF4_EX_A_TAGS ";composite qx C a:desc,tags:contains;composite qx C tags:contains,a:asc;composite qx C e:asc,b:asc",
     "qx C|" SF4_Q_F1, "production", "merge qx C tags:contains,a:asc ; qx C b:asc,__name__:asc"},
    /* two carriers of one form stay ambiguous, as recorded for the array field last */
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains;composite qx C b:asc,tags:contains", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc;composite qx C tags:contains,b:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    /* a carrier that repeats an equality is not an index production can hold */
    {SF4_EX_A_TAGS ";composite qx C a:asc,tags:contains,a:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C tags:contains,a:asc,a:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    {SF4_EX_A_TAGS ";composite qx C a:asc,a:asc,tags:contains", "qx C|" SF4_Q_F1, "production", "missing"},
    /* an index with the array field alone in its prefix is no carrier */
    {SF4_EX_A_TAGS ";composite qx C tags:contains,e:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    /* c_merge_two_composites_order_desc (2026-12-24, HTTP 200): with an ordered field, a composite that carries the array
     * field at any position of its prefix joins the composites of the other equalities */
    {"composite qx C tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "merge qx C tags:contains,a:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "merge qx C tags:contains,a:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "report", "merge"},
    {SF4_POSTS "a:asc,tags:contains,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "merge qx C a:asc,tags:contains,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "a:asc,tags:contains,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("containsany:tags"), "production",
     "merge qx C a:asc,tags:contains,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("any2:tags"), "production",
     "merge qx C tags:contains,a:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "a:asc,tags:contains,c:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("eq:c,contains:tags"), "production",
     "merge qx C a:asc,tags:contains,c:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,createdAt:desc;composite qx C a:asc,b:asc,createdAt:desc", SF4_ORDERED_Q("contains:tags"),
     "production", "merge qx C a:asc,b:asc,createdAt:desc ; qx C tags:contains,createdAt:desc"},
    {SF4_POSTS "tags:contains,createdAt:desc;composite qx C a:asc,createdAt:desc", "qx C|eq:a,contains:tags|createdAt:desc",
     "production", "merge qx C tags:contains,createdAt:desc ; qx C a:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,a:desc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "merge"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc,__name__:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "merge"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;composite qx C tags:contains,b:asc,createdAt:desc",
     SF4_ORDERED_Q("contains:tags"), "production",
     "merge qx C tags:contains,a:asc,createdAt:desc ; qx C tags:contains,b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,a:asc,e:asc;composite qx C b:asc,e:asc", "qx C|" SF4_Q_F1 ",gt:e", "production",
     "merge qx C tags:contains,a:asc,e:asc ; qx C b:asc,e:asc"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags") "|count", "production", "merge"},
    {SF4_POSTS "tags:contains,a:asc,e:asc;composite qx C b:asc,e:asc", "qx C|" SF4_Q_F1 "||sum:e", "production", "merge"},
    {"default qx -;composite qx G tags:contains,a:asc,createdAt:desc;composite qx G b:asc,createdAt:desc",
     "qx G|eq:a,eq:b,contains:tags|createdAt:desc", "production",
     "merge qx G tags:contains,a:asc,createdAt:desc ; qx G b:asc,createdAt:desc"},
    /* the carrier's or the other member's direction, name direction or scope is wrong */
    {SF4_POSTS "tags:contains,a:asc,createdAt:asc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;composite qx C b:asc,createdAt:asc", SF4_ORDERED_Q("contains:tags"),
     "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc,__name__:asc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, "qx G|eq:a,eq:b,contains:tags|createdAt:desc", "production",
     "missing"},
    /* the array field after the ordered field, twice, unordered, absent, or unasked; a repeated equality */
    {SF4_POSTS "a:asc,createdAt:desc,tags:contains;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,tags:contains,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
     "missing"},
    {SF4_POSTS "tags:contains,a:asc,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, "qx C|eq:a,eq:b|createdAt:desc", "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc", SF4_ORDERED_Q("contains:tags"), "production", "missing"},
    {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "emulator", "assumed"},
    /* an equality and `array-contains` on one path: each needs a member of its own kind */
    {SF4_POSTS "tags:contains,createdAt:desc;" SF4_REST_B, "qx C|eqarr:tags,eq:b,contains:tags|createdAt:desc", "production",
     "missing"},
    {SF4_POSTS "tags:asc,createdAt:desc;" SF4_REST_B, "qx C|eqarr:tags,eq:b,contains:tags|createdAt:desc", "production",
     "missing"},
    {SF4_POSTS "tags:contains,createdAt:desc;composite qx C tags:asc,createdAt:desc;" SF4_REST_B,
     "qx C|eqarr:tags,eq:b,contains:tags|createdAt:desc", "production",
     "merge qx C tags:contains,createdAt:desc ; qx C tags:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:contains,tags:asc,createdAt:desc;" SF4_REST_B, "qx C|eqarr:tags,eq:b,contains:tags|createdAt:desc",
     "production", "merge qx C tags:contains,tags:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
    {SF4_POSTS "tags:asc,createdAt:desc", "qx C|eqarr:tags,contains:tags|createdAt:desc", "production", "missing"},
    {SF4_POSTS "tags:contains,createdAt:desc", "qx C|eqarr:tags,contains:tags|createdAt:desc", "production", "missing"},
    /* a field ordered after `__name__` still keeps the automatic indexes out of the merge */
    {"", "qx C|" SF4_Q_F1 "|__name__:asc", "production",
     "merge qx C a:asc,__name__:asc ; qx C b:asc,__name__:asc ; qx C tags:contains,__name__:asc"},
    {"", "qx C|" SF4_Q_F1 "|__name__:asc,e:asc", "production", "missing"},
    /* `__name__` alone in the order keeps the recorded answers: a composite that serves the array field without an ordered
     * field is no member outside the recorded shapes */
    {SF4_POSTS "tags:contains,a:asc;composite qx C b:asc", "qx C|" SF4_Q_F1, "production", "missing"},
    /* a vector search: the prefilter's ASCENDING equalities in any order, the array field anywhere before the vector
     * (production refuses DESCENDING equalities on vector indexes: 2026-12-24 observation) */
    {"composite qx C b:asc,a:asc,emb:vector2", SF4_VEC("eq:a,eq:b"), "production", "use qx C b:asc,a:asc,emb:vector"},
    {"composite qx C a:asc,b:asc,emb:vector2", SF4_VEC("eq:b,eq:a"), "production", "use qx C a:asc,b:asc,emb:vector"},
    {"composite qx C a:desc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C tags:contains,a:asc,emb:vector2", SF4_VEC("eq:a,contains:tags"), "production",
     "use qx C tags:contains,a:asc,emb:vector"},
    {"composite qx C a:asc,tags:contains,emb:vector2", SF4_VEC("eq:a,contains:tags"), "production",
     "use qx C a:asc,tags:contains,emb:vector"},
    {"composite qx C b:asc,a:asc,e:asc,emb:vector2", SF4_VEC("eq:a,eq:b,gt:e"), "production",
     "use qx C b:asc,a:asc,e:asc,emb:vector"},
    {"composite qx C a:asc,__name__:asc,emb:vector2", SF4_VEC("eq:a"), "production", "use qx C a:asc,__name__:asc,emb:vector"},
    {"composite qx C __name__:asc,a:asc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C a:asc,__name__:desc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C a:asc,emb:vector3", SF4_VEC("eq:a"), "production", "missing qx C a:asc,emb:vector"},
    {"composite qx C emb:vector2,a:asc", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx G a:asc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite other C a:asc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C a:asc,a:asc,emb:vector2", SF4_VEC("eq:a,eq:b"), "production", "missing"},
    {"composite qx C a:asc,a:asc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C a:asc,b:asc,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C a:contains,emb:vector2", SF4_VEC("eq:a"), "production", "missing"},
    {"composite qx C tags:asc,emb:vector2", SF4_VEC("contains:tags"), "production", "missing"},
    {"composite qx C e:asc,a:asc,emb:vector2", SF4_VEC("eq:a,gt:e"), "production", "missing"},
    {"composite qx C a:asc,e:desc,emb:vector2", SF4_VEC("eq:a,gt:e"), "production", "missing"},
};

static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_prefix_rows(void) {
  size_t failures = 0U;
  for (size_t i = 0U; i < sizeof(k_sf4_prefix_rows) / sizeof(k_sf4_prefix_rows[0]); i++) {
    const sf4_row_t *r = &k_sf4_prefix_rows[i];
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    char got[1024];
    sf4_decide(&a, r->set, r->query, r->policy, got, sizeof(got));
    if (!sf4_matches(r->expect, got)) {
      fprintf(stderr, "prefix row %zu [%s] %s (%s):\n  want: %s\n  got:  %s\n", i, r->set, r->query, r->policy, r->expect, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  CHECK(failures == 0U);

  /* An index that serves the query leaves nothing to report, so `--write-missing-indexes` adds no second one. */
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  sf4_set_t set;
  sf4_query_t q;
  femu_fs_plan_t plan;
  sf4_set_parse(&a, &set, SF4_POSTS "tags:contains,owner:asc,createdAt:desc");
  sf4_query_parse(&a, &q, SF4_POSTS_Q("any2:tags"));
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT, &plan);
  CHECK(plan.kind == FEMU_FS_PLAN_USE_INDEX && plan.missing_count == 0U && plan.scan_count == 2U);

  /* The index a requirement names: its first two fields in any order, `e` and the implied `__name__` in their places. */
  static const struct {
    const char *index;
    bool answers;
  } k_answers[] = {
      {"qx C a:asc,tags:contains,e:asc", true},   {"qx C tags:contains,a:asc,e:asc", true},
      {"qx C tags:contains,a:desc,e:asc", true},  {"qx C tags:contains,a:asc,e:asc,__name__:asc", true},
      {"qx C tags:contains,e:asc,a:asc", false},  {"qx C tags:contains,a:asc,e:desc", false},
      {"qx C a:asc,a:asc,e:asc", false},          {"qx C tags:contains,tags:contains,e:asc", false},
      {"qx C tags:asc,a:asc,e:asc", false},       {"qx C tags:contains,a:asc", false},
      {"qx G tags:contains,a:asc,e:asc", true},   {"other C tags:contains,a:asc,e:asc", false},
      {"qx C tags:contains,a:asc,e:asc,__name__:desc", false},
  };
  const femu_fs_index_def_t *requirement = sf4_index(&a, "qx C a:asc,tags:contains,e:asc,__name__:asc");
  for (size_t i = 0U; i < sizeof(k_answers) / sizeof(k_answers[0]); i++) {
    CHECK(femu_fs_index_answers(sf4_index(&a, k_answers[i].index), requirement, 2U) == k_answers[i].answers);
  }
  /* Collection index cannot answer a collection-group requirement. */
  const femu_fs_index_def_t *group_req = sf4_index(&a, "qx G a:asc,tags:contains,e:asc,__name__:asc");
  CHECK(!femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:asc,e:asc"), group_req, 2U));
  CHECK(femu_fs_index_answers(sf4_index(&a, "qx G tags:contains,a:asc,e:asc"), group_req, 2U));
  /* With only orderBy fields, scope coverage remains directional and identity stays exact. */
  const femu_fs_index_def_t *group_order = sf4_index(&a, "qx G a:asc,e:desc");
  const femu_fs_index_def_t *collection_order = sf4_index(&a, "qx C a:asc,e:desc");
  CHECK(femu_fs_index_answers(group_order, collection_order, 0U));
  CHECK(!femu_fs_index_same_with_implied_name(group_order, collection_order));
  CHECK(!femu_fs_index_answers(collection_order, group_order, 0U));
  /* Vector index answers: equalities in any order (ASC only), CONTAINS anywhere in prefix, exact scope and dimension. */
  const femu_fs_index_def_t *vec_req = sf4_index(&a, "qx C a:asc,tags:contains,emb:vector2");
  CHECK(femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:asc,emb:vector2"), vec_req, 2U));
  CHECK(!femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:desc,emb:vector2"), vec_req, 2U));
  CHECK(!femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:asc,emb:vector3"), vec_req, 2U));
  CHECK(!femu_fs_index_answers(sf4_index(&a, "qx G tags:contains,a:asc,emb:vector2"), vec_req, 2U));
  /* With no ordered field, `__name__` alone follows the prefix: a descending equality at the end turns it around. */
  requirement = sf4_index(&a, "qx C a:asc,tags:contains,__name__:asc");
  CHECK(femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:asc"), requirement, 2U));
  CHECK(!femu_fs_index_answers(sf4_index(&a, "qx C tags:contains,a:desc"), requirement, 2U));
  CHECK(!femu_fs_index_same_with_implied_name(sf4_index(&a, "qx C tags:contains,a:asc"), requirement));
  femu_arena_destroy(&a);
}

static bool sf4_is(const char *a, const char *b) { return strcmp(a, b) == 0; }

static size_t sf4_prefix_field(char *out, size_t cap, size_t n, const char *field) {
  if (n > 0U && out[n - 1U] != ' ') n = sf4_put(out, cap, n, ",");
  return sf4_put(out, cap, n, field);
}

/* The rows of verification/pict/firestore-index-prefix.pict: the index and the query are built from the row, and the
 * verdict is the rule stated over the row's factors. Every automatic index is disabled, so the composite decides. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_prefix_pict(void) {
  FILE *fp = fopen("verification/pict/firestore-index-prefix.tsv", "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U, rows = 0U, failures = 0U, served = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (rows++ == 0U) {
      CHECK(strcmp(line, "MEMBER\tEQ\tPOS\tEQ_ORDER\tEQ_DIR\tORDER\tSUFFIX\tNAME\tSCOPE\tKIND") == 0);
      continue;
    }
    char *f[10];
    CHECK(sf4_split(line, '\t', f, 10U) == 10U);
    const char *member = f[0], *pos = f[2], *order = f[5], *suffix = f[6], *name = f[7], *scope = f[8], *kind = f[9];
    size_t eq = (size_t)strtoul(f[1], NULL, 10);
    bool reversed = sf4_is(f[3], "reversed"), last_desc = sf4_is(f[4], "desc");
    bool wanted = !sf4_is(member, "none"), nearest = sf4_is(kind, "nearest");
    bool ordered = !sf4_is(order, "none"), order_desc = sf4_is(order, "desc");
    /* The scan order of `__name__`: the last ordered field's; a nearest search keeps it ascending. */
    bool name_desc = order_desc && !nearest;

    char set[256], query[256];
    bool index_group = sf4_is(scope, "group_index");
    size_t n = (size_t)snprintf(set, sizeof(set), "default qx -;composite qx %s ", index_group ? "G" : "C");
    bool first = sf4_is(pos, "first"), doubled = sf4_is(pos, "doubled");
    if (first || doubled) n = sf4_prefix_field(set, sizeof(set), n, "tags:contains");
    for (size_t i = 0U; i < eq; i++) {
      char field[16];
      snprintf(field, sizeof(field), "%s:%s", eq == 1U || (i == 0U) != reversed ? "a" : "b", i + 1U == eq && last_desc ? "desc" : "asc");
      n = sf4_prefix_field(set, sizeof(set), n, field);
      if (i == 0U && sf4_is(pos, "middle")) n = sf4_prefix_field(set, sizeof(set), n, "tags:contains");
    }
    if (sf4_is(pos, "last") || doubled) n = sf4_prefix_field(set, sizeof(set), n, "tags:contains");
    if (ordered && !sf4_is(suffix, "missing")) {
      bool desc = order_desc != sf4_is(suffix, "wrong_direction");
      n = sf4_prefix_field(set, sizeof(set), n, desc ? "e:desc" : "e:asc");
    }
    if (sf4_is(pos, "after_order")) n = sf4_prefix_field(set, sizeof(set), n, "tags:contains");
    if (!sf4_is(name, "implied")) {
      bool desc = name_desc != sf4_is(name, "opposite");
      n = sf4_prefix_field(set, sizeof(set), n, desc ? "__name__:desc" : "__name__:asc");
    }
    if (nearest) n = sf4_prefix_field(set, sizeof(set), n, "emb:vector2");
    bool empty = set[n - 1U] == ' ';

    /* The query names the equalities in the other order than the index. */
    const char *equalities = eq == 0U ? "" : eq == 1U ? ",eq:a" : reversed ? ",eq:a,eq:b" : ",eq:b,eq:a";
    const char *array = !wanted ? "" : sf4_is(member, "any") ? ",containsany:tags" : ",contains:tags";
    char filters[128];
    snprintf(filters, sizeof(filters), "%s%s%s", equalities, array, sf4_is(order, "range") ? ",gt:e" : "");
    snprintf(query, sizeof(query), "qx %s|%s|%s|%s|%s", sf4_is(scope, "collection_index") ? "G" : "C",
             filters[0] == ',' ? filters + 1 : filters, sf4_is(order, "asc") ? "e:asc" : order_desc ? "e:desc" : "",
             sf4_is(kind, "count") ? "count" : "", nearest ? "emb" : "");

    bool in_prefix = wanted ? first || sf4_is(pos, "middle") || sf4_is(pos, "last") : sf4_is(pos, "absent");
    bool scope_ok = sf4_is(scope, "same") || (index_group && !nearest);
    /* With no ordered field, the implied name follows an equality that stands after the array field. */
    bool tail_desc = !ordered && !nearest && last_desc && eq > 0U && (first || sf4_is(pos, "middle"));
    bool name_ok = sf4_is(name, "explicit") || (sf4_is(name, "implied") && (!tail_desc || name_desc));
    /* Production vector indexes require ASCENDING equalities (2026-12-24 observation). */
    bool eq_dir_ok = !(nearest && last_desc && eq > 0U);
    bool want = !empty && in_prefix && scope_ok && sf4_is(suffix, "match") && name_ok && eq_dir_ok;
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    char got[1024];
    sf4_decide(&a, set, query, "production", got, sizeof(got));
    if (sf4_starts(got, "use ") != want || (!want && !sf4_starts(got, "missing "))) {
      fprintf(stderr, "prefix pict row %zu [%s] %s:\n  want: %s\n  got:  %s\n", rows, set, query, want ? "use" : "missing", got);
      failures++;
    }
    served += want ? 1U : 0U;
    femu_arena_destroy(&a);
  }
  free(line);
  fclose(fp);
  CHECK(rows > 100U && served > 0U);
  CHECK(failures == 0U);
}

/* An arena that runs out at any allocation of a merge makes the planner fail. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_exhausted_arena(void) {
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 65536U));
    femu_structured_query_t huge = {.order_count = SIZE_MAX};
    femu_fs_plan_t plan;
    CHECK(!femu_fs_index_plan(&huge, false, NULL, 0U, NULL, FEMU_FS_INDEX_POLICY_PRODUCTION, &arena, &plan));
    CHECK(!arena.allocation_failed);
    femu_arena_destroy(&arena);
  }
  const char *invalid[] = {"qx C|eq:a..b", "qx C||a..b:asc", "qx C|||sum:a..b", "qx C||||a..b"};
  for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); ++i) {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 65536U));
    sf4_query_t q;
    sf4_query_parse(&arena, &q, invalid[i]);
    femu_fs_plan_t plan;
    CHECK(femu_fs_index_plan(&q.q, q.aggregation, &q.agg, q.aggregation ? 1U : 0U, NULL,
                             FEMU_FS_INDEX_POLICY_PRODUCTION, &arena, &plan));
    CHECK(!arena.allocation_failed && plan.kind == FEMU_FS_PLAN_UNPLANNED);
    femu_arena_destroy(&arena);
  }
  static const sf4_row_t k_rows[] = {
      {"", "qx C|eq:a||sum:b", "production", NULL},
      {"", "qx C|eq:a|||embedding", "production", NULL},
      {SF4_POSTS "tags:contains,a:asc,createdAt:desc;" SF4_REST_B, SF4_ORDERED_Q("contains:tags"), "production",
       "merge qx C tags:contains,a:asc,createdAt:desc ; qx C b:asc,createdAt:desc"},
      {"", "qx C|" SF4_Q_F1, "production",
       "merge qx C tags:contains,__name__:asc ; qx C b:asc,__name__:asc ; qx C a:asc,__name__:asc"},
      {"", "qx C|eq:a,eq:b", "production", "merge qx C a:asc,__name__:asc ; qx C b:asc,__name__:asc"},
      {SF4_POSTS "tags:contains,a:asc,createdAt:desc", SF4_ORDERED_Q("contains:tags"), "production", "missing"},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    femu_arena_t inputs;
    CHECK(femu_arena_init(&inputs, 65536U));
    sf4_set_t set;
    sf4_query_t q;
    sf4_set_parse(&inputs, &set, k_rows[i].set);
    sf4_query_parse(&inputs, &q, k_rows[i].query);
    femu_fs_index_set_t view = sf4_set_view(&set);
    size_t failures = 0U;
    bool complete = false;
    for (size_t limit = 16U; !complete; limit += 8U) {
      CHECK(limit < 65536U);
      femu_arena_t a;
      CHECK(femu_arena_init_bounded(&a, limit, limit));
      femu_fs_plan_t plan;
      bool planned = femu_fs_index_plan(&q.q, q.aggregation, &q.agg, q.aggregation ? 1U : 0U, &view, FEMU_FS_INDEX_POLICY_PRODUCTION, &a, &plan);
      CHECK(planned == !a.allocation_failed);
      if (planned) CHECK(plan.kind != FEMU_FS_PLAN_UNPLANNED);
      if (planned && !k_rows[i].expect) {
        complete = true;
      } else if (planned) {
        char got[1024];
        sf4_render(&plan, got, sizeof(got));
        if (!sf4_matches(k_rows[i].expect, got)) fprintf(stderr, "arena of %zu bytes: %s\n", limit, got);
        CHECK(!a.allocation_failed && sf4_matches(k_rows[i].expect, got));
        complete = true;
      } else {
        CHECK(a.allocation_failed);
        failures++;
      }
      femu_arena_destroy(&a);
    }
    CHECK(failures > 20U);
    femu_arena_destroy(&inputs);
  }
}

/* The rows of verification/pict/firestore-index-merge-order.pict: a composite that carries the array field and a partner
 * for the other equalities serve an ordered query together. Every automatic index is disabled, so only the two decide. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_order_pict(void) {
  FILE *fp = fopen("verification/pict/firestore-index-merge-order.tsv", "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U, rows = 0U, failures = 0U, served = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (rows++ == 0U) {
      CHECK(strcmp(line, "MEMBER\tPOS\tEQ_DIR\tORDER\tSUFFIX\tPARTNER\tSHARED\tSCOPE\tCATALOG\tKIND") == 0);
      continue;
    }
    char *f[10];
    CHECK(sf4_split(line, '\t', f, 10U) == 10U);
    const char *member = f[0], *pos = f[1], *order = f[3], *suffix = f[4], *partner = f[5], *shared = f[6], *scope = f[7];
    bool desc = sf4_is(order, "desc");
    const char *right = desc ? "e:desc" : "e:asc", *wrong = desc ? "e:asc" : "e:desc";
    const char *carrier_e = sf4_is(suffix, "match") ? right : sf4_is(suffix, "missing") ? "" : wrong;
    const char *partner_e = sf4_is(partner, "wrong_direction") ? wrong : right;
    bool alone = sf4_is(pos, "alone"), middle = sf4_is(pos, "middle");

    char carrier[160], rest[160], set[512], query[256];
    size_t n = (size_t)snprintf(carrier, sizeof(carrier), "composite qx %s ", sf4_is(scope, "group_index") ? "G" : "C");
    memcpy(rest, carrier, n + 1U);
    size_t m = n;
    if (alone || sf4_is(pos, "first") || sf4_is(pos, "doubled")) n = sf4_prefix_field(carrier, sizeof(carrier), n, "tags:contains");
    if (!alone) n = sf4_prefix_field(carrier, sizeof(carrier), n, sf4_is(f[2], "desc") ? "a:desc" : "a:asc");
    if (middle || sf4_is(pos, "last") || sf4_is(pos, "doubled")) n = sf4_prefix_field(carrier, sizeof(carrier), n, "tags:contains");
    if (middle) n = sf4_prefix_field(carrier, sizeof(carrier), n, "c:asc");
    if (carrier_e[0] != '\0') n = sf4_prefix_field(carrier, sizeof(carrier), n, carrier_e);
    if (sf4_is(pos, "after_order")) (void)sf4_prefix_field(carrier, sizeof(carrier), n, "tags:contains");
    if (sf4_is(partner, "overlap")) m = sf4_prefix_field(rest, sizeof(rest), m, "tags:contains");
    if (sf4_is(shared, "covered")) m = sf4_prefix_field(rest, sizeof(rest), m, "tags:asc");
    if (alone) m = sf4_prefix_field(rest, sizeof(rest), m, "a:asc");
    m = sf4_prefix_field(rest, sizeof(rest), m, "b:asc");
    (void)sf4_prefix_field(rest, sizeof(rest), m, partner_e);
    bool absent = sf4_is(partner, "missing"), carrier_first = sf4_is(f[8], "carrier_first");
    snprintf(set, sizeof(set), "default qx -;%s%s%s", absent || carrier_first ? carrier : rest, absent ? "" : ";",
             absent ? "" : carrier_first ? rest : carrier);
    snprintf(query, sizeof(query), "qx %s|%s:tags,eq:a,eq:b%s%s%s|%s|%s", sf4_is(scope, "collection_index") ? "G" : "C", member,
             middle ? ",eq:c" : "", sf4_is(shared, "no") ? "" : ",eqarr:tags", sf4_is(order, "range") ? ",gt:e" : "",
             sf4_is(order, "range") ? "" : right, sf4_is(f[9], "count") ? "count" : "");

    bool want = !sf4_is(pos, "after_order") && !sf4_is(pos, "doubled") && sf4_is(suffix, "match") &&
                (sf4_is(partner, "match") || sf4_is(partner, "overlap")) && !sf4_is(shared, "uncovered") &&
                !sf4_is(scope, "collection_index");
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    char got[1024];
    sf4_decide(&a, set, query, "production", got, sizeof(got));
    /* Both members, and nothing else, make the merge. */
    const char *second = strstr(got, " ; ");
    bool two = sf4_starts(got, "merge ") && strstr(got, carrier + strlen("composite ")) != NULL &&
               strstr(got, rest + strlen("composite ")) != NULL && second != NULL && strstr(second + 3, " ; ") == NULL;
    if (want ? !two : !sf4_starts(got, "missing ")) {
      fprintf(stderr, "merge order pict row %zu [%s] %s:\n  want: %s\n  got:  %s\n", rows, set, query, want ? "merge" : "missing", got);
      failures++;
    }
    served += want ? 1U : 0U;
    femu_arena_destroy(&a);
  }
  free(line);
  fclose(fp);
  CHECK(rows > 60U && served >= 8U);
  CHECK(failures == 0U);
}

/* c_merge_two_composites_order_desc over HTTP: the two indexes return the documents in order, the plan names both, and
 * without the second one the query is refused. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_order_documents(void) {
#define SF4_CARRIER SF3_IDX("posts", "{\"fieldPath\":\"tags\",\"arrayConfig\":\"CONTAINS\"}," SF3_ASC("a") "," SF3_DESC("createdAt"))
#define SF4_PARTNER SF3_IDX("posts", SF3_ASC("b") "," SF3_DESC("createdAt"))
  static const char *const k_queries[2] = {
      SF3_F("tags", "ARRAY_CONTAINS", SF3_S("x")),
      SF3_F("tags", "ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[" SF3_S("x") "," SF3_S("y") "]}}")};
  for (size_t i = 0U; i < 2U; i++) {
    bool both = i == 0U;
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    sf3_configure(&c, both ? "{\"indexes\":[" SF4_CARRIER "," SF4_PARTNER "]}" : "{\"indexes\":[" SF4_CARRIER "]}");
    for (int d = 1; d <= 4; d++) {
      char path[32], fields[256];
      snprintf(path, sizeof(path), "posts/p%d", d);
      snprintf(fields, sizeof(fields),
               "{\"a\":{\"integerValue\":\"%d\"},\"b\":{\"integerValue\":\"%d\"},\"createdAt\":{\"integerValue\":\"%d\"},"
               "\"tags\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"x\"}]}}}",
               d == 3 ? 9 : 1, d == 4 ? 9 : 2, d);
      sf3_put(&c, path, fields);
    }
    for (size_t k = 0U; k < 2U; k++) {
      char body[4096], answer[4096];
      femu_slice_t rb;
      for (size_t explain = 0U; explain < (both ? 2U : 1U); explain++) {
        snprintf(body, sizeof(body),
                 "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"posts\"}],\"where\":{\"compositeFilter\":{\"op\":\"AND\","
                 "\"filters\":[%s," SF3_F("a", "EQUAL", "{\"integerValue\":\"1\"}") "," SF3_F("b", "EQUAL", "{\"integerValue\":\"2\"}")
                 "]}},\"orderBy\":[" SF3_ORDER("createdAt", "DESCENDING") "]}%s}",
                 k_queries[k], explain == 1U ? ",\"explainOptions\":{}" : "");
        CHECK(sf3_post(&c, "runQuery", body, &rb) == (both ? 200U : 400U));
        if (!both) continue;
        if (explain == 1U) {
          CHECK(fsc_has(rb, "(tags ARRAY_CONTAINS, a ASC, createdAt DESC, __name__ DESC)"));
          CHECK(fsc_has(rb, "(b ASC, createdAt DESC, __name__ DESC)"));
          continue;
        }
        snprintf(answer, sizeof(answer), "%.*s", (int)rb.len, (const char *)rb.ptr);
        const char *second = strstr(answer, "/posts/p2\"");
        CHECK(second != NULL && strstr(second, "/posts/p1\"") != NULL);
        CHECK(strstr(answer, "/posts/p3\"") == NULL && strstr(answer, "/posts/p4\"") == NULL);
      }
    }
    sf_close(&c);
  }
#undef SF4_PARTNER
#undef SF4_CARRIER
}

/* The reported query over HTTP: the index of either order serves it and returns its documents, the plan names the index,
 * and an Admin index of the reported order is recognised while it builds and after its delete. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_member_position(void) {
#define SF4_TAGS "{\"fieldPath\":\"tags\",\"arrayConfig\":\"CONTAINS\"}"
#define SF4_POSTS_FILE(first, second) \
  "{\"indexes\":[" SF3_IDX("posts", first "," second "," SF3_DESC("createdAt")) "]}"
#define SF4_POSTS_QUERY(op, value)                                                                                 \
  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"posts\"}],\"where\":" SF3_AND(SF3_F("tags", op, value) "," SF3_F( \
      "owner", "EQUAL", SF3_S("u1"))) ",\"orderBy\":[" SF3_ORDER("createdAt", "DESCENDING") "]}"
  static const char *const k_files[2] = {SF4_POSTS_FILE(SF4_TAGS, SF3_ASC("owner")), SF4_POSTS_FILE(SF3_ASC("owner"), SF4_TAGS)};
  static const char *const k_used[2] = {"(tags ARRAY_CONTAINS, owner ASC, createdAt DESC, __name__ DESC)",
                                        "(owner ASC, tags ARRAY_CONTAINS, createdAt DESC, __name__ DESC)"};
  static const char *const k_queries[2] = {
      SF4_POSTS_QUERY("ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[" SF3_S("a") "," SF3_S("b") "]}}"),
      SF4_POSTS_QUERY("ARRAY_CONTAINS", SF3_S("a"))};
  char body[4096], msg[2048];
  femu_slice_t rb;
  for (size_t i = 0U; i < 2U; i++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    sf3_configure(&c, k_files[i]);
    for (int d = 1; d <= 3; d++) {
      char path[32], fields[256];
      snprintf(path, sizeof(path), "posts/p%d", d);
      snprintf(fields, sizeof(fields),
               "{\"owner\":{\"stringValue\":\"%s\"},\"createdAt\":{\"integerValue\":\"%d\"},\"tags\":{\"arrayValue\":"
               "{\"values\":[{\"stringValue\":\"a\"}]}}}",
               d == 3 ? "u2" : "u1", d);
      sf3_put(&c, path, fields);
    }
    for (size_t k = 0U; k < 2U; k++) {
      snprintf(body, sizeof(body), "%s}", k_queries[k]);
      CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
      char answer[4096];
      snprintf(answer, sizeof(answer), "%.*s", (int)rb.len, (const char *)rb.ptr);
      const char *second = strstr(answer, "/posts/p2\"");
      CHECK(second != NULL && strstr(second, "/posts/p1\"") != NULL && strstr(answer, "/posts/p3\"") == NULL);
      snprintf(body, sizeof(body), "%s,\"explainOptions\":{}}", k_queries[k]);
      CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U && fsc_has(rb, k_used[i]));
    }
    CHECK(c.svc.missing_reports == NULL);
    sf_close(&c);
  }

  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  snprintf(body, sizeof(body), "%s}", k_queries[1]);
  CHECK(sf2_admin(&c, "POST", SF3_DBS "/(default)/collectionGroups/posts/indexes", NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[" SF4_TAGS "," SF3_ASC("owner") "," SF3_DESC("createdAt") "]}",
                  &rb) == 200U);
  char index_path[600], op_path[600];
  sf2_index_of(&c, rb, index_path, sizeof(index_path), op_path, sizeof(op_path));
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 400U && sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strstr(msg, "That index is currently building") != NULL);
  char *link = strstr(msg, "create_composite=");
  CHECK(link != NULL);
  sf2_advance(&c, 1500000000LL);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 200U);
  CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
  char deleted[2048];
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 400U && sf3_error_message(rb, deleted, sizeof(deleted)));
  CHECK(strstr(deleted, "currently building") == NULL && strstr(deleted, "create_composite=") != NULL);
  CHECK(link != NULL && strcmp(strstr(deleted, "create_composite="), link) == 0);
  /* An index with another ordered field is not the one the query needs. */
  CHECK(sf2_admin(&c, "POST", SF3_DBS "/(default)/collectionGroups/posts/indexes", NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[" SF4_TAGS "," SF3_ASC("owner") "," SF3_ASC("createdAt") "]}",
                  &rb) == 200U);
  CHECK(sf3_post(&c, "runQuery", body, &rb) == 400U && sf3_error_message(rb, msg, sizeof(msg)));
  CHECK(strstr(msg, "currently building") == NULL);
  sf_close(&c);
#undef SF4_POSTS_QUERY
#undef SF4_POSTS_FILE
#undef SF4_TAGS
}

/* --- Observation 2a (`observation_2a_p1_pict_matches_automatic_name_direction`,
 * `observation_2a_p2_to_p6_pict_matches_recorded_merge_members`) --- */

static bool sf4_one_of(const char *s, const char *const *list, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    if (sf4_is(s, list[i])) return true;
  }
  return false;
}

/* `obs2_equality_filters`. */
static const char *sf4_obs2_filters(const char *shape) {
  if (sf4_is(shape, "in1")) return "in1:a";
  if (sf4_is(shape, "in2")) return "in2:a";
  if (sf4_is(shape, "or2")) return "or(eq0:a,eq1:a)";
  if (sf4_is(shape, "or3")) return "or(eq0:a,eq1:a,eq2:a)";
  if (sf4_is(shape, "crossFieldOr")) return "or(eq:a,eq:b)";
  if (sf4_is(shape, "isNull") || sf4_is(shape, "countNull")) return "isnull:a";
  if (sf4_is(shape, "isNan")) return "isnan:a";
  static const char *const k_plain[] = {"eq", "orderDesc", "orderAscName", "count", "cappedCount", "orderAscField",
                                        "countOrderField"};
  CHECK(sf4_one_of(shape, k_plain, 7U));
  return "eq:a";
}

static size_t sf4_obs2_p1(void) {
  FILE *fp = fopen("test/data/firestore/index-merge-obs2-p1.tsv", "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U, rows = 0U, failures = 0U, enterprise = 0U, refusals = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (rows++ == 0U) continue; /* the header */
    char *f[6];
    CHECK(sf4_split(line, '\t', f, 6U) == 6U);
    const char *shape = f[0], *enabled = f[2], *name = f[3], *profile = f[4], *composite = f[5];
    bool group = sf4_is(f[1], "group");
    const char *s = group ? "G" : "C";
    if (sf4_is(profile, "enterprise")) {
      enterprise++;
      continue;
    }
    char set[512], query[512], orders[64], want[128], got[1024];
    char modes[32];
    if (sf4_is(enabled, "ascOnly")) {
      snprintf(modes, sizeof(modes), "%s:asc", s);
    } else if (sf4_is(enabled, "descOnly")) {
      snprintf(modes, sizeof(modes), "%s:desc", s);
    } else {
      CHECK(sf4_is(enabled, "both"));
      snprintf(modes, sizeof(modes), "%s:asc,%s:desc", s, s);
    }
    /* The other OR arm has a matching automatic mode, to isolate the P1 gate. */
    int n = snprintf(set, sizeof(set), "override qx b %s:%s;override qx a %s", s, name, modes);
    if (sf4_is(composite, "serves")) {
      snprintf(set + n, sizeof(set) - (size_t)n, ";composite qx %s a:%s,__name__:%s", s, name, name);
    }
    if (sf4_is(shape, "count") && sf4_is(name, "asc")) {
      orders[0] = '\0';
    } else if (sf4_is(shape, "orderDesc")) {
      snprintf(orders, sizeof(orders), "a:desc");
    } else if (sf4_is(shape, "orderAscName")) {
      snprintf(orders, sizeof(orders), "a:asc,__name__:%s", name);
    } else if (sf4_is(shape, "orderAscField") || sf4_is(shape, "countOrderField")) {
      snprintf(orders, sizeof(orders), "a:%s", name);
    } else {
      snprintf(orders, sizeof(orders), "__name__:%s", name);
    }
    static const char *const k_counts[] = {"count", "cappedCount", "countOrderField", "countNull"};
    const char *agg = !sf4_one_of(shape, k_counts, 4U) ? "" : sf4_is(shape, "cappedCount") ? "count1" : "count";
    snprintf(query, sizeof(query), "qx %s|%s|%s|%s", s, sf4_obs2_filters(shape), orders, agg);
    static const char *const k_asc_fallback[] = {"eq", "orderDesc", "orderAscName", "in1", "or2", "isNull", "count"};
    bool refusal = sf4_is(composite, "absent") &&
                   ((sf4_is(enabled, "ascOnly") && sf4_is(name, "desc") && sf4_one_of(shape, k_asc_fallback, 7U)) ||
                    (sf4_is(enabled, "descOnly") && sf4_is(name, "asc") && sf4_is(shape, "eq")));
    if (refusal && !sf4_is(profile, "emulator")) {
      refusals++;
      snprintf(want, sizeof(want), "%s qx %s a:asc,__name__:%s", sf4_is(profile, "production") ? "missing" : "assumed", s,
               name);
    } else {
      snprintf(want, sizeof(want), "use");
    }
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    sf4_decide(&a, set, query, profile, got, sizeof(got));
    if (!sf4_matches(want, got)) {
      fprintf(stderr, "obs2 p1 row %zu [%s] %s (%s):\n  want: %s\n  got:  %s\n", rows, set, query, profile, want, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  free(line);
  fclose(fp);
  CHECK(rows == 78U && enterprise == 15U && refusals > 0U);
  return failures;
}

/* `obs2_merge_members`: the members of the recorded plan in join order, or NULL when production refuses. */
static const char *sf4_obs2_members(const char *shape, bool group, const char *catalog, char *out, size_t cap) {
  static const char *const k_desc[] = {"descPlain", "descAny", "sharedDesc"};
  const char *dir = sf4_one_of(shape, k_desc, 3U) ? "desc" : "asc";
  if ((sf4_is(shape, "descAny") && group) || sf4_is(catalog, "sharedCarrier")) return NULL;
  static const char *const k_carrier[] = {"carrierExempt", "carrierEnabled", "mixedExempt"};
  if (sf4_one_of(catalog, k_carrier, 3U)) {
    snprintf(out, cap, "%s", SF4_M_F1);
    return out;
  }
  const char *s = group ? "G" : "C";
  char a[64], b[64], tags[64], ordered_tags[64];
  snprintf(a, sizeof(a), "qx %s a:%s,__name__:%s", s, dir, dir);
  snprintf(b, sizeof(b), "qx %s b:%s,__name__:%s", s, dir, dir);
  snprintf(tags, sizeof(tags), "qx %s tags:contains,__name__:%s", s, dir);
  snprintf(ordered_tags, sizeof(ordered_tags), "qx %s tags:%s,__name__:%s", s, dir, dir);
  static const char *const k_equalities_first[] = {"twoCarriers", "descendingCarrier", "groupCarrier", "wrongNameCarrier",
                                                   "mixedCarriers"};
  if (sf4_is(shape, "twoEqNameAsc")) {
    snprintf(out, cap, "merge %s ; %s", b, a);
  } else if (sf4_is(shape, "twoEqContains") && sf4_one_of(catalog, k_equalities_first, 5U)) {
    snprintf(out, cap, "merge %s ; %s ; %s", a, b, tags);
  } else if (sf4_is(shape, "twoEqContains")) {
    snprintf(out, cap, "merge %s ; %s ; %s", tags, b, a);
  } else if (sf4_is(shape, "sharedAsc") && sf4_is(catalog, "sparseShared")) {
    snprintf(out, cap, "merge %s ; %s", a, tags);
  } else if (sf4_is(shape, "sharedAsc") || sf4_is(shape, "sharedDesc")) {
    snprintf(out, cap, "merge %s ; %s ; %s", tags, a, ordered_tags);
  } else {
    snprintf(out, cap, "merge %s ; %s", tags, a);
  }
  return out;
}

#define SF4_ASC_CARRIER "composite qx C a:asc,tags:contains"
#define SF4_DESC_CARRIER "composite qx C a:desc,tags:contains,__name__:asc"

/* `obs2_merge_catalog`. */
static void sf4_obs2_catalog(const char *catalog, bool group, char *set, size_t cap) {
  size_t n = 0U;
  set[0] = '\0';
  if (sf4_is(catalog, "carrierExempt") || sf4_is(catalog, "mixedExempt")) n = sf4_put(set, cap, n, SF4_F1 ";");
  if (sf4_is(catalog, "carrierEnabled") || sf4_is(catalog, "sharedCarrier")) n = sf4_put(set, cap, n, SF4_ASC_CARRIER ";");
  if (sf4_is(catalog, "twoCarriers")) n = sf4_put(set, cap, n, SF4_ASC_CARRIER ";composite qx C b:asc,tags:contains;");
  if (sf4_is(catalog, "descendingCarrier") || sf4_is(catalog, "mixedExempt")) n = sf4_put(set, cap, n, SF4_DESC_CARRIER ";");
  if (sf4_is(catalog, "groupCarrier")) n = sf4_put(set, cap, n, "composite qx G a:asc,tags:contains;");
  if (sf4_is(catalog, "wrongNameCarrier")) n = sf4_put(set, cap, n, "composite qx C a:asc,tags:contains,__name__:desc;");
  if (sf4_is(catalog, "mixedCarriers")) n = sf4_put(set, cap, n, SF4_ASC_CARRIER ";" SF4_DESC_CARRIER ";");
  if (sf4_is(catalog, "otherCollectionCarrier")) {
    n = sf4_put(set, cap, n, "composite other C a:desc,tags:contains,__name__:asc;");
  }
  if (sf4_is(catalog, "sharedCarrier")) n = sf4_put(set, cap, n, "override qx a -;");
  if (group) n = sf4_put(set, cap, n, "override qx a G:desc;override qx tags G:contains;");
  if (sf4_is(catalog, "sparseShared")) n = sf4_put(set, cap, n, "override qx tags C:contains;");
  if (n > 0U) set[n - 1U] = '\0';
}

static size_t sf4_obs2_merges(void) {
  FILE *fp = fopen("test/data/firestore/index-merge-obs2-merges.tsv", "r");
  CHECK(fp != NULL);
  char *line = NULL;
  size_t cap = 0U, rows = 0U, failures = 0U, merges = 0U, refused = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (rows++ == 0U) continue;
    char *f[4];
    CHECK(sf4_split(line, '\t', f, 4U) == 4U);
    const char *shape = f[0], *catalog = f[2], *policy = f[3];
    bool group = sf4_is(f[1], "group");
    char set[1024];
    sf4_obs2_catalog(catalog, group, set, sizeof(set));
    /* `obs2_merge_query`. */
    static const char *const k_two[] = {"count", "noOrderAny", "twoEqNameAsc", "twoEqContains"};
    static const char *const k_name_desc[] = {"descPlain", "descAny", "sharedDesc"};
    static const char *const k_name_asc[] = {"twoEqNameAsc", "oneEqNameAsc", "sharedAsc"};
    char query[512];
    snprintf(query, sizeof(query), "qx %s|eq:a%s%s%s|%s|%s", group ? "G" : "C", sf4_one_of(shape, k_two, 4U) ? ",eq:b" : "",
             sf4_is(shape, "sharedAsc") || sf4_is(shape, "sharedDesc") ? ",eqarr:tags" : "",
             sf4_is(shape, "twoEqNameAsc") ? ""
             : sf4_is(shape, "descAny") || sf4_is(shape, "noOrderAny") ? ",containsany:tags" : ",contains:tags",
             sf4_one_of(shape, k_name_desc, 3U) ? "__name__:desc" : sf4_one_of(shape, k_name_asc, 3U) ? "__name__:asc" : "",
             sf4_is(shape, "count") ? "count" : "");
    char members[512], got[1024];
    const char *expected = sf4_obs2_members(shape, group, catalog, members, sizeof(members));
    const char *want = expected;
    if (sf4_is(policy, "emulator") || (sf4_is(policy, "report") && expected == NULL)) {
      want = "assumed";
    } else if (expected == NULL) {
      want = "missing";
      refused++;
    } else {
      merges++;
    }
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    sf4_decide(&a, set, query, policy, got, sizeof(got));
    if (!sf4_matches(want, got)) {
      fprintf(stderr, "obs2 merge row %zu [%s] %s (%s):\n  want: %s\n  got:  %s\n", rows, set, query, policy, want, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  free(line);
  fclose(fp);
  CHECK(rows == 56U && merges > 0U && refused > 0U);
  return failures;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_merge_obs2(void) {
  size_t p1 = sf4_obs2_p1();
  size_t merges = sf4_obs2_merges();
  CHECK(p1 == 0U && merges == 0U);
}

/* --- `index_missing_report.rs`: every missing index of a query --- */

static bool sf4_def_has_field(const femu_fs_index_def_t *d, const char *path) {
  for (size_t i = 0U; i < d->field_count; i++) {
    if (sf4_is(d->fields[i].path, path)) return true;
  }
  return false;
}

/* `missing_requirements_preserve_aggregation_fields`, `missing_requirements_keep_vector_and_scope_semantics`: the
 * missing set names one index per unserved disjunct (with the aggregated field, with the vector field last), and
 * configuring them serves the query. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_missing_report(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  sf4_set_t set;
  sf4_query_t q;
  femu_fs_plan_t plan, again;

  sf4_set_parse(&a, &set, "-");
  sf4_query_parse(&a, &q, "tasks C|or(eq:content,eq:status)|createdAt:desc|sum:amount");
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &plan);
  CHECK(plan.kind == FEMU_FS_PLAN_MISSING && plan.missing_count == 2U);
  for (size_t i = 0U; i < plan.missing_count; i++) {
    CHECK(sf4_def_has_field(&plan.missing[i], "amount"));
    sf4_set_add_composite(&a, &set, &plan.missing[i]);
  }
  CHECK(sf4_def_has_field(&plan.missing[0], "content") && sf4_def_has_field(&plan.missing[1], "status"));
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &again);
  CHECK(again.kind == FEMU_FS_PLAN_USE_INDEX && again.missing_count == 0U && again.scan_count == 2U);
  /* The report policy lists the same indexes and serves the query through them. */
  sf4_set_parse(&a, &set, "-");
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT, &again);
  CHECK(again.kind == FEMU_FS_PLAN_ASSUMED && again.missing_count == 2U && again.scan_count == 2U);
  CHECK(femu_fs_index_same_with_implied_name(&again.requirement, &plan.requirement));

  sf4_query_parse(&a, &q, "tasks C|or(eq:content,eq:status)|||embedding");
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &plan);
  CHECK(plan.kind == FEMU_FS_PLAN_MISSING && plan.missing_count == 2U);
  for (size_t i = 0U; i < 2U; i++) {
    const femu_fs_index_def_t *d = &plan.missing[i];
    CHECK(d->field_count > 0U && d->fields[d->field_count - 1U].mode == FEMU_FS_INDEX_VECTOR &&
          d->fields[d->field_count - 1U].dimension == 2U && sf4_is(d->fields[d->field_count - 1U].path, "embedding"));
  }
  CHECK(sf4_def_has_field(&plan.missing[0], "content") && sf4_def_has_field(&plan.missing[1], "status"));
  sf4_set_add_composite(&a, &set, &plan.missing[0]);
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &again);
  CHECK(again.kind == FEMU_FS_PLAN_MISSING && again.missing_count == 1U);
  char first[512], second[512];
  (void)sf4_render_index(&again.missing[0], first, sizeof(first), 0U);
  (void)sf4_render_index(&plan.missing[1], second, sizeof(second), 0U);
  CHECK(sf4_is(first, second));
  /* The kindless query needs no collection index. */
  sf4_query_parse(&a, &q, "- G");
  sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &again);
  CHECK(again.kind == FEMU_FS_PLAN_KINDLESS && again.missing_count == 0U);
  femu_arena_destroy(&a);
}

/* --- The reference's property tests, replayed over a fixed pseudo-random sequence --- */

static uint64_t sf4_next(uint64_t *state) {
  uint64_t x = *state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *state = x;
  return x;
}

static size_t sf4_below(uint64_t *state, size_t n) { return (size_t)((sf4_next(state) >> 11) % n); }

static size_t sf4_appendf(char *out, size_t cap, size_t n, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int len = vsnprintf(out + n, cap - n, fmt, ap);
  va_end(ap);
  CHECK(len >= 0 && (size_t)len < cap - n);
  return n + (size_t)len;
}

/* `report_mode_is_production_with_the_refusal_turned_into_an_assumption`: over `index_missing_report.rs`'s queries
 * (`arb_query`) and index sets (`arb_indexes`), the report policy decides what production decides with the refusal
 * turned into an assumption of the same index, and plans the same scans for a query production serves. */
static size_t sf4_property_report(uint64_t *rng, size_t *refused, size_t *merged) {
  static const char *const k_fields[4] = {"a", "b", "c", "tags"};
  static const char *const k_order_fields[4] = {"a", "b", "c", "__name__"};
  static const char *const k_modes[3] = {"asc", "desc", "contains"};
  static const char *const k_kinds[6] = {"eq", "gt", "le", "contains", "inpair", "ne"};
  size_t failures = 0U;
  for (size_t round = 0U; round < 512U; round++) {
    char set[1024], query[1024];
    size_t n = 0U;
    set[0] = '\0';
    size_t composites = sf4_below(rng, 4U);
    for (size_t i = 0U; i < composites; i++) {
      n = sf4_appendf(set, sizeof(set), n, "composite tasks %s ", sf4_below(rng, 2U) ? "G" : "C");
      size_t nf = 2U + sf4_below(rng, 2U);
      for (size_t k = 0U; k < nf; k++) {
        n = sf4_appendf(set, sizeof(set), n, "%s%s:%s", k ? "," : "", k_fields[sf4_below(rng, 4U)], k_modes[sf4_below(rng, 3U)]);
      }
      n = sf4_appendf(set, sizeof(set), n, ";");
    }
    /* `add_exemption`: the field loses its automatic indexes of one scope. */
    size_t exemptions = sf4_below(rng, 2U);
    for (size_t i = 0U; i < exemptions; i++) {
      n = sf4_appendf(set, sizeof(set), n, "override tasks %s %s;", k_fields[sf4_below(rng, 4U)],
                      sf4_below(rng, 2U) ? "C:asc,C:desc,C:contains" : "G:asc,G:desc,G:contains");
    }
    if (n > 0U) set[n - 1U] = '\0';
    n = sf4_appendf(query, sizeof(query), 0U, "tasks %s|", sf4_below(rng, 2U) ? "G" : "C");
    bool equalities = sf4_below(rng, 2U) == 1U;
    size_t nfilter = equalities ? 2U + sf4_below(rng, 2U) : sf4_below(rng, 4U);
    bool disjunction = sf4_below(rng, 2U) == 1U;
    if (nfilter > 0U) n = sf4_appendf(query, sizeof(query), n, disjunction ? "or(" : "and(");
    for (size_t i = 0U; i < nfilter; i++) {
      n = sf4_appendf(query, sizeof(query), n, "%s%s%zu:%s", i ? "," : "", equalities ? "eq" : k_kinds[sf4_below(rng, 6U)],
                      sf4_below(rng, 3U), k_fields[sf4_below(rng, 4U)]);
    }
    if (nfilter > 0U) n = sf4_appendf(query, sizeof(query), n, ")");
    n = sf4_appendf(query, sizeof(query), n, "|");
    bool name_only = sf4_below(rng, 2U) == 1U;
    size_t norder = name_only ? sf4_below(rng, 2U) : sf4_below(rng, 3U);
    for (size_t i = 0U; i < norder; i++) {
      n = sf4_appendf(query, sizeof(query), n, "%s%s:%s", i ? "," : "",
                      name_only ? "__name__" : k_order_fields[sf4_below(rng, 4U)], sf4_below(rng, 2U) ? "desc" : "asc");
    }
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 65536U));
    sf4_set_t s;
    sf4_query_t q;
    femu_fs_plan_t production, report;
    sf4_set_parse(&a, &s, set);
    sf4_query_parse(&a, &q, query);
    sf4_plan(&a, &s, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &production);
    sf4_plan(&a, &s, &q, FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT, &report);
    char want[2048], got[2048];
    bool ok;
    if (production.kind == FEMU_FS_PLAN_MISSING) {
      (*refused)++;
      sf4_render(&production, want, sizeof(want));
      sf4_render(&report, got, sizeof(got));
      ok = report.kind == FEMU_FS_PLAN_ASSUMED && sf4_is(want + strlen("missing "), got + strlen("assumed "));
    } else {
      *merged += production.kind == FEMU_FS_PLAN_MERGE ? 1U : 0U;
      sf4_render_full(&production, want, sizeof(want));
      sf4_render_full(&report, got, sizeof(got));
      ok = sf4_is(want, got) && production.missing_count == 0U;
    }
    if (!ok) {
      fprintf(stderr, "report property [%s] %s:\n  production: %s\n  report:     %s\n", set, query, want, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  return failures;
}

/* `missing_requirements_match_the_unconfigured_field_set`: a disjunction of equalities on `field0..field7` ordered by
 * `createdAt DESC` lacks exactly the index of each branch field that is not configured, in field order, and the
 * decision names the first. */
static size_t sf4_property_missing(uint64_t *rng) {
  size_t failures = 0U;
  for (size_t round = 0U; round < 256U; round++) {
    size_t nbranch = 1U + sf4_below(rng, 24U);
    unsigned configured = (unsigned)sf4_below(rng, 256U);
    bool report = sf4_below(rng, 2U) == 1U;
    bool used[8] = {false, false, false, false, false, false, false, false};
    char set[1024], query[1024], want[2048], got[2048];
    size_t n = sf4_appendf(query, sizeof(query), 0U, "tasks C|or(");
    for (size_t i = 0U; i < nbranch; i++) {
      size_t f = sf4_below(rng, 8U);
      used[f] = true;
      n = sf4_appendf(query, sizeof(query), n, "%seq%zu:field%zu", i ? "," : "", i, f);
    }
    (void)sf4_appendf(query, sizeof(query), n, ")|createdAt:desc");
    n = 0U;
    set[0] = '\0';
    for (size_t f = 0U; f < 8U; f++) {
      if ((configured & (1U << f)) != 0U) {
        n = sf4_appendf(set, sizeof(set), n, "%scomposite tasks C field%zu:asc,createdAt:desc,__name__:desc", n ? ";" : "", f);
      }
    }
    size_t lacks = 0U, w = 0U;
    char list[1536];
    list[0] = '\0';
    char first[128] = "";
    for (size_t f = 0U; f < 8U; f++) {
      if (!used[f] || (configured & (1U << f)) != 0U) continue;
      if (lacks++ == 0U) snprintf(first, sizeof(first), "tasks C field%zu:asc,createdAt:desc,__name__:desc", f);
      w = sf4_appendf(list, sizeof(list), w, " | lacks tasks C field%zu:asc,createdAt:desc,__name__:desc", f);
    }
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 1U << 18));
    sf4_set_t s;
    sf4_query_t q;
    femu_fs_plan_t plan;
    sf4_set_parse(&a, &s, set);
    sf4_query_parse(&a, &q, query);
    sf4_plan(&a, &s, &q, report ? FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT : FEMU_FS_INDEX_POLICY_PRODUCTION, &plan);
    got[0] = '\0';
    size_t g = 0U;
    for (size_t i = 0U; i < plan.missing_count; i++) {
      g = sf4_put(got, sizeof(got), g, " | lacks ");
      g = sf4_render_index(&plan.missing[i], got, sizeof(got), g);
    }
    bool ok = sf4_is(got, list);
    if (lacks > 0U) {
      sf4_render(&plan, want, sizeof(want));
      ok = ok && plan.kind == (report ? FEMU_FS_PLAN_ASSUMED : FEMU_FS_PLAN_MISSING) && sf4_is(strchr(want, ' ') + 1, first);
    } else {
      ok = ok && plan.kind == FEMU_FS_PLAN_USE_INDEX;
    }
    if (!ok) {
      fprintf(stderr, "missing property [%s] %s:\n  want:%s\n  got: %s\n", set, query, list, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  return failures;
}

/* The query shapes and index sets of `index_merge_lean_corpus.rs`'s properties (`shape_strategy`,
 * `composite_strategy`, `overrides_strategy`). */
typedef struct {
  bool eq[3];
  size_t neq;
  bool contains;
  size_t order; /* into `order_shapes` */
  bool group;
  size_t ncomposite;
  char composite[6][96];
  char overrides[512];
} sf4_shape_t;

static void sf4_shape_draw(uint64_t *rng, sf4_shape_t *s) {
  static const char *const k_all[6] = {"a", "b", "c", "tags", "e", "__name__"};
  static const char *const k_five[5] = {"a", "b", "c", "tags", "e"};
  static const char *const k_scoped[6] = {"C:asc", "C:desc", "C:contains", "G:asc", "G:desc", "G:contains"};
  memset(s, 0, sizeof(*s));
  for (size_t i = 0U; i < 3U; i++) {
    s->eq[i] = sf4_below(rng, 2U) == 1U;
    s->neq += s->eq[i] ? 1U : 0U;
  }
  s->contains = sf4_below(rng, 2U) == 1U;
  s->order = sf4_below(rng, 10U);
  s->group = sf4_below(rng, 4U) == 0U;
  s->ncomposite = sf4_below(rng, 6U);
  for (size_t i = 0U; i < s->ncomposite; i++) {
    size_t n = sf4_appendf(s->composite[i], sizeof(s->composite[i]), 0U, "composite %s %s ",
                           sf4_below(rng, 10U) == 0U ? "other" : "qx", sf4_below(rng, 20U) < 3U ? "G" : "C");
    size_t nf = 1U + sf4_below(rng, 4U);
    bool seen[6] = {false, false, false, false, false, false};
    bool any = false;
    for (size_t k = 0U; k < nf; k++) {
      size_t f = sf4_below(rng, 6U);
      size_t m = sf4_below(rng, 6U); /* 3 asc : 2 desc : 1 contains */
      if (seen[f]) continue;
      seen[f] = true;
      /* `__name__` is never an array field. */
      const char *mode = m < 3U ? "asc" : m < 5U ? "desc" : f == 5U ? "asc" : "contains";
      n = sf4_appendf(s->composite[i], sizeof(s->composite[i]), n, "%s%s:%s", any ? "," : "", k_all[f], mode);
      any = true;
    }
  }
  size_t n = 0U;
  for (size_t f = 0U; f < 5U; f++) {
    if (sf4_below(rng, 20U) >= 7U) continue;
    n = sf4_appendf(s->overrides, sizeof(s->overrides), n, ";override qx %s ", k_five[f]);
    bool any = false;
    for (size_t m = 0U; m < 6U; m++) {
      if (sf4_below(rng, 2U) == 0U) continue;
      n = sf4_appendf(s->overrides, sizeof(s->overrides), n, "%s%s", any ? "," : "", k_scoped[m]);
      any = true;
    }
    if (!any) n = sf4_appendf(s->overrides, sizeof(s->overrides), n, "-");
  }
}

/* The set with the composites rotated left by `first`, or reversed. */
static void sf4_shape_set(const sf4_shape_t *s, size_t first, bool reversed, char *out, size_t cap) {
  size_t n = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < s->ncomposite; i++) {
    size_t at = reversed ? s->ncomposite - 1U - i : (first + i) % s->ncomposite;
    n = sf4_appendf(out, cap, n, "%s%s", n ? ";" : "", s->composite[at]);
  }
  (void)sf4_appendf(out, cap, n, "%s", n ? s->overrides : (s->overrides[0] ? s->overrides + 1 : ""));
}

/* `shape_query`, or with `ordered` the same equality and array filters ordered by that equality field ascending. */
static void sf4_shape_query(const sf4_shape_t *s, const char *ordered, char *out, size_t cap) {
  static const char *const k_extra[10] = {"", "", "", "", "", "", "gt:e", "gt:e", "gt:__name__", "gt:__name__"};
  static const char *const k_orders[10] = {"", "__name__:asc", "__name__:desc", "e:asc", "e:desc", "e:asc,__name__:desc",
                                           "", "e:desc", "", "__name__:desc"};
  static const char *const k_eq[3] = {"a", "b", "c"};
  size_t n = sf4_appendf(out, cap, 0U, "qx %s|", s->group ? "G" : "C");
  bool any = false;
  for (size_t i = 0U; i < 3U; i++) {
    if (!s->eq[i]) continue;
    n = sf4_appendf(out, cap, n, "%seq:%s", any ? "," : "", k_eq[i]);
    any = true;
  }
  if (s->contains) {
    n = sf4_appendf(out, cap, n, "%scontains:tags", any ? "," : "");
    any = true;
  }
  if (ordered != NULL) {
    (void)sf4_appendf(out, cap, n, "|%s:asc", ordered);
    return;
  }
  if (k_extra[s->order][0] != '\0') n = sf4_appendf(out, cap, n, "%s%s", any ? "," : "", k_extra[s->order]);
  (void)sf4_appendf(out, cap, n, "|%s", k_orders[s->order]);
}

/* `being_served_does_not_depend_on_composite_order` (`IM.decide_served_perm`) and `documented_refusals_never_merge`
 * (`IM.merged_refuses_few`, `IM.merged_refuses_eq_ordered`). */
static size_t sf4_property_shapes(uint64_t *rng, size_t *served_count, size_t *merged) {
  static const char *const k_eq[3] = {"a", "b", "c"};
  size_t failures = 0U;
  for (size_t round = 0U; round < 1024U; round++) {
    sf4_shape_t s;
    sf4_shape_draw(rng, &s);
    size_t rotation = s.ncomposite > 0U ? sf4_below(rng, 6U) % s.ncomposite : 0U;
    size_t ordered = sf4_below(rng, 3U);
    char set[1536], query[256], first[1024], got[1024];
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 1U << 18));
    sf4_shape_query(&s, NULL, query, sizeof(query));
    sf4_shape_set(&s, 0U, false, set, sizeof(set));
    sf4_decide(&a, set, query, "production", first, sizeof(first));
    bool served = sf4_matches("served", first);
    *served_count += served ? 1U : 0U;
    *merged += sf4_starts(first, "merge ") ? 1U : 0U;
    bool ok = !(s.neq + (s.contains ? 1U : 0U) < 2U && sf4_starts(first, "merge "));
    got[0] = '\0';
    for (size_t variant = 0U; variant < 2U; variant++) {
      char other[1536];
      sf4_shape_set(&s, rotation, variant == 0U, other, sizeof(other));
      sf4_decide(&a, other, query, "production", got, sizeof(got));
      ok = ok && sf4_matches("served", got) == served;
    }
    if (s.neq > 0U) {
      size_t pick = ordered % s.neq, at = 0U, seen = 0U;
      for (size_t i = 0U; i < 3U; i++) {
        if (s.eq[i] && seen++ == pick) at = i;
      }
      char by_field[256];
      sf4_shape_query(&s, k_eq[at], by_field, sizeof(by_field));
      sf4_decide(&a, set, by_field, "production", got, sizeof(got));
      ok = ok && !sf4_starts(got, "merge ");
    }
    if (!ok) {
      fprintf(stderr, "shape property [%s] %s: %s (last variant: %s)\n", set, query, first, got);
      failures++;
    }
    femu_arena_destroy(&a);
  }
  return failures;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_properties(void) {
  uint64_t rng = UINT64_C(0x9E3779B97F4A7C15);
  size_t refused = 0U, merged = 0U, served = 0U, shape_merges = 0U;
  size_t report = sf4_property_report(&rng, &refused, &merged);
  size_t missing = sf4_property_missing(&rng);
  size_t shapes = sf4_property_shapes(&rng, &served, &shape_merges);
  CHECK(report == 0U && missing == 0U && shapes == 0U);
  /* The sequence reaches each outcome often enough to mean something. */
  CHECK(refused >= 50U && merged >= 20U && served >= 200U && shape_merges >= 30U);
}

/* --- Rules: the number of statements in one body --- */

static char *sf4_read_file(const char *path, size_t *len) {
  FILE *fp = fopen(path, "rb");
  CHECK(fp != NULL);
  CHECK(fseek(fp, 0L, SEEK_END) == 0);
  long size = ftell(fp);
  CHECK(size > 0 && fseek(fp, 0L, SEEK_SET) == 0);
  char *text = (char *)malloc((size_t)size + 1U);
  CHECK(text != NULL && fread(text, 1U, (size_t)size, fp) == (size_t)size);
  text[size] = '\0';
  fclose(fp);
  *len = (size_t)size;
  return text;
}

static uint16_t sf4_get(sf_ctx_t *c, const char *bearer, const char *doc) {
  char path[256];
  snprintf(path, sizeof(path), FSC_DOCS "/%s", doc);
  femu_slice_t rb;
  return fsc_req(&c->svc, &c->arena, c->now, "GET", path, "", bearer, NULL, &rb);
}

/* Reference `fireemu-core-rules/src/parse.rs` `body` (lines 887-919) collects the `match`, `function` and `allow`
 * statements of a body without a bound, and `parse` the services' own statements the same way; the source size (256
 * KiB) is the only limit. The 65th and later siblings are compiled and decide requests like the first ones: each
 * rule allows what it names and nothing else. test/data/firestore/fs-rules-main.rules is the ruleset the reference's
 * FS-RULES production comparison publishes (270 sibling `match` blocks in one body). An allowed get of a missing
 * document answers 404, a denied one 403. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_many_siblings(void) {
  enum { SIBLINGS = 200, SERVICE_BLOCKS = 70, ALLOWS = 70 };
  size_t cap = 65536U, n = 0U;
  char *rules = (char *)malloc(cap);
  CHECK(rules != NULL);
  n = sf4_appendf(rules, cap, n, "rules_version = '2'; service cloud.firestore {");
  for (int i = 0; i < SERVICE_BLOCKS; i++) {
    n = sf4_appendf(rules, cap, n, " match /databases/{db}/documents/s%d/{d} { allow get: if request.auth != null; }", i);
  }
  n = sf4_appendf(rules, cap, n, " match /databases/{db}/documents {");
  for (int i = 0; i < SIBLINGS; i++) {
    n = sf4_appendf(rules, cap, n, " match /c%d/{d} { allow get: if request.auth.uid == 'u%d'; }", i, i);
  }
  n = sf4_appendf(rules, cap, n, " match /many/{d} {");
  for (int i = 0; i < ALLOWS; i++) n = sf4_appendf(rules, cap, n, " allow get: if d == 'k%d';", i);
  (void)sf4_appendf(rules, cap, n, " } } }");
  size_t main_len = 0U;
  char *main_rules = sf4_read_file("test/data/firestore/fs-rules-main.rules", &main_len);
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    static const int k_probe[] = {0, 63, 64, 65, 127, 128, SIBLINGS - 1};
    for (size_t k = 0U; k < sizeof(k_probe) / sizeof(k_probe[0]); k++) {
      char doc[64], uid[32], other[32];
      snprintf(doc, sizeof(doc), "c%d/x", k_probe[k]);
      snprintf(uid, sizeof(uid), "u%d", k_probe[k]);
      snprintf(other, sizeof(other), "u%d", k_probe[k] + 1);
      CHECK(sf4_get(&c, sf_user(&c, uid), doc) == 404U);
      CHECK(sf4_get(&c, sf_user(&c, other), doc) == 403U);
      CHECK(sf4_get(&c, NULL, doc) == 403U);
    }
    /* No rule names the collection after the last sibling. */
    CHECK(sf4_get(&c, sf_user(&c, "u200"), "c200/x") == 403U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "s0/x") == 404U && sf4_get(&c, NULL, "s0/x") == 403U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "s64/x") == 404U && sf4_get(&c, NULL, "s64/x") == 403U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "s69/x") == 404U && sf4_get(&c, NULL, "s69/x") == 403U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "s70/x") == 403U);
    CHECK(sf4_get(&c, NULL, "many/k0") == 404U && sf4_get(&c, NULL, "many/k63") == 404U);
    CHECK(sf4_get(&c, NULL, "many/k64") == 404U && sf4_get(&c, NULL, "many/k69") == 404U);
    CHECK(sf4_get(&c, NULL, "many/k70") == 403U && sf4_get(&c, NULL, "many/other") == 403U);

    /* What the compiler does bound is still refused past the 64th sibling, and a refused ruleset leaves the
     * published one deciding: a syntax error in the 150th block, a 12th level of nesting in the 100th one, and a
     * source of 256 KiB. */
    {
      size_t bad_cap = 400000U, m = 0U;
      char *bad = (char *)malloc(bad_cap);
      CHECK(bad != NULL);
      m = sf4_appendf(bad, bad_cap, 0U, "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents {");
      for (int i = 0; i < 150; i++) m = sf4_appendf(bad, bad_cap, m, " match /c%d/{d} { allow get: if true; }", i);
      size_t stem = m;
      (void)sf4_appendf(bad, bad_cap, stem, " match /open/{d} { allow get: if ; } } }");
      CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(bad), NULL, NULL) == FEMU_CEL_ERR_SYNTAX);
      m = stem;
      for (int i = 0; i < 11; i++) m = sf4_appendf(bad, bad_cap, m, " match /n%d {", i);
      m = sf4_appendf(bad, bad_cap, m, " match /open/{d} { allow get: if true; }");
      for (int i = 0; i < 11; i++) m = sf4_appendf(bad, bad_cap, m, " }");
      (void)sf4_appendf(bad, bad_cap, m, " } }");
      CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(bad), NULL, NULL) == FEMU_CEL_ERR_MATCH_LIMIT);
      m = stem;
      for (int i = 0; m < 262144U; i++) m = sf4_appendf(bad, bad_cap, m, " match /open%d/{d} { allow get: if true; }", i);
      (void)sf4_appendf(bad, bad_cap, m, " } }");
      CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(bad), NULL, NULL) == FEMU_CEL_ERR_SOURCE_TOO_LARGE);
      free(bad);
      CHECK(sf4_get(&c, NULL, "open/x") == 403U && sf4_get(&c, NULL, "open0/x") == 403U);
      CHECK(sf4_get(&c, sf_user(&c, "u65"), "c65/x") == 404U && sf4_get(&c, NULL, "c65/x") == 403U);
    }

    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_bytes((const uint8_t *)main_rules, main_len), NULL, NULL) == FEMU_CEL_OK);
    /* The first block (the marker) and the last two (`fsr-pub` for signed-in users, `fsr-pub-open`) all decide. */
    CHECK(sf4_get(&c, NULL, "fsr-marker/main-fb56cb607aad") == 404U);
    CHECK(sf4_get(&c, NULL, "fsr-marker/alt-7e8c897853ba") == 403U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "fsr-pub/x") == 404U && sf4_get(&c, NULL, "fsr-pub/x") == 403U);
    CHECK(sf4_get(&c, NULL, "fsr-pub-open/x") == 404U);
    CHECK(sf4_get(&c, sf_user(&c, "u0"), "fsr-absent/x") == 403U);
    sf_close(&c);
  }
  free(main_rules);
  free(rules);
}

/* --- Tokens of a session that signs (`auth.idTokenSigning: session-rsa`) --- */

/* A signed token can exceed the buffer in fsc_req. */
static uint16_t sf4_signed_request(sf_ctx_t *c, femu_slice_t token, const char *method,
                                   const char *path, const char *body, femu_slice_t *rb) {
  char *value = (char *)femu_arena_alloc(&c->arena, token.len + 7U);
  CHECK(value != NULL);
  memcpy(value, "Bearer ", 7U);
  memcpy(value + 7U, token.ptr, token.len);
  femu_http_header_t hdrs[1];
  hdrs[0].name = femu_slice_from_cstr("authorization");
  hdrs[0].value = femu_slice_from_bytes((const uint8_t *)value, token.len + 7U);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  return m6_dispatch_req(&c->svc, &c->arena, c->now, method, path, "", hdrs, 1U, femu_slice_from_cstr(body), xh, &xhc, rb);
}

static uint16_t sf4_get_as(sf_ctx_t *c, femu_slice_t token, const char *doc, femu_slice_t *rb) {
  char path[256];
  snprintf(path, sizeof(path), FSC_DOCS "/%s", doc);
  return sf4_signed_request(c, token, "GET", path, "", rb);
}

static femu_slice_t sf4_claims(sf_ctx_t *c, const char *aud, const char *uid, int64_t issued, int64_t expires) {
  char *text = (char *)femu_arena_alloc(&c->arena, 512U);
  CHECK(text != NULL);
  int n = snprintf(text, 512U,
                   "{\"iss\":\"https://securetoken.google.com/%s\",\"aud\":\"%s\",\"sub\":\"%s\","
                   "\"user_id\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"auth_time\":%lld}",
                   aud, aud, uid, uid, (long long)issued, (long long)expires, (long long)issued);
  CHECK(n > 0 && n < 512);
  return femu_slice_from_cstr(text);
}

static void sf4_foreign_run_query_matrix(sf_ctx_t *c, femu_slice_t token, femu_slice_t expired_token,
                                          femu_slice_t wrong_signer) {
  static const char kQuery[] = "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"open\"}]}}";
  static const char kBadReadTime[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"open\"}]},\"readTime\":\"invalid\"}";
  FILE *rows = fopen("verification/pict/firestore-foreign-query.tsv", "r");
  CHECK(rows != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), rows) != NULL);
  CHECK(strcmp(row, "Project\tCredential\tBody\n") == 0);
  femu_slice_t saved_project = c->svc.project_id;
  c->svc.project_id = femu_slice_from_cstr("p2");
  while (fgets(row, sizeof(row), rows) != NULL) {
    char project[16], credential[20], body[24];
    CHECK(sscanf(row, "%15s %19s %23s", project, credential, body) == 3);
    bool valid_project = strcmp(project, "valid") == 0;
    bool expired = strcmp(credential, "expired") == 0;
    bool valid_signer = strcmp(credential, "wrong_signer") != 0;
    bool valid_query = strcmp(body, "query") == 0;
    const char *path = valid_project ? FSC_DOCS ":runQuery" : "/v1/projects/P1/databases/(default)/documents:runQuery";
    const char *json = valid_query ? kQuery : strcmp(body, "missing") == 0 ? "{}" : kBadReadTime;
    femu_slice_t bearer = expired ? expired_token : valid_signer ? token : wrong_signer;
    bool array = valid_project && valid_signer && !expired;
    uint16_t expected = array && !valid_query ? 400U : valid_project && expired ? 401U : 403U;
    femu_slice_t rb;
    uint16_t status = sf4_signed_request(c, bearer, "POST", path, json, &rb);
    if (status != expected) {
      fprintf(stderr, "RunQuery %s %s %s: got %u, expected %u\n", project, credential, body, status, expected);
    }
    CHECK(status == expected);
    CHECK(rb.len > 0U && rb.ptr[0] == (array ? '[' : '{'));
  }
  c->svc.project_id = saved_project;
  CHECK(feof(rows));
  CHECK(fclose(rows) == 0);
}

/* Reference `fireemu-core-auth/src/jwt.rs`: `verify_token_claims` decodes with the store's signer (`decode_token`,
 * 726-778: RS256, the session's `kid`, a signature that key made), and `mock_fallback` (1117-1141) offers no mock
 * token once a signer is installed (`store.signer().is_some()`). So Firestore under the strict profile takes the
 * tokens Auth signs for this session, and refuses an unsigned one, the SDK's mock token, another key's, an altered
 * payload and a broken signature like any other invalid token: PERMISSION_DENIED on every path, an open one
 * included. An expired signed token is UNAUTHENTICATED. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_session_signed_tokens(void) {
  sf_ctx_t c, other;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf_open(&other, FEMU_PROFILE_STRICT);
  c.svc.profile.id_token_signing_session_rsa = true;
  other.svc.profile.id_token_signing_session_rsa = true;
  CHECK(femu_services_set_rules(&c.svc,
                                femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                     "/databases/{db}/documents { match /open/{d} { allow get: if true; } "
                                                     "match /authed/{d} { allow get: if request.auth != null; } "
                                                     "match /own/{uid} { allow get: if request.auth.uid == uid; } } }"),
                                NULL, NULL) == FEMU_CEL_OK);
  int64_t now_secs = femu_services_i128_to_ts(c.now).seconds;
  femu_slice_t rb;
  femu_slice_t alice_claims = sf4_claims(&c, "p1", "alice", now_secs - 10, now_secs + 3600);

  /* Before Auth drew the session's key nothing verifies: another session's signed token is refused. */
  CHECK(auth_session_key_ensure(&other.svc));
  femu_slice_t foreign;
  CHECK(auth_encode_session_jwt(&other.svc, true, alice_claims, &c.arena, &foreign));
  CHECK(sf4_get_as(&c, foreign, "open/x", &rb) == 403U);

  CHECK(auth_session_key_ensure(&c.svc));
  femu_slice_t alice, bob, expired, edge, other_project;
  CHECK(auth_encode_session_jwt(&c.svc, true, alice_claims, &c.arena, &alice));
  CHECK(auth_encode_session_jwt(&c.svc, true, sf4_claims(&c, "p1", "bob", now_secs - 10, now_secs + 3600), &c.arena, &bob));
  CHECK(auth_encode_session_jwt(&c.svc, true, sf4_claims(&c, "p1", "alice", now_secs - 4000, now_secs - 30), &c.arena, &expired));
  CHECK(auth_encode_session_jwt(&c.svc, true, sf4_claims(&c, "p1", "alice", now_secs - 4000, now_secs - 29), &c.arena, &edge));
  CHECK(auth_encode_session_jwt(&c.svc, true, sf4_claims(&c, "p2", "alice", now_secs - 10, now_secs + 3600), &c.arena, &other_project));

  /* Allowed: the session's own token is the user it names. */
  CHECK(sf4_get_as(&c, alice, "open/x", &rb) == 404U);
  CHECK(sf4_get_as(&c, alice, "authed/x", &rb) == 404U);
  CHECK(sf4_get_as(&c, alice, "own/alice", &rb) == 404U);
  CHECK(sf4_get_as(&c, edge, "authed/x", &rb) == 404U);
  /* Denied by the rules: another user's document, and a path no rule names. */
  CHECK(sf4_get_as(&c, bob, "own/alice", &rb) == 403U);
  CHECK(sf4_get_as(&c, bob, "own/bob", &rb) == 404U);
  CHECK(sf4_get_as(&c, alice, "closed/x", &rb) == 403U);
  CHECK(sf4_get(&c, NULL, "authed/x") == 403U && sf4_get(&c, NULL, "open/x") == 404U);

  /* Refused tokens. */
  uint64_t expired_before = c.svc.strict_divergences.auth_expired_token;
  CHECK(sf4_get_as(&c, expired, "open/x", &rb) == 401U);
  CHECK(c.svc.strict_divergences.auth_expired_token == expired_before + 1U);
  CHECK(sf4_get_as(&c, other_project, "open/x", &rb) == 403U);
  CHECK(rb.len > 0U && rb.ptr[0] == '{');
  femu_slice_t expired_other_project;
  CHECK(auth_encode_session_jwt(&c.svc, true, sf4_claims(&c, "p2", "alice", now_secs - 4000, now_secs - 30),
                                &c.arena, &expired_other_project));
  sf4_foreign_run_query_matrix(&c, other_project, expired_other_project, foreign);
  CHECK(sf4_get_as(&c, foreign, "open/x", &rb) == 403U && sf4_get_as(&c, foreign, "own/alice", &rb) == 403U);
  /* An unsigned token of the same claims, and the SDK's mock token even where unsigned tokens are allowed. */
  const char *unsigned_alice = it_unsigned(&c.arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", (const char *)alice_claims.ptr);
  CHECK(sf4_get_as(&c, femu_slice_from_cstr(unsigned_alice), "open/x", &rb) == 403U);
  c.svc.profile.auth_allow_unsigned_id_tokens = true;
  CHECK(sf4_get_as(&c, femu_slice_from_cstr(sf_user(&c, "alice")), "open/x", &rb) == 403U);
  CHECK(sf4_get_as(&c, femu_slice_from_cstr(sf_user(&c, "alice")), "own/alice", &rb) == 403U);
  /* Bob's signature under Alice's header and payload; a signature with one character changed; no signature. */
  size_t a1 = 0U, a2 = 0U, b1 = 0U, b2 = 0U;
  for (size_t i = 0U; i < alice.len; i++) {
    if (alice.ptr[i] == '.') {
      if (a1 == 0U) a1 = i;
      else a2 = i;
    }
  }
  for (size_t i = 0U; i < bob.len; i++) {
    if (bob.ptr[i] == '.') {
      if (b1 == 0U) b1 = i;
      else b2 = i;
    }
  }
  CHECK(a1 > 0U && a2 > a1 && b1 > 0U && b2 > b1);
  char *spliced = (char *)femu_arena_alloc(&c.arena, alice.len + bob.len);
  CHECK(spliced != NULL);
  memcpy(spliced, alice.ptr, a2);
  size_t n = a2;
  memcpy(spliced + n, bob.ptr + b2, bob.len - b2);
  n += bob.len - b2;
  CHECK(sf4_get_as(&c, femu_slice_from_bytes((const uint8_t *)spliced, n), "own/alice", &rb) == 403U);
  CHECK(sf4_get_as(&c, femu_slice_from_bytes((const uint8_t *)spliced, n), "open/x", &rb) == 403U);
  char *broken = (char *)femu_arena_alloc(&c.arena, alice.len);
  CHECK(broken != NULL);
  memcpy(broken, alice.ptr, alice.len);
  broken[a2 + 5U] = broken[a2 + 5U] == 'A' ? 'B' : 'A';
  CHECK(sf4_get_as(&c, femu_slice_from_bytes((const uint8_t *)broken, alice.len), "open/x", &rb) == 403U);
  CHECK(sf4_get_as(&c, femu_slice_from_bytes(alice.ptr, a2 + 1U), "open/x", &rb) == 403U);

  /* A session that does not sign keeps refusing a signed token and keeps taking the SDK's mock token. */
  c.svc.profile.id_token_signing_session_rsa = false;
  CHECK(sf4_get_as(&c, alice, "open/x", &rb) == 403U);
  CHECK(sf4_get_as(&c, femu_slice_from_cstr(sf_user(&c, "alice")), "own/alice", &rb) == 404U);
  CHECK(sf4_get_as(&c, femu_slice_from_cstr(sf_user(&c, "alice")), "own/bob", &rb) == 403U);
  sf_close(&other);
  sf_close(&c);
}

/* --- A commit's rules are judged before its preconditions --- */

#define SF4_NAME "projects/p1/databases/(default)/documents/"

/* POST `:commit` of one or two writes; each write is `{"update":{"name":...,"fields":{"n":1}},"currentDocument":<pc>}`. */
static uint16_t sf4_commit(sf_ctx_t *c, const char *bearer, const char *doc1, const char *pc1, const char *doc2,
                           const char *pc2, femu_slice_t *rb) {
  char body[1024];
  size_t n = sf4_appendf(body, sizeof(body), 0U,
                         "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{\"n\":{\"integerValue\":\"1\"}}}%s%s}",
                         doc1, pc1 != NULL ? ",\"currentDocument\":" : "", pc1 != NULL ? pc1 : "");
  if (doc2 != NULL) {
    n = sf4_appendf(body, sizeof(body), n,
                    ",{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{\"n\":{\"integerValue\":\"1\"}}}%s%s}", doc2,
                    pc2 != NULL ? ",\"currentDocument\":" : "", pc2 != NULL ? pc2 : "");
  }
  (void)sf4_appendf(body, sizeof(body), n, "]}");
  return fsc_req(&c->svc, &c->arena, c->now, "POST", FSC_DOCS ":commit", "", bearer, body, rb);
}

/* Reference `fireemu-adapter-grpc/src/rules.rs` `authorize_writes` (1359-1436): every write of a commit is judged
 * against its preview before the store applies it, the precondition only naming the method ("the precondition then
 * refuses it if it does not hold"); `encode.rs` `status_from_error` (333-335) words the refusal of a create.
 * So under the strict profile a caller the rules refuse learns nothing about the document: not that it exists, not
 * that it is missing, not its update time. Emulator updates with exists=true also check rules first. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_before_preconditions(void) {
  static const char kAbsent[] = "{\"exists\":false}";
  static const char kPresent[] = "{\"exists\":true}";
  static const char kStale[] = "{\"updateTime\":\"2001-01-01T00:00:00Z\"}";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_set_rules(&c.svc,
                                  femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                       "/databases/{db}/documents/own/{uid}/docs/{d} { allow write: if "
                                                       "request.auth.uid == uid; } }"),
                                  NULL, NULL) == FEMU_CEL_OK);
    femu_slice_t rb;
    CHECK(sf4_commit(&c, "owner", "own/alice/docs/x", NULL, NULL, NULL, &rb) == 200U);
    const char *alice = sf_user(&c, "alice");
    const char *bob = sf_user(&c, "bob");

    /* Denied: Bob on Alice's documents, whatever the precondition would have said. */
    uint16_t got = sf4_commit(&c, bob, "own/alice/docs/x", kAbsent, NULL, NULL, &rb);
    CHECK(got == (strict ? 403U : 409U));
    CHECK(!strict || fsc_has(rb, "Missing or insufficient permissions."));
    got = sf4_commit(&c, bob, "own/alice/docs/missing", kPresent, NULL, NULL, &rb);
    CHECK(got == 403U && fsc_has(rb, "PERMISSION_DENIED"));
    got = sf4_commit(&c, alice, "own/alice/docs/missing", kPresent, "own/bob/docs/y", NULL, &rb);
    CHECK(got == 403U && fsc_has(rb, "PERMISSION_DENIED"));
    got = sf4_commit(&c, bob, "own/alice/docs/x", kStale, NULL, NULL, &rb);
    CHECK(got == (strict ? 403U : 400U));
    CHECK(!strict || !fsc_has(rb, "FAILED_PRECONDITION"));
    got = sf4_commit(&c, bob, "own/alice/docs/missing", kStale, NULL, NULL, &rb);
    CHECK(got == (strict ? 403U : 400U));
    /* A later write the rules refuse hides an earlier write's failed precondition too. */
    got = sf4_commit(&c, alice, "own/alice/docs/x", kAbsent, "own/bob/docs/y", NULL, &rb);
    CHECK(got == (strict ? 403U : 409U));
    got = sf4_commit(&c, alice, "own/bob/docs/y", NULL, "own/alice/docs/x", kAbsent, &rb);
    CHECK(got == (strict ? 403U : 409U));

    /* Once the rules allow the write, a failed precondition names the document in both profiles. */
    CHECK(sf4_commit(&c, alice, "own/alice/docs/x", kAbsent, NULL, NULL, &rb) == 409U);
    CHECK(fsc_has(rb, "ALREADY_EXISTS"));
    CHECK(fsc_has(rb, "\"Document already exists: " SF4_NAME "own/alice/docs/x\""));
    CHECK(sf4_commit(&c, alice, "own/alice/docs/missing", kPresent, NULL, NULL, &rb) == 404U);
    CHECK(sf4_commit(&c, alice, "own/alice/docs/x", kStale, NULL, NULL, &rb) == 400U);
    CHECK(fsc_has(rb, "FAILED_PRECONDITION"));
    CHECK(sf4_commit(&c, alice, "own/alice/docs/new", kAbsent, "own/alice/docs/x", kAbsent, &rb) == 409U);
    /* Nothing above was written: the document a refused batch would have created is still missing. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/own/alice/docs/new", "", "owner", NULL, &rb) == 404U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/own/alice/docs/missing", "", "owner", NULL, &rb) == 404U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/own/bob/docs/y", "", "owner", NULL, &rb) == 404U);
    CHECK(sf4_commit(&c, alice, "own/alice/docs/new", kAbsent, "own/alice/docs/x", kPresent, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/own/alice/docs/new", "", "owner", NULL, &rb) == 200U);
    /* The owner credential is not judged by rules, so its precondition answers as before. */
    CHECK(sf4_commit(&c, "owner", "own/alice/docs/x", kAbsent, NULL, NULL, &rb) == 409U);
    sf_close(&c);
  }
}

/* --- Production's wording for a document name it refuses --- */

/* `count` copies of `fill` appended to `out` at `n`. */
static size_t sf4_fill(char *out, size_t cap, size_t n, char fill, size_t count) {
  CHECK(n + count < cap);
  memset(out + n, fill, count);
  out[n + count] = '\0';
  return n + count;
}

/* The answers to one relative document name: a commit that writes it and a batchGet that reads it, as the owner.
 * Both must answer `status` and include any specified diagnostic. */
static bool sf4_name_rpc(sf_ctx_t *c, bool write, const char *relative, uint16_t status, const char *text) {
  size_t cap = strlen(relative) + 512U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  femu_slice_t rb;
  if (write) {
    snprintf(body, cap, "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{\"n\":{\"integerValue\":\"1\"}}}}]}", relative);
  } else {
    snprintf(body, cap, "{\"documents\":[\"" SF4_NAME "%s\"]}", relative);
  }
  uint16_t got = fsc_req(&c->svc, &c->arena, c->now, "POST", write ? FSC_DOCS ":commit" : FSC_DOCS ":batchGet", "", "owner", body, &rb);
  bool ok = got == status && (text == NULL || fsc_has(rb, text));
  CHECK(status != 400U || text != NULL);
  if (!ok) fprintf(stderr, "name case %.60s (%zu bytes, %s): expected %u %s, answered %u %.*s\n", relative, strlen(relative),
                   write ? "commit" : "batchGet", status, text != NULL ? text : "(generic)", got,
                   (int)(rb.len < 300U ? rb.len : 300U), (const char *)rb.ptr);
  free(body);
  return ok;
}

static bool sf4_name_case(sf_ctx_t *c, const char *relative, uint16_t status, const char *text) {
  return sf4_name_rpc(c, true, relative, status, text) && sf4_name_rpc(c, false, relative, status, text);
}

/* Reference `fireemu-adapter-grpc/src/decode.rs` `observed_document_path_error` (101-146) over
 * `fireemu-core-firestore/src/path.rs` `DocumentPath::parse` (79-131) and `fireemu-core-types/src/ids.rs`
 * `validate_path_segment` (103-126): the first fault found decides, in the order odd segment count, then each
 * segment in turn (empty, over 1500 bytes, control character, `.`/`..`, `__.*__`), then more than 100 collections,
 * then a name charged more than 6144 bytes (its relative bytes plus 17). Both profiles return the same document path diagnostics. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_document_name_refusals(void) {
  enum { CAP = 20000 };
  char *rel = (char *)malloc(CAP);
  char *text = (char *)malloc(CAP + 256);
  CHECK(rel != NULL && text != NULL);
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    size_t n;

    /* A collection id of 1500 bytes is written; 1501 is refused. A document ID error names the segment. */
    n = sf4_fill(rel, CAP, 0U, 'c', 1500U);
    (void)sf4_appendf(rel, CAP, n, "/d");
    CHECK(sf4_name_case(&c, rel, 200U, NULL));
    (void)sf4_appendf(rel, CAP, n, "/..");
    CHECK(sf4_name_case(&c, rel, 400U, "invalid parent: segment 1: identifier must not be '.' or '..'"));
    n = sf4_fill(rel, CAP, 0U, 'c', 1501U);
    (void)sf4_appendf(rel, CAP, n, "/d");
    CHECK(sf4_name_case(&c, rel, 400U, "The key path element kind is longer than 1500 bytes."));
    n = sf4_appendf(rel, CAP, 0U, "a/b/");
    n = sf4_fill(rel, CAP, n, 'c', 1501U);
    (void)sf4_appendf(rel, CAP, n, "/d");
    CHECK(sf4_name_case(&c, rel, 400U, "The key path element kind is longer than 1500 bytes."));
    n = sf4_appendf(rel, CAP, 0U, "c/");
    n = sf4_fill(rel, CAP, n, 'd', 1500U);
    CHECK(sf4_name_case(&c, rel, 200U, NULL));
    n = sf4_appendf(rel, CAP, 0U, "c/");
    n = sf4_fill(rel, CAP, n, 'd', 1501U);
    CHECK(sf4_name_case(&c, rel, 400U, "invalid parent: segment 1: identifier is 1501 UTF-8 bytes, maximum is 1500"));

    /* 100 collections deep is written; 101 is refused. */
    n = 0U;
    for (int i = 0; i < 100; i++) n = sf4_appendf(rel, CAP, n, "%sc/d", i == 0 ? "" : "/");
    CHECK(sf4_name_case(&c, rel, 200U, NULL));
    (void)sf4_appendf(rel, CAP, n, "/c/d");
    CHECK(sf4_name_case(&c, rel, 400U, "Key path is too long. Cannot exceed 100 elements."));

    /* A name charged 6144 bytes (6127 relative bytes) is written; one more byte is refused. */
    n = 0U;
    for (int i = 0; i < 4; i++) {
      n = sf4_appendf(rel, CAP, n, "%sc/", i == 0 ? "" : "/");
      n = sf4_fill(rel, CAP, n, 'd', 1500U);
    }
    n = sf4_appendf(rel, CAP, n, "/c/");
    CHECK(n < 6127U);
    size_t tail = 6127U - n;
    n = sf4_fill(rel, CAP, n, 'e', tail);
    CHECK(strlen(rel) == 6127U);
    /* The name is valid in both profiles (it is read); writing it is refused under the strict profile, below. */
    CHECK(sf4_name_rpc(&c, false, rel, 200U, NULL));
    CHECK(sf4_name_rpc(&c, true, rel, strict ? 400U : 200U, strict ? "\"Index entry is too large.\"" : NULL));
    (void)sf4_fill(rel, CAP, n, 'e', 1U);
    CHECK(sf4_name_case(&c, rel, 400U, "The document name is longer than 6144 bytes."));

    /* Reference `fireemu-core-firestore/src/index_usage.rs` `DOCUMENT_NAME_ENTRY_BYTES` (4,644, enforced where
     * production's budgets are: the strict profile): production wrote a document whose name is charged 4,644 bytes
     * (4,627 relative bytes) and refused 4,645 with "Index entry is too large.", even for an empty document. */
    n = 0U;
    for (int i = 0; i < 3; i++) {
      n = sf4_appendf(rel, CAP, n, "%sc/", i == 0 ? "" : "/");
      n = sf4_fill(rel, CAP, n, 'd', 1500U);
    }
    n = sf4_appendf(rel, CAP, n, "/c/");
    CHECK(n < 4627U);
    n = sf4_fill(rel, CAP, n, 'e', 4627U - n);
    CHECK(strlen(rel) == 4627U);
    /* Written empty, as recorded: a field's entries would add the parent's name too and pass the entry limit
     * (`index_usage.rs`, test_strict_firestore_6). */
    {
      size_t cap = strlen(rel) + 256U;
      char *body = (char *)malloc(cap);
      CHECK(body != NULL);
      snprintf(body, cap, "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{}}}]}", rel);
      femu_slice_t rb;
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 200U);
      free(body);
    }
    CHECK(sf4_name_rpc(&c, false, rel, 200U, NULL));
    (void)sf4_fill(rel, CAP, n, 'e', 1U);
    CHECK(sf4_name_rpc(&c, false, rel, 200U, NULL));
    CHECK(sf4_name_rpc(&c, true, rel, strict ? 400U : 200U, strict ? "\"Index entry is too large.\"" : NULL));

    /* `.` and `..` as a collection id, with the byte offset of the segment in the whole name (the prefix is 42). */
    CHECK(sf4_name_case(&c, "./x", 400U,
                        "Document name \\\"" SF4_NAME "./x\\\" contains a collection id \\\".\\\" at index 42."));
    CHECK(sf4_name_case(&c, "../x", 400U,
                        "Document name \\\"" SF4_NAME "../x\\\" contains a collection id \\\"..\\\" at index 42."));
    CHECK(sf4_name_case(&c, "ab/cde/./x", 400U,
                        "Document name \\\"" SF4_NAME "ab/cde/./x\\\" contains a collection id \\\".\\\" at index 49."));
    CHECK(sf4_name_case(&c, "c/.", 400U, "invalid parent: segment 1: identifier must not be '.' or '..'"));
    CHECK(sf4_name_case(&c, "c/..", 400U, "invalid parent: segment 1: identifier must not be '.' or '..'"));
    /* A reserved collection ID is quoted and a reserved document ID is identified by index. */
    CHECK(sf4_name_case(&c, "__reserved__/x", 400U, "Collection id \\\"__reserved__\\\" is invalid because it is reserved."));
    CHECK(sf4_name_case(&c, "a/b/__c__/x", 400U, "Collection id \\\"__c__\\\" is invalid because it is reserved."));
    CHECK(sf4_name_case(&c, "c/__x__", 400U, "invalid parent: segment 1: identifier matches reserved pattern __.*__"));
    /* An odd number of segments names a collection: the fault is at the end of the name, whatever its segments are. */
    CHECK(sf4_name_case(&c, "bad/inside/x", 400U,
                        "Document name \\\"" SF4_NAME "bad/inside/x\\\" lacks \\\"/\\\" at index 54."));
    CHECK(sf4_name_case(&c, "c", 400U, "Document name \\\"" SF4_NAME "c\\\" lacks \\\"/\\\" at index 43."));
    CHECK(sf4_name_case(&c, "__r__/x/.", 400U,
                        "Document name \\\"" SF4_NAME "__r__/x/.\\\" lacks \\\"/\\\" at index 51."));
    /* The first faulty segment decides: an over-long collection id before a dot, a dot before a reserved id. */
    n = sf4_fill(rel, CAP, 0U, 'c', 1501U);
    (void)sf4_appendf(rel, CAP, n, "/d/./x");
    CHECK(sf4_name_case(&c, rel, 400U, "The key path element kind is longer than 1500 bytes."));
    CHECK(sf4_name_case(&c, "./x/__r__/y", 400U,
                        "Document name \\\"" SF4_NAME "./x/__r__/y\\\" contains a collection id \\\".\\\" at index 42."));
    CHECK(sf4_name_case(&c, "c//__r__/y", 400U, "invalid parent: segment 1: identifier is empty"));
    CHECK(sf4_name_case(&c, "c/\\u0001/__r__/y", 400U, "invalid parent: segment 1: identifier contains a control character at byte offset 0"));
    CHECK(sf4_name_case(&c, "\\u0000/x", 400U, "invalid parent: segment 0: identifier contains a control character at byte offset 0"));
    CHECK(sf4_name_case(&c, "c\\u007f/x", 400U, "invalid parent: segment 0: identifier contains a control character at byte offset 1"));
    /* A name longer than 8192 bytes is not quoted back: the error instead identifies the segment or the count. */
    n = sf4_appendf(rel, CAP, 0U, "./x");
    for (int i = 0; i < 6; i++) {
      n = sf4_appendf(rel, CAP, n, "/c/");
      n = sf4_fill(rel, CAP, n, 'd', 1400U);
    }
    CHECK(sf4_name_case(&c, rel, 400U, "invalid parent: segment 0: identifier must not be '.' or '..'"));
    (void)sf4_appendf(rel, CAP, n, "/c");
    CHECK(sf4_name_case(&c, rel, 400U, "invalid parent: document path has 15 segments; expected an even number"));
    /* The document REST routes word the same refusals. */
    n = sf4_appendf(text, CAP, 0U, FSC_DOCS "/");
    n = sf4_fill(text, CAP, n, 'c', 1501U);
    (void)sf4_appendf(text, CAP, n, "/d");
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", text, "", "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, "The key path element kind is longer than 1500 bytes."));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", text, "", "owner", "{\"fields\":{}}", &rb) == 400U);
    CHECK(fsc_has(rb, "The key path element kind is longer than 1500 bytes."));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", text, "", "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, "The key path element kind is longer than 1500 bytes."));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/err", "", "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, "Document name \\\"" SF4_NAME "err\\\" lacks \\\"/\\\" at index 45."));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", "{\"documents\":[\"not/a/valid/name/at/all/x\"]}", &rb) == 400U);
    CHECK(fsc_has(rb, "invalid parent: not/a/valid/name/at/all/x"));
    CHECK(sf4_name_case(&c, "", 400U, "invalid parent: path is empty"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", "{\"documents\":[\"projects/p1/databases/(default)/documents\"]}", &rb) == 400U);
    CHECK(fsc_has(rb, "invalid parent: projects/p1/databases/(default)/documents is not a document name"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", "{\"documents\":[\"projects/p1/databases/(default)/invalid/documents/a\"]}", &rb) == 400U);
    CHECK(fsc_has(rb, "invalid parent: projects/p1/databases/(default)/invalid/documents/a"));
    /* An absent marker, an empty tail and a partial marker never name the documents root. */
    static const char *const parents[] = {
        "", "projects", "projects/", "projects/p", "projects/p1/databases/(default)",
        "projects/p1/databases/(default)/", "projects/p1/databases/(default)/d",
        "projects/p1/databases/(default)/document", FSC_NAME "x"
    };
    for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); i++) {
      snprintf(rel, CAP, "{\"documents\":[\"%s\"]}", parents[i]);
      snprintf(text, CAP, "\"message\":\"invalid parent: %s\"", parents[i]);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", rel, &rb) == 400U);
      CHECK(fsc_has(rb, text));
    }
    static const char *const roots[] = {FSC_DOCS, FSC_DOCS "/"};
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
      const char *root = roots[i];
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "", "owner", NULL, &rb) == 400U);
      CHECK(fsc_has(rb, "invalid parent: " FSC_NAME " is not a document name"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", root, "", "owner", NULL, &rb) == 400U);
      CHECK(fsc_has(rb, "invalid parent: " FSC_NAME " is not a document name"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", root, "", "owner", "{}", &rb) == 400U);
      CHECK(fsc_has(rb, "invalid parent: " FSC_NAME " is not a document name"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", root, "", "owner", "{}", &rb) == 404U);
      CHECK(fsc_is(rb, "Not Found\n"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PUT", root, "", "owner", "{}", &rb) == 404U);
      CHECK(fsc_is(rb, "Not Found\n"));
    }
    sf_close(&c);
  }
  free(text);
  free(rel);
}

/* --- Production's wording for a value or a document over a limit --- */

/* PATCH of document `c/d` with the JSON `fields` as the owner; `*rb` is the answer's body. */
static uint16_t sf4_patch_fields(sf_ctx_t *c, const char *fields, femu_slice_t *rb) {
  size_t cap = strlen(fields) + 32U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  snprintf(body, cap, "{\"fields\":%s}", fields);
  uint16_t got = fsc_req(&c->svc, &c->arena, c->now, "PATCH", FSC_DOCS "/c/d", "", "owner", body, rb);
  free(body);
  return got;
}

/* Whether a write of `fields` answers `status`, with `text` in the body when one is given and the generic text when
 * a refusal has none. */
static bool sf4_fields_case(sf_ctx_t *c, const char *label, const char *fields, uint16_t status, const char *text) {
  femu_slice_t rb;
  uint16_t got = sf4_patch_fields(c, fields, &rb);
  bool ok = got == status && (text == NULL || fsc_has(rb, text));
  if (status == 400U && text == NULL) ok = ok && fsc_has(rb, "\"Invalid argument\"");
  if (!ok) fprintf(stderr, "fields case %s: expected %u %s, answered %u %.*s\n", label, status, text != NULL ? text : "(generic)",
                   got, (int)(rb.len < 500U ? rb.len : 500U), (const char *)rb.ptr);
  return ok;
}

/* `{"<name>":{"stringValue":"<count x>"}` appended without the closing brace of the field. */
static size_t sf4_string_field(char *out, size_t cap, size_t n, const char *name, size_t count) {
  n = sf4_appendf(out, cap, n, "\"%s\":{\"stringValue\":\"", name);
  n = sf4_fill(out, cap, n, 'x', count);
  return sf4_appendf(out, cap, n, "\"}");
}

/* Reference `fireemu-core-firestore/src/store.rs` `validate_document` and `validate_value` (7040-7200): a string or
 * bytes payload over 1,048,487 bytes is named by its top-level property, or is "an invalid nested entity" of it when
 * a map holds it (`field_value_too_long`); an empty or over-long map key is an invalid nested entity too; under the
 * production scope a key of a map an array holds is refused past 1,494 bytes ("Property array ...") and a path a
 * document implies by nesting past 1,500 bytes (`check_stored_field_paths`, worded by `field_path.rs`
 * `implied_path_too_long_message`: "Property " and the path, cut at 400 bytes). The document size is charged
 * between the two (adapter-grpc `local.rs` `rest_limit_diagnostic` words it with grouped digits).
 * Both profiles name over-limit values. The production-scope checks have separate limits and diagnostics. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_value_limit_refusals(void) {
  enum { CAP = 1200000 };
  char *f = (char *)malloc(CAP);
  char *want = (char *)malloc(4096U);
  CHECK(f != NULL && want != NULL);
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    size_t n;
#define SF4_WORDED(text_) (strict ? (text_) : NULL)

    /* A string of 1,048,487 bytes is written; one more byte is refused, named by its top-level property. */
    n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, "b", 1048487U);
    (void)sf4_appendf(f, CAP, n, "}");
    CHECK(sf4_fields_case(&c, "string at the limit", f, 200U, NULL));
    n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, "b", 1048488U);
    (void)sf4_appendf(f, CAP, n, "}");
    CHECK(sf4_fields_case(&c, "string over the limit", f, 400U,
                          "\"The value of property \\\"b\\\" is longer than 1048487 bytes.\""));
    n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, "a b", 1048488U);
    (void)sf4_appendf(f, CAP, n, "}");
    CHECK(sf4_fields_case(&c, "quoted property", f, 400U,
                          "\"The value of property \\\"`a b`\\\" is longer than 1048487 bytes.\""));
    /* Held by an array of the property it is still that property's value; held by a map it is a nested entity. */
    n = sf4_appendf(f, CAP, 0U, "{\"a\":{\"arrayValue\":{\"values\":[{\"stringValue\":\"");
    n = sf4_fill(f, CAP, n, 'x', 1048488U);
    (void)sf4_appendf(f, CAP, n, "\"}]}}}");
    CHECK(sf4_fields_case(&c, "string in an array", f, 400U,
                          "\"The value of property \\\"a\\\" is longer than 1048487 bytes.\""));
    n = sf4_appendf(f, CAP, 0U, "{\"m\":{\"mapValue\":{\"fields\":{");
    n = sf4_string_field(f, CAP, n, "s", 1048488U);
    (void)sf4_appendf(f, CAP, n, "}}}}");
    CHECK(sf4_fields_case(&c, "string in a map", f, 400U, "\"Property m contains an invalid nested entity.\""));

    uint64_t before_map = c.svc.strict_divergences.request_limits;
    n = sf4_appendf(f, CAP, 0U, "{\"m\":{\"mapValue\":{\"fields\":{");
    n = sf4_string_field(f, CAP, n, "z", 1048488U);
    (void)sf4_appendf(f, CAP, n, ",\"a\":{\"arrayValue\":{\"values\":[{\"arrayValue\":{}}]}}}}}}");
    CHECK(sf4_fields_case(&c, "earlier nested array wins", f, 400U, "\"Nested arrays are not allowed\""));
    CHECK(c.svc.strict_divergences.request_limits == before_map);

    /* The document's size: 52 bytes of name and overhead, and each string its name, its bytes and two more. */
    n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, "a", 600000U);
    n = sf4_appendf(f, CAP, n, ",");
    n = sf4_string_field(f, CAP, n, "b", 448518U);
    (void)sf4_appendf(f, CAP, n, "}");
    uint64_t limits_before = c.svc.strict_divergences.request_limits;
    CHECK(sf4_fields_case(&c, "document at the limit", f, 200U, NULL));
    n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, "a", 600000U);
    n = sf4_appendf(f, CAP, n, ",");
    n = sf4_string_field(f, CAP, n, "b", 448519U);
    (void)sf4_appendf(f, CAP, n, "}");
    CHECK(sf4_fields_case(&c, "document over the limit", f, 400U,
                          SF4_WORDED("\"Document '" SF4_NAME "c/d' cannot be written because its size (1,048,577 bytes) "
                                     "exceeds the maximum allowed size of 1,048,576 bytes.\"")));
    CHECK(c.svc.strict_divergences.request_limits == limits_before + (c.svc.profile.kind == FEMU_PROFILE_STRICT));

    /* Both profiles identify the top-level property when a nested map key is empty or exceeds 1,500 bytes. */
    CHECK(sf4_fields_case(&c, "empty key", "{\"m\":{\"mapValue\":{\"fields\":{\"\":{\"integerValue\":\"1\"}}}}}", 400U, "Property m contains an invalid nested entity."));
    n = sf4_appendf(f, CAP, 0U, "{\"m\":{\"mapValue\":{\"fields\":{\"n\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1501U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}}}}");
    CHECK(sf4_fields_case(&c, "key over 1500 bytes", f, 400U, "Property m contains an invalid nested entity."));

    /* A key of a map an array holds: 1,494 bytes is written, 1,495 is refused under the strict profile only. */
    n = sf4_appendf(f, CAP, 0U, "{\"a\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1494U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}]}}}");
    CHECK(sf4_fields_case(&c, "array-held key of 1494 bytes", f, 200U, NULL));
    n = sf4_appendf(f, CAP, 0U, "{\"a\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1495U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}]}}}");
    CHECK(sf4_fields_case(&c, "array-held key of 1495 bytes", f, strict ? 400U : 200U,
                          SF4_WORDED("\"Property array contains an invalid nested entity.\"")));
    /* The same key held by a map, not directly by the array's map, is bounded only by the implied path. */
    n = sf4_appendf(f, CAP, 0U, "{\"m\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1495U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}");
    CHECK(sf4_fields_case(&c, "map-held key of 1495 bytes", f, 200U, NULL));

    /* A path the document implies: `o...o.p...p` of 1,500 bytes is written, 1,501 is refused by both profiles with "Property " and the first 391 bytes of the path. */
    n = sf4_appendf(f, CAP, 0U, "{\"");
    n = sf4_fill(f, CAP, n, 'o', 700U);
    n = sf4_appendf(f, CAP, n, "\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'p', 799U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}");
    CHECK(sf4_fields_case(&c, "implied path of 1500 bytes", f, 200U, NULL));
    n = sf4_appendf(f, CAP, 0U, "{\"");
    n = sf4_fill(f, CAP, n, 'o', 700U);
    n = sf4_appendf(f, CAP, n, "\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'p', 800U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}");
    size_t w = sf4_appendf(want, 4096U, 0U, "\"Property ");
    w = sf4_fill(want, 4096U, w, 'o', 391U);
    (void)sf4_appendf(want, 4096U, w, "\"");
    CHECK(sf4_fields_case(&c, "implied path of 1501 bytes", f, 400U, want));
    /* Of two properties with such a path the first in name order is the one named. */
    n = sf4_appendf(f, CAP, 0U, "{");
    for (int which = 0; which < 2; which++) {
      n = sf4_appendf(f, CAP, n, "%s\"", which == 0 ? "" : ",");
      n = sf4_fill(f, CAP, n, which == 0 ? 'z' : 'k', 700U);
      n = sf4_appendf(f, CAP, n, "\":{\"mapValue\":{\"fields\":{\"");
      n = sf4_fill(f, CAP, n, 'p', 800U);
      n = sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}");
    }
    (void)sf4_appendf(f, CAP, n, "}");
    w = sf4_appendf(want, 4096U, 0U, "\"Property ");
    w = sf4_fill(want, 4096U, w, 'k', 391U);
    (void)sf4_appendf(want, 4096U, w, "\"");
    CHECK(sf4_fields_case(&c, "two implied paths", f, 400U, want));
    /* The path runs through an array, and its segments are written as a field path writes them. */
    n = sf4_appendf(f, CAP, 0U, "{\"a b\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"k\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'q', 1494U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}}}]}}}");
    CHECK(sf4_fields_case(&c, "implied path through an array, 1500 bytes", f, 200U, NULL));
    n = sf4_appendf(f, CAP, 0U, "{\"a b\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"k\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'q', 1495U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}}}]}}}");
    w = sf4_appendf(want, 4096U, 0U, "\"Property `a b`.k.");
    w = sf4_fill(want, 4096U, w, 'q', 400U - 17U);
    (void)sf4_appendf(want, 4096U, w, "\"");
    CHECK(sf4_fields_case(&c, "implied path through an array, 1501 bytes", f, strict ? 400U : 200U, SF4_WORDED(want)));
    /* A commit words the same refusals, and writes nothing. */
    femu_slice_t rb;
    n = sf4_appendf(f, CAP, 0U, "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "c/commit\",\"fields\":{\"a\":{\"arrayValue\":{\"values\":[{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1495U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}]}}}}}]}");
    uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", f, &rb);
    CHECK(got == (strict ? 400U : 200U));
    CHECK(!strict || fsc_has(rb, "\"Property array contains an invalid nested entity.\""));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/commit", "", "owner", NULL, &rb) == (strict ? 404U : 200U));
#undef SF4_WORDED
    sf_close(&c);
  }
  free(want);
  free(f);
}

/* --- The edges of the limit wordings --- */

/* `raw` escaped as a JSON string's contents. */
static void sf4_json_escape(const char *raw, char *out, size_t cap) {
  size_t n = 0U;
  for (const char *p = raw; *p != '\0' && n + 2U < cap; p++) {
    if (*p == '"' || *p == '\\') out[n++] = '\\';
    out[n++] = *p;
  }
  out[n] = '\0';
}

/* Reference `fireemu-core-firestore/src/store.rs` `validate_value` / `field_value_too_long` with the property's
 * canonical field path (`field_path.rs`: a segment is plain when `[A-Za-z_][A-Za-z0-9_]*`, otherwise backticked with
 * a backslash before each backtick and backslash), every character class at its edges; `check_stored_field_paths`
 * reporting the first implied path in key byte order (a key before a longer one it starts, `b` before `c`) however
 * the request orders the map; and `decode.rs` `observed_document_path_error`: the length check comes after the depth
 * check, so 100 collections over 6144 bytes are worded by length, and a name is quoted back up to 8192 bytes. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_limit_wording_edges(void) {
  enum { CAP = 1200000 };
  char *f = (char *)malloc(CAP);
  char *want = (char *)malloc(4096U);
  CHECK(f != NULL && want != NULL);
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  static const struct {
    const char *json_name, *rendered;
  } k_names[] = {
      {"a", "a"},       {"z", "z"},       {"A", "A"},     {"Z", "Z"},       {"_", "_"},       {"a0", "a0"},
      {"a9", "a9"},     {"Za_9", "Za_9"}, {"`", "`\\``"}, {"{", "`{`"},     {"@", "`@`"},     {"[", "`[`"},
      {"a/", "`a/`"},   {"a:", "`a:`"},   {"0", "`0`"},   {"9a", "`9a`"},   {"a\\\\b", "`a\\\\b`"},
  };
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    size_t n = sf4_appendf(f, CAP, 0U, "{");
    n = sf4_string_field(f, CAP, n, k_names[i].json_name, 1048488U);
    (void)sf4_appendf(f, CAP, n, "}");
    char rendered[64];
    sf4_json_escape(k_names[i].rendered, rendered, sizeof(rendered));
    snprintf(want, 4096U, "\"The value of property \\\"%s\\\" is longer than 1048487 bytes.\"", rendered);
    CHECK(sf4_fields_case(&c, k_names[i].json_name, f, 400U, want));
  }

  /* A bytes payload over the limit is named like a string. */
  {
    enum { BCAP = 1500000 };
    char *b = (char *)malloc(BCAP);
    CHECK(b != NULL);
    size_t n = sf4_appendf(b, BCAP, 0U, "{\"b\":{\"bytesValue\":\"");
    n = sf4_fill(b, BCAP, n, 'A', 1048488U / 3U * 4U); /* 1,048,488 zero bytes */
    (void)sf4_appendf(b, BCAP, n, "\"}}");
    CHECK(sf4_fields_case(&c, "bytes over the limit", b, 400U, "\"The value of property \\\"b\\\" is longer than 1048487 bytes.\""));
    free(b);
  }
  /* A nested key of 1,500 bytes is a valid name: its implied path is what passes 1,500 bytes (1,501 is refused as an invalid nested entity, test_strict_firestore_4_value_limit_refusals). */
  {
    size_t n = sf4_appendf(f, CAP, 0U, "{\"m\":{\"mapValue\":{\"fields\":{\"");
    n = sf4_fill(f, CAP, n, 'k', 1500U);
    (void)sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}}");
    size_t w = sf4_appendf(want, 4096U, 0U, "\"Property m.");
    w = sf4_fill(want, 4096U, w, 'k', 400U - 9U - 2U);
    (void)sf4_appendf(want, 4096U, w, "\"");
    CHECK(sf4_fields_case(&c, "nested key of 1500 bytes", f, 400U, want));
  }

  /* Two keys whose paths both pass 1,500 bytes: the smaller key is reported. */
  static const char *const k_orders[][2] = {{"c", "b"}, {"bb", "b"}, {"b", "bb"}};
  for (size_t i = 0U; i < sizeof(k_orders) / sizeof(k_orders[0]); i++) {
    size_t n = sf4_appendf(f, CAP, 0U, "{\"a\":{\"mapValue\":{\"fields\":{");
    for (size_t k = 0U; k < 2U; k++) {
      n = sf4_appendf(f, CAP, n, "%s\"%s\":{\"mapValue\":{\"fields\":{\"", k == 0U ? "" : ",", k_orders[i][k]);
      n = sf4_fill(f, CAP, n, 'q', 1497U);
      n = sf4_appendf(f, CAP, n, "\":{\"integerValue\":\"1\"}}}}");
    }
    (void)sf4_appendf(f, CAP, n, "}}}}");
    size_t w = sf4_appendf(want, 4096U, 0U, "\"Property a.b.");
    w = sf4_fill(want, 4096U, w, 'q', 400U - 9U - 4U);
    (void)sf4_appendf(want, 4096U, w, "\"");
    CHECK(sf4_fields_case(&c, k_orders[i][0], f, 400U, want));
  }

  /* 100 collections (the most allowed) whose name is charged over 6144 bytes: the length is the fault. */
  char *rel = (char *)malloc(20000U);
  CHECK(rel != NULL);
  size_t n = 0U;
  for (int i = 0; i < 100; i++) {
    n = sf4_appendf(rel, 20000U, n, "%sc/", i == 0 ? "" : "/");
    n = sf4_fill(rel, 20000U, n, 'd', i < 4 ? 1500U : 1U);
  }
  CHECK(sf4_name_case(&c, rel, 400U, "The document name is longer than 6144 bytes."));
  /* An odd name of 8192 bytes is quoted back; 8193 is not. */
  size_t prefix = strlen(SF4_NAME);
  for (size_t extra = 0U; extra <= 1U; extra++) {
    n = 0U;
    for (int i = 0; i < 5; i++) {
      n = sf4_appendf(rel, 20000U, n, "c/");
      n = sf4_fill(rel, 20000U, n, 'd', 1500U);
      n = sf4_appendf(rel, 20000U, n, "/");
    }
    n = sf4_fill(rel, 20000U, n, 'c', 8192U + extra - prefix - n);
    CHECK(prefix + n == 8192U + extra);
    snprintf(want, 4096U, "lacks \\\"/\\\" at index %zu.", prefix + n);
    CHECK(sf4_name_case(&c, rel, 400U, extra == 0U ? want : "invalid parent: document path has 11 segments; expected an even number"));
  }
  free(rel);
  sf_close(&c);
  free(want);
  free(f);
}

/* --- The bytes of an update mask's path --- */

/* A commit and a batchWrite of one write of `c/mask<label>` under the update mask `path` (JSON-escaped), as the
 * owner. Both must answer `status` (a batchWrite answers 200 with the refusal in its per-write status unless the
 * request itself is refused, which a mask is), with `text` in the body when given. */
static bool sf4_mask_case(sf_ctx_t *c, const char *label, const char *path, uint16_t status, const char *text) {
  size_t cap = strlen(path) + 512U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  femu_slice_t rb;
  bool ok = true;
  static const char *const kRpc[] = {":commit", ":batchWrite"};
  uint16_t got = 0U;
  for (size_t r = 0U; r < 2U && ok; r++) {
    char url[128];
    snprintf(url, sizeof(url), FSC_DOCS "%s", kRpc[r]);
    snprintf(body, cap, "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "c/mask%s%zu\",\"fields\":{}},\"updateMask\":{\"fieldPaths\":[\"%s\"]}}]}",
             label, r, path);
    got = fsc_req(&c->svc, &c->arena, c->now, "POST", url, "", "owner", body, &rb);
    ok = got == status && (text == NULL || fsc_has(rb, text));
    if (status == 200U) ok = ok && !fsc_has(rb, "INVALID_ARGUMENT") && !fsc_has(rb, "\"code\":3");
    if (status == 400U && text == NULL) ok = ok && fsc_has(rb, "\"Invalid argument\"");
  }
  if (!ok) fprintf(stderr, "mask case %s: expected %u %s, answered %u %.*s\n", label, status, text != NULL ? text : "(generic)", got,
                   (int)(rb.len < 400U ? rb.len : 400U), (const char *)rb.ptr);
  free(body);
  return ok;
}

/* Reference `fireemu-adapter-grpc/src/encode.rs` `decode_mask` (158-190): "Production accepts 1,499 decoded
 * field-path bytes in a mask but rejects 1,500; the stored-field path limit is a distinct inclusive boundary." The
 * bytes are those of the decoded segments and one per dot, so backticks and escapes do not count. Both REST
 * profiles apply the same exclusive bound. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_update_mask_path_bytes(void) {
  enum { CAP = 4096 };
  char path[CAP];
  static const char kTooLong[] = "\"property path is longer than 1500 bytes.\"";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    size_t n;
    /* `o...o.i...i`: 750 + 1 + 748 = 1,499 bytes, then 1,500, then 1,501. */
    n = sf4_fill(path, CAP, 0U, 'o', 750U);
    n = sf4_appendf(path, CAP, n, ".");
    (void)sf4_fill(path, CAP, n, 'i', 748U);
    CHECK(sf4_mask_case(&c, "a", path, 200U, NULL));
    (void)sf4_fill(path, CAP, n, 'i', 749U);
    CHECK(sf4_mask_case(&c, "b", path, 400U, kTooLong));
    (void)sf4_fill(path, CAP, n, 'i', 750U);
    CHECK(sf4_mask_case(&c, "c", path, 400U, kTooLong));
    /* One segment. */
    (void)sf4_fill(path, CAP, 0U, 's', 1499U);
    CHECK(sf4_mask_case(&c, "d", path, 200U, NULL));
    (void)sf4_fill(path, CAP, 0U, 's', 1500U);
    CHECK(sf4_mask_case(&c, "e", path, 400U, kTooLong));
    /* A quoted segment counts its decoded bytes: `a b` (3) + 1 + 1,495 = 1,499, and with one more byte 1,500. */
    n = sf4_appendf(path, CAP, 0U, "`a b`.");
    (void)sf4_fill(path, CAP, n, 'x', 1495U);
    CHECK(sf4_mask_case(&c, "f", path, 200U, NULL));
    (void)sf4_fill(path, CAP, n, 'x', 1496U);
    CHECK(sf4_mask_case(&c, "g", path, 400U, kTooLong));
    /* An escaped backtick is one byte: `a\`b` (3) + 1 + 1,495 = 1,499. */
    n = sf4_appendf(path, CAP, 0U, "`a\\\\`b`.");
    (void)sf4_fill(path, CAP, n, 'x', 1495U);
    CHECK(sf4_mask_case(&c, "h", path, 200U, NULL));
    (void)sf4_fill(path, CAP, n, 'x', 1496U);
    CHECK(sf4_mask_case(&c, "i", path, 400U, kTooLong));
    /* So is an escaped backslash: `a\\b` (3) + 1 + 1,495 = 1,499. */
    n = sf4_appendf(path, CAP, 0U, "`a\\\\\\\\b`.");
    (void)sf4_fill(path, CAP, n, 'x', 1495U);
    CHECK(sf4_mask_case(&c, "j", path, 200U, NULL));
    (void)sf4_fill(path, CAP, n, 'x', 1496U);
    CHECK(sf4_mask_case(&c, "k", path, 400U, kTooLong));
    /* A refused mask writes nothing. */
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/maskc0", "", "owner", NULL, &rb) == 404U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/maskb0", "", "owner", NULL, &rb) == 404U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/maska0", "", "owner", NULL, &rb) == 200U);
    sf_close(&c);
  }
}

/* --- batchWrite: the texts of a repeated document and of a failed precondition --- */

/* Reference `fireemu-adapter-grpc/src/local.rs` `batch_write_with` ("the same document cannot be written more than
 * once in a single request", recorded from production in `writes/batch-write-malformed/duplicate-document`) and
 * `encode.rs` `status_from_error` ("No document to update: {name}", "Document already exists: {name}"; production's
 * per-write status in `writes/batch-write-malformed/exists-precondition-fails`). Both profiles name the failed document. The other writes of the batch are applied either way. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_batch_write_texts(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    static const char kDuplicate[] =
        "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "b/x\",\"fields\":{}}},{\"update\":{\"name\":\"" SF4_NAME "b/y\",\"fields\":{}}},"
        "{\"update\":{\"name\":\"" SF4_NAME "b/x\",\"fields\":{}}}]}";
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchWrite", "", "owner", kDuplicate, &rb) == 400U);
    CHECK(fsc_has(rb, "\"the same document cannot be written more than once in a single request\""));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/b/y", "", "owner", NULL, &rb) == 404U);

    static const char kPreconditions[] =
        "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "b/first\",\"fields\":{}}},"
        "{\"update\":{\"name\":\"" SF4_NAME "b/missing\",\"fields\":{}},\"currentDocument\":{\"exists\":true}},"
        "{\"update\":{\"name\":\"" SF4_NAME "b/first\",\"fields\":{}},\"currentDocument\":{\"exists\":false}}]}";
    static const char kFirst[] = "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "b/first\",\"fields\":{}}}]}";
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchWrite", "", "owner", kFirst, &rb) == 200U);
    static const char kTwo[] =
        "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "b/missing\",\"fields\":{}},\"currentDocument\":{\"exists\":true}},"
        "{\"update\":{\"name\":\"" SF4_NAME "b/first\",\"fields\":{}},\"currentDocument\":{\"exists\":false}},"
        "{\"update\":{\"name\":\"" SF4_NAME "b/last\",\"fields\":{}}}]}";
    (void)kPreconditions;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchWrite", "", "owner", kTwo, &rb) == 200U);
    CHECK(fsc_has(rb, "{\"code\":5,\"message\":\"No document to update: " SF4_NAME "b/missing\"}"));
    CHECK(fsc_has(rb, "{\"code\":6,\"message\":\"Document already exists: " SF4_NAME "b/first\"}"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/b/last", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/b/missing", "", "owner", NULL, &rb) == 404U);
    /* Atomic Commit reports the refused document at the request level. */
    CHECK(sf4_commit(&c, "owner", "b/missing", "{\"exists\":true}", NULL, NULL, &rb) == 404U);
    CHECK(fsc_has(rb, "\"No document to update: " SF4_NAME "b/missing\""));
    sf_close(&c);
  }
}

/* --- The console link's display order (reference `index_messages.rs` `observation_2a_suggestion`) --- */

#define SF4_LINK_MISSING_ROWS 18U

typedef struct {
  const char *scope;     /* collection | group */
  const char *shape;
  const char *direction; /* of `__name__` */
  const char *modes;     /* the single-field modes of `a`: both | ascendingOnly */
} sf4_link_row_t;

/* Reference `fireemu-adapter-grpc/tests/fixtures/index-merge-obs2-p9.tsv`, read by
 * `observation_2a_link_shapes_keep_the_configuration_requirement`; the two `vectorEquality` rows are left out (the
 * reference builds their requirement by hand; no query the planner reads produces it). Here the requirement comes
 * from the planner, so a row counts only when production's policy finds the query's index missing. */
static const sf4_link_row_t k_sf4_link_rows[] = {
    {"collection", "count", "desc", "both"},
    {"collection", "contains", "desc", "both"},
    {"collection", "any", "desc", "both"},
    {"group", "contains", "asc", "both"},
    {"group", "any", "asc", "both"},
    {"collection", "descEquality", "desc", "ascendingOnly"},
    {"collection", "ascEquality", "desc", "ascendingOnly"},
    {"collection", "descEquality", "desc", "both"},
    {"collection", "range", "desc", "both"},
    {"group", "range", "asc", "both"},
    {"group", "descEquality", "desc", "ascendingOnly"},
    {"group", "count", "asc", "both"},
    {"group", "ascEquality", "desc", "both"},
    {"collection", "any", "asc", "both"},
    {"group", "nullContains", "asc", "both"},
    {"collection", "orderedContains", "desc", "both"},
    {"group", "orderedContains", "asc", "both"},
    {"collection", "nullContains", "desc", "both"},
    {"collection", "keyContains", "desc", "both"},
    {"collection", "countAny", "desc", "both"},
};

static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_link_shapes(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 1U << 20));
  size_t missing = 0U, reordered = 0U;
  for (size_t r = 0U; r < sizeof(k_sf4_link_rows) / sizeof(k_sf4_link_rows[0]); r++) {
    const sf4_link_row_t *row = &k_sf4_link_rows[r];
    bool group = sf4_is(row->scope, "group");
    bool both = sf4_is(row->modes, "both");
    const char *sc = group ? "G" : "C";
    const char *dir = row->direction;
    bool equality_ordered = sf4_is(row->shape, "descEquality") || sf4_is(row->shape, "ascEquality");
    char set_text[128], query[256], want[128];
    want[0] = '\0';
    if (equality_ordered) {
      snprintf(set_text, sizeof(set_text), "override shapes a %s%s%s", group ? "G:asc" : "C:asc",
               both ? (group ? ",G:desc" : ",C:desc") : "", group ? (both ? ",C:asc,C:desc" : ",C:asc") : "");
      snprintf(query, sizeof(query), "shapes %s|eq:a|%s", sc,
               sf4_is(row->shape, "ascEquality") ? "a:asc,__name__:desc" : "a:desc");
      if (sf4_is(row->shape, "descEquality") && !group && !both) snprintf(want, sizeof(want), "shapes C a:asc,a:desc,__name__:desc");
    } else {
      const char *membership = sf4_is(row->shape, "any") || sf4_is(row->shape, "countAny") ? "containsany:tags"
                               : sf4_is(row->shape, "nullContains") ? "containsnull:tags" : "contains:tags";
      bool ordered = sf4_is(row->shape, "range") || sf4_is(row->shape, "orderedContains");
      bool count = sf4_is(row->shape, "count") || sf4_is(row->shape, "countAny");
      char order[64];
      snprintf(order, sizeof(order), "%s%s%s__name__:%s", ordered ? "a:" : "", ordered ? dir : "", ordered ? "," : "", dir);
      /* Without the automatic index of `b` no merge of single-field indexes serves the query. */
      snprintf(set_text, sizeof(set_text), "override shapes b -");
      snprintf(query, sizeof(query), "shapes %s|%s:a,eq2:b,%s%s|%s%s", sc, sf4_is(row->shape, "range") ? "lt" : "eq", membership,
               sf4_is(row->shape, "keyContains") ? ",eq:__name__" : "", order, count ? "|count" : "");
      bool desc = sf4_is(dir, "desc");
      if ((!group && desc && (sf4_is(row->shape, "contains") || sf4_is(row->shape, "any") || sf4_is(row->shape, "count"))) ||
          (group && !desc && (sf4_is(row->shape, "contains") || sf4_is(row->shape, "any")))) {
        snprintf(want, sizeof(want), "shapes %s tags:contains,a:asc,b:asc,__name__:%s", sc, dir);
      }
    }
    sf4_set_t set;
    sf4_query_t q;
    femu_fs_plan_t plan;
    sf4_set_parse(&a, &set, set_text);
    sf4_query_parse(&a, &q, query);
    sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_PRODUCTION, &plan);
    char link[256], requirement[256];
    link[0] = requirement[0] = '\0';
    if (plan.kind == FEMU_FS_PLAN_MISSING) {
      missing++;
      (void)sf4_render_index(&plan.link, link, sizeof(link), 0U);
      (void)sf4_render_index(&plan.requirement, requirement, sizeof(requirement), 0U);
    }
    bool ok = want[0] != '\0' ? plan.kind == FEMU_FS_PLAN_MISSING && sf4_is(link, want) && !sf4_is(requirement, want)
                              : sf4_is(link, requirement);
    if (want[0] != '\0') reordered++;
    if (!ok) fprintf(stderr, "link row %zu %s %s %s %s: kind %d link [%s] requirement [%s] want [%s]\n", r, row->scope, row->shape,
                     row->direction, row->modes, (int)plan.kind, link, requirement, want);
    CHECK(ok);
  }
  CHECK(reordered == 6U);
  if (missing != SF4_LINK_MISSING_ROWS) fprintf(stderr, "link rows missing an index: %zu\n", missing);
  CHECK(missing == SF4_LINK_MISSING_ROWS);
  femu_arena_destroy(&a);
}

/* --- Canonical filters, quoted field paths, vector configuration (the planner's remaining branches) --- */

static femu_value_t sf4_val(femu_val_kind_t kind) {
  femu_value_t v;
  memset(&v, 0, sizeof(v));
  v.kind = kind;
  return v;
}

static femu_query_filter_t sf4_eqv(const char *field, femu_value_t v) {
  femu_query_filter_t f;
  memset(&f, 0, sizeof(f));
  f.kind = FEMU_FILTER_FIELD;
  f.field_path = femu_slice_from_cstr(field);
  f.fop = FEMU_QOP_EQUAL;
  f.value = v;
  return f;
}

/* Plans `tasks` filtered by the disjunction of `x` and `y` against the builtin set and renders the whole plan. */
static void sf4_or_plan(femu_arena_t *a, femu_query_filter_t x, femu_query_filter_t y, char *out, size_t cap, size_t *scans) {
  femu_query_filter_t *kids = (femu_query_filter_t *)femu_arena_alloc(a, 2U * sizeof(*kids));
  CHECK(kids != NULL);
  kids[0] = x;
  kids[1] = y;
  sf4_query_t q;
  sf4_query_parse(a, &q, "tasks C");
  femu_query_filter_t *where = (femu_query_filter_t *)femu_arena_alloc(a, sizeof(*where));
  CHECK(where != NULL);
  memset(where, 0, sizeof(*where));
  where->kind = FEMU_FILTER_OR;
  where->subfilters = kids;
  where->sub_count = 2U;
  q.q.where = where;
  sf4_set_t set;
  sf4_set_parse(a, &set, "-");
  femu_fs_plan_t plan;
  sf4_plan(a, &set, &q, FEMU_FS_INDEX_POLICY_EMULATOR, &plan);
  sf4_render_full(&plan, out, cap);
  *scans = plan.scan_count;
}

/* A value of `kind` whose payload the caller fills in. */
static femu_value_t sf4_kind_val(femu_val_kind_t kind, double x, double y) {
  femu_value_t v = sf4_val(kind);
  switch (kind) {
    case FEMU_VAL_BOOL: v.u.bool_val = x != 0.0; break;
    case FEMU_VAL_DOUBLE: v.u.double_val = x; break;
    case FEMU_VAL_TIMESTAMP:
      v.u.timestamp_val.seconds = (int64_t)x;
      v.u.timestamp_val.nanos = (int32_t)y;
      break;
    case FEMU_VAL_GEOPOINT:
      v.u.geopoint_val.latitude = x;
      v.u.geopoint_val.longitude = y;
      break;
    default: break;
  }
  return v;
}

static size_t sf4_or_scans(femu_arena_t *a, femu_value_t x, femu_value_t y) {
  char out[2048];
  size_t scans = 0U;
  sf4_or_plan(a, sf4_eqv("a", x), sf4_eqv("a", y), out, sizeof(out), &scans);
  return scans;
}

/* Plans `query` against the builtin set and renders the whole plan. */
static void sf4_full(femu_arena_t *a, const char *set_text, const char *query, femu_fs_index_policy_t policy, char *out, size_t cap) {
  sf4_set_t set;
  sf4_query_t q;
  femu_fs_plan_t plan;
  sf4_set_parse(a, &set, set_text);
  sf4_query_parse(a, &q, query);
  sf4_plan(a, &set, &q, policy, &plan);
  sf4_render_full(&plan, out, cap);
}

/* Reference `index.rs` `canonicalize` (a disjunction of equal filters is one filter: `Value` equality of every kind,
 * a unary filter by path and operator, a conjunction by its members) and `canonical_filter_cmp` (the order of the
 * disjuncts does not depend on the order they were written in); `FieldPath`'s segment order for a quoted path (a
 * requirement lists `x` before `` `x.y` ``, whose one segment is `x.y`); `has_single_field_mode` for a vector field
 * (its dimension must match the query's); `index_messages.rs` `vector_message` (the implied `__name__` tiebreak is not
 * configured, a `__name__` vector field is); and `same_with_implied_name` telling vector dimensions apart. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_canonical_filters(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  char out[2048], other[2048];

  /* Equal values of each kind make one disjunct; values that differ in any component make two. */
  static const struct {
    femu_val_kind_t kind;
    double x, y, x2, y2;
  } k_pairs[] = {
      {FEMU_VAL_BOOL, 1.0, 0.0, 0.0, 0.0},
      {FEMU_VAL_DOUBLE, 1.5, 0.0, 2.5, 0.0},
      {FEMU_VAL_TIMESTAMP, 10.0, 5.0, 11.0, 5.0},
      {FEMU_VAL_TIMESTAMP, 10.0, 5.0, 10.0, 6.0},
      {FEMU_VAL_GEOPOINT, 1.0, 2.0, 3.0, 2.0},
      {FEMU_VAL_GEOPOINT, 1.0, 2.0, 1.0, 3.0},
  };
  for (size_t i = 0U; i < sizeof(k_pairs) / sizeof(k_pairs[0]); i++) {
    femu_value_t v = sf4_kind_val(k_pairs[i].kind, k_pairs[i].x, k_pairs[i].y);
    femu_value_t w = sf4_kind_val(k_pairs[i].kind, k_pairs[i].x2, k_pairs[i].y2);
    CHECK(sf4_or_scans(&a, v, v) == 1U);
    CHECK(sf4_or_scans(&a, v, w) == 2U);
    CHECK(sf4_or_scans(&a, w, v) == 2U);
  }
  static const double k_dims12[] = {1.0, 2.0}, k_dims13[] = {1.0, 3.0}, k_dims123[] = {1.0, 2.0, 3.0};
  femu_value_t v12 = sf4_val(FEMU_VAL_VECTOR), v12b = sf4_val(FEMU_VAL_VECTOR), v13 = sf4_val(FEMU_VAL_VECTOR),
               v123 = sf4_val(FEMU_VAL_VECTOR);
  v12.u.vector_val.dims = k_dims12;
  v12.u.vector_val.count = 2U;
  double *copy = (double *)femu_arena_alloc(&a, 2U * sizeof(double));
  CHECK(copy != NULL);
  copy[0] = 1.0;
  copy[1] = 2.0;
  v12b.u.vector_val.dims = copy;
  v12b.u.vector_val.count = 2U;
  v13.u.vector_val.dims = k_dims13;
  v13.u.vector_val.count = 2U;
  v123.u.vector_val.dims = k_dims123;
  v123.u.vector_val.count = 3U;
  CHECK(sf4_or_scans(&a, v12, v12b) == 1U);
  CHECK(sf4_or_scans(&a, v12, v13) == 2U);
  CHECK(sf4_or_scans(&a, v12, v123) == 2U);
  CHECK(sf4_or_scans(&a, v123, v12) == 2U);
  /* Maps: equal entries, a different value, a different key, one entry more. */
  femu_value_t one = sf4_int(1), two = sf4_int(2);
  femu_map_entry_t *e = (femu_map_entry_t *)femu_arena_alloc(&a, 8U * sizeof(femu_map_entry_t));
  CHECK(e != NULL);
  e[0].key = femu_slice_from_cstr("k");
  e[0].value = &one;
  e[1].key = femu_slice_from_cstr("k");
  e[1].value = &one;
  e[2].key = femu_slice_from_cstr("k");
  e[2].value = &two;
  e[3].key = femu_slice_from_cstr("l");
  e[3].value = &one;
  e[4].key = femu_slice_from_cstr("k");
  e[4].value = &one;
  e[5].key = femu_slice_from_cstr("l");
  e[5].value = &two;
  femu_value_t m1 = sf4_val(FEMU_VAL_MAP), m1b = sf4_val(FEMU_VAL_MAP), m2 = sf4_val(FEMU_VAL_MAP),
               ml = sf4_val(FEMU_VAL_MAP), mkl = sf4_val(FEMU_VAL_MAP);
  m1.u.map_val.entries = &e[0];
  m1.u.map_val.count = 1U;
  m1b.u.map_val.entries = &e[1];
  m1b.u.map_val.count = 1U;
  m2.u.map_val.entries = &e[2];
  m2.u.map_val.count = 1U;
  ml.u.map_val.entries = &e[3];
  ml.u.map_val.count = 1U;
  mkl.u.map_val.entries = &e[4];
  mkl.u.map_val.count = 2U;
  CHECK(sf4_or_scans(&a, m1, m1b) == 1U);
  CHECK(sf4_or_scans(&a, mkl, mkl) == 1U);
  CHECK(sf4_or_scans(&a, m1, m2) == 2U);
  CHECK(sf4_or_scans(&a, m1, ml) == 2U);
  CHECK(sf4_or_scans(&a, m1, mkl) == 2U);
  CHECK(sf4_or_scans(&a, mkl, m1) == 2U);
  /* Kinds never equal across, even when the payload bits agree. */
  CHECK(sf4_or_scans(&a, sf4_kind_val(FEMU_VAL_DOUBLE, 1.0, 0.0), sf4_int(1)) == 2U);

  /* Unary filters: the same path and operator are one disjunct, another operator another. */
  static const struct {
    const char *query;
    size_t scans;
  } k_rows[] = {
      {"tasks C|or(isnull:a,isnull:a)", 1U},
      {"tasks C|or(isnull:a,isnan:a)", 2U},
      {"tasks C|or(isnan:a,isnull:a)", 2U},
      {"tasks C|or(isnull:a,isnull:b)", 2U},
      {"tasks C|or(and(eq:a,eq:b),and(eq:a,eq:b))", 1U},
      {"tasks C|or(and(eq:a,eq:b),and(eq:a,eq2:b))", 2U},
      {"tasks C|or(and(eq:a,eq:b),and(eq:a,eq:b,eq:c))", 2U},
      {"tasks C|or(and(eq:a,eq:b,eq:c),and(eq:a,eq:b))", 2U},
      {"tasks C|or(and(isnull:a,eq:b),and(isnull:a,eq:b))", 1U},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    sf4_set_t set;
    sf4_query_t q;
    femu_fs_plan_t plan;
    sf4_set_parse(&a, &set, "-");
    sf4_query_parse(&a, &q, k_rows[i].query);
    sf4_plan(&a, &set, &q, FEMU_FS_INDEX_POLICY_EMULATOR, &plan);
    CHECK(plan.scan_count == k_rows[i].scans);
  }
  /* The disjuncts' order is canonical: written either way round, the plans are the same. */
  static const char *const k_swaps[][2] = {
      {"tasks C|or(and(eq:a,eq:b),and(eq:a,eq:b,eq:c))", "tasks C|or(and(eq:a,eq:b,eq:c),and(eq:a,eq:b))"},
      {"tasks C|or(and(eq:a,eq:c),and(eq:a,eq:b,eq:c))", "tasks C|or(and(eq:a,eq:b,eq:c),and(eq:a,eq:c))"},
      {"tasks C|or(isnull:b,isnull:a)", "tasks C|or(isnull:a,isnull:b)"},
      {"tasks C|or(isnull:a,isnan:a)", "tasks C|or(isnan:a,isnull:a)"},
  };
  for (size_t i = 0U; i < sizeof(k_swaps) / sizeof(k_swaps[0]); i++) {
    for (int p = 0; p < 2; p++) {
      femu_fs_index_policy_t policy = p ? FEMU_FS_INDEX_POLICY_PRODUCTION : FEMU_FS_INDEX_POLICY_EMULATOR;
      sf4_full(&a, "-", k_swaps[i][0], policy, out, sizeof(out));
      sf4_full(&a, "-", k_swaps[i][1], policy, other, sizeof(other));
      CHECK(sf4_is(out, other));
    }
  }
  sf4_full(&a, "-", "tasks C|or(and(eq:a,eq:c),and(eq:a,eq:b,eq:c))", FEMU_FS_INDEX_POLICY_EMULATOR, out, sizeof(out));
  CHECK(sf4_is(out, "assumed tasks C a:asc,b:asc,c:asc,__name__:asc | index tasks C a:asc,b:asc,c:asc,__name__:asc"
                    " | index tasks C a:asc,c:asc,__name__:asc | lacks tasks C a:asc,b:asc,c:asc,__name__:asc"
                    " | lacks tasks C a:asc,c:asc,__name__:asc"));

  /* Quoted paths: `x` sorts before `x.y` (one segment), whichever is written first, on both policies. */
  static const char *const k_quoted[] = {"tasks C|eq:`x.y`,eq:x", "tasks C|eq:x,eq:`x.y`"};
  for (size_t i = 0U; i < 2U; i++) {
    sf4_full(&a, "-", k_quoted[i], FEMU_FS_INDEX_POLICY_EMULATOR, out, sizeof(out));
    CHECK(sf4_is(out, "assumed tasks C x:asc,`x.y`:asc,__name__:asc | index tasks C x:asc,`x.y`:asc,__name__:asc"
                      " | lacks tasks C x:asc,`x.y`:asc,__name__:asc"));
    sf4_full(&a, "-", k_quoted[i], FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
    CHECK(sf4_is(out, "merge tasks C x:asc,__name__:asc ; tasks C `x.y`:asc,__name__:asc"
                      " | merge tasks C x:asc,__name__:asc ; tasks C `x.y`:asc,__name__:asc"));
  }
  /* An escaped backtick stays inside its segment; a composite index on the quoted path serves it. */
  sf4_full(&a, "-", "tasks C|eq:`x\\`y`,eq:x", FEMU_FS_INDEX_POLICY_EMULATOR, out, sizeof(out));
  CHECK(sf4_is(out, "assumed tasks C x:asc,`x\\`y`:asc,__name__:asc | index tasks C x:asc,`x\\`y`:asc,__name__:asc"
                    " | lacks tasks C x:asc,`x\\`y`:asc,__name__:asc"));
  sf4_full(&a, "-", "tasks C|eq:`w\\\\`,eq:w", FEMU_FS_INDEX_POLICY_EMULATOR, out, sizeof(out));
  CHECK(sf4_is(out, "assumed tasks C w:asc,`w\\\\`:asc,__name__:asc | index tasks C w:asc,`w\\\\`:asc,__name__:asc"
                    " | lacks tasks C w:asc,`w\\\\`:asc,__name__:asc"));
  sf4_full(&a, "composite tasks C x:asc,`x.y`:asc", "tasks C|eq:`x.y`,eq:x", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_starts(out, "use tasks C x:asc,`x.y`:asc"));
  sf4_full(&a, "composite tasks C `x.y`:asc,x:asc", "tasks C|eq:x,eq:`x.y`", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_starts(out, "use tasks C `x.y`:asc,x:asc"));

  /* An aggregated field joins the order before `__name__`, in the last order's direction. */
  sf4_full(&a, "-", "tasks C|eq:status|createdAt:desc|sum:amount", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_is(out, "missing tasks C status:asc,createdAt:desc,amount:desc,__name__:desc"
                    " | lacks tasks C status:asc,createdAt:desc,amount:desc,__name__:desc"));
  sf4_full(&a, "-", "tasks C|eq:status||sum:amount", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_is(out, "missing tasks C status:asc,amount:asc,__name__:asc | lacks tasks C status:asc,amount:asc,__name__:asc"));

  /* A vector field's single-field configuration serves only its own dimension. */
  sf4_full(&a, "override tasks embedding C:vector2", "tasks C||||embedding", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_is(out, "use tasks C embedding:vector | index tasks C embedding:vector"));
  sf4_full(&a, "override tasks embedding C:vector3", "tasks C||||embedding", FEMU_FS_INDEX_POLICY_PRODUCTION, out, sizeof(out));
  CHECK(sf4_is(out, "missing tasks C embedding:vector | lacks tasks C embedding:vector"));

  /* The vector message configures a `__name__` vector field and leaves the implied `__name__` out. */
  const char *msg = femu_fs_index_missing_message(femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"),
                                                  sf4_index(&a, "qvec C n:asc,__name__:asc,emb:vector3"), false, &a);
  CHECK(msg != NULL && sf4_is(msg, "Missing vector index configuration. Please create the required index with the following "
                                   "gcloud command: gcloud firestore indexes composite create --project=p1 "
                                   "--collection-group=qvec --query-scope=COLLECTION --field-config=order=ASCENDING,field-path=n "
                                   "--field-config=vector-config='{\"dimension\":\"3\",\"flat\": \"{}\"}',field-path=emb"));
  msg = femu_fs_index_missing_message(femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"),
                                      sf4_index(&a, "qvec G n:asc,__name__:vector2"), false, &a);
  CHECK(msg != NULL && sf4_is(msg, "Missing vector index configuration. Please create the required index with the following "
                                   "gcloud command: gcloud firestore indexes composite create --project=p1 "
                                   "--collection-group=qvec --query-scope=COLLECTION_GROUP --field-config=order=ASCENDING,field-path=n "
                                   "--field-config=vector-config='{\"dimension\":\"2\",\"flat\": \"{}\"}',field-path=__name__"));

  /* The same index up to the implied `__name__`, unless a vector dimension differs. */
  CHECK(femu_fs_index_same_with_implied_name(sf4_index(&a, "qvec C n:asc,emb:vector3"), sf4_index(&a, "qvec C n:asc,emb:vector3")));
  CHECK(!femu_fs_index_same_with_implied_name(sf4_index(&a, "qvec C n:asc,emb:vector3"), sf4_index(&a, "qvec C n:asc,emb:vector2")));
  femu_arena_destroy(&a);
}

/* Reference `query.rs` `canonical_filter_cmp`: disjuncts sort by kind, then path (by segments, so `a.c` comes before
 * `b`, and a quoted segment ends at its closing backtick), operator (in `FieldOp` declaration order: `==` before `<` before `<=`) and value, and `index.rs` lists the
 * scans and the missing indexes in that order however the query is written. `Value` equality of arrays looks at every
 * element and no further. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_index_canonical_order(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  char out[2048], other[2048];
  static const struct {
    const char *query, *reversed, *scans;
  } k_rows[] = {
      {"tasks C|or(and(eq:a,eq:b),and(lt:a,eq:c))", "tasks C|or(and(lt:a,eq:c),and(eq:a,eq:b))",
       " | index tasks C a:asc,b:asc,__name__:asc | index tasks C c:asc,a:asc,__name__:asc"},
      {"tasks C|or(and(lt:a,eq:b),and(le:a,eq:c))", "tasks C|or(and(le:a,eq:c),and(lt:a,eq:b))",
       " | index tasks C b:asc,a:asc,__name__:asc | index tasks C c:asc,a:asc,__name__:asc"},
      {"tasks C|or(and(eq1:a,eq:b),and(eq2:a,eq:c))", "tasks C|or(and(eq2:a,eq:c),and(eq1:a,eq:b))",
       " | index tasks C a:asc,b:asc,__name__:asc | index tasks C a:asc,c:asc,__name__:asc"},
      {"tasks C|or(and(isnull:a,eq:b),and(eq:a,eq:c))", "tasks C|or(and(eq:a,eq:c),and(isnull:a,eq:b))",
       " | index tasks C a:asc,c:asc,__name__:asc | index tasks C a:asc,b:asc,__name__:asc"},
      {"tasks C|or(and(eq:`a b`.`c d`,eq:x),and(eq:`a b`.c,eq:y))", "tasks C|or(and(eq:`a b`.c,eq:y),and(eq:`a b`.`c d`,eq:x))",
       " | index tasks C `a b`.c:asc,y:asc,__name__:asc | index tasks C `a b`.`c d`:asc,x:asc,__name__:asc"},
      {"tasks C|or(and(eq:b,gt:c),and(eq:a.c,gt:c))", "tasks C|or(and(eq:a.c,gt:c),and(eq:b,gt:c))",
       " | index tasks C a.c:asc,c:asc,__name__:asc | index tasks C b:asc,c:asc,__name__:asc"},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    sf4_full(&a, "-", k_rows[i].query, FEMU_FS_INDEX_POLICY_EMULATOR, out, sizeof(out));
    sf4_full(&a, "-", k_rows[i].reversed, FEMU_FS_INDEX_POLICY_EMULATOR, other, sizeof(other));
    bool ok = strcmp(out, other) == 0 && strstr(out, k_rows[i].scans) != NULL;
    if (!ok) fprintf(stderr, "canonical order %zu: [%s] reversed [%s] want scans [%s]\n", i, out, other, k_rows[i].scans);
    CHECK(ok);
  }
  /* Arrays: the same elements are one disjunct, a different last element two; the element past the end is not read
   * (both arrays are views of three-element buffers whose third elements differ). */
  femu_value_t *buf = (femu_value_t *)femu_arena_alloc(&a, 9U * sizeof(femu_value_t));
  CHECK(buf != NULL);
  static const int64_t k_elems[9] = {1, 2, 8, 1, 2, 9, 1, 3, 9};
  for (size_t i = 0U; i < 9U; i++) buf[i] = sf4_int(k_elems[i]);
  femu_value_t x = sf4_val(FEMU_VAL_ARRAY), y = sf4_val(FEMU_VAL_ARRAY), z = sf4_val(FEMU_VAL_ARRAY);
  x.u.array_val.items = &buf[0];
  y.u.array_val.items = &buf[3];
  z.u.array_val.items = &buf[6];
  x.u.array_val.count = y.u.array_val.count = z.u.array_val.count = 2U;
  CHECK(sf4_or_scans(&a, x, y) == 1U);
  CHECK(sf4_or_scans(&a, x, z) == 2U);
  CHECK(sf4_or_scans(&a, z, y) == 2U);
  femu_value_t x1 = x;
  x1.u.array_val.count = 1U;
  CHECK(sf4_or_scans(&a, x, x1) == 2U);
  femu_arena_destroy(&a);
}


/* --- Rules query proofs: an `in` filter --- */

/* runQuery on collection `col` with `where` (a JSON filter) as `bearer`. */
static uint16_t sf4_query(sf_ctx_t *c, const char *bearer, const char *col, const char *where) {
  char body[1024];
  CHECK((size_t)snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}],\"where\":%s}}", col, where) < sizeof(body));
  femu_slice_t rb;
  return fsc_req(&c->svc, &c->arena, c->now, "POST", FSC_DOCS ":runQuery", "", bearer, body, &rb);
}

static const char *sf4_in(char *out, size_t cap, const char *field, const char *values) {
  snprintf(out, cap, "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"%s\"},\"op\":\"IN\",\"value\":{\"arrayValue\":{\"values\":[%s]}}}}",
           field, values);
  return out;
}

/* Reference core-firestore `query.rs` `dnf_of`: an `in` filter is one disjunct per value, each proven like the equality
 * (`query/constraints#owner-in-own`, `#public-in`), and the query is allowed when every one of them is. A list holding a
 * value the rule refuses is refused. Both profiles plan the proof the same way. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_query_in(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_set_rules(&c.svc,
                                  femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                       "/databases/{db}/documents { "
                                                       "match /q/{d} { allow list: if request.auth != null && "
                                                       "resource.data.owner == request.auth.uid; } "
                                                       "match /qp/{d} { allow list: if resource.data.public == true; } "
                                                       "match /qn/{d} { allow list: if resource.data.n is int; } "
                                                       "match /qd/{d} { allow list: if resource.data.owner == 'a' || "
                                                       "resource.data.owner == 'b'; } } }"),
                                  NULL, NULL) == FEMU_CEL_OK);
    const char *alice = sf_user(&c, "alice");
    char f[512];
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"alice\"}")) == 200U);
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"alice\"},{\"stringValue\":\"alice\"}")) == 200U);
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"bob\"}")) == 403U);
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"alice\"},{\"stringValue\":\"bob\"}")) == 403U);
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"bob\"},{\"stringValue\":\"alice\"}")) == 403U);
    CHECK(sf4_query(&c, NULL, "q", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"alice\"}")) == 403U);
    CHECK(sf4_query(&c, alice, "q", sf4_in(f, sizeof(f), "other", "{\"stringValue\":\"alice\"}")) == 403U);
    CHECK(sf4_query(&c, NULL, "qp", sf4_in(f, sizeof(f), "public", "{\"booleanValue\":true}")) == 200U);
    CHECK(sf4_query(&c, NULL, "qp", sf4_in(f, sizeof(f), "public", "{\"booleanValue\":false}")) == 403U);
    CHECK(sf4_query(&c, NULL, "qp", sf4_in(f, sizeof(f), "public", "{\"booleanValue\":true},{\"booleanValue\":false}")) == 403U);
    /* Each value satisfies another side of the rule's `||`: every disjunct is proven on its own. */
    CHECK(sf4_query(&c, NULL, "qd", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"a\"},{\"stringValue\":\"b\"}")) == 200U);
    CHECK(sf4_query(&c, NULL, "qd", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"a\"},{\"stringValue\":\"b\"},{\"stringValue\":\"c\"}")) == 403U);
    CHECK(sf4_query(&c, NULL, "qd", sf4_in(f, sizeof(f), "owner", "{\"stringValue\":\"a\"}")) == 200U);
    /* A query number cannot establish its Rules type, as with an equality. */
    CHECK(sf4_query(&c, NULL, "qn", sf4_in(f, sizeof(f), "n", "{\"integerValue\":\"1\"}")) == 403U);
    /* An `in` agreeing with an equality on the same field is the same constraint. A disagreeing one (a query matching
     * nothing) is left unproven, the side that refuses. */
    char both[1200];
    snprintf(both, sizeof(both),
             "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[%s,{\"fieldFilter\":{\"field\":{\"fieldPath\":\"public\"},"
             "\"op\":\"EQUAL\",\"value\":{\"booleanValue\":true}}}]}}",
             sf4_in(f, sizeof(f), "public", "{\"booleanValue\":true}"));
    CHECK(sf4_query(&c, NULL, "qp", both) == 200U);
    snprintf(both, sizeof(both),
             "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[%s,{\"fieldFilter\":{\"field\":{\"fieldPath\":\"public\"},"
             "\"op\":\"EQUAL\",\"value\":{\"booleanValue\":true}}}]}}",
             sf4_in(f, sizeof(f), "public", "{\"booleanValue\":false}"));
    CHECK(sf4_query(&c, NULL, "qp", both) == 403U);
    sf_close(&c);
  }
}

/* The reference uses IS_NULL as a concrete null in the rule's abstract resource. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_query_null(void) {
  FILE *rows = fopen("verification/pict/firestore-query-null.tsv", "r");
  CHECK(rows != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), rows) != NULL);
  CHECK(strcmp(row, "Profile\tOperator\tOwner\n") == 0);
  size_t count = 0U;
  while (fgets(row, sizeof(row), rows) != NULL) {
    char profile[16], op[24], owner[16];
    CHECK(sscanf(row, "%15s %23s %15s", profile, op, owner) == 3);
    bool strict = strcmp(profile, "strict") == 0;
    bool other_field = strcmp(op, "OTHER_FIELD") == 0;
    bool other_owner = strcmp(owner, "mismatch") == 0;
    bool duplicate = strcmp(owner, "duplicate") == 0;
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    /* Query planning can report a missing composite index and still run the Rules proof. */
    c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    CHECK(femu_services_set_rules(
              &c.svc,
              femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                  "/databases/{db}/documents/c/{d} { allow list: if request.auth != null && "
                                  "resource.data.owner == request.auth.uid && resource.data.tenant == null; } }"),
              NULL, NULL) == FEMU_CEL_OK);
    const char *alice = sf_user(&c, "alice");
    char unary[144], where[512];
    int unary_len = snprintf(unary, sizeof(unary),
                             "{\"unaryFilter\":{\"op\":\"%s\",\"field\":{\"fieldPath\":\"%s\"}}}",
                             other_field ? "IS_NULL" : op, other_field ? "other" : "tenant");
    CHECK(unary_len > 0 && (size_t)unary_len < sizeof(unary));
    int where_len = snprintf(where, sizeof(where),
                             "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":["
                             "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"owner\"},\"op\":\"EQUAL\","
                             "\"value\":{\"stringValue\":\"%s\"}}},%s%s%s]}}",
                             other_owner ? "bob" : "alice", unary, duplicate ? "," : "", duplicate ? unary : "");
    CHECK(where_len > 0 && (size_t)where_len < sizeof(where));
    uint16_t want = strcmp(op, "IS_NULL") == 0 && !other_owner ? 200U : 403U;
    uint16_t status = sf4_query(&c, alice, "c", where);
    if (status != want) {
      fprintf(stderr, "query null case %s %s %s: got %u, want %u\n", profile, op, owner, status, want);
    }
    CHECK(status == want);
    sf_close(&c);
    count++;
  }
  CHECK(feof(rows));
  CHECK(fclose(rows) == 0);
  CHECK(count >= 15U);
}

/* --- The front end's OAuth refusal on REST --- */

static uint16_t sf4_rest_as(sf_ctx_t *c, const char *method, const char *path, const char *value, const char *body,
                            femu_slice_t *rb) {
  femu_http_header_t hdrs[1];
  hdrs[0].name = femu_slice_from_cstr("authorization");
  hdrs[0].value = femu_slice_from_cstr(value);
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  return m6_dispatch_req(&c->svc, &c->arena, c->now, method, path, "", hdrs, 1U, femu_slice_from_cstr(body), xh, &xhc, rb);
}

/* Reference adapter-grpc `rest/mod.rs` `transcoded_method` and `front_end_refusal` (2552-2586) with
 * `production_status.rs` `credentials_missing` (333-356): a bearer value that is no JWT is refused on REST with an
 * `ErrorInfo` (no domain) naming `firestore.googleapis.com` and the gRPC method the route transcodes to; a document
 * read is `GetOrListDocuments`, an action outside the transcoded list (an empty one after a trailing `:` too) carries
 * no detail. Every other refusal (an
 * invalid JWT) is unchanged. fs-rules `refusals/credentials#malformed-bearer-rest`. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rest_credentials_missing(void) {
  static const struct {
    const char *method, *suffix, *body, *rpc;
  } k_routes[] = {
      {"GET", "/c/d", "", "GetOrListDocuments"},
      {"GET", "/c", "", "GetOrListDocuments"},
      {"POST", "/c", "{}", "CreateDocument"},
      {"PATCH", "/c/d", "{}", "UpdateDocument"},
      {"DELETE", "/c/d", "", "DeleteDocument"},
      {"POST", ":commit", "{}", "Commit"},
      {"POST", ":batchWrite", "{}", "BatchWrite"},
      {"POST", ":batchGet", "{}", "BatchGetDocuments"},
      {"POST", ":beginTransaction", "{}", "BeginTransaction"},
      {"POST", ":rollback", "{}", "Rollback"},
      {"POST", ":runQuery", "{}", "RunQuery"},
      {"POST", ":runAggregationQuery", "{}", "RunAggregationQuery"},
      {"POST", ":listCollectionIds", "{}", "ListCollectionIds"},
      {"POST", ":partitionQuery", "{}", "PartitionQuery"},
      {"POST", ":executePipeline", "{}", "ExecutePipeline"},
      {"POST", "/c/d:listCollectionIds", "{}", "ListCollectionIds"},
      {"POST", "/c/d:", "{}", NULL},
      {"POST", ":listen", "{}", NULL},
      {"POST", "/c/d:x", "{}", NULL},
      {"GET", "/c/d:runQuery", "", NULL},
  };
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  sf_allow_all(&c);
  for (size_t i = 0U; i < sizeof(k_routes) / sizeof(k_routes[0]); i++) {
    char path[160];
    snprintf(path, sizeof(path), FSC_DOCS "%s", k_routes[i].suffix);
    femu_slice_t rb;
    uint16_t st = sf4_rest_as(&c, k_routes[i].method, path, "Bearer not-a-jwt", k_routes[i].body, &rb);
    CHECK(st == 401U);
    char want[512];
    if (k_routes[i].rpc != NULL) {
      snprintf(want, sizeof(want),
               "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"CREDENTIALS_MISSING\","
               "\"metadata\":{\"method\":\"google.firestore.v1.Firestore.%s\",\"service\":\"firestore.googleapis.com\"}}]",
               k_routes[i].rpc);
      CHECK(sf_bytes_have(rb.ptr, rb.len, want));
      CHECK(sf_bytes_have(rb.ptr, rb.len, "\"message\":\"Request had invalid authentication credentials."));
    } else {
      CHECK(!sf_bytes_have(rb.ptr, rb.len, "details"));
    }
  }
  /* An invalid JWT is PERMISSION_DENIED without detail; an expired one keeps its own text. */
  femu_slice_t rb;
  CHECK(sf4_rest_as(&c, "GET", FSC_DOCS "/c/d", "Bearer a.b.c", "", &rb) == 403U);
  CHECK(!sf_bytes_have(rb.ptr, rb.len, "details"));
  sf_close(&c);
  /* The emulator profile takes no OAuth refusal path. */
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  sf_allow_all(&c);
  (void)sf4_rest_as(&c, "GET", FSC_DOCS "/c/d", "Bearer not-a-jwt", "", &rb);
  CHECK(!sf_bytes_have(rb.ptr, rb.len, "CREDENTIALS_MISSING"));
  sf_close(&c);
}

/* A pipeline call over gRPC to a Standard database uses up the hint for the terminal, whose text no answer carries: the
 * second call and one without the hint are answered alike. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_edition_hint_grpc(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  uint8_t request[128];
  size_t n = m5_pb_cstr(request, 1U, "projects/p1/databases/(default)");
  for (int hinted = 0; hinted < 2; hinted++) {
    c.svc.fs_edition_note_pending = hinted != 0;
    for (int call = 0; call < 2; call++) {
      uint32_t status = 0U;
      const char *message = NULL;
      uint8_t *frames = NULL;
      size_t length = 0U;
      bool mutated = false;
      CHECK(femu_services_dispatch_grpc_framed(&c.svc, femu_slice_from_cstr("/google.firestore.v1.Firestore/ExecutePipeline"),
                                               femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(request, n), c.now,
                                               &c.arena, &status, &message, &frames, &length, &mutated));
      CHECK(status == 9U && length == 0U && !mutated && !c.svc.fs_edition_note_pending);
      CHECK(message != NULL && strcmp(message, "Pipeline Operations are only available for Firestore databases in Enterprise "
                                               "edition.\n\nPlease switch to an Enterprise edition database to take advantage "
                                               "of such functionality.") == 0);
    }
  }
  sf_close(&c);
}

/* --- The document-read budget of a query's rule --- */

/* A ruleset whose `col` allows `method` when `n` distinct documents bd/d0.. each hold n == 1. */
static void sf4_budget_rules(sf_ctx_t *c, const char *method, size_t lo, size_t hi) {
  static char src[16384];
  size_t n = sf4_appendf(src, sizeof(src), 0U, "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { ");
  for (size_t k = lo; k <= hi; k++) {
    n = sf4_appendf(src, sizeof(src), n, "match /b%zu/{d} { allow %s: if ", k, method);
    for (size_t i = 0U; i < k; i++) {
      n = sf4_appendf(src, sizeof(src), n, "%sget(/databases/$(db)/documents/bd/d%zu).data.n == 1", i > 0U ? " && " : "", i);
    }
    n = sf4_appendf(src, sizeof(src), n, "; } ");
  }
  (void)sf4_appendf(src, sizeof(src), n, "} }");
  CHECK(femu_services_set_rules(&c->svc, femu_slice_from_cstr(src), NULL, NULL) == FEMU_CEL_OK);
}

/* Reference core-rules `eval.rs` (733-742): a query's rule (`list`) may read as many documents as a multi-document
 * request, `RULES-DOC-ACCESS-MULTI-TOTAL` 20 ("production and the official emulator allow 20 and refuse 21",
 * FS-RULES `budgets/access-calls#list-11`..`#list-one-document-20`); adapter-grpc `rules.rs` `authorize_query` and
 * `authorize_exact_names` keep one 20-document budget for every proof of the query. A single read stays at 10. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_list_budget(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    for (size_t i = 0U; i < 21U; i++) {
      char path[96];
      snprintf(path, sizeof(path), FSC_DOCS "/bd/d%zu", i);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
    }
    static const size_t k_sizes[] = {10U, 11U, 15U, 20U, 21U};
    for (size_t s = 0U; s < sizeof(k_sizes) / sizeof(k_sizes[0]); s++) {
      size_t k = k_sizes[s];
      char col[16], path[96], body[256];
      snprintf(col, sizeof(col), "b%zu", k);
      snprintf(path, sizeof(path), FSC_DOCS "/%s/1", col);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
      sf4_budget_rules(&c, "list", k, k);
      uint16_t want = k <= 20U ? 200U : 403U;
      snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}]}}", col);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", NULL, body, &rb) == want);
      /* A query naming its one document is proven against it, under the same budget. */
      snprintf(body, sizeof(body),
               "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}],\"where\":{\"fieldFilter\":{\"field\":"
               "{\"fieldPath\":\"__name__\"},\"op\":\"EQUAL\",\"value\":{\"referenceValue\":\"" SF4_NAME "%s/1\"}}}}}",
               col, col);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", NULL, body, &rb) == want);
      sf4_budget_rules(&c, "get", k, k);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", NULL, NULL, &rb) == (k <= 10U ? 200U : 403U));
    }
    sf_close(&c);
  }
}

/* --- A document-read budget refused in one allow does not end the request --- */

static size_t sf4_exists_chain(char *out, size_t cap, size_t n, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    n = sf4_appendf(out, cap, n, "%sexists(/databases/$(db)/documents/src/m%zu)", i > 0U ? " || " : "", i);
  }
  return n;
}

/* fs-rules `limits.mjs` `balanced`: `n` leaves `true` joined by `&&` in a balanced tree. */
static size_t sf4_balanced(char *out, size_t cap, size_t n, size_t leaves) {
  if (leaves == 1U) return sf4_appendf(out, cap, n, "true");
  n = sf4_appendf(out, cap, n, "(");
  n = sf4_balanced(out, cap, n, leaves / 2U);
  n = sf4_appendf(out, cap, n, " && ");
  n = sf4_balanced(out, cap, n, leaves - leaves / 2U);
  return sf4_appendf(out, cap, n, ")");
}

/* Reference core-rules `eval.rs` `walk_items` (888-913) and `stops_request` (1610-1625): running out of the
 * document-access budget makes that allow (or that `match`) an error the walk remembers, and a later allow that holds
 * still grants the request (fs-rules `runtime-limits/evaluation#budget-then-true`); with no later grant the request is
 * refused. Only the per-request expression budget ends the walk whatever follows (`limits.mjs` `terms-500-then-true` is denied). Both profiles evaluate alike. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_budget_then_true(void) {
  static char src[65536];
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    size_t n = sf4_appendf(src, sizeof(src), 0U, "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { ");
    /* Sibling matches: the budget first, then a grant; the grant first, then the budget. */
    n = sf4_appendf(src, sizeof(src), n, "match /rt/budget-then-true { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    n = sf4_appendf(src, sizeof(src), n, "; } match /rt/budget-then-true { allow get: if true; } ");
    n = sf4_appendf(src, sizeof(src), n, "match /rt/true-then-budget { allow get: if true; } match /rt/true-then-budget { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    /* One match, two allows. */
    n = sf4_appendf(src, sizeof(src), n, "; } match /rt/same-match { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    n = sf4_appendf(src, sizeof(src), n, "; allow get: if true; } ");
    /* The budget alone, and the budget then a false allow. */
    n = sf4_appendf(src, sizeof(src), n, "match /rt/budget-only { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    n = sf4_appendf(src, sizeof(src), n, "; } match /rt/budget-then-false { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    n = sf4_appendf(src, sizeof(src), n, "; } match /rt/budget-then-false { allow get: if false; } ");
    /* Ten reads stay within the budget. */
    n = sf4_appendf(src, sizeof(src), n, "match /rt/ten { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 10U);
    n = sf4_appendf(src, sizeof(src), n, " || true; } ");
    /* A nested match raising the budget, then a sibling grant. */
    n = sf4_appendf(src, sizeof(src), n, "match /rt/{d} { match /nested/x { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    n = sf4_appendf(src, sizeof(src), n, "; } } match /rt/nested-grant/{rest=**} { allow get: if true; } ");
    /* The per-request expression budget stays fatal. */
    n = sf4_appendf(src, sizeof(src), n, "match /rt/exprs-then-true { allow get: if ");
    n = sf4_balanced(src, sizeof(src), n, 500U);
    n = sf4_appendf(src, sizeof(src), n, "; } match /rt/exprs-then-true { allow get: if true; } ");
    (void)sf4_appendf(src, sizeof(src), n, "} }");
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(src), NULL, NULL) == FEMU_CEL_OK);
    static const struct {
      const char *doc;
      uint16_t status;
    } k_rows[] = {
        {"rt/budget-then-true", 404U}, {"rt/true-then-budget", 404U}, {"rt/same-match", 404U},
        {"rt/budget-only", 403U},      {"rt/budget-then-false", 403U}, {"rt/ten", 404U},
        {"rt/nested-grant/nested/x", 404U}, {"rt/exprs-then-true", 403U},
    };
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      char path[128];
      snprintf(path, sizeof(path), FSC_DOCS "/%s", k_rows[i].doc);
      femu_slice_t rb;
      uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", NULL, NULL, &rb);
      if (got != k_rows[i].status) fprintf(stderr, "budget row %s: %u\n", k_rows[i].doc, got);
      CHECK(got == k_rows[i].status);
    }
    /* A service block that ran out of the budget and granted nothing ends the evaluation: a later service block's
     * grant is not consulted (`evaluate`, `Err(EvalError::Budget)`). */
    n = sf4_appendf(src, sizeof(src), 0U, "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { "
                                          "match /rt/x { allow get: if ");
    n = sf4_exists_chain(src, sizeof(src), n, 11U);
    (void)sf4_appendf(src, sizeof(src), n, "; } } } service cloud.firestore { match /databases/{db}/documents { "
                                           "match /rt/x { allow get: if true; } } }");
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(src), NULL, NULL) == FEMU_CEL_OK);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/rt/x", "", NULL, NULL, &rb) == 403U);
    sf_close(&c);
  }
}

/* The pairwise table verification/pict/firestore-rules-query-in.tsv over the `in` proof: candidate list x rule x
 * caller x profile x companion filter. Every candidate is a disjunct proven on its own (`query.rs` `dnf_of`), so the
 * expected answer is the conjunction of theirs; a candidate that contradicts an equality on the same field is left
 * unproven, the refusing side. An empty `in` is refused before the rules. */
static FEMU_TEST_NOINLINE void test_strict_firestore_4_rules_query_in_pairwise(void) {
  FILE *fp = fopen("verification/pict/firestore-rules-query-in.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *col[5];
    CHECK(sf4_split(line, '\t', col, 5U) == 5U);
    const char *values = col[0], *rule = col[1], *caller = col[2], *extra = col[4];
    sf_ctx_t c;
    sf_open(&c, sf4_is(col[3], "Strict") ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_set_rules(&c.svc,
                                  femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                       "/databases/{db}/documents { "
                                                       "match /EqUid/{d} { allow list: if request.auth != null && "
                                                       "resource.data.owner == request.auth.uid; } "
                                                       "match /EqConst/{d} { allow list: if resource.data.owner == 'alice'; } "
                                                       "match /Either/{d} { allow list: if resource.data.owner == 'alice' || "
                                                       "resource.data.owner == 'bob'; } "
                                                       "match /IsString/{d} { allow list: if resource.data.owner is string; } } }"),
                                  NULL, NULL) == FEMU_CEL_OK);
    const char *list = sf4_is(values, "One")        ? "{\"stringValue\":\"alice\"}"
                       : sf4_is(values, "Repeat")   ? "{\"stringValue\":\"alice\"},{\"stringValue\":\"alice\"}"
                       : sf4_is(values, "Mixed")    ? "{\"stringValue\":\"alice\"},{\"stringValue\":\"bob\"}"
                       : sf4_is(values, "OtherOne") ? "{\"stringValue\":\"bob\"}"
                                                    : "";
    const char *candidates[2] = {sf4_is(values, "OtherOne") ? "bob" : "alice", sf4_is(values, "Mixed") ? "bob" : NULL};
    const char *bearer = sf4_is(caller, "Alice") ? sf_user(&c, "alice") : sf4_is(caller, "Bob") ? sf_user(&c, "bob") : NULL;
    const char *uid = sf4_is(caller, "Alice") ? "alice" : sf4_is(caller, "Bob") ? "bob" : NULL;
    char in[512], where[1200];
    (void)sf4_in(in, sizeof(in), "owner", list);
    if (sf4_is(extra, "None")) {
      snprintf(where, sizeof(where), "%s", in);
    } else {
      snprintf(where, sizeof(where),
               "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[%s,{\"fieldFilter\":{\"field\":{\"fieldPath\":\"%s\"},"
               "\"op\":\"EQUAL\",\"value\":{\"stringValue\":\"%s\"}}}]}}",
               in, sf4_is(extra, "SameEq") ? "owner" : "other", sf4_is(extra, "SameEq") ? "alice" : "z");
    }
    bool allowed = true;
    for (size_t i = 0U; i < 2U && candidates[i] != NULL; i++) {
      bool alice = strcmp(candidates[i], "alice") == 0;
      if (sf4_is(rule, "EqUid")) allowed = allowed && uid != NULL && strcmp(uid, candidates[i]) == 0;
      if (sf4_is(rule, "EqConst")) allowed = allowed && alice;
      if (sf4_is(extra, "SameEq")) allowed = allowed && alice;
    }
    uint16_t want = sf4_is(values, "Empty") ? 400U : allowed ? 200U : 403U;
    uint16_t got = sf4_query(&c, bearer, rule, where);
    if (got != want) fprintf(stderr, "in row %s %s %s %s %s: %u, want %u\n", values, rule, caller, col[3], extra, got, want);
    CHECK(got == want);
    sf_close(&c);
    rows++;
  }
  fclose(fp);
  CHECK(rows >= 20U);
}
