/* Production's composite index rules for Firestore Standard queries (see femu_fs_index.h). The planner follows the
 * reference's `index.rs` function by function; each function names its reference counterpart. */

#include "femu_fs_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_order_key.h"

/* --- Field paths --- */

/* A field path: its canonical text (identity) and its segments (order). */
typedef struct {
  const char *canon;
  size_t nseg;
  const femu_slice_t *segs;
} fsi_path_t;

static fsi_path_t k_name_path_storage;
static const femu_slice_t k_name_seg = {(const uint8_t *)"__name__", 8U};

static const fsi_path_t *fsi_name_path(void) {
  if (k_name_path_storage.canon == NULL) {
    k_name_path_storage.canon = "__name__";
    k_name_path_storage.nseg = 1U;
    k_name_path_storage.segs = &k_name_seg;
  }
  return &k_name_path_storage;
}

static bool fsi_is_name(const fsi_path_t *p) { return strcmp(p->canon, "__name__") == 0; }

static bool fsi_path_eq(const fsi_path_t *a, const fsi_path_t *b) { return a == b || strcmp(a->canon, b->canon) == 0; }

/* `FieldPath` order: segment by segment, bytes. */
static int fsi_path_cmp(const fsi_path_t *a, const fsi_path_t *b) {
  size_t n = a->nseg < b->nseg ? a->nseg : b->nseg;
  for (size_t i = 0U; i < n; i++) {
    int c = femu_slice_cmp(a->segs[i], b->segs[i]);
    if (c != 0) return c;
  }
  return a->nseg < b->nseg ? -1 : (a->nseg > b->nseg ? 1 : 0);
}

/* Reads a canonical field path (plain segments, or backticked with `\` escapes). */
static const fsi_path_t *fsi_path_from_canonical(const char *canon, size_t len, femu_arena_t *arena) {
  fsi_path_t *p = (fsi_path_t *)femu_arena_alloc(arena, sizeof(fsi_path_t));
  char *text = (char *)femu_arena_alloc(arena, len + 1U);
  uint8_t *bytes = (uint8_t *)femu_arena_alloc(arena, len + 1U);
  size_t cap = 1U;
  for (size_t i = 0U; i < len; i++) cap += canon[i] == '.' ? 1U : 0U;
  femu_slice_t *segs = (femu_slice_t *)femu_arena_alloc(arena, cap * sizeof(femu_slice_t));
  if (p == NULL || text == NULL || bytes == NULL || segs == NULL) return NULL;
  memcpy(text, canon, len);
  text[len] = '\0';
  size_t nseg = 0U, o = 0U, i = 0U;
  while (i < len && nseg < cap) {
    size_t start = o;
    if (canon[i] == '`') {
      i++;
      while (i < len && canon[i] != '`') {
        if (canon[i] == '\\' && i + 1U < len) i++;
        bytes[o++] = (uint8_t)canon[i++];
      }
      if (i < len) i++;
    } else {
      while (i < len && canon[i] != '.') bytes[o++] = (uint8_t)canon[i++];
    }
    if (i < len && canon[i] == '.') i++;
    segs[nseg++] = femu_slice_from_bytes(bytes + start, o - start);
  }
  p->canon = text;
  p->nseg = nseg;
  p->segs = segs;
  return p;
}

/* A query's field path (any accepted spelling), or NULL when it does not parse. */
static const fsi_path_t *fsi_path_of(femu_slice_t raw, femu_arena_t *arena) {
  femu_slice_t canonical;
  if (!femu_services_canonical_field_path(raw, arena, &canonical)) return NULL;
  return fsi_path_from_canonical((const char *)canonical.ptr, canonical.len, arena);
}

/* --- Index definitions --- */

typedef struct {
  const fsi_path_t *path;
  femu_fs_index_mode_t mode;
  uint32_t dim;
} fsi_field_t;

typedef struct {
  femu_slice_t group;
  bool cg; /* collection-group scope */
  size_t n;
  fsi_field_t *f;
} fsi_index_t;

#ifndef C2PULSE
/* The numbers the contracts below use. */
_Static_assert(FEMU_FS_INDEX_ASCENDING == 1 && FEMU_FS_INDEX_DESCENDING == 2, "index modes");
_Static_assert(FEMU_FS_INDEX_POLICY_PRODUCTION == 0 && FEMU_FS_INDEX_POLICY_EMULATOR == 2, "index policies");
_Static_assert(FEMU_QOP_LESS_THAN == 1 && FEMU_QOP_LESS_THAN_OR_EQUAL == 2 && FEMU_QOP_GREATER_THAN == 3 &&
                   FEMU_QOP_GREATER_THAN_OR_EQUAL == 4 && FEMU_QOP_EQUAL == 5 && FEMU_QOP_NOT_EQUAL == 6 &&
                   FEMU_QOP_ARRAY_CONTAINS == 7 && FEMU_QOP_IN == 8 && FEMU_QOP_ARRAY_CONTAINS_ANY == 9 &&
                   FEMU_QOP_NOT_IN == 10,
               "field operators");
_Static_assert(FEMU_UOP_IS_NAN == 2 && FEMU_UOP_IS_NULL == 3 && FEMU_UOP_IS_NOT_NAN == 4 && FEMU_UOP_IS_NOT_NULL == 5,
               "unary operators");
#endif

static bool fsi_mode_ordered(femu_fs_index_mode_t m)
  _ensures(return == (m == 1 || m == 2))
{
  return m == FEMU_FS_INDEX_ASCENDING || m == FEMU_FS_INDEX_DESCENDING; }

static bool fsi_field_eq(const fsi_field_t *a, const fsi_field_t *b) {
  return fsi_path_eq(a->path, b->path) && a->mode == b->mode && (a->mode != FEMU_FS_INDEX_VECTOR || a->dim == b->dim);
}

static bool fsi_index_eq(const fsi_index_t *a, const fsi_index_t *b) {
  if (!femu_slice_eq(a->group, b->group) || a->cg != b->cg || a->n != b->n) return false;
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_field_eq(&a->f[i], &b->f[i])) return false;
  }
  return true;
}

static fsi_index_t *fsi_index_new(femu_slice_t group, bool cg, size_t cap, femu_arena_t *arena) {
  fsi_index_t *ix = (fsi_index_t *)femu_arena_alloc(arena, sizeof(fsi_index_t));
  fsi_field_t *f = (fsi_field_t *)femu_arena_alloc(arena, (cap > 0U ? cap : 1U) * sizeof(fsi_field_t));
  if (ix == NULL || f == NULL) return NULL;
  ix->group = group;
  ix->cg = cg;
  ix->n = 0U;
  ix->f = f;
  return ix;
}

static void fsi_index_push(fsi_index_t *ix, const fsi_path_t *path, femu_fs_index_mode_t mode, uint32_t dim) {
  ix->f[ix->n].path = path;
  ix->f[ix->n].mode = mode;
  ix->f[ix->n].dim = dim;
  ix->n++;
}

static fsi_index_t *fsi_index_copy(const fsi_index_t *src, size_t extra, femu_arena_t *arena) {
  fsi_index_t *ix = fsi_index_new(src->group, src->cg, src->n + extra, arena);
  if (ix == NULL) return NULL;
  memcpy(ix->f, src->f, src->n * sizeof(fsi_field_t));
  ix->n = src->n;
  return ix;
}

static const fsi_index_t *fsi_index_from_def(const femu_fs_index_def_t *d, femu_arena_t *arena) {
  fsi_index_t *ix = fsi_index_new(femu_slice_from_cstr(d->collection_group), d->collection_group_scope, d->field_count, arena);
  if (ix == NULL) return NULL;
  for (size_t i = 0U; i < d->field_count; i++) {
    const fsi_path_t *p = fsi_path_from_canonical(d->fields[i].path, strlen(d->fields[i].path), arena);
    if (p == NULL) return NULL;
    fsi_index_push(ix, p, d->fields[i].mode, d->fields[i].dimension);
  }
  return ix;
}

static bool fsi_index_to_def(const fsi_index_t *ix, femu_arena_t *arena, femu_fs_index_def_t *out) {
  memset(out, 0, sizeof(*out));
  char *group = (char *)femu_arena_alloc(arena, ix->group.len + 1U);
  femu_fs_index_field_t *fields = (femu_fs_index_field_t *)femu_arena_alloc(arena, (ix->n > 0U ? ix->n : 1U) * sizeof(*fields));
  if (group == NULL || fields == NULL) return false;
  memcpy(group, ix->group.ptr, ix->group.len);
  group[ix->group.len] = '\0';
  for (size_t i = 0U; i < ix->n; i++) {
    fields[i].path = (char *)ix->f[i].path->canon;
    fields[i].mode = ix->f[i].mode;
    fields[i].dimension = ix->f[i].dim;
  }
  out->collection_group = group;
  out->collection_group_scope = ix->cg;
  out->field_count = ix->n;
  out->fields = fields;
  return true;
}

/* --- The index set --- */

typedef struct {
  femu_slice_t group;
  const fsi_path_t *field; /* nseg 0: the `*` default */
  size_t n;
  const femu_fs_sf_mode_t *modes;
} fsi_override_t;

typedef struct {
  size_t ncomp;
  const fsi_index_t **comp;
  size_t nover;
  fsi_override_t *over;
} fsi_set_t;

static const femu_fs_sf_mode_t k_builtin_modes[3] = {
    {false, FEMU_FS_INDEX_ASCENDING, 0U},
    {false, FEMU_FS_INDEX_DESCENDING, 0U},
    {false, FEMU_FS_INDEX_CONTAINS, 0U},
};

typedef struct {
  size_t n;
  const femu_fs_sf_mode_t *m;
} fsi_modes_t;

/* `IndexSet::single_field_modes`: the most specific override of the field or of a map ancestor, else the builtin. */
static fsi_modes_t fsi_single_field_modes(const fsi_set_t *set, femu_slice_t collection, const fsi_path_t *field) {
  for (size_t k = field->nseg + 1U; k-- > 0U;) {
    /* The latest declaration of a key wins (`BTreeMap::insert`). */
    for (size_t i = set->nover; i-- > 0U;) {
      const fsi_override_t *o = &set->over[i];
      if (o->field->nseg != k || !femu_slice_eq(o->group, collection)) continue;
      bool prefix = true;
      for (size_t s = 0U; s < k && prefix; s++) prefix = femu_slice_eq(o->field->segs[s], field->segs[s]);
      if (prefix) {
        fsi_modes_t r = {o->n, o->modes};
        return r;
      }
    }
  }
  fsi_modes_t r = {3U, k_builtin_modes};
  return r;
}

static bool fsi_sf_mode_eq(const femu_fs_sf_mode_t *a, bool group, femu_fs_index_mode_t mode, uint32_t dim) {
  return a->group == group && a->mode == mode && (mode != FEMU_FS_INDEX_VECTOR || a->dimension == dim);
}

static bool fsi_modes_have(fsi_modes_t m, bool group, femu_fs_index_mode_t mode, uint32_t dim) {
  for (size_t i = 0U; i < m.n; i++) {
    if (fsi_sf_mode_eq(&m.m[i], group, mode, dim)) return true;
  }
  return false;
}

/* `has_single_field_mode`. */
static bool fsi_has_mode(const fsi_set_t *set, femu_slice_t collection, const fsi_path_t *field, bool group,
                         femu_fs_index_mode_t mode, uint32_t dim) {
  return fsi_modes_have(fsi_single_field_modes(set, collection, field), group, mode, dim);
}

/* `IndexSet::is_exempt`: no automatic index of the field in the scope. */
static bool fsi_is_exempt(const fsi_set_t *set, femu_slice_t collection, const fsi_path_t *field, bool group) {
  fsi_modes_t m = fsi_single_field_modes(set, collection, field);
  for (size_t i = 0U; i < m.n; i++) {
    if (m.m[i].group == group) return false;
  }
  return true;
}

/* --- Filters, the canonical query and its DNF (`query.rs`) --- */

/* `FieldOp` and `UnaryOp` in the reference's declaration order (canonical sorting compares them). */
enum { OP_EQ = 0, OP_NE, OP_LT, OP_LTE, OP_GT, OP_GTE, OP_AC, OP_IN, OP_ACA, OP_NIN };
enum { UOP_NULL = 0, UOP_NAN, UOP_NOT_NULL, UOP_NOT_NAN };
typedef enum { FSI_FIELD = 0, FSI_UNARY = 1, FSI_AND = 2, FSI_OR = 3 } fsi_kind_t;

typedef struct fsi_filter fsi_filter_t;
struct fsi_filter {
  fsi_kind_t kind;
  const fsi_path_t *path;
  int op;
  const femu_value_t *value;
  femu_slice_t vkey; /* the value's index order key */
  fsi_filter_t **kids;
  size_t n;
};

typedef struct {
  const fsi_path_t *path;
  bool desc;
} fsi_order_t;

typedef enum { FSI_AGG_COUNT = 0, FSI_AGG_SUM, FSI_AGG_AVG } fsi_agg_kind_t;

typedef struct {
  fsi_agg_kind_t kind;
  bool has_up_to;
  const fsi_path_t *path;
} fsi_agg_t;

typedef struct {
  femu_slice_t collection;
  bool group;
  fsi_filter_t *filter; /* canonical; NULL when none */
  size_t norder;
  fsi_order_t *order; /* explicit */
  bool nearest;
  const fsi_path_t *vector_field;
  uint32_t dim;
} fsi_query_t;

static int fsi_map_op(femu_query_fop_t op)
  _ensures(return == (op == 5 ? 0 : op == 6 ? 1 : op == 1 ? 2 : op == 2 ? 3 : op == 3 ? 4 : op == 4 ? 5 : op == 7 ? 6 :
                      op == 8 ? 7 : op == 9 ? 8 : op == 10 ? 9 : -1))
{
  switch (op) {
    case FEMU_QOP_EQUAL: return OP_EQ;
    case FEMU_QOP_NOT_EQUAL: return OP_NE;
    case FEMU_QOP_LESS_THAN: return OP_LT;
    case FEMU_QOP_LESS_THAN_OR_EQUAL: return OP_LTE;
    case FEMU_QOP_GREATER_THAN: return OP_GT;
    case FEMU_QOP_GREATER_THAN_OR_EQUAL: return OP_GTE;
    case FEMU_QOP_ARRAY_CONTAINS: return OP_AC;
    case FEMU_QOP_IN: return OP_IN;
    case FEMU_QOP_ARRAY_CONTAINS_ANY: return OP_ACA;
    case FEMU_QOP_NOT_IN: return OP_NIN;
    default: return -1;
  }
}

static int fsi_map_uop(femu_query_uop_t op)
  _ensures(return == (op == 3 ? 0 : op == 2 ? 1 : op == 5 ? 2 : op == 4 ? 3 : -1))
{
  switch (op) {
    case FEMU_UOP_IS_NULL: return UOP_NULL;
    case FEMU_UOP_IS_NAN: return UOP_NAN;
    case FEMU_UOP_IS_NOT_NULL: return UOP_NOT_NULL;
    case FEMU_UOP_IS_NOT_NAN: return UOP_NOT_NAN;
    default: return -1;
  }
}

static bool fsi_op_is_inequality(int op)
  _ensures(return == (op == 1 || op == 2 || op == 3 || op == 4 || op == 5 || op == 9))
{
  return op == OP_NE || op == OP_LT || op == OP_LTE || op == OP_GT || op == OP_GTE || op == OP_NIN;
}

/* Structural `Value` equality (a NaN equals nothing, an integer never equals a double). */
static bool fsi_value_eq(const femu_value_t *a, const femu_value_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_VAL_NULL: return true;
    case FEMU_VAL_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_VAL_TIMESTAMP:
      return a->u.timestamp_val.seconds == b->u.timestamp_val.seconds && a->u.timestamp_val.nanos == b->u.timestamp_val.nanos;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE: return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!fsi_value_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        if (a->u.vector_val.dims[i] != b->u.vector_val.dims[i]) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        if (!femu_slice_eq(a->u.map_val.entries[i].key, b->u.map_val.entries[i].key) ||
            !fsi_value_eq(a->u.map_val.entries[i].value, b->u.map_val.entries[i].value)) {
          return false;
        }
      }
      return true;
    default: return false;
  }
}

static bool fsi_filter_eq(const fsi_filter_t *a, const fsi_filter_t *b) {
  if (a->kind != b->kind) return false;
  if (a->kind == FSI_FIELD) return fsi_path_eq(a->path, b->path) && a->op == b->op && fsi_value_eq(a->value, b->value);
  if (a->kind == FSI_UNARY) return fsi_path_eq(a->path, b->path) && a->op == b->op;
  if (a->n != b->n) return false;
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_filter_eq(a->kids[i], b->kids[i])) return false;
  }
  return true;
}

/* `canonical_filter_cmp`. */
static int fsi_filter_cmp(const fsi_filter_t *a, const fsi_filter_t *b) {
  if (a->kind != b->kind) return a->kind < b->kind ? -1 : 1;
  if (a->kind == FSI_FIELD || a->kind == FSI_UNARY) {
    int c = fsi_path_cmp(a->path, b->path);
    if (c != 0) return c;
    if (a->op != b->op) return a->op < b->op ? -1 : 1;
    return a->kind == FSI_FIELD ? femu_slice_cmp(a->vkey, b->vkey) : 0;
  }
  size_t n = a->n < b->n ? a->n : b->n;
  for (size_t i = 0U; i < n; i++) {
    int c = fsi_filter_cmp(a->kids[i], b->kids[i]);
    if (c != 0) return c;
  }
  return a->n < b->n ? -1 : (a->n > b->n ? 1 : 0);
}

static int fsi_filter_qsort(const void *x, const void *y) {
  return fsi_filter_cmp(*(fsi_filter_t *const *)x, *(fsi_filter_t *const *)y);
}

/* Stable insertion sort (`sort_by` is stable; qsort is not). */
static void fsi_sort_filters(fsi_filter_t **items, size_t n) {
  for (size_t i = 1U; i < n; i++) {
    fsi_filter_t *x = items[i];
    size_t j = i;
    while (j > 0U && fsi_filter_qsort(&items[j - 1U], &x) > 0) {
      items[j] = items[j - 1U];
      j--;
    }
    items[j] = x;
  }
}

typedef struct {
  femu_arena_t *arena;
  bool unplanned;
  bool oom;
} fsi_ctx_t;

static fsi_filter_t *fsi_filter_alloc(fsi_ctx_t *c) {
  fsi_filter_t *f = (fsi_filter_t *)femu_arena_alloc(c->arena, sizeof(fsi_filter_t));
  if (f == NULL) {
    c->oom = true;
    return NULL;
  }
  memset(f, 0, sizeof(*f));
  return f;
}

/* `canonicalize_filter` / `canonicalize_composite` (production refusals are the caller's). */
static fsi_filter_t *fsi_canonicalize(fsi_ctx_t *c, const femu_query_filter_t *src, unsigned depth) {
  if (depth > 64U) {
    c->unplanned = true;
    return NULL;
  }
  if (src->kind == FEMU_FILTER_FIELD || src->kind == FEMU_FILTER_UNARY) {
    fsi_filter_t *f = fsi_filter_alloc(c);
    if (f == NULL) return NULL;
    f->path = fsi_path_of(src->field_path, c->arena);
    if (f->path == NULL) {
      c->unplanned = true;
      return NULL;
    }
    if (src->kind == FEMU_FILTER_FIELD) {
      f->kind = FSI_FIELD;
      f->op = fsi_map_op(src->fop);
      f->value = &src->value;
      if (f->op < 0 || femu_encode_order_key(&src->value, c->arena, &f->vkey) != FEMU_CODEC_OK) {
        c->unplanned = true;
        return NULL;
      }
      if ((f->op == OP_IN || f->op == OP_ACA || f->op == OP_NIN) &&
          (src->value.kind != FEMU_VAL_ARRAY || src->value.u.array_val.count == 0U)) {
        c->unplanned = true;
        return NULL;
      }
    } else {
      f->kind = FSI_UNARY;
      f->op = fsi_map_uop(src->uop);
      if (f->op < 0) {
        c->unplanned = true;
        return NULL;
      }
    }
    return f;
  }
  bool is_and = src->kind == FEMU_FILTER_AND;
  if (!is_and && src->kind != FEMU_FILTER_OR) {
    c->unplanned = true;
    return NULL;
  }
  if (!is_and && src->sub_count == 0U) {
    c->unplanned = true; /* production refuses an empty `or` */
    return NULL;
  }
  size_t cap = 0U;
  fsi_filter_t **kids_c = (fsi_filter_t **)femu_arena_alloc(c->arena, (src->sub_count + 1U) * sizeof(fsi_filter_t *));
  if (kids_c == NULL) {
    c->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < src->sub_count; i++) {
    kids_c[i] = fsi_canonicalize(c, &src->subfilters[i], depth + 1U);
    if (kids_c[i] == NULL) return NULL;
    bool same = (kids_c[i]->kind == FSI_AND && is_and) || (kids_c[i]->kind == FSI_OR && !is_and);
    cap += same ? kids_c[i]->n : 1U;
  }
  fsi_filter_t **flat = (fsi_filter_t **)femu_arena_alloc(c->arena, (cap + 1U) * sizeof(fsi_filter_t *));
  if (flat == NULL) {
    c->oom = true;
    return NULL;
  }
  size_t n = 0U;
  for (size_t i = 0U; i < src->sub_count; i++) {
    fsi_filter_t *k = kids_c[i];
    bool composite = k->kind == FSI_AND || k->kind == FSI_OR;
    if ((k->kind == FSI_AND && is_and) || (k->kind == FSI_OR && !is_and)) {
      for (size_t j = 0U; j < k->n; j++) flat[n++] = k->kids[j];
    } else if (composite && k->n == 0U) {
      /* an empty composite constrains nothing */
    } else {
      flat[n++] = k;
    }
  }
  fsi_filter_t *out = fsi_filter_alloc(c);
  if (out == NULL) return NULL;
  out->kind = FSI_AND;
  if (n == 0U) return out;
  fsi_sort_filters(flat, n);
  size_t m = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (m > 0U && fsi_filter_eq(flat[m - 1U], flat[i])) continue;
    flat[m++] = flat[i];
  }
  if (m == 1U) return flat[0];
  out->kind = is_and ? FSI_AND : FSI_OR;
  out->kids = flat;
  out->n = m;
  return out;
}

/* A disjunct of the DNF: its atoms. */
typedef struct {
  size_t n;
  fsi_filter_t **atoms;
} fsi_conj_t;

typedef struct {
  size_t n;
  fsi_conj_t *d;
} fsi_dnf_t;

#define FSI_MAX_DISJUNCTS 4096U

static bool fsi_dnf_of(fsi_ctx_t *c, fsi_filter_t *f, fsi_dnf_t *out) {
  out->n = 0U;
  out->d = NULL;
  if (f->kind == FSI_FIELD && (f->op == OP_IN || f->op == OP_ACA)) {
    size_t items = f->value->u.array_val.count;
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, items * sizeof(fsi_conj_t));
    if (out->d == NULL) return !(c->oom = true);
    for (size_t i = 0U; i < items; i++) {
      fsi_filter_t *a = fsi_filter_alloc(c);
      fsi_filter_t **atoms = (fsi_filter_t **)femu_arena_alloc(c->arena, sizeof(fsi_filter_t *));
      if (a == NULL || atoms == NULL) return !(c->oom = true);
      a->kind = FSI_FIELD;
      a->path = f->path;
      if (f->op == OP_IN) {
        a->op = OP_EQ;
        a->value = &f->value->u.array_val.items[i];
      } else {
        femu_value_t *arr = (femu_value_t *)femu_arena_alloc(c->arena, sizeof(femu_value_t));
        if (arr == NULL) return !(c->oom = true);
        arr->kind = FEMU_VAL_ARRAY;
        arr->u.array_val.items = &f->value->u.array_val.items[i];
        arr->u.array_val.count = 1U;
        a->op = OP_ACA;
        a->value = arr;
      }
      if (femu_encode_order_key(a->value, c->arena, &a->vkey) != FEMU_CODEC_OK) return !(c->oom = true);
      atoms[0] = a;
      out->d[out->n].n = 1U;
      out->d[out->n].atoms = atoms;
      out->n++;
    }
    return true;
  }
  if (f->kind == FSI_FIELD || f->kind == FSI_UNARY) {
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, sizeof(fsi_conj_t));
    fsi_filter_t **atoms = (fsi_filter_t **)femu_arena_alloc(c->arena, sizeof(fsi_filter_t *));
    if (out->d == NULL || atoms == NULL) return !(c->oom = true);
    atoms[0] = f;
    out->d[0].n = 1U;
    out->d[0].atoms = atoms;
    out->n = 1U;
    return true;
  }
  if (f->kind == FSI_OR) {
    fsi_dnf_t *parts = (fsi_dnf_t *)femu_arena_alloc(c->arena, (f->n + 1U) * sizeof(fsi_dnf_t));
    if (parts == NULL) return !(c->oom = true);
    size_t total = 0U;
    for (size_t i = 0U; i < f->n; i++) {
      if (!fsi_dnf_of(c, f->kids[i], &parts[i])) return false;
      total += parts[i].n;
      if (total > FSI_MAX_DISJUNCTS) {
        c->unplanned = true;
        return false;
      }
    }
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, (total + 1U) * sizeof(fsi_conj_t));
    if (out->d == NULL) return !(c->oom = true);
    for (size_t i = 0U; i < f->n; i++) {
      for (size_t j = 0U; j < parts[i].n; j++) out->d[out->n++] = parts[i].d[j];
    }
    return true;
  }
  /* AND: the cross product, in order. */
  fsi_dnf_t acc;
  acc.n = 1U;
  acc.d = (fsi_conj_t *)femu_arena_alloc(c->arena, sizeof(fsi_conj_t));
  if (acc.d == NULL) return !(c->oom = true);
  acc.d[0].n = 0U;
  acc.d[0].atoms = NULL;
  for (size_t i = 0U; i < f->n; i++) {
    fsi_dnf_t child;
    if (!fsi_dnf_of(c, f->kids[i], &child)) return false;
    size_t total = acc.n * child.n;
    if (total > FSI_MAX_DISJUNCTS) {
      c->unplanned = true;
      return false;
    }
    fsi_dnf_t next;
    next.n = 0U;
    next.d = (fsi_conj_t *)femu_arena_alloc(c->arena, (total + 1U) * sizeof(fsi_conj_t));
    if (next.d == NULL) return !(c->oom = true);
    for (size_t a = 0U; a < acc.n; a++) {
      for (size_t b = 0U; b < child.n; b++) {
        size_t len = acc.d[a].n + child.d[b].n;
        fsi_filter_t **atoms = (fsi_filter_t **)femu_arena_alloc(c->arena, (len + 1U) * sizeof(fsi_filter_t *));
        if (atoms == NULL) return !(c->oom = true);
        if (acc.d[a].n > 0U) memcpy(atoms, acc.d[a].atoms, acc.d[a].n * sizeof(fsi_filter_t *));
        memcpy(atoms + acc.d[a].n, child.d[b].atoms, child.d[b].n * sizeof(fsi_filter_t *));
        next.d[next.n].n = len;
        next.d[next.n].atoms = atoms;
        next.n++;
      }
    }
    acc = next;
  }
  *out = acc;
  return true;
}

static bool fsi_query_dnf(fsi_ctx_t *c, const fsi_query_t *q, fsi_dnf_t *out) {
  if (q->filter == NULL) {
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, sizeof(fsi_conj_t));
    if (out->d == NULL) return !(c->oom = true);
    out->d[0].n = 0U;
    out->d[0].atoms = NULL;
    out->n = 1U;
    return true;
  }
  return fsi_dnf_of(c, q->filter, out);
}

/* A small ordered set of paths (`BTreeSet<FieldPath>`). */
typedef struct {
  size_t n;
  const fsi_path_t **p;
} fsi_paths_t;

static bool fsi_paths_has(const fsi_paths_t *s, const fsi_path_t *p) {
  for (size_t i = 0U; i < s->n; i++) {
    if (fsi_path_eq(s->p[i], p)) return true;
  }
  return false;
}

/* Inserts in path order unless present. `s->p` holds room for one more. */
static void fsi_paths_insert(fsi_paths_t *s, const fsi_path_t *p) {
  if (fsi_paths_has(s, p)) return;
  size_t at = s->n;
  while (at > 0U && fsi_path_cmp(s->p[at - 1U], p) > 0) {
    s->p[at] = s->p[at - 1U];
    at--;
  }
  s->p[at] = p;
  s->n++;
}

static size_t fsi_filter_leaves(const fsi_filter_t *f) {
  if (f == NULL) return 0U;
  if (f->kind == FSI_FIELD || f->kind == FSI_UNARY) return 1U;
  size_t n = 0U;
  for (size_t i = 0U; i < f->n; i++) n += fsi_filter_leaves(f->kids[i]);
  return n;
}

static void fsi_collect_inequalities(const fsi_filter_t *f, fsi_paths_t *out) {
  if (f == NULL) return;
  if (f->kind == FSI_FIELD) {
    if (fsi_op_is_inequality(f->op)) fsi_paths_insert(out, f->path);
  } else if (f->kind == FSI_UNARY) {
    if (f->op == UOP_NOT_NULL || f->op == UOP_NOT_NAN) fsi_paths_insert(out, f->path);
  } else {
    for (size_t i = 0U; i < f->n; i++) fsi_collect_inequalities(f->kids[i], out);
  }
}

/* `Query::inequality_fields`. */
static bool fsi_inequality_fields(fsi_ctx_t *c, const fsi_query_t *q, fsi_paths_t *out) {
  size_t cap = fsi_filter_leaves(q->filter) + 1U;
  out->n = 0U;
  out->p = (const fsi_path_t **)femu_arena_alloc(c->arena, cap * sizeof(fsi_path_t *));
  if (out->p == NULL) return !(c->oom = true);
  fsi_collect_inequalities(q->filter, out);
  return true;
}

/* `Query::effective_order_by`. */
static bool fsi_effective_order(fsi_ctx_t *c, const fsi_query_t *q, fsi_order_t **out, size_t *count) {
  fsi_paths_t ineq;
  if (!fsi_inequality_fields(c, q, &ineq)) return false;
  fsi_order_t *o = (fsi_order_t *)femu_arena_alloc(c->arena, (q->norder + ineq.n + 1U) * sizeof(fsi_order_t));
  if (o == NULL) return !(c->oom = true);
  size_t n = 0U;
  for (size_t i = 0U; i < q->norder; i++) o[n++] = q->order[i];
  bool last_desc = q->norder > 0U && q->order[q->norder - 1U].desc;
  for (size_t i = 0U; i < ineq.n; i++) {
    if (fsi_is_name(ineq.p[i])) continue;
    bool explicit_order = false;
    for (size_t k = 0U; k < q->norder; k++) explicit_order |= fsi_path_eq(q->order[k].path, ineq.p[i]);
    if (!explicit_order) {
      o[n].path = ineq.p[i];
      o[n].desc = last_desc;
      n++;
    }
  }
  bool has_name = false;
  for (size_t i = 0U; i < n; i++) has_name |= fsi_is_name(o[i].path);
  if (!has_name) {
    o[n].path = fsi_name_path();
    o[n].desc = last_desc;
    n++;
  }
  *out = o;
  *count = n;
  return true;
}

/* --- Requirements (`requirement_for`, `requirement_for_aggregation`) --- */

typedef struct {
  size_t neq;
  const fsi_path_t **eq;
  const fsi_path_t *contains;
  size_t norder;
  fsi_order_t *order;
  bool eq_ordered;
} fsi_req_t;

static bool fsi_list_has(const fsi_path_t *const *list, size_t n, const fsi_path_t *p) {
  for (size_t i = 0U; i < n; i++) {
    if (fsi_path_eq(list[i], p)) return true;
  }
  return false;
}

static bool fsi_requirement_for(fsi_ctx_t *c, const fsi_conj_t *d, const fsi_order_t *eff, size_t neff, size_t extra,
                                fsi_req_t *r) {
  memset(r, 0, sizeof(*r));
  r->eq = (const fsi_path_t **)femu_arena_alloc(c->arena, (d->n + 1U) * sizeof(fsi_path_t *));
  r->order = (fsi_order_t *)femu_arena_alloc(c->arena, (neff + extra + 1U) * sizeof(fsi_order_t));
  if (r->eq == NULL || r->order == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < d->n; i++) {
    const fsi_filter_t *a = d->atoms[i];
    bool equality = (a->kind == FSI_FIELD && a->op == OP_EQ) || (a->kind == FSI_UNARY && (a->op == UOP_NULL || a->op == UOP_NAN));
    if (equality) {
      if (!fsi_is_name(a->path) && !fsi_list_has(r->eq, r->neq, a->path)) r->eq[r->neq++] = a->path;
    } else if (a->kind == FSI_FIELD && (a->op == OP_AC || a->op == OP_ACA)) {
      r->contains = a->path;
    }
  }
  for (size_t i = 0U; i < neff; i++) r->eq_ordered |= fsi_list_has(r->eq, r->neq, eff[i].path);
  for (size_t i = 0U; i < neff; i++) {
    if (!fsi_list_has(r->eq, r->neq, eff[i].path)) r->order[r->norder++] = eff[i];
  }
  return true;
}

static bool fsi_requirement_for_aggregation(fsi_ctx_t *c, const fsi_conj_t *d, const fsi_order_t *eff, size_t neff,
                                            const fsi_agg_t *aggs, size_t nagg, fsi_req_t *r) {
  if (!fsi_requirement_for(c, d, eff, neff, nagg, r)) return false;
  fsi_paths_t fields;
  fields.n = 0U;
  fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, (nagg + 1U) * sizeof(fsi_path_t *));
  if (fields.p == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < nagg; i++) {
    if (aggs[i].kind != FSI_AGG_COUNT) fsi_paths_insert(&fields, aggs[i].path);
  }
  for (size_t i = 0U; i < fields.n; i++) {
    const fsi_path_t *f = fields.p[i];
    bool covered = fsi_list_has(r->eq, r->neq, f) || (r->contains != NULL && fsi_path_eq(r->contains, f));
    for (size_t k = 0U; k < r->norder && !covered; k++) covered = fsi_path_eq(r->order[k].path, f);
    if (covered) continue;
    size_t at = r->norder;
    for (size_t k = 0U; k < r->norder; k++) {
      if (fsi_is_name(r->order[k].path)) {
        at = k;
        break;
      }
    }
    memmove(&r->order[at + 1U], &r->order[at], (r->norder - at) * sizeof(fsi_order_t));
    r->order[at].path = f;
    r->order[at].desc = false;
    r->norder++;
  }
  return true;
}

static femu_fs_index_mode_t fsi_mode_for(bool desc)
  _ensures(return == (desc ? 2 : 1))
{
  return desc ? FEMU_FS_INDEX_DESCENDING : FEMU_FS_INDEX_ASCENDING; }

static int fsi_path_ptr_cmp(const void *x, const void *y) {
  return fsi_path_cmp(*(const fsi_path_t *const *)x, *(const fsi_path_t *const *)y);
}

/* The equality fields in path order. */
static const fsi_path_t **fsi_sorted_eq(fsi_ctx_t *c, const fsi_req_t *r) {
  const fsi_path_t **eq = (const fsi_path_t **)femu_arena_alloc(c->arena, (r->neq + 1U) * sizeof(fsi_path_t *));
  if (eq == NULL) {
    c->oom = true;
    return NULL;
  }
  if (r->neq > 0U) memcpy(eq, r->eq, r->neq * sizeof(fsi_path_t *));
  if (r->neq > 1U) qsort(eq, r->neq, sizeof(fsi_path_t *), fsi_path_ptr_cmp);
  return eq;
}

/* `required_index`. */
static fsi_index_t *fsi_required_index(fsi_ctx_t *c, const fsi_req_t *r, femu_slice_t collection, bool group) {
  fsi_index_t *ix = fsi_index_new(collection, group, r->neq + 1U + r->norder, c->arena);
  const fsi_path_t **eq = fsi_sorted_eq(c, r);
  if (ix == NULL || eq == NULL) {
    c->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < r->neq; i++) fsi_index_push(ix, eq[i], FEMU_FS_INDEX_ASCENDING, 0U);
  if (r->contains != NULL) fsi_index_push(ix, r->contains, FEMU_FS_INDEX_CONTAINS, 0U);
  for (size_t i = 0U; i < r->norder; i++) fsi_index_push(ix, r->order[i].path, fsi_mode_for(r->order[i].desc), 0U);
  return ix;
}

/* `requested_name_direction`: true for descending. */
static bool fsi_requested_name_desc(const fsi_req_t *r) {
  for (size_t i = 0U; i < r->norder; i++) {
    if (fsi_is_name(r->order[i].path)) return r->order[i].desc;
  }
  return false;
}

/* `single_field_index`: `(field mode, __name__ name_mode)`. */
static fsi_index_t *fsi_single_field_index(fsi_ctx_t *c, femu_slice_t collection, bool group, const fsi_path_t *field,
                                           femu_fs_index_mode_t mode, femu_fs_index_mode_t name_mode) {
  fsi_index_t *ix = fsi_index_new(collection, group, 2U, c->arena);
  if (ix == NULL) {
    c->oom = true;
    return NULL;
  }
  fsi_index_push(ix, field, mode, 0U);
  fsi_index_push(ix, fsi_name_path(), name_mode, 0U);
  return ix;
}

/* `automatic_index_for`. */
static fsi_index_t *fsi_automatic_index(fsi_ctx_t *c, const fsi_req_t *r, const fsi_set_t *set, femu_slice_t collection,
                                        bool group) {
  const fsi_path_t *touched = NULL;
  size_t ntouched = 0U;
  for (size_t i = 0U; i < r->neq; i++) {
    if (touched == NULL || !fsi_path_eq(touched, r->eq[i])) {
      if (touched != NULL) return NULL;
      touched = r->eq[i];
      ntouched = 1U;
    }
  }
  if (r->contains != NULL) {
    if (touched != NULL && !fsi_path_eq(touched, r->contains)) return NULL;
    touched = r->contains;
    ntouched = 1U;
  }
  for (size_t i = 0U; i < r->norder; i++) {
    if (fsi_is_name(r->order[i].path)) continue;
    if (touched != NULL && !fsi_path_eq(touched, r->order[i].path)) return NULL;
    touched = r->order[i].path;
    ntouched = 1U;
  }
  (void)ntouched;
  bool name_desc = fsi_requested_name_desc(r);
  femu_fs_index_mode_t name_mode = fsi_mode_for(name_desc);
  if (touched == NULL) {
    /* Only `__name__`: the primary key serves the ascending direction. */
    if (name_desc) return NULL;
    fsi_index_t *ix = fsi_index_new(collection, group, 1U, c->arena);
    if (ix == NULL) {
      c->oom = true;
      return NULL;
    }
    fsi_index_push(ix, fsi_name_path(), name_mode, 0U);
    return ix;
  }
  if (fsi_is_exempt(set, collection, touched, group)) return NULL;
  const fsi_order_t *ordered = NULL;
  for (size_t i = 0U; i < r->norder && ordered == NULL; i++) {
    if (fsi_path_eq(r->order[i].path, touched)) ordered = &r->order[i];
  }
  femu_fs_index_mode_t mode;
  if (r->contains != NULL) {
    if (ordered != NULL) return NULL;
    mode = FEMU_FS_INDEX_CONTAINS;
  } else if (ordered != NULL) {
    if (ordered->desc != name_desc) return NULL;
    mode = fsi_mode_for(ordered->desc);
  } else {
    const femu_fs_index_mode_t prefs[3] = {name_mode, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_DESCENDING};
    size_t k = 0U;
    while (k < 3U && !fsi_has_mode(set, collection, touched, group, prefs[k], 0U)) k++;
    if (k == 3U) return NULL;
    mode = prefs[k];
  }
  if (!fsi_has_mode(set, collection, touched, group, mode, 0U)) return NULL;
  return fsi_single_field_index(c, collection, group, touched, mode, name_mode);
}

/* `composite_fields_serve`. */
static bool fsi_composite_serves(const fsi_index_t *ix, const fsi_req_t *r, femu_slice_t collection, bool group) {
  if (!femu_slice_eq(ix->group, collection) || (!ix->cg && group)) return false;
  size_t n_eq = r->neq;
  if (ix->n < n_eq) return false;
  for (size_t i = 0U; i < n_eq; i++) {
    if (!fsi_list_has(r->eq, r->neq, ix->f[i].path) || !fsi_mode_ordered(ix->f[i].mode)) return false;
  }
  for (size_t i = 0U; i < n_eq; i++) {
    bool found = false;
    for (size_t k = 0U; k < n_eq && !found; k++) found = fsi_path_eq(ix->f[k].path, r->eq[i]);
    if (!found) return false;
  }
  size_t pos = n_eq;
  if (r->contains != NULL) {
    if (pos >= ix->n || ix->f[pos].mode != FEMU_FS_INDEX_CONTAINS || !fsi_path_eq(ix->f[pos].path, r->contains)) return false;
    pos++;
  }
  size_t next = 0U;
  bool have_last = false;
  femu_fs_index_mode_t last = FEMU_FS_INDEX_ASCENDING;
  for (size_t i = pos; i < ix->n; i++) {
    if (fsi_is_name(ix->f[i].path)) continue;
    while (next < r->norder && fsi_is_name(r->order[next].path)) next++;
    if (next >= r->norder) return false;
    const fsi_order_t *w = &r->order[next++];
    if (!fsi_path_eq(ix->f[i].path, w->path) || ix->f[i].mode != fsi_mode_for(w->desc)) return false;
    have_last = true;
    last = ix->f[i].mode;
  }
  while (next < r->norder && fsi_is_name(r->order[next].path)) next++;
  if (next < r->norder) return false;
  femu_fs_index_mode_t wanted_name = fsi_mode_for(fsi_requested_name_desc(r));
  for (size_t i = pos; i < ix->n; i++) {
    if (fsi_is_name(ix->f[i].path)) return ix->f[i].mode == wanted_name;
  }
  return have_last ? last == wanted_name : true;
}

/* --- Merges --- */

typedef struct {
  fsi_paths_t fields;
  const fsi_index_t *index;
} fsi_cand_t;

static bool fsi_paths_subset(const fsi_paths_t *a, const fsi_paths_t *b) {
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_paths_has(b, a->p[i])) return false;
  }
  return true;
}

static bool fsi_paths_equal(const fsi_paths_t *a, const fsi_paths_t *b) {
  return a->n == b->n && fsi_paths_subset(a, b);
}

typedef struct {
  size_t n;
  const fsi_index_t **ix;
} fsi_members_t;

static bool fsi_members_alloc(fsi_ctx_t *c, fsi_members_t *m, size_t cap) {
  m->n = 0U;
  m->ix = (const fsi_index_t **)femu_arena_alloc(c->arena, (cap + 1U) * sizeof(fsi_index_t *));
  if (m->ix == NULL) return !(c->oom = true);
  return true;
}

/* `merged_indexes_for`. */
static bool fsi_merged_indexes(fsi_ctx_t *c, const fsi_req_t *r, const fsi_set_t *set, femu_slice_t collection, bool group,
                               fsi_members_t *out) {
  size_t members = r->neq + (r->contains != NULL ? 1U : 0U);
  if (members < 2U || r->eq_ordered) return false;
  fsi_paths_t wanted;
  wanted.n = 0U;
  wanted.p = (const fsi_path_t **)femu_arena_alloc(c->arena, (r->neq + 2U) * sizeof(fsi_path_t *));
  size_t cand_cap = set->ncomp + r->neq + 2U;
  fsi_cand_t *cands = (fsi_cand_t *)femu_arena_alloc(c->arena, cand_cap * sizeof(fsi_cand_t));
  if (wanted.p == NULL || cands == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < r->neq; i++) fsi_paths_insert(&wanted, r->eq[i]);
  if (r->contains != NULL) fsi_paths_insert(&wanted, r->contains);
  size_t nc = 0U;
  for (size_t i = 0U; i < set->ncomp; i++) {
    const fsi_index_t *ix = set->comp[i];
    size_t served = 0U;
    while (served < ix->n && fsi_list_has(r->eq, r->neq, ix->f[served].path) && fsi_mode_ordered(ix->f[served].mode)) served++;
    if (served == 0U) continue;
    fsi_req_t sub;
    memset(&sub, 0, sizeof(sub));
    const fsi_path_t **sub_eq = (const fsi_path_t **)femu_arena_alloc(c->arena, served * sizeof(fsi_path_t *));
    if (sub_eq == NULL) return !(c->oom = true);
    for (size_t k = 0U; k < served; k++) sub_eq[k] = ix->f[k].path;
    sub.eq = sub_eq;
    sub.neq = served;
    sub.order = r->order;
    sub.norder = r->norder;
    if (!fsi_composite_serves(ix, &sub, collection, group)) continue;
    fsi_cand_t *cd = &cands[nc];
    cd->fields.n = 0U;
    cd->fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, (served + 1U) * sizeof(fsi_path_t *));
    if (cd->fields.p == NULL) return !(c->oom = true);
    for (size_t k = 0U; k < served; k++) {
      if (fsi_paths_has(&wanted, sub_eq[k])) fsi_paths_insert(&cd->fields, sub_eq[k]);
    }
    cd->index = ix;
    nc++;
  }
  /* Largest first, stable. */
  for (size_t i = 1U; i < nc; i++) {
    fsi_cand_t x = cands[i];
    size_t j = i;
    while (j > 0U && cands[j - 1U].fields.n < x.fields.n) {
      cands[j] = cands[j - 1U];
      j--;
    }
    cands[j] = x;
  }
  bool name_only = true;
  for (size_t i = 0U; i < r->norder; i++) name_only &= fsi_is_name(r->order[i].path);
  if (name_only) {
    femu_fs_index_mode_t name_mode = fsi_mode_for(fsi_requested_name_desc(r));
    const fsi_path_t **eq = fsi_sorted_eq(c, r);
    if (eq == NULL) return false;
    for (size_t i = 0U; i < r->neq; i++) {
      if (!fsi_is_exempt(set, collection, eq[i], group) && fsi_has_mode(set, collection, eq[i], group, name_mode, 0U)) {
        fsi_cand_t *cd = &cands[nc];
        cd->fields.n = 1U;
        cd->fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, 2U * sizeof(fsi_path_t *));
        cd->index = fsi_single_field_index(c, collection, group, eq[i], name_mode, name_mode);
        if (cd->fields.p == NULL || cd->index == NULL) return !(c->oom = true);
        cd->fields.p[0] = eq[i];
        nc++;
      }
    }
    if (r->contains != NULL && name_mode == FEMU_FS_INDEX_ASCENDING && !fsi_is_exempt(set, collection, r->contains, group) &&
        fsi_has_mode(set, collection, r->contains, group, FEMU_FS_INDEX_CONTAINS, 0U)) {
      fsi_cand_t *cd = &cands[nc];
      cd->fields.n = 1U;
      cd->fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, 2U * sizeof(fsi_path_t *));
      cd->index = fsi_single_field_index(c, collection, group, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode);
      if (cd->fields.p == NULL || cd->index == NULL) return !(c->oom = true);
      cd->fields.p[0] = r->contains;
      nc++;
    }
  }
  fsi_paths_t covered;
  covered.n = 0U;
  covered.p = (const fsi_path_t **)femu_arena_alloc(c->arena, (wanted.n + 1U) * sizeof(fsi_path_t *));
  if (covered.p == NULL || !fsi_members_alloc(c, out, nc)) return !(c->oom = true);
  for (size_t i = 0U; i < nc; i++) {
    if (fsi_paths_subset(&cands[i].fields, &covered)) continue;
    for (size_t k = 0U; k < cands[i].fields.n; k++) fsi_paths_insert(&covered, cands[i].fields.p[k]);
    out->ix[out->n++] = cands[i].index;
  }
  return fsi_paths_equal(&covered, &wanted);
}

/* --- The recorded stage-B shapes (`RecordedShape`) --- */

typedef enum { ER_NONE = 0, ER_DESCENDING_NAME, ER_EITHER_NAME, ER_ORDERED_GROUP_COMPOSITE } fsi_eq_refusal_t;

typedef enum {
  RM_NONE = 0,
  RM_DESCENDING,
  RM_DESCENDING_MEMBER,
  RM_GROUP_DESCENDING_PAIR,
  RM_DESCENDING_TRIPLE,
  RM_COUNT_PAIR,
  RM_SHARED_ASCENDING,
  RM_CARRIER,
  RM_CARRIER_OR_REVERSE_AUTOMATIC,
  RM_REVERSE_AUTOMATIC,
  RM_SHARED_ARRAY_PATH,
} fsi_rmerge_t;

typedef struct {
  fsi_rmerge_t merge;
  fsi_eq_refusal_t eq_refusal;
} fsi_shape_t;

static bool fsi_ordinary_value(const femu_value_t *v) {
  return v->kind != FEMU_VAL_NULL && !(v->kind == FEMU_VAL_DOUBLE && v->u.double_val != v->u.double_val);
}

/* `conjunction_atoms`: the field filters of a conjunction (nested ands included). */
static bool fsi_conjunction_atoms(const fsi_filter_t *f, const fsi_filter_t **atoms, size_t *n, size_t cap) {
  if (f->kind == FSI_FIELD) {
    if (*n >= cap) return false;
    atoms[(*n)++] = f;
    return true;
  }
  if (f->kind == FSI_AND) {
    for (size_t i = 0U; i < f->n; i++) {
      if (!fsi_conjunction_atoms(f->kids[i], atoms, n, cap)) return false;
    }
    return true;
  }
  return false;
}

static bool fsi_count_only(const fsi_agg_t *aggs, size_t nagg) { return nagg == 1U && aggs[0].kind == FSI_AGG_COUNT && !aggs[0].has_up_to; }

/* `recorded_merge_shape`. */
static fsi_rmerge_t fsi_recorded_merge_shape(fsi_ctx_t *c, const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                             size_t nagg) {
  bool count = false;
  if (aggregation && nagg > 0U) {
    if (!fsi_count_only(aggs, nagg)) return RM_NONE;
    count = true;
  }
  if (q->filter == NULL) return RM_NONE;
  size_t cap = fsi_filter_leaves(q->filter) + 1U;
  const fsi_filter_t **atoms = (const fsi_filter_t **)femu_arena_alloc(c->arena, cap * sizeof(fsi_filter_t *));
  const fsi_path_t **eq = (const fsi_path_t **)femu_arena_alloc(c->arena, cap * sizeof(fsi_path_t *));
  bool *eq_array = (bool *)femu_arena_alloc(c->arena, cap * sizeof(bool));
  if (atoms == NULL || eq == NULL || eq_array == NULL) {
    c->oom = true;
    return RM_NONE;
  }
  size_t natoms = 0U;
  if (!fsi_conjunction_atoms(q->filter, atoms, &natoms, cap)) return RM_NONE;
  size_t neq = 0U;
  const fsi_path_t *member = NULL;
  bool any = false;
  for (size_t i = 0U; i < natoms; i++) {
    const fsi_filter_t *a = atoms[i];
    if (fsi_is_name(a->path) || !fsi_ordinary_value(a->value)) return RM_NONE;
    if (a->op == OP_EQ) {
      if (fsi_list_has(eq, neq, a->path)) return RM_NONE;
      eq_array[neq] = a->value->kind == FEMU_VAL_ARRAY;
      eq[neq++] = a->path;
    } else if (a->op == OP_AC) {
      if (member != NULL) return RM_NONE;
      member = a->path;
      any = false;
    } else if (a->op == OP_ACA && a->value->kind == FEMU_VAL_ARRAY && a->value->u.array_val.count == 1U &&
               fsi_ordinary_value(&a->value->u.array_val.items[0])) {
      if (member != NULL) return RM_NONE;
      member = a->path;
      any = true;
    } else {
      return RM_NONE;
    }
  }
  /* The explicit order: none, or `__name__` alone. 0 none, 1 ascending, 2 descending. */
  int explicit_name = 0;
  if (q->norder == 1U && fsi_is_name(q->order[0].path)) {
    explicit_name = q->order[0].desc ? 2 : 1;
  } else if (q->norder != 0U) {
    return RM_NONE;
  }
  bool group = q->group;
  if (member == NULL) {
    return (!group && !count && neq == 2U && explicit_name == 1) ? RM_REVERSE_AUTOMATIC : RM_NONE;
  }
  if (neq == 0U) return RM_NONE;
  for (size_t i = 0U; i < neq; i++) {
    if (!fsi_path_eq(eq[i], member)) continue;
    if (!eq_array[i] || group || count || any) return RM_NONE;
    if (explicit_name == 1 && (neq == 1U || neq == 2U)) return RM_SHARED_ASCENDING;
    if (explicit_name == 2 && neq == 2U) return RM_SHARED_ARRAY_PATH;
    return RM_NONE;
  }
  if (explicit_name == 2 && !count) {
    if (!group && !any && neq == 1U) return RM_DESCENDING_MEMBER;
    if (!group && !any && neq == 3U) return RM_DESCENDING_TRIPLE;
    if (group && !any && neq == 2U) return RM_GROUP_DESCENDING_PAIR;
    if ((!group && !any) || (group && !any && neq == 1U) || (!group && any && neq == 1U)) return RM_DESCENDING;
    return RM_NONE;
  }
  if (explicit_name == 0 && !count && !any && neq == 2U) return RM_CARRIER_OR_REVERSE_AUTOMATIC;
  if (group) return RM_NONE;
  if (explicit_name == 0 && count && !any && neq == 2U) return RM_COUNT_PAIR;
  if (explicit_name == 0 && any && !count && neq == 2U) return RM_CARRIER;
  if (count || any) return RM_NONE;
  if (explicit_name == 1 && neq == 1U) return RM_REVERSE_AUTOMATIC;
  return RM_CARRIER;
}

static const fsi_path_t *fsi_ordinary_equality_field(const fsi_filter_t *f) {
  if (f->kind == FSI_FIELD && f->op == OP_EQ && !fsi_is_name(f->path) && fsi_ordinary_value(f->value)) return f->path;
  return NULL;
}

/* `recorded_equality_refusal`. */
static fsi_eq_refusal_t fsi_recorded_equality_refusal(const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                                      size_t nagg) {
  bool no_aggs = !aggregation || nagg == 0U;
  if (q->filter == NULL && !q->group && no_aggs && q->norder == 2U && !fsi_is_name(q->order[0].path) && !q->order[0].desc &&
      fsi_is_name(q->order[1].path) && q->order[1].desc) {
    return ER_ORDERED_GROUP_COMPOSITE;
  }
  if (q->filter == NULL) return ER_NONE;
  bool name_only = true;
  for (size_t i = 0U; i < q->norder; i++) name_only &= fsi_is_name(q->order[i].path);
  const fsi_path_t *field = fsi_ordinary_equality_field(q->filter);
  if (field != NULL) {
    if (no_aggs && name_only) return ER_EITHER_NAME;
    if (!no_aggs && fsi_count_only(aggs, nagg) && name_only) return ER_DESCENDING_NAME;
    if (no_aggs && q->norder == 1U && fsi_path_eq(q->order[0].path, field) && q->order[0].desc) return ER_DESCENDING_NAME;
    if (no_aggs && q->norder == 2U && fsi_path_eq(q->order[0].path, field) && fsi_is_name(q->order[1].path)) {
      return ER_DESCENDING_NAME;
    }
    return ER_NONE;
  }
  if (!name_only || !no_aggs) return ER_NONE;
  const fsi_filter_t *f = q->filter;
  bool recorded = false;
  if (f->kind == FSI_FIELD && f->op == OP_IN && f->value->kind == FEMU_VAL_ARRAY) {
    recorded = !fsi_is_name(f->path) && f->value->u.array_val.count == 1U && fsi_ordinary_value(&f->value->u.array_val.items[0]);
  } else if (f->kind == FSI_UNARY && f->op == UOP_NULL) {
    recorded = !fsi_is_name(f->path);
  } else if (f->kind == FSI_OR && f->n == 2U) {
    const fsi_path_t *l = fsi_ordinary_equality_field(f->kids[0]);
    const fsi_path_t *r = fsi_ordinary_equality_field(f->kids[1]);
    recorded = l != NULL && r != NULL && fsi_path_eq(l, r);
  }
  return recorded ? ER_DESCENDING_NAME : ER_NONE;
}

/* --- The recorded decisions --- */

typedef enum { DD_SCAN_INDEX = 0, DD_SCAN_MERGE, DD_ASSUMED, DD_MISSING } fsi_dd_kind_t;

typedef struct {
  fsi_dd_kind_t kind;
  const fsi_index_t *index; /* SCAN_INDEX, ASSUMED, MISSING */
  fsi_members_t members;    /* SCAN_MERGE */
} fsi_dd_t;

typedef struct {
  const fsi_set_t *set;
  femu_slice_t collection;
  bool group;
  femu_fs_index_policy_t policy;
} fsi_env_t;

static bool fsi_production_rules(femu_fs_index_policy_t p)
  _ensures(return == (p != 2))
{
  return p != FEMU_FS_INDEX_POLICY_EMULATOR; }
static bool fsi_assumes_missing(femu_fs_index_policy_t p)
  _ensures(return == (p != 0))
{
  return p != FEMU_FS_INDEX_POLICY_PRODUCTION; }

/* `unserved`. */
static fsi_dd_t fsi_unserved(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e) {
  fsi_dd_t d;
  memset(&d, 0, sizeof(d));
  d.kind = fsi_assumes_missing(e->policy) ? DD_ASSUMED : DD_MISSING;
  d.index = fsi_required_index(c, r, e->collection, e->group);
  return d;
}

/* `decide_disjunct_base`. */
static fsi_dd_t fsi_decide_base(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e) {
  fsi_dd_t d;
  memset(&d, 0, sizeof(d));
  fsi_index_t *autom = fsi_automatic_index(c, r, e->set, e->collection, e->group);
  if (autom != NULL) {
    d.kind = DD_SCAN_INDEX;
    d.index = autom;
    return d;
  }
  for (size_t i = 0U; i < e->set->ncomp; i++) {
    if (fsi_composite_serves(e->set->comp[i], r, e->collection, e->group)) {
      d.kind = DD_SCAN_INDEX;
      d.index = e->set->comp[i];
      return d;
    }
  }
  if (fsi_production_rules(e->policy) && fsi_merged_indexes(c, r, e->set, e->collection, e->group, &d.members)) {
    d.kind = DD_SCAN_MERGE;
    return d;
  }
  return fsi_unserved(c, r, e);
}

/* The composites of the collection, in catalog order. */
#define FSI_FOR_COLLECTION(e, i, ix)                                                                                    \
  for (size_t i = 0U; i < (e)->set->ncomp; i++)                                                                         \
    for (const fsi_index_t *ix = (e)->set->comp[i]; ix != NULL && femu_slice_eq(ix->group, (e)->collection); ix = NULL)

/* `refuses_single_equality`. */
static bool fsi_refuses_single_equality(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, fsi_shape_t shape,
                                        const fsi_index_t *base) {
  bool requested_desc = fsi_requested_name_desc(r);
  if (!e->group && requested_desc &&
      (shape.eq_refusal == ER_EITHER_NAME || shape.eq_refusal == ER_ORDERED_GROUP_COMPOSITE) && base->n == 2U &&
      base->f[0].mode == FEMU_FS_INDEX_ASCENDING && fsi_is_name(base->f[1].path) &&
      base->f[1].mode == FEMU_FS_INDEX_DESCENDING && fsi_is_exempt(e->set, e->collection, base->f[0].path, false) && base->cg) {
    FSI_FOR_COLLECTION(e, i, ix) {
      if (fsi_composite_serves(ix, r, e->collection, e->group) && !fsi_index_eq(ix, base)) return false;
    }
    return true;
  }
  bool recorded = (requested_desc && shape.eq_refusal != ER_NONE) || (!requested_desc && shape.eq_refusal == ER_EITHER_NAME);
  if (!recorded || r->neq != 1U || r->contains != NULL) return false;
  for (size_t i = 0U; i < r->norder; i++) {
    if (!fsi_is_name(r->order[i].path)) return false;
  }
  if (base->n == 0U || base->f[0].mode == fsi_mode_for(requested_desc)) return false;
  const fsi_index_t *autom = fsi_automatic_index(c, r, e->set, e->collection, e->group);
  if (autom == NULL || !fsi_index_eq(autom, base)) return false;
  for (size_t i = 0U; i < e->set->ncomp; i++) {
    if (fsi_composite_serves(e->set->comp[i], r, e->collection, e->group)) return false;
  }
  return true;
}

/* `RelevantConfiguration::for_fields(..).matches(..)`. */
static bool fsi_catalog_matches(const fsi_env_t *e, const fsi_path_t *const *fields, size_t nfields,
                                const fsi_index_t *const *composites, size_t ncomposites, const fsi_modes_t *modes) {
  size_t actual = 0U;
  FSI_FOR_COLLECTION(e, i, ix) {
    (void)ix;
    actual++;
  }
  if (actual != ncomposites) return false;
  for (size_t k = 0U; k < ncomposites; k++) {
    bool found = false;
    FSI_FOR_COLLECTION(e, i, ix) {
      if (fsi_index_eq(ix, composites[k])) found = true;
    }
    if (!found) return false;
  }
  for (size_t f = 0U; f < nfields; f++) {
    fsi_modes_t have = fsi_single_field_modes(e->set, e->collection, fields[f]);
    if (have.n != modes[f].n) return false;
    for (size_t k = 0U; k < modes[f].n; k++) {
      if (!fsi_modes_have(have, modes[f].m[k].group, modes[f].m[k].mode, modes[f].m[k].dimension)) return false;
    }
  }
  return true;
}

typedef enum { RO_NO_CARRIER = 0, RO_UNAVAILABLE, RO_MEMBERS, RO_MEMBERS_FOR_UNSERVED } fsi_ro_kind_t;

/* `recorded_merge_outcome`. */
static fsi_ro_kind_t fsi_recorded_merge_outcome(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, bool group,
                                                fsi_members_t *out) {
  const fsi_path_t *contains = r->contains;
  bool name_only = true;
  for (size_t i = 0U; i < r->norder; i++) name_only &= fsi_is_name(r->order[i].path);
  if (contains == NULL || r->neq == 0U || r->eq_ordered || !name_only) return RO_UNAVAILABLE;
  bool name_desc = fsi_requested_name_desc(r);
  femu_fs_index_mode_t name_mode = fsi_mode_for(name_desc);
  const fsi_path_t **fields = fsi_sorted_eq(c, r);
  if (fields == NULL || !fsi_members_alloc(c, out, r->neq + 1U)) return RO_UNAVAILABLE;
  /* `automatic`: the enabled automatic index of a field in a mode. */
#define FSI_AUTOMATIC(field, mode)                                                                                        \
  ((!fsi_is_exempt(e->set, e->collection, (field), group) && fsi_has_mode(e->set, e->collection, (field), group, (mode), 0U)) \
       ? fsi_single_field_index(c, e->collection, group, (field), (mode), name_mode)                                       \
       : NULL)
  /* Covered equality fields; the contains cover is always part of `covered`. */
  const fsi_path_t **covered = (const fsi_path_t **)femu_arena_alloc(c->arena, (r->neq + 1U) * sizeof(fsi_path_t *));
  if (covered == NULL) {
    c->oom = true;
    return RO_UNAVAILABLE;
  }
  size_t ncovered = 0U;
  if (name_desc) {
    const fsi_index_t *first = FSI_AUTOMATIC(contains, FEMU_FS_INDEX_CONTAINS);
    if (first == NULL) return RO_UNAVAILABLE;
    out->ix[out->n++] = first;
  } else {
    const fsi_index_t *carrier = NULL;
    size_t carrier_served = 0U;
    bool unqualified = false;
    FSI_FOR_COLLECTION(e, i, ix) {
      size_t served = 0U;
      while (served < ix->n && fsi_list_has(r->eq, r->neq, ix->f[served].path) && fsi_mode_ordered(ix->f[served].mode)) served++;
      if (served == 0U || served >= ix->n || !fsi_path_eq(ix->f[served].path, contains) ||
          ix->f[served].mode != FEMU_FS_INDEX_CONTAINS) {
        continue;
      }
      fsi_req_t sub;
      memset(&sub, 0, sizeof(sub));
      const fsi_path_t **sub_eq = (const fsi_path_t **)femu_arena_alloc(c->arena, served * sizeof(fsi_path_t *));
      if (sub_eq == NULL) {
        c->oom = true;
        return RO_UNAVAILABLE;
      }
      for (size_t k = 0U; k < served; k++) sub_eq[k] = ix->f[k].path;
      sub.eq = sub_eq;
      sub.neq = served;
      sub.contains = contains;
      sub.order = r->order;
      sub.norder = r->norder;
      bool ascending_prefix = true;
      for (size_t k = 0U; k < served; k++) ascending_prefix &= ix->f[k].mode == FEMU_FS_INDEX_ASCENDING;
      if (ix->cg || !ascending_prefix || !fsi_composite_serves(ix, &sub, e->collection, false)) {
        unqualified = true;
        continue;
      }
      if (carrier != NULL) return RO_UNAVAILABLE;
      carrier = ix;
      carrier_served = served;
    }
    if (carrier == NULL) return unqualified ? RO_UNAVAILABLE : RO_NO_CARRIER;
    out->ix[out->n++] = carrier;
    for (size_t k = 0U; k < carrier_served; k++) {
      if (!fsi_list_has(covered, ncovered, carrier->f[k].path)) covered[ncovered++] = carrier->f[k].path;
    }
    for (size_t k = 0U; k < r->neq; k++) {
      if (!fsi_list_has(covered, ncovered, fields[k])) {
        const fsi_index_t *m = FSI_AUTOMATIC(fields[k], name_mode);
        if (m == NULL) return RO_UNAVAILABLE;
        covered[ncovered++] = fields[k];
        out->ix[out->n++] = m;
      }
    }
    return unqualified ? RO_MEMBERS_FOR_UNSERVED : RO_MEMBERS;
  }
  for (size_t k = 0U; k < r->neq; k++) {
    if (!fsi_list_has(covered, ncovered, fields[k])) {
      const fsi_index_t *m = FSI_AUTOMATIC(fields[k], name_mode);
      if (m == NULL) return RO_UNAVAILABLE;
      covered[ncovered++] = fields[k];
      out->ix[out->n++] = m;
    }
  }
#undef FSI_AUTOMATIC
  return RO_MEMBERS;
}

static fsi_index_t *fsi_carrier(fsi_ctx_t *c, femu_slice_t collection, bool cg, const fsi_path_t *field,
                                femu_fs_index_mode_t mode, const fsi_path_t *contains) {
  fsi_index_t *ix = fsi_index_new(collection, cg, 3U, c->arena);
  if (ix == NULL) {
    c->oom = true;
    return NULL;
  }
  fsi_index_push(ix, field, mode, 0U);
  fsi_index_push(ix, contains, FEMU_FS_INDEX_CONTAINS, 0U);
  return ix;
}

/* `recorded_merge`. */
static bool fsi_recorded_merge(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, fsi_rmerge_t kase, fsi_members_t *out) {
  if (kase == RM_GROUP_DESCENDING_PAIR || kase == RM_SHARED_ARRAY_PATH || kase == RM_SHARED_ASCENDING ||
      kase == RM_REVERSE_AUTOMATIC) {
    return false;
  }
  const fsi_path_t *contains = r->contains;
  if (contains == NULL) return false;
  bool group = e->group;
  static const femu_fs_sf_mode_t k_both_asc[2] = {{false, FEMU_FS_INDEX_ASCENDING, 0U}, {true, FEMU_FS_INDEX_ASCENDING, 0U}};
  const fsi_modes_t none = {0U, NULL};
  const fsi_modes_t builtin = {3U, k_builtin_modes};
  if (kase == RM_DESCENDING_MEMBER) {
    const fsi_path_t *equality = r->eq[0];
    const fsi_index_t *member =
        fsi_single_field_index(c, e->collection, false, equality, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_DESCENDING);
    if (member == NULL) return false;
    const fsi_path_t *fields[3] = {equality, contains, fsi_name_path()};
    const fsi_modes_t modes[3] = {none, builtin, builtin};
    if (fsi_catalog_matches(e, fields, 3U, &member, 1U, modes)) {
      if (!fsi_members_alloc(c, out, 2U)) return false;
      out->ix[out->n++] =
          fsi_single_field_index(c, e->collection, false, contains, FEMU_FS_INDEX_CONTAINS, FEMU_FS_INDEX_DESCENDING);
      out->ix[out->n++] = member;
      return !c->oom;
    }
  }
  if (kase == RM_CARRIER_OR_REVERSE_AUTOMATIC || kase == RM_COUNT_PAIR) {
    if (r->neq != 2U) return false;
    const fsi_path_t *e1 = r->eq[0];
    const fsi_path_t *e2 = r->eq[1];
    fsi_index_t *asc = fsi_carrier(c, e->collection, false, e1, FEMU_FS_INDEX_ASCENDING, contains);
    fsi_index_t *second = fsi_carrier(c, e->collection, false, e2, FEMU_FS_INDEX_ASCENDING, contains);
    if (asc == NULL || second == NULL) return false;
    const fsi_path_t *fields[3] = {e1, e2, contains};
    const fsi_modes_t empty3[3] = {none, none, none};
    const fsi_index_t *pair[2] = {asc, second};
    if (!group && fsi_catalog_matches(e, fields, 3U, pair, 2U, empty3)) {
      if (!fsi_members_alloc(c, out, 2U)) return false;
      out->ix[out->n++] = second;
      out->ix[out->n++] = asc;
      return true;
    }
    if (kase == RM_CARRIER_OR_REVERSE_AUTOMATIC) {
      fsi_index_t *desc = fsi_carrier(c, e->collection, false, e1, FEMU_FS_INDEX_DESCENDING, contains);
      fsi_index_t *group_carrier = fsi_carrier(c, e->collection, true, e1, FEMU_FS_INDEX_ASCENDING, contains);
      fsi_index_t *remainder =
          fsi_single_field_index(c, e->collection, group, e2, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING);
      if (desc == NULL || group_carrier == NULL || remainder == NULL) return false;
      const fsi_modes_t modes[3] = {none, builtin, none};
      const fsi_index_t *asc_desc[2] = {asc, desc};
      const fsi_index_t *desc_only = desc;
      if (!group && (fsi_catalog_matches(e, fields, 3U, asc_desc, 2U, modes) ||
                     fsi_catalog_matches(e, fields, 3U, &desc_only, 1U, modes))) {
        fsi_index_push(desc, fsi_name_path(), FEMU_FS_INDEX_ASCENDING, 0U);
        if (!fsi_members_alloc(c, out, 2U)) return false;
        out->ix[out->n++] = desc;
        out->ix[out->n++] = remainder;
        return true;
      }
      const fsi_modes_t group_modes[3] = {none, {2U, k_both_asc}, none};
      const fsi_index_t *gc = group_carrier;
      if (fsi_catalog_matches(e, fields, 3U, &gc, 1U, group_modes)) {
        if (!fsi_members_alloc(c, out, 2U)) return false;
        out->ix[out->n++] = group_carrier;
        out->ix[out->n++] = remainder;
        return true;
      }
    }
    if (group) return false;
  }
  fsi_ro_kind_t k = fsi_recorded_merge_outcome(c, r, e, group, out);
  return k == RO_MEMBERS || k == RO_MEMBERS_FOR_UNSERVED;
}

static bool fsi_members_eq(const fsi_members_t *a, const fsi_members_t *b) {
  if (a->n != b->n) return false;
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_index_eq(a->ix[i], b->ix[i])) return false;
  }
  return true;
}

/* `recorded_plan`. */
static bool fsi_recorded_plan(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, fsi_rmerge_t kase, const fsi_members_t *base,
                              fsi_members_t *out) {
  femu_fs_index_mode_t name_mode = fsi_mode_for(fsi_requested_name_desc(r));
  const fsi_path_t **fields = fsi_sorted_eq(c, r);
  fsi_members_t ordered;
  if (fields == NULL || !fsi_members_alloc(c, &ordered, r->neq + 2U)) return false;
  for (size_t i = 0U; i < r->neq; i++) {
    ordered.ix[ordered.n++] = fsi_single_field_index(c, e->collection, false, fields[i], name_mode, name_mode);
  }
  if (c->oom) return false;
  if (kase == RM_SHARED_ARRAY_PATH || kase == RM_SHARED_ASCENDING) {
    if (r->neq != 2U || r->contains == NULL) return false;
    if (!fsi_members_eq(&ordered, base) ||
        !fsi_has_mode(e->set, e->collection, r->contains, false, FEMU_FS_INDEX_CONTAINS, 0U)) {
      return false;
    }
    /* Stable sort by "is the array field" (false first). */
    fsi_members_t sorted;
    if (!fsi_members_alloc(c, &sorted, ordered.n + 1U)) return false;
    sorted.ix[sorted.n++] =
        fsi_single_field_index(c, e->collection, false, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode);
    for (int pass = 0; pass < 2; pass++) {
      for (size_t i = 0U; i < ordered.n; i++) {
        bool is_array = fsi_path_eq(ordered.ix[i]->f[0].path, r->contains);
        if (is_array == (pass == 1)) sorted.ix[sorted.n++] = ordered.ix[i];
      }
    }
    *out = sorted;
    return !c->oom;
  }
  if (kase == RM_REVERSE_AUTOMATIC || kase == RM_CARRIER_OR_REVERSE_AUTOMATIC) {
    if (r->contains != NULL) {
      ordered.ix[ordered.n++] =
          fsi_single_field_index(c, e->collection, false, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode);
    }
    if (c->oom || !fsi_members_eq(&ordered, base)) return false;
    if (kase == RM_CARRIER_OR_REVERSE_AUTOMATIC) {
      fsi_members_t members;
      fsi_ro_kind_t k = fsi_recorded_merge_outcome(c, r, e, false, &members);
      if (k == RO_UNAVAILABLE || k == RO_MEMBERS_FOR_UNSERVED) return false;
      if (k == RO_MEMBERS) {
        *out = members;
        return true;
      }
    }
    for (size_t i = 0U, j = ordered.n; i < j / 2U; i++) {
      const fsi_index_t *t = ordered.ix[i];
      ordered.ix[i] = ordered.ix[j - 1U - i];
      ordered.ix[j - 1U - i] = t;
    }
    *out = ordered;
    return true;
  }
  return false;
}

/* `decide_disjunct`. */
static fsi_dd_t fsi_decide_disjunct(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, fsi_shape_t shape) {
  fsi_dd_t base = fsi_decide_base(c, r, e);
  if (c->oom || !fsi_production_rules(e->policy)) return base;
  if (base.kind == DD_SCAN_INDEX && fsi_refuses_single_equality(c, r, e, shape, base.index)) return fsi_unserved(c, r, e);
  if (shape.merge == RM_NONE) return base;
  bool missing = base.kind == DD_MISSING || base.kind == DD_ASSUMED;
  if (r->contains != NULL) {
    const fsi_path_t *array = r->contains;
    bool array_first = false;
    if (shape.merge == RM_DESCENDING_MEMBER && r->neq == 1U && fsi_is_exempt(e->set, e->collection, r->eq[0], false) &&
        fsi_is_exempt(e->set, e->collection, array, false)) {
      array_first = base.kind == DD_SCAN_INDEX;
      FSI_FOR_COLLECTION(e, i, ix) {
        if (fsi_composite_serves(ix, r, e->collection, false) && !(!ix->cg && ix->n == 2U)) array_first = false;
      }
    } else if (shape.merge == RM_SHARED_ASCENDING) {
      array_first = true;
      for (size_t i = 0U; i < r->neq && array_first; i++) {
        fsi_modes_t m = fsi_single_field_modes(e->set, e->collection, r->eq[i]);
        size_t coll = 0U;
        femu_fs_index_mode_t only = FEMU_FS_INDEX_ASCENDING;
        for (size_t k = 0U; k < m.n; k++) {
          if (!m.m[k].group) {
            coll++;
            only = m.m[k].mode;
          }
        }
        bool is_array = fsi_path_eq(r->eq[i], array);
        array_first = coll == 1U && (is_array ? only == FEMU_FS_INDEX_CONTAINS : fsi_mode_ordered(only));
      }
      FSI_FOR_COLLECTION(e, i, ix) {
        for (size_t k = 0U; k < ix->n; k++) {
          if (fsi_path_eq(ix->f[k].path, array)) array_first = false;
        }
      }
    } else if (shape.merge == RM_REVERSE_AUTOMATIC && r->neq == 1U && missing) {
      if (fsi_is_exempt(e->set, e->collection, r->eq[0], false) &&
          fsi_has_mode(e->set, e->collection, array, false, FEMU_FS_INDEX_CONTAINS, 0U)) {
        const fsi_index_t *want =
            fsi_single_field_index(c, e->collection, false, r->eq[0], FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_DESCENDING);
        for (size_t i = 0U; want != NULL && i < e->set->ncomp && !array_first; i++) {
          array_first = fsi_index_eq(e->set->comp[i], want);
        }
      }
    } else if ((shape.merge == RM_GROUP_DESCENDING_PAIR || shape.merge == RM_DESCENDING_TRIPLE) && missing) {
      if (fsi_is_exempt(e->set, e->collection, array, e->group)) {
        FSI_FOR_COLLECTION(e, i, ix) {
          if (ix->n == 0U || array_first) continue;
          const fsi_field_t *member = &ix->f[ix->n - 1U];
          size_t prefix = ix->n - 1U;
          bool ok = ix->cg == e->group && fsi_path_eq(member->path, array) && member->mode == FEMU_FS_INDEX_CONTAINS &&
                    prefix + 1U == r->neq;
          for (size_t k = 0U; ok && k < prefix; k++) {
            ok = ix->f[k].mode == FEMU_FS_INDEX_ASCENDING && fsi_list_has(r->eq, r->neq, ix->f[k].path) &&
                 fsi_is_exempt(e->set, e->collection, ix->f[k].path, e->group);
          }
          bool other = false;
          for (size_t k = 0U; ok && k < r->neq && !other; k++) {
            bool in_prefix = false;
            for (size_t p = 0U; p < prefix; p++) in_prefix |= fsi_path_eq(ix->f[p].path, r->eq[k]);
            other = !in_prefix && fsi_has_mode(e->set, e->collection, r->eq[k], e->group, FEMU_FS_INDEX_ASCENDING, 0U);
          }
          array_first = ok && other;
        }
      }
    }
    if (array_first) {
      fsi_dd_t d = fsi_unserved(c, r, e);
      if (d.index != NULL) {
        fsi_index_t *rot = fsi_index_copy(d.index, 0U, c->arena);
        if (rot == NULL) {
          c->oom = true;
          return d;
        }
        /* `fields[..=neq].rotate_right(1)`: the array field first. */
        fsi_field_t last = rot->f[r->neq];
        memmove(&rot->f[1], &rot->f[0], r->neq * sizeof(fsi_field_t));
        rot->f[0] = last;
        d.index = rot;
      }
      return d;
    }
  }
  fsi_members_t members;
  bool have = false;
  if (missing) {
    have = fsi_recorded_merge(c, r, e, shape.merge, &members);
  } else if (base.kind == DD_SCAN_MERGE && !e->group) {
    have = fsi_recorded_plan(c, r, e, shape.merge, &base.members, &members);
  }
  if (have && !c->oom) {
    fsi_dd_t d;
    memset(&d, 0, sizeof(d));
    d.kind = DD_SCAN_MERGE;
    d.members = members;
    return d;
  }
  return base;
}

/* --- Vector search (`required_vector_index`, `decide_nearest_disjunct`) --- */

static fsi_dd_t fsi_decide_nearest(fsi_ctx_t *c, const fsi_conj_t *d, const fsi_order_t *eff, size_t neff,
                                   const fsi_query_t *q, const fsi_env_t *e) {
  fsi_dd_t out;
  memset(&out, 0, sizeof(out));
  fsi_req_t r;
  if (!fsi_requirement_for(c, d, eff, neff, 0U, &r)) return out;
  fsi_index_t *req = fsi_index_new(e->collection, e->group, r.neq + r.norder + 2U, c->arena);
  const fsi_path_t **eq = fsi_sorted_eq(c, &r);
  if (req == NULL || eq == NULL) {
    c->oom = true;
    return out;
  }
  for (size_t i = 0U; i < r.neq; i++) {
    if (!fsi_path_eq(eq[i], q->vector_field)) fsi_index_push(req, eq[i], FEMU_FS_INDEX_ASCENDING, 0U);
  }
  if (r.contains != NULL && !fsi_path_eq(r.contains, q->vector_field)) fsi_index_push(req, r.contains, FEMU_FS_INDEX_CONTAINS, 0U);
  for (size_t i = 0U; i < r.norder; i++) {
    if (!fsi_is_name(r.order[i].path) && !fsi_path_eq(r.order[i].path, q->vector_field)) {
      fsi_index_push(req, r.order[i].path, fsi_mode_for(r.order[i].desc), 0U);
    }
  }
  fsi_index_push(req, q->vector_field, FEMU_FS_INDEX_VECTOR, q->dim);
  if (req->n == 1U && fsi_has_mode(e->set, e->collection, q->vector_field, e->group, FEMU_FS_INDEX_VECTOR, q->dim)) {
    out.kind = DD_SCAN_INDEX;
    out.index = req;
    return out;
  }
  for (size_t i = 0U; i < e->set->ncomp; i++) {
    if (fsi_index_eq(e->set->comp[i], req)) {
      out.kind = DD_SCAN_INDEX;
      out.index = e->set->comp[i];
      return out;
    }
  }
  out.kind = fsi_assumes_missing(e->policy) ? DD_ASSUMED : DD_MISSING;
  out.index = req;
  return out;
}

/* --- Reading the query --- */

static bool fsi_read_query(fsi_ctx_t *c, const femu_structured_query_t *src, fsi_query_t *q) {
  memset(q, 0, sizeof(*q));
  q->collection = src->collection_id;
  q->group = src->all_descendants;
  if (src->where != NULL) {
    q->filter = fsi_canonicalize(c, src->where, 0U);
    if (q->filter == NULL) return false;
    if (q->filter->kind == FSI_AND && q->filter->n == 0U) q->filter = NULL;
  }
  q->order = (fsi_order_t *)femu_arena_alloc(c->arena, (src->order_count + 1U) * sizeof(fsi_order_t));
  if (q->order == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < src->order_count; i++) {
    const fsi_path_t *p = fsi_path_of(src->order_by[i].field_path, c->arena);
    if (p == NULL) {
      c->unplanned = true;
      return false;
    }
    q->order[q->norder].path = p;
    q->order[q->norder].desc = src->order_by[i].descending;
    q->norder++;
  }
  if (src->find_nearest.present) {
    q->nearest = true;
    q->vector_field = fsi_path_of(src->find_nearest.vector_field, c->arena);
    if (q->vector_field == NULL || src->find_nearest.query_dim_count == 0U ||
        src->find_nearest.query_dim_count > FEMU_MAX_VECTOR_DIMENSIONS) {
      c->unplanned = true;
      return false;
    }
    q->dim = (uint32_t)src->find_nearest.query_dim_count;
  }
  return true;
}

/* `normalize_aggregation_query`: the inequality and aggregated fields join the explicit order. */
static bool fsi_normalize_aggregation(fsi_ctx_t *c, const fsi_query_t *q, const fsi_agg_t *aggs, size_t nagg, fsi_query_t *out) {
  *out = *q;
  fsi_paths_t ineq;
  if (!fsi_inequality_fields(c, q, &ineq)) return false;
  fsi_paths_t fields;
  fields.n = 0U;
  fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, (nagg + 1U) * sizeof(fsi_path_t *));
  out->order = (fsi_order_t *)femu_arena_alloc(c->arena, (q->norder + ineq.n + nagg + 1U) * sizeof(fsi_order_t));
  if (fields.p == NULL || out->order == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < nagg; i++) {
    if (aggs[i].kind != FSI_AGG_COUNT) fsi_paths_insert(&fields, aggs[i].path);
  }
  memcpy(out->order, q->order, q->norder * sizeof(fsi_order_t));
  out->norder = q->norder;
  bool desc = q->norder > 0U && q->order[q->norder - 1U].desc;
  for (size_t pass = 0U; pass < 2U; pass++) {
    const fsi_paths_t *list = pass == 0U ? &ineq : &fields;
    for (size_t i = 0U; i < list->n; i++) {
      const fsi_path_t *f = list->p[i];
      bool present = false;
      for (size_t k = 0U; k < out->norder; k++) present |= fsi_path_eq(out->order[k].path, f);
      if (fsi_is_name(f) || present) continue;
      out->order[out->norder].path = f;
      out->order[out->norder].desc = desc;
      out->norder++;
    }
  }
  return true;
}

/* --- Production's display order for the console link (`observation_2a_suggestion`) --- */

static bool fsi_recorded_array_suggestion(const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs, size_t nagg,
                                          const fsi_index_t *req) {
  /* fields = [equalities..., contains, name] */
  size_t nfields = req->n - 1U;
  if (nfields == 0U) return false;
  const fsi_field_t *contains = &req->f[nfields - 1U];
  size_t neq = nfields - 1U;
  femu_fs_index_mode_t name_mode = req->f[req->n - 1U].mode;
  if (contains->mode != FEMU_FS_INDEX_CONTAINS) return false;
  for (size_t i = 0U; i < neq; i++) {
    if (req->f[i].mode != FEMU_FS_INDEX_ASCENDING) return false;
  }
  for (size_t i = 0U; i < q->norder; i++) {
    if (!fsi_is_name(q->order[i].path)) return false;
  }
  bool no_aggs = !aggregation || nagg == 0U;
  bool count = !no_aggs && fsi_count_only(aggs, nagg);
  size_t lo, hi;
  if (!req->cg && name_mode == FEMU_FS_INDEX_DESCENDING && (no_aggs || count)) {
    lo = 2U;
    hi = 2U;
  } else if (req->cg && name_mode == FEMU_FS_INDEX_ASCENDING && no_aggs) {
    lo = 1U;
    hi = 2U;
  } else {
    return false;
  }
  if (q->filter == NULL || q->filter->kind != FSI_AND) return false;
  const fsi_filter_t *f = q->filter;
  if (neq < lo || neq > hi || f->n != neq + 1U) return false;
  bool array_matches = false;
  for (size_t i = 0U; i < f->n && !array_matches; i++) {
    const fsi_filter_t *k = f->kids[i];
    if (k->kind != FSI_FIELD || !fsi_path_eq(k->path, contains->path)) continue;
    if (k->op == OP_AC) {
      array_matches = fsi_ordinary_value(k->value);
    } else if (k->op == OP_ACA && !count && neq == 2U) {
      array_matches = k->value->kind == FEMU_VAL_ARRAY && k->value->u.array_val.count == 1U &&
                      fsi_ordinary_value(&k->value->u.array_val.items[0]);
    }
  }
  if (!array_matches) return false;
  for (size_t i = 0U; i < neq; i++) {
    bool found = false;
    for (size_t k = 0U; k < f->n && !found; k++) {
      const fsi_filter_t *ch = f->kids[k];
      found = ch->kind == FSI_FIELD && ch->op == OP_EQ && fsi_path_eq(ch->path, req->f[i].path) && fsi_ordinary_value(ch->value);
    }
    if (!found) return false;
  }
  return true;
}

static const fsi_index_t *fsi_observation_2a(fsi_ctx_t *c, const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                             size_t nagg, const fsi_set_t *set, const fsi_index_t *req) {
  if (req->n == 0U || !fsi_is_name(req->f[req->n - 1U].path)) return NULL;
  const fsi_field_t *name = &req->f[req->n - 1U];
  bool no_aggs = !aggregation || nagg == 0U;
  if (req->n == 2U) {
    /* `descending_equality_suggestion` */
    const fsi_field_t *equality = &req->f[0];
    if (req->cg || !no_aggs || equality->mode != FEMU_FS_INDEX_ASCENDING || name->mode != FEMU_FS_INDEX_DESCENDING) return NULL;
    if (q->norder != 1U || !q->order[0].desc || !fsi_path_eq(q->order[0].path, equality->path)) return NULL;
    const fsi_filter_t *f = q->filter;
    if (f == NULL || f->kind != FSI_FIELD || f->op != OP_EQ || !fsi_path_eq(f->path, equality->path) ||
        !fsi_ordinary_value(f->value)) {
      return NULL;
    }
    fsi_modes_t modes = fsi_single_field_modes(set, req->group, equality->path);
    if (!fsi_modes_have(modes, false, FEMU_FS_INDEX_ASCENDING, 0U) || fsi_modes_have(modes, false, FEMU_FS_INDEX_DESCENDING, 0U)) {
      return NULL;
    }
    fsi_index_t *s = fsi_index_new(req->group, req->cg, req->n + 1U, c->arena);
    if (s == NULL) {
      c->oom = true;
      return NULL;
    }
    fsi_index_push(s, req->f[0].path, req->f[0].mode, req->f[0].dim);
    fsi_index_push(s, equality->path, FEMU_FS_INDEX_DESCENDING, 0U);
    fsi_index_push(s, req->f[1].path, req->f[1].mode, req->f[1].dim);
    return s;
  }
  if (!fsi_recorded_array_suggestion(q, aggregation, aggs, nagg, req)) return NULL;
  fsi_index_t *s = fsi_index_copy(req, 0U, c->arena);
  if (s == NULL) {
    c->oom = true;
    return NULL;
  }
  size_t nfields = req->n - 1U;
  fsi_field_t last = s->f[nfields - 1U];
  memmove(&s->f[1], &s->f[0], (nfields - 1U) * sizeof(fsi_field_t));
  s->f[0] = last;
  return s;
}

/* --- The planner --- */

static bool fsi_read_set(fsi_ctx_t *c, const femu_fs_index_set_t *src, fsi_set_t *set) {
  memset(set, 0, sizeof(*set));
  if (src == NULL) return true;
  set->comp = (const fsi_index_t **)femu_arena_alloc(c->arena, (src->composite_count + 1U) * sizeof(fsi_index_t *));
  set->over = (fsi_override_t *)femu_arena_alloc(c->arena, (src->override_count + 1U) * sizeof(fsi_override_t));
  if (set->comp == NULL || set->over == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < src->composite_count; i++) {
    const fsi_index_t *ix = fsi_index_from_def(src->composites[i], c->arena);
    if (ix == NULL) return !(c->oom = true);
    set->comp[set->ncomp++] = ix;
  }
  for (size_t i = 0U; i < src->override_count; i++) {
    const femu_fs_field_override_t *o = &src->overrides[i];
    fsi_override_t *d = &set->over[set->nover++];
    d->group = femu_slice_from_cstr(o->collection_group);
    if (o->field[0] == '\0') {
      fsi_path_t *p = (fsi_path_t *)femu_arena_alloc(c->arena, sizeof(fsi_path_t));
      if (p == NULL) return !(c->oom = true);
      p->canon = "";
      p->nseg = 0U;
      p->segs = NULL;
      d->field = p;
    } else {
      d->field = fsi_path_from_canonical(o->field, strlen(o->field), c->arena);
      if (d->field == NULL) return !(c->oom = true);
    }
    d->n = o->mode_count;
    d->modes = o->modes;
  }
  return true;
}

static bool fsi_read_aggs(fsi_ctx_t *c, const femu_aggregation_t *aggs, size_t n, fsi_agg_t **out) {
  *out = (fsi_agg_t *)femu_arena_alloc(c->arena, (n + 1U) * sizeof(fsi_agg_t));
  if (*out == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < n; i++) {
    fsi_agg_t *a = &(*out)[i];
    memset(a, 0, sizeof(*a));
    if (aggs[i].op == FEMU_AGG_COUNT) {
      a->kind = FSI_AGG_COUNT;
      a->has_up_to = aggs[i].has_up_to;
    } else {
      a->kind = aggs[i].op == FEMU_AGG_SUM ? FSI_AGG_SUM : FSI_AGG_AVG;
      a->path = fsi_path_of(aggs[i].field_path, c->arena);
      if (a->path == NULL) {
        c->unplanned = true;
        return false;
      }
    }
  }
  return true;
}

static bool fsi_put_scan(fsi_ctx_t *c, const fsi_dd_t *d, femu_fs_planned_scan_t *scan) {
  memset(scan, 0, sizeof(*scan));
  if (d->kind == DD_SCAN_MERGE) {
    scan->merge = true;
    scan->count = d->members.n;
  } else {
    scan->count = 1U;
  }
  scan->indexes = (femu_fs_index_def_t *)femu_arena_alloc(c->arena, (scan->count + 1U) * sizeof(femu_fs_index_def_t));
  if (scan->indexes == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < scan->count; i++) {
    const fsi_index_t *ix = d->kind == DD_SCAN_MERGE ? d->members.ix[i] : d->index;
    if (!fsi_index_to_def(ix, c->arena, &scan->indexes[i])) return !(c->oom = true);
  }
  return true;
}

bool femu_fs_index_plan(const femu_structured_query_t *query,
                        bool aggregation,
                        const femu_aggregation_t *aggs,
                        size_t agg_count,
                        const femu_fs_index_set_t *src_set,
                        femu_fs_index_policy_t policy,
                        femu_arena_t *arena,
                        femu_fs_plan_t *out) {
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_FS_PLAN_UNPLANNED;
  fsi_ctx_t ctx = {arena, false, false};
  fsi_ctx_t *c = &ctx;
  fsi_query_t q;
  fsi_set_t set;
  fsi_agg_t *fa = NULL;
  size_t nagg = aggregation ? agg_count : 0U;
  if (!fsi_read_query(c, query, &q) || !fsi_read_set(c, src_set, &set) || !fsi_read_aggs(c, aggs, nagg, &fa)) {
    return !c->oom;
  }
  if (q.collection.len == 0U) {
    out->kind = FEMU_FS_PLAN_KINDLESS;
    return true;
  }
  fsi_paths_t ineq;
  if (!fsi_inequality_fields(c, &q, &ineq)) return false;
  out->multiple_inequalities = ineq.n > 1U;
  /* The planned query: the execution query of an aggregation; with a vector search, its aggregated fields ordered
   * (`nearest_with_aggregation_fields`). */
  fsi_query_t plan_q = q;
  if (aggregation && !fsi_normalize_aggregation(c, &q, fa, nagg, &plan_q)) return !c->oom;
  fsi_dnf_t dnf;
  if (!fsi_query_dnf(c, &plan_q, &dnf)) return !c->oom;
  fsi_order_t *eff = NULL;
  size_t neff = 0U;
  if (!fsi_effective_order(c, &plan_q, &eff, &neff)) return false;
  fsi_env_t env = {&set, q.collection, q.group, policy};
  fsi_shape_t shape = {RM_NONE, ER_NONE};
  if (!plan_q.nearest) {
    shape.merge = fsi_recorded_merge_shape(c, &plan_q, aggregation, fa, nagg);
    shape.eq_refusal = fsi_recorded_equality_refusal(&plan_q, aggregation, fa, nagg);
  }
  out->scans = (femu_fs_planned_scan_t *)femu_arena_alloc(arena, (dnf.n + 1U) * sizeof(femu_fs_planned_scan_t));
  out->missing = (femu_fs_index_def_t *)femu_arena_alloc(arena, (dnf.n + 1U) * sizeof(femu_fs_index_def_t));
  const fsi_index_t **missing = (const fsi_index_t **)femu_arena_alloc(arena, (dnf.n + 1U) * sizeof(fsi_index_t *));
  if (c->oom || out->scans == NULL || out->missing == NULL || missing == NULL) return false;
  const fsi_index_t *first_missing = NULL;
  const fsi_index_t *first_assumed = NULL;
  bool any_merge = false;
  size_t nmissing = 0U;
  for (size_t i = 0U; i < dnf.n; i++) {
    fsi_dd_t d;
    if (plan_q.nearest) {
      d = fsi_decide_nearest(c, &dnf.d[i], eff, neff, &plan_q, &env);
    } else {
      fsi_req_t r;
      bool ok = aggregation ? fsi_requirement_for_aggregation(c, &dnf.d[i], eff, neff, fa, nagg, &r)
                            : fsi_requirement_for(c, &dnf.d[i], eff, neff, 0U, &r);
      if (!ok) return false;
      d = fsi_decide_disjunct(c, &r, &env, shape);
    }
    if (c->oom) return false;
    if (d.kind == DD_MISSING || d.kind == DD_ASSUMED) {
      bool seen = false;
      for (size_t k = 0U; k < nmissing && !seen; k++) seen = fsi_index_eq(missing[k], d.index);
      if (!seen) missing[nmissing++] = d.index;
      if (d.kind == DD_MISSING && first_missing == NULL) first_missing = d.index;
      if (d.kind == DD_ASSUMED && first_assumed == NULL) first_assumed = d.index;
    }
    any_merge |= d.kind == DD_SCAN_MERGE;
    if (d.kind != DD_MISSING) {
      fsi_dd_t scan = d;
      if (d.kind == DD_ASSUMED) scan.kind = DD_SCAN_INDEX;
      if (!fsi_put_scan(c, &scan, &out->scans[out->scan_count++])) return false;
    }
  }
  for (size_t k = 0U; k < nmissing; k++) {
    if (!fsi_index_to_def(missing[k], arena, &out->missing[k])) return false;
  }
  out->missing_count = nmissing;
  if (first_missing != NULL) {
    out->kind = FEMU_FS_PLAN_MISSING;
    out->scan_count = 0U;
    if (!fsi_index_to_def(first_missing, arena, &out->requirement)) return false;
    /* The console link: production's display order for the recorded shapes (canonical query, raw aggregations). */
    const fsi_index_t *link = plan_q.nearest ? NULL : fsi_observation_2a(c, &q, aggregation, fa, nagg, &set, first_missing);
    if (c->oom) return false;
    return fsi_index_to_def(link != NULL ? link : first_missing, arena, &out->link);
  }
  if (first_assumed != NULL) {
    out->kind = FEMU_FS_PLAN_ASSUMED;
    return fsi_index_to_def(first_assumed, arena, &out->requirement);
  }
  out->kind = any_merge ? FEMU_FS_PLAN_MERGE : FEMU_FS_PLAN_USE_INDEX;
  return true;
}

/* --- Refusal texts (`index_messages.rs`) --- */

typedef struct {
  uint8_t *p;
  size_t n, cap;
  bool oom;
} fsi_buf_t;

static void fsi_buf_put(fsi_buf_t *b, const void *data, size_t len) {
  if (b->oom) return;
  if (b->n + len > b->cap) {
    size_t cap = b->cap * 2U + len + 64U;
    uint8_t *p = (uint8_t *)realloc(b->p, cap);
    if (p == NULL) {
      b->oom = true;
      return;
    }
    b->p = p;
    b->cap = cap;
  }
  memcpy(b->p + b->n, data, len);
  b->n += len;
}

static void fsi_buf_str(fsi_buf_t *b, const char *s) { fsi_buf_put(b, s, strlen(s)); }

static void fsi_buf_byte(fsi_buf_t *b, uint8_t v) { fsi_buf_put(b, &v, 1U); }

static void fsi_buf_varint(fsi_buf_t *b, uint64_t v) {
  while (v >= 0x80U) {
    fsi_buf_byte(b, (uint8_t)(v | 0x80U));
    v >>= 7;
  }
  fsi_buf_byte(b, (uint8_t)v);
}

static const char *fsi_buf_finish(fsi_buf_t *b, femu_arena_t *arena) {
  char *out = b->oom ? NULL : (char *)femu_arena_alloc(arena, b->n + 1U);
  if (out != NULL) {
    if (b->n > 0U) memcpy(out, b->p, b->n);
    out[b->n] = '\0';
  }
  free(b->p);
  b->p = NULL;
  return out;
}

/* `google.firestore.admin.v1.Index.IndexField`, then the field 3 entry of the enclosing Index. */
static void fsi_pb_field(fsi_buf_t *b, const char *path, femu_fs_index_mode_t mode) {
  fsi_buf_t f = {NULL, 0U, 0U, false};
  size_t plen = strlen(path);
  if (plen > 0U) {
    fsi_buf_byte(&f, 0x0AU);
    fsi_buf_varint(&f, plen);
    fsi_buf_put(&f, path, plen);
  }
  if (mode == FEMU_FS_INDEX_ASCENDING || mode == FEMU_FS_INDEX_DESCENDING) {
    fsi_buf_byte(&f, 0x10U);
    fsi_buf_varint(&f, mode == FEMU_FS_INDEX_ASCENDING ? 1U : 2U);
  } else if (mode == FEMU_FS_INDEX_CONTAINS) {
    fsi_buf_byte(&f, 0x18U);
    fsi_buf_varint(&f, 1U);
  }
  fsi_buf_byte(b, 0x1AU);
  fsi_buf_varint(b, f.n);
  if (f.n > 0U) fsi_buf_put(b, f.p, f.n);
  b->oom |= f.oom;
  free(f.p);
}

/* base64url without padding of `google.firestore.admin.v1.Index { name, query_scope, fields }`. */
static void fsi_put_blob(fsi_buf_t *out, const char *name, bool cg, const femu_fs_index_def_t *fields_of, const char *one_path,
                         femu_fs_index_mode_t one_mode) {
  fsi_buf_t pb = {NULL, 0U, 0U, false};
  size_t nlen = strlen(name);
  if (nlen > 0U) {
    fsi_buf_byte(&pb, 0x0AU);
    fsi_buf_varint(&pb, nlen);
    fsi_buf_put(&pb, name, nlen);
  }
  fsi_buf_byte(&pb, 0x10U);
  fsi_buf_varint(&pb, cg ? 2U : 1U);
  if (fields_of != NULL) {
    for (size_t i = 0U; i < fields_of->field_count; i++) fsi_pb_field(&pb, fields_of->fields[i].path, fields_of->fields[i].mode);
  } else {
    fsi_pb_field(&pb, one_path, one_mode);
  }
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (size_t i = 0U; !pb.oom && i < pb.n; i += 3U) {
    uint32_t v = (uint32_t)pb.p[i] << 16;
    size_t rem = pb.n - i;
    if (rem > 1U) v |= (uint32_t)pb.p[i + 1U] << 8;
    if (rem > 2U) v |= pb.p[i + 2U];
    fsi_buf_byte(out, (uint8_t)k_b64[(v >> 18) & 63U]);
    fsi_buf_byte(out, (uint8_t)k_b64[(v >> 12) & 63U]);
    if (rem > 1U) fsi_buf_byte(out, (uint8_t)k_b64[(v >> 6) & 63U]);
    if (rem > 2U) fsi_buf_byte(out, (uint8_t)k_b64[v & 63U]);
  }
  out->oom |= pb.oom;
  free(pb.p);
}

/* The console page of a database's indexes (`console`). */
static void fsi_put_console(fsi_buf_t *b, femu_slice_t project, femu_slice_t database) {
  fsi_buf_str(b, "https://console.firebase.google.com/v1/r/project/");
  fsi_buf_put(b, project.ptr, project.len);
  if (femu_slice_eq(database, femu_slice_from_cstr("(default)"))) {
    fsi_buf_str(b, "/firestore/indexes");
  } else {
    fsi_buf_str(b, "/firestore/databases/");
    fsi_buf_put(b, database.ptr, database.len);
    fsi_buf_str(b, "/indexes");
  }
}

static char *fsi_db_name(femu_slice_t project, femu_slice_t database, const char *tail, const char *group, const char *last) {
  size_t len = 9U + project.len + 11U + database.len + strlen(tail) + strlen(group) + strlen(last) + 1U;
  char *s = (char *)malloc(len);
  if (s != NULL) {
    (void)snprintf(s, len, "projects/%.*s/databases/%.*s%s%s%s", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr, tail, group, last);
  }
  return s;
}

static bool fsi_is_name_cstr(const char *p) { return strcmp(p, "__name__") == 0; }

static const char *fsi_vector_message(femu_slice_t project, const femu_fs_index_def_t *r, femu_arena_t *arena) {
  fsi_buf_t b = {NULL, 0U, 0U, false};
  fsi_buf_str(&b,
              "Missing vector index configuration. Please create the required index with the following gcloud command: "
              "gcloud firestore indexes composite create --project=");
  fsi_buf_put(&b, project.ptr, project.len);
  fsi_buf_str(&b, " --collection-group=");
  fsi_buf_str(&b, r->collection_group);
  fsi_buf_str(&b, r->collection_group_scope ? " --query-scope=COLLECTION_GROUP " : " --query-scope=COLLECTION ");
  bool first = true;
  for (size_t i = 0U; i < r->field_count; i++) {
    const femu_fs_index_field_t *f = &r->fields[i];
    if (fsi_is_name_cstr(f->path) && f->mode != FEMU_FS_INDEX_VECTOR) continue;
    if (!first) fsi_buf_byte(&b, ' ');
    first = false;
    char head[96];
    switch (f->mode) {
      case FEMU_FS_INDEX_ASCENDING: fsi_buf_str(&b, "--field-config=order=ASCENDING,field-path="); break;
      case FEMU_FS_INDEX_DESCENDING: fsi_buf_str(&b, "--field-config=order=DESCENDING,field-path="); break;
      case FEMU_FS_INDEX_CONTAINS: fsi_buf_str(&b, "--field-config=array-config=CONTAINS,field-path="); break;
      default:
        (void)snprintf(head, sizeof(head), "--field-config=vector-config='{\"dimension\":\"%u\",\"flat\": \"{}\"}',field-path=",
                       (unsigned)f->dimension);
        fsi_buf_str(&b, head);
        break;
    }
    fsi_buf_str(&b, f->path);
  }
  return fsi_buf_finish(&b, arena);
}

static const char *const k_multiple_range_fields =
    " .\nThe query contains range and inequality filters on multiple fields, please refer to the documentation for "
    "index selection best practices: https://cloud.google.com/firestore/docs/query-data/multiple-range-fields.";

const char *femu_fs_index_missing_message(femu_slice_t project,
                                          femu_slice_t database,
                                          const femu_fs_index_def_t *r,
                                          bool multiple_inequalities,
                                          femu_arena_t *arena) {
  for (size_t i = 0U; i < r->field_count; i++) {
    if (r->fields[i].mode == FEMU_FS_INDEX_VECTOR) return fsi_vector_message(project, r, arena);
  }
  fsi_buf_t b = {NULL, 0U, 0U, false};
  /* `single_field`: one ordered or array field followed only by the `__name__` its automatic index implies. */
  bool single = false;
  if (r->field_count > 0U && !fsi_is_name_cstr(r->fields[0].path)) {
    femu_fs_index_mode_t implied =
        r->fields[0].mode == FEMU_FS_INDEX_DESCENDING ? FEMU_FS_INDEX_DESCENDING : FEMU_FS_INDEX_ASCENDING;
    single = r->field_count == 1U ||
             (r->field_count == 2U && fsi_is_name_cstr(r->fields[1].path) && r->fields[1].mode == implied);
  }
  if (single) {
    const char *path = r->fields[0].path;
    femu_fs_index_mode_t mode = r->fields[0].mode;
    const char *kind = mode == FEMU_FS_INDEX_DESCENDING ? "DESC" : (mode == FEMU_FS_INDEX_CONTAINS ? "CONTAINS" : "ASC");
    fsi_buf_str(&b, "The query requires a ");
    fsi_buf_str(&b, r->collection_group_scope ? "COLLECTION_GROUP_" : "COLLECTION_");
    fsi_buf_str(&b, kind);
    fsi_buf_str(&b, " index for collection ");
    fsi_buf_str(&b, r->collection_group);
    fsi_buf_str(&b, " and field ");
    fsi_buf_str(&b, path);
    fsi_buf_str(&b, ". You can create it here: ");
    fsi_put_console(&b, project, database);
    fsi_buf_str(&b, "?create_exemption=");
    char *name = fsi_db_name(project, database, "/collectionGroups/", r->collection_group, "/fields/");
    char *full = NULL;
    if (name != NULL) {
      size_t len = strlen(name) + strlen(path) + 1U;
      full = (char *)malloc(len);
      if (full != NULL) (void)snprintf(full, len, "%s%s", name, path);
    }
    if (full == NULL) b.oom = true;
    else fsi_put_blob(&b, full, r->collection_group_scope, NULL, path, mode);
    free(name);
    free(full);
    return fsi_buf_finish(&b, arena);
  }
  fsi_buf_str(&b, "The query requires an index. You can create it here: ");
  fsi_put_console(&b, project, database);
  fsi_buf_str(&b, "?create_composite=");
  char *name = fsi_db_name(project, database, "/collectionGroups/", r->collection_group, "/indexes/_");
  if (name == NULL) b.oom = true;
  else fsi_put_blob(&b, name, r->collection_group_scope, r, NULL, FEMU_FS_INDEX_ASCENDING);
  free(name);
  if (multiple_inequalities) fsi_buf_str(&b, k_multiple_range_fields);
  return fsi_buf_finish(&b, arena);
}

static const char *fsi_named_message(const char *head, femu_slice_t project, femu_slice_t database, const char *index_id,
                                     const femu_fs_index_def_t *r, femu_arena_t *arena) {
  fsi_buf_t b = {NULL, 0U, 0U, false};
  fsi_buf_str(&b, head);
  fsi_put_console(&b, project, database);
  fsi_buf_str(&b, "?create_composite=");
  size_t tlen = strlen(index_id) + 10U;
  char *tail = (char *)malloc(tlen);
  char *name = NULL;
  if (tail != NULL) {
    (void)snprintf(tail, tlen, "/indexes/%s", index_id);
    name = fsi_db_name(project, database, "/collectionGroups/", r->collection_group, tail);
  }
  if (name == NULL) b.oom = true;
  else fsi_put_blob(&b, name, r->collection_group_scope, r, NULL, FEMU_FS_INDEX_ASCENDING);
  free(tail);
  free(name);
  return fsi_buf_finish(&b, arena);
}

const char *femu_fs_index_building_message(femu_slice_t project,
                                           femu_slice_t database,
                                           const char *index_id,
                                           const femu_fs_index_def_t *requirement,
                                           femu_arena_t *arena) {
  return fsi_named_message(
      "The query requires an index. That index is currently building and cannot be used yet. See its status here: ",
      project, database, index_id, requirement, arena);
}

const char *femu_fs_index_deleted_message(femu_slice_t project,
                                          femu_slice_t database,
                                          const char *index_id,
                                          const femu_fs_index_def_t *requirement,
                                          femu_arena_t *arena) {
  return fsi_named_message("The query requires an index. You can create it here: ", project, database, index_id,
                           requirement, arena);
}

/* --- `with_implied_name` and the plan summary --- */

/* The fields of `d` with its implied `__name__` at `*name_at` (SIZE_MAX when it names one) in `*name_mode`. */
static void fsi_implied_name(const femu_fs_index_def_t *d, size_t *name_at, femu_fs_index_mode_t *name_mode) {
  *name_at = SIZE_MAX;
  *name_mode = FEMU_FS_INDEX_ASCENDING;
  for (size_t i = 0U; i < d->field_count; i++) {
    if (fsi_is_name_cstr(d->fields[i].path)) return;
  }
  for (size_t i = 0U; i < d->field_count; i++) {
    if (d->fields[i].mode == FEMU_FS_INDEX_VECTOR) {
      *name_at = i;
      return;
    }
  }
  *name_at = d->field_count;
  if (d->field_count > 0U && d->fields[d->field_count - 1U].mode == FEMU_FS_INDEX_DESCENDING) *name_mode = FEMU_FS_INDEX_DESCENDING;
}

/* Field `i` of `d` with its implied `__name__` inserted. */
static void fsi_implied_field(const femu_fs_index_def_t *d, size_t at, femu_fs_index_mode_t mode, size_t i, const char **path,
                              femu_fs_index_mode_t *m, uint32_t *dim) {
  if (at != SIZE_MAX && i == at) {
    *path = "__name__";
    *m = mode;
    *dim = 0U;
    return;
  }
  size_t src = (at != SIZE_MAX && i > at) ? i - 1U : i;
  *path = d->fields[src].path;
  *m = d->fields[src].mode;
  *dim = d->fields[src].dimension;
}

bool femu_fs_index_same_with_implied_name(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b) {
  if (strcmp(a->collection_group, b->collection_group) != 0 || a->collection_group_scope != b->collection_group_scope) return false;
  size_t at_a, at_b;
  femu_fs_index_mode_t ma, mb;
  fsi_implied_name(a, &at_a, &ma);
  fsi_implied_name(b, &at_b, &mb);
  size_t na = a->field_count + (at_a != SIZE_MAX ? 1U : 0U);
  size_t nb = b->field_count + (at_b != SIZE_MAX ? 1U : 0U);
  if (na != nb) return false;
  for (size_t i = 0U; i < na; i++) {
    const char *pa, *pb;
    femu_fs_index_mode_t fa, fb;
    uint32_t da, db;
    fsi_implied_field(a, at_a, ma, i, &pa, &fa, &da);
    fsi_implied_field(b, at_b, mb, i, &pb, &fb, &db);
    if (strcmp(pa, pb) != 0 || fa != fb || (fa == FEMU_FS_INDEX_VECTOR && da != db)) return false;
  }
  return true;
}

const char *femu_fs_index_properties(const femu_fs_index_def_t *index, femu_arena_t *arena) {
  fsi_buf_t b = {NULL, 0U, 0U, false};
  fsi_buf_byte(&b, '(');
  bool first = true;
  bool last_desc = false;
  bool has_name = false;
  const femu_fs_index_field_t *vector = NULL;
  for (size_t i = 0U; i < index->field_count; i++) {
    const femu_fs_index_field_t *f = &index->fields[i];
    has_name |= fsi_is_name_cstr(f->path);
    if (f->mode == FEMU_FS_INDEX_VECTOR) {
      vector = f;
      continue;
    }
    if (!first) fsi_buf_str(&b, ", ");
    first = false;
    fsi_buf_str(&b, f->path);
    if (f->mode == FEMU_FS_INDEX_ASCENDING) {
      last_desc = false;
      fsi_buf_str(&b, " ASC");
    } else if (f->mode == FEMU_FS_INDEX_DESCENDING) {
      last_desc = true;
      fsi_buf_str(&b, " DESC");
    } else {
      fsi_buf_str(&b, " ARRAY_CONTAINS");
    }
  }
  if (!has_name) {
    if (!first) fsi_buf_str(&b, ", ");
    first = false;
    fsi_buf_str(&b, vector == NULL && last_desc ? "__name__ DESC" : "__name__ ASC");
  }
  if (vector != NULL) {
    char dim[32];
    if (!first) fsi_buf_str(&b, ", ");
    fsi_buf_str(&b, vector->path);
    (void)snprintf(dim, sizeof(dim), " VECTOR<%u>", (unsigned)vector->dimension);
    fsi_buf_str(&b, dim);
  }
  fsi_buf_byte(&b, ')');
  return fsi_buf_finish(&b, arena);
}

static const femu_query_fop_t k_fsi_fops[] = {FEMU_QOP_EQUAL, FEMU_QOP_NOT_EQUAL, FEMU_QOP_LESS_THAN,
                                             FEMU_QOP_LESS_THAN_OR_EQUAL, FEMU_QOP_GREATER_THAN,
                                             FEMU_QOP_GREATER_THAN_OR_EQUAL, FEMU_QOP_ARRAY_CONTAINS, FEMU_QOP_IN,
                                             FEMU_QOP_ARRAY_CONTAINS_ANY, FEMU_QOP_NOT_IN};
static const femu_query_uop_t k_fsi_uops[] = {FEMU_UOP_IS_NULL, FEMU_UOP_IS_NAN, FEMU_UOP_IS_NOT_NULL, FEMU_UOP_IS_NOT_NAN};

bool femu_fs_index_dnf(const femu_structured_query_t *query, femu_arena_t *arena, femu_fs_disjunct_t **out, size_t *count) {
  fsi_ctx_t ctx = {arena, false, false};
  fsi_query_t q;
  *out = NULL;
  *count = 0U;
  if (!fsi_read_query(&ctx, query, &q)) return false;
  fsi_dnf_t dnf;
  if (!fsi_query_dnf(&ctx, &q, &dnf)) return false;
  femu_fs_disjunct_t *d = (femu_fs_disjunct_t *)femu_arena_alloc(arena, (dnf.n + 1U) * sizeof(*d));
  if (d == NULL) return false;
  for (size_t i = 0U; i < dnf.n; i++) {
    size_t n = dnf.d[i].n;
    femu_query_filter_t *atoms = (femu_query_filter_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(*atoms));
    if (atoms == NULL) return false;
    size_t scans = 1U;
    for (size_t k = 0U; k < n; k++) {
      const fsi_filter_t *a = dnf.d[i].atoms[k];
      memset(&atoms[k], 0, sizeof(atoms[k]));
      atoms[k].field_path = femu_slice_from_cstr(a->path->canon);
      if (a->kind == FSI_FIELD) {
        atoms[k].kind = FEMU_FILTER_FIELD;
        atoms[k].fop = k_fsi_fops[a->op];
        atoms[k].value = *a->value;
        if (a->op == OP_NE) scans *= 2U;
        if (a->op == OP_NIN) scans *= a->value->u.array_val.count + 1U;
      } else {
        atoms[k].kind = FEMU_FILTER_UNARY;
        atoms[k].uop = k_fsi_uops[a->op];
      }
    }
    d[i].count = n;
    d[i].atoms = atoms;
    d[i].scans = scans;
  }
  *out = d;
  *count = dnf.n;
  return true;
}

/* --- Index accounting (reference `index_usage.rs`) --- */

/* One document being charged. */
typedef struct {
  const fsi_set_t *set;
  femu_slice_t collection;  /* the document's collection id: its single-field overrides and composites */
  uint64_t name_bytes;      /* `document_name_size` of the document */
  uint64_t parent_bytes;    /* of its parent document; 0 at the root */
  femu_arena_t *arena;
  femu_fs_index_usage_t usage;
  femu_fs_charge_t verdict; /* the first refusal */
  bool oom;
} fsu_ctx_t;

/* `IndexUsage::add` for `count` entries of the size `index_entry_size` gives; `false` once refused. */
static bool fsu_add(fsu_ctx_t *u, femu_fs_entry_scope_t scope, uint64_t field_bytes, uint64_t value_bytes, uint64_t count) {
  uint64_t bytes = femu_fs_entry_bytes(scope, u->name_bytes, u->parent_bytes, field_bytes, value_bytes);
  u->verdict = femu_fs_usage_add(&u->usage, bytes, count, femu_fs_entry_limit(scope));
  return u->verdict == FEMU_FS_CHARGE_OK;
}

/* `indexed_value_size`. */
static uint64_t fsu_indexed(const femu_value_t *v) {
  return femu_fs_indexed_value_bytes(femu_fs_field_value_size(v), v->kind == FEMU_VAL_REFERENCE);
}

/* `string_size` of the canonical path of `segs` (`FieldPath::canonical`): each segment plain when
 * `[A-Za-z_][A-Za-z0-9_]*`, else in backticks with a backslash before each backtick and backslash; a dot between two
 * segments; one more byte for the string. */
static uint64_t fsu_canonical_bytes(const femu_slice_t *segs, size_t n) {
  uint64_t total = n;
  for (size_t s = 0U; s < n; s++) {
    femu_slice_t seg = segs[s];
    bool simple = seg.len > 0U;
    uint64_t escapes = 0U;
    for (size_t i = 0U; i < seg.len; i++) {
      uint8_t ch = seg.ptr[i];
      bool alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
      if (!alpha && !(i > 0U && ch >= '0' && ch <= '9')) simple = false;
      if (ch == '`' || ch == '\\') escapes++;
    }
    total += (uint64_t)seg.len + (simple ? 0U : 2U + escapes);
  }
  return total;
}

typedef struct {
  femu_slice_t key;
  const femu_value_t *value;
} fsu_item_t;

static int fsu_item_cmp(const void *a, const void *b) {
  return femu_slice_cmp(((const fsu_item_t *)a)->key, ((const fsu_item_t *)b)->key);
}

/* The distinct elements of the array `arr` in the canonical value order (`BTreeSet<IndexValue>`: 1 and 1.0 are one
 * element). NULL with `u->oom` when the arena ran out. */
static fsu_item_t *fsu_distinct(fsu_ctx_t *u, const femu_value_t *arr, size_t *out_n) {
  size_t n = arr->u.array_val.count;
  *out_n = 0U;
  fsu_item_t *items = (fsu_item_t *)femu_arena_alloc(u->arena, (n > 0U ? n : 1U) * sizeof(fsu_item_t));
  if (items == NULL) {
    u->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < n; i++) {
    items[i].value = &arr->u.array_val.items[i];
    if (femu_encode_order_key(items[i].value, u->arena, &items[i].key) != FEMU_CODEC_OK) {
      u->oom = true; /* only an exhausted arena refuses a value the store holds */
      return NULL;
    }
  }
  if (n > 1U) qsort(items, n, sizeof(fsu_item_t), fsu_item_cmp);
  size_t m = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (m > 0U && femu_slice_eq(items[m - 1U].key, items[i].key)) continue;
    items[m++] = items[i];
  }
  *out_n = m;
  return items;
}

static int fsu_entry_cmp(const void *a, const void *b) {
  return femu_slice_cmp((*(const femu_map_entry_t *const *)a)->key, (*(const femu_map_entry_t *const *)b)->key);
}

/* `IndexSet::automatic_usage`: each field of `map` in name order (the reference's `BTreeMap`), at the path
 * `segs[0..depth)` and its name, under the modes `single_field_modes` gives it; a map's own fields after it. */
static bool fsu_automatic(fsu_ctx_t *u, const femu_value_t *map, femu_slice_t *segs, size_t depth) {
  size_t n = map->u.map_val.count;
  if (n == 0U) return true;
  const femu_map_entry_t **order = (const femu_map_entry_t **)femu_arena_alloc(u->arena, n * sizeof(*order));
  if (order == NULL) {
    u->oom = true;
    return false;
  }
  for (size_t i = 0U; i < n; i++) order[i] = &map->u.map_val.entries[i];
  if (n > 1U) qsort(order, n, sizeof(*order), fsu_entry_cmp);
  for (size_t i = 0U; i < n; i++) {
    const femu_value_t *value = order[i]->value;
    segs[depth] = order[i]->key;
    fsi_path_t field = {"", depth + 1U, segs};
    fsi_modes_t modes = fsi_single_field_modes(u->set, u->collection, &field);
    uint64_t field_bytes = fsu_canonical_bytes(segs, depth + 1U);
    for (size_t m = 0U; m < modes.n; m++) {
      femu_fs_entry_scope_t scope =
          modes.m[m].group ? FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP : FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION;
      if (modes.m[m].mode != FEMU_FS_INDEX_CONTAINS) {
        if (!fsu_add(u, scope, field_bytes, fsu_indexed(value), 1U)) return false;
        continue;
      }
      if (value->kind != FEMU_VAL_ARRAY) continue;
      size_t k = 0U;
      fsu_item_t *items = fsu_distinct(u, value, &k);
      if (items == NULL) return false;
      for (size_t e = 0U; e < k; e++) {
        /* Automatic membership indexes have both document-name directions: two entries per element. */
        if (!fsu_add(u, scope, field_bytes, fsu_indexed(items[e].value), 2U)) return false;
      }
    }
    /* The decoders refuse values nested deeper than `FEMU_MAX_NESTING_DEPTH`, so `segs` has room. */
    if (value->kind == FEMU_VAL_MAP && depth + 1U < FEMU_MAX_NESTING_DEPTH + 1U &&
        !fsu_automatic(u, value, segs, depth + 1U)) {
      return false;
    }
  }
  return true;
}

/* `get_field`: the value at `path` in `fields`, or NULL. */
static const femu_value_t *fsu_get_field(const femu_value_t *fields, const fsi_path_t *path) {
  const femu_value_t *at = fields;
  for (size_t s = 0U; s < path->nseg; s++) {
    if (at->kind != FEMU_VAL_MAP) return NULL;
    const femu_value_t *next = NULL;
    for (size_t i = 0U; i < at->u.map_val.count && next == NULL; i++) {
      if (femu_slice_eq(at->u.map_val.entries[i].key, path->segs[s])) next = at->u.map_val.entries[i].value;
    }
    if (next == NULL) return NULL;
    at = next;
  }
  return at;
}

/* `composite_usage`: one entry of the composite `ix` (of the document's group), or one per distinct element of its
 * array-contains field; none when a field is missing or that field is not an array. `__name__` is already in the
 * document-name charge. */
static bool fsu_composite(fsu_ctx_t *u, const fsi_index_t *ix, const femu_value_t *fields) {
  uint64_t values = 0U;
  bool any = false;
  const femu_value_t *array = NULL;
  for (size_t i = 0U; i < ix->n; i++) {
    if (fsi_is_name(ix->f[i].path)) continue;
    const femu_value_t *v = fsu_get_field(fields, ix->f[i].path);
    if (v == NULL) return true;
    any = true;
    if (ix->f[i].mode == FEMU_FS_INDEX_CONTAINS) {
      if (v->kind != FEMU_VAL_ARRAY) return true;
      array = v;
    } else {
      values = femu_fs_charge_add(values, fsu_indexed(v));
    }
  }
  if (!any) return true;
  femu_fs_entry_scope_t scope = ix->cg ? FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP : FEMU_FS_ENTRY_COMPOSITE_COLLECTION;
  if (array == NULL) return fsu_add(u, scope, 0U, values, 1U);
  size_t k = 0U;
  fsu_item_t *items = fsu_distinct(u, array, &k);
  if (items == NULL) return false;
  for (size_t e = 0U; e < k; e++) {
    if (!fsu_add(u, scope, 0U, femu_fs_charge_add(values, fsu_indexed(items[e].value)), 1U)) return false;
  }
  return true;
}

/* `IndexSet::index_usage_of` (enforcing): the name guard, the automatic entries, then the composites of the
 * document's group in catalog order. `false` with `u->verdict` (or `u->oom`) on the first refusal. */
static bool fsu_charge(fsu_ctx_t *u, const femu_fs_index_set_t *src, femu_slice_t doc_name, const femu_value_t *fields,
                       femu_slice_t *out_relative) {
  femu_doc_path_view_t vw;
  *out_relative = femu_slice_from_bytes(NULL, 0U);
  if (femu_firestore_parse_document_path(doc_name, &vw) != FEMU_PATH_OK || fields == NULL ||
      fields->kind != FEMU_VAL_MAP) {
    return true; /* the callers charge only valid documents */
  }
  *out_relative = vw.relative_path;
  u->name_bytes = femu_fs_document_name_size(doc_name);
  if (u->name_bytes > FEMU_FS_DOCUMENT_NAME_ENTRY_BYTES) {
    u->verdict = FEMU_FS_CHARGE_ENTRY_TOO_LARGE;
    return false;
  }
  /* The relative name ends `<collection>/<id>`; the parent document is what precedes them. */
  femu_slice_t rel = vw.relative_path;
  size_t id_at = rel.len;
  while (rel.ptr[id_at - 1U] != '/') id_at--;
  size_t coll_at = id_at - 1U;
  while (coll_at > 0U && rel.ptr[coll_at - 1U] != '/') coll_at--;
  u->collection = femu_slice_from_bytes(rel.ptr + coll_at, id_at - 1U - coll_at);
  u->parent_bytes = coll_at > 0U ? u->name_bytes - (uint64_t)(rel.len - coll_at) - 1U : 0U;
  fsi_ctx_t c = {u->arena, false, false};
  fsi_set_t set;
  if (!fsi_read_set(&c, src, &set)) {
    u->oom = true;
    return false;
  }
  u->set = &set;
  femu_slice_t segs[FEMU_MAX_NESTING_DEPTH + 1U];
  if (!fsu_automatic(u, fields, segs, 0U)) return false;
  for (size_t i = 0U; i < set.ncomp; i++) {
    if (femu_slice_eq(set.comp[i]->group, u->collection) && !fsu_composite(u, set.comp[i], fields)) return false;
  }
  return true;
}

static const char *fsu_text(const fsu_ctx_t *u, femu_slice_t relative) {
  switch (u->verdict) {
    case FEMU_FS_CHARGE_TOO_MANY_ENTRIES: {
      size_t cap = relative.len + 48U;
      char *text = (char *)femu_arena_alloc(u->arena, cap);
      if (text != NULL) {
        (void)snprintf(text, cap, "too many index entries for entity /%.*s", (int)relative.len,
                       (const char *)relative.ptr);
      }
      return text;
    }
    case FEMU_FS_CHARGE_ENTRY_TOO_LARGE:
      return FEMU_FS_ENTRY_TOO_LARGE_TEXT;
    case FEMU_FS_CHARGE_TRANSACTION_TOO_BIG:
      return FEMU_FS_TRANSACTION_TOO_BIG_TEXT;
    case FEMU_FS_CHARGE_OK:
      break;
  }
  return NULL;
}

/* The stored bytes of the document (`document_size_bytes`): its name, 32, and its fields. */
static uint64_t fsu_stored_bytes(femu_slice_t doc_name, const femu_value_t *fields) {
  return femu_fs_charge_add(femu_fs_charge_add(femu_fs_document_name_size(doc_name), 32U),
                            femu_fs_field_value_size(fields));
}

/* The refusal text of `u`, or NULL; an arena too small for the text is reported as exhausted. */
static const char *fsu_answer(fsu_ctx_t *u, femu_slice_t relative, bool *out_oom) {
  *out_oom = u->oom;
  if (u->oom) return NULL;
  const char *text = fsu_text(u, relative);
  if (text == NULL && u->verdict != FEMU_FS_CHARGE_OK) *out_oom = true;
  return text;
}

const char *femu_fs_document_index_usage(const femu_fs_index_set_t *set,
                                         femu_slice_t doc_name,
                                         const femu_value_t *fields,
                                         femu_arena_t *arena,
                                         femu_fs_index_usage_t *out,
                                         bool *out_oom) {
  fsu_ctx_t u;
  memset(&u, 0, sizeof(u));
  u.arena = arena;
  femu_slice_t relative;
  if (fsu_charge(&u, set, doc_name, fields, &relative)) {
    u.verdict = femu_fs_usage_finish(&u.usage, fsu_stored_bytes(doc_name, fields));
  }
  *out = u.usage;
  return fsu_answer(&u, relative, out_oom);
}

const char *femu_fs_delete_transaction_refusal(const femu_fs_index_set_t *set,
                                               femu_slice_t doc_name,
                                               const femu_value_t *fields,
                                               femu_fs_write_route_t route,
                                               femu_arena_t *arena,
                                               bool *out_oom) {
  *out_oom = false;
  if (femu_fs_delete_threshold(route) == 0U) return NULL;
  fsu_ctx_t u;
  memset(&u, 0, sizeof(u));
  u.arena = arena;
  femu_slice_t relative;
  if (fsu_charge(&u, set, doc_name, fields, &relative)) {
    uint64_t create = femu_fs_charge_add(u.usage.total_bytes, fsu_stored_bytes(doc_name, fields));
    u.verdict = femu_fs_delete_charge(route, create);
  }
  return fsu_answer(&u, relative, out_oom);
}
