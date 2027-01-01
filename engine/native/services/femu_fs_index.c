/* Production's composite index rules for Firestore Standard queries (see femu_fs_index.h). The planner follows the
 * reference's `index.rs` function by function; each function names its reference counterpart. */

#include "femu_svc_same.h"
#include "femu_fs_index.h"
#include "femu_fs_read_fast.h"
#include "femu_fs_merge_rules.h"
#include "femu_storage_varint.h"
#include "femu_svc_split.h"
#include "femu_fs_index_scalar.h"
#include "femu_fs_index_rules.h"
#include "femu_svc_text_out.h"
#include "femu_fs_segment.h"
#include "femu_fsi_capacity.h"
#include "femu_fsi_filter_plan.h"
#include "femu_fsi_match.h"
#include "femu_fsi_segment_reader.h"
#include "femu_fsi_order_steps.h"
#include "femu_fsi_filter_steps.h"
#include "femu_fsi_merge_select.h"
#include "femu_fsi_merge_replay.h"
#include "femu_fsi_planning.h"
#include "femu_fsi_recorded_rules.h"
#include "femu_fsi_index_text.h"
#include "femu_fsi_text_end.h"
#include "femu_fsi_display.h"
#include "femu_fs_syntax_reply.h"
#include "femu_fsi_fee_rules.h"
#include "femu_fsi_billing.h"
#include "femu_fsi_catalog_steps.h"
#include "femu_fsi_plan_buffers.h"
#include "femu_fsi_extra_steps.h"
#include "femu_storage_bytes_order.h"

#include <limits.h>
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

static const femu_slice_t k_name_seg = {(const uint8_t *)"__name__", 8U};
static const fsi_path_t k_name_path = {"__name__", 1U, &k_name_seg};

static bool fsi_is_name(const fsi_path_t *p) { return fsi_is_name_cstr((const uint8_t *)p->canon); }

static bool fsi_path_eq(const fsi_path_t *a, const fsi_path_t *b) {
  return a == b || femu_fsi_text_equal((const uint8_t *)a->canon, (const uint8_t *)b->canon);
}

/* `FieldPath` order: segment by segment, bytes. */
static int fsi_path_cmp(const fsi_path_t *a, const fsi_path_t *b) {
  size_t n = a->nseg < b->nseg ? a->nseg : b->nseg;
  for (size_t i = 0U; i < n; i++) {
    int c = femu_storage_bytes_cmp(a->segs[i].ptr, a->segs[i].len, b->segs[i].ptr, b->segs[i].len);
    if (c != 0) return c;
  }
  return femu_fs_count_order(a->nseg, b->nseg);
}

/* Reads a canonical field path (plain segments, or backticked with `\` escapes). */
static const fsi_path_t *fsi_path_from_canonical(const char *canon, size_t len, femu_arena_t *arena) {
  const uint8_t *input = (const uint8_t *)canon;
  size_t size = femu_fsi_array_slots(len, 1U, SIZE_MAX);
  if (size == 0U) return NULL;
  fsi_path_t *p = (fsi_path_t *)femu_arena_alloc(arena, sizeof(fsi_path_t));
  char *text = (char *)femu_arena_alloc(arena, size);
  uint8_t *bytes = (uint8_t *)femu_arena_alloc(arena, size);
  size_t cap = femu_fsi_array_slots(femu_fsi_dot_count(input, len), 1U, SIZE_MAX / sizeof(femu_slice_t));
  if (cap == 0U) return NULL;
  femu_slice_t *segs = (femu_slice_t *)femu_arena_alloc(arena, cap * sizeof(femu_slice_t));
  if (p == NULL || text == NULL || bytes == NULL || segs == NULL) return NULL;
  if (!femu_svc_copy_text((uint8_t *)text, size, input, len)) return NULL;
  size_t nseg = 0U, o = 0U, i = 0U;
  while (i < len && nseg < cap) {
    size_t start = o;
    bool quoted = input[i] == '`';
    if (quoted) i++;
    while (i < len) {
      uint8_t byte;
      size_t next = femu_fsi_segment_step(input, i, len, quoted, &byte);
      if (next == i) break;
      bytes[o++] = byte;
      i = next;
    }
    i = femu_fsi_segment_next(input, i, len, quoted);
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
  size_t prefix; /* of a requirement: how many leading fields are its equalities and array field, in any order */
  fsi_field_t *f;
} fsi_index_t;

#ifndef C2PULSE
/* The numbers the contracts below use. */
_Static_assert(FEMU_FS_INDEX_ASCENDING == 1 && FEMU_FS_INDEX_DESCENDING == 2 && FEMU_FS_INDEX_CONTAINS == 3 && FEMU_FS_INDEX_VECTOR == 4, "index modes");
_Static_assert(FEMU_FS_PLAN_USE_INDEX == 0 && FEMU_FS_PLAN_MERGE == 1 && FEMU_FS_PLAN_MISSING == 2 && FEMU_FS_PLAN_ASSUMED == 3, "planner outcomes");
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

static bool fsi_index_eq(const fsi_index_t *a, const fsi_index_t *b) {
  if (!femu_fsi_same_index(femu_slice_eq(a->group, b->group), a->cg, b->cg, a->n, b->n)) return false;
  for (size_t i = 0U; i < a->n; i++) {
    const fsi_field_t *x = &a->f[i], *y = &b->f[i];
    if (!fsi_path_eq(x->path, y->path) || !femu_fs_index_mode_same((uint32_t)x->mode, x->dim, (uint32_t)y->mode, y->dim)) return false;
  }
  return true;
}

static fsi_index_t *fsi_index_new(femu_slice_t group, bool cg, size_t cap, femu_arena_t *arena) {
  fsi_index_t *ix = (fsi_index_t *)femu_arena_alloc(arena, sizeof(fsi_index_t));
  size_t slots = femu_fsi_array_slots(cap, 0U, SIZE_MAX / sizeof(fsi_field_t));
  if (slots == 0U) return NULL;
  fsi_field_t *f = (fsi_field_t *)femu_arena_alloc(arena, slots * sizeof(fsi_field_t));
  if (ix == NULL || f == NULL) return NULL;
  ix->group = group;
  ix->cg = cg;
  ix->n = 0U;
  ix->prefix = 0U;
  ix->f = f;
  return ix;
}

static void fsi_index_push(fsi_index_t *ix, const fsi_path_t *path, femu_fs_index_mode_t mode, uint32_t dim) {
  ix->f[ix->n].path = path;
  ix->f[ix->n].mode = mode;
  ix->f[ix->n].dim = dim;
  ix->n++;
}

/* Both recorded link shapes move the membership field to the front of a copy. */
static fsi_index_t *fsi_index_copy(const fsi_index_t *src, size_t front, femu_arena_t *arena) {
  if (front >= src->n) return NULL;
  fsi_index_t *ix = fsi_index_new(src->group, src->cg, src->n, arena);
  if (ix == NULL) return NULL;
  for (size_t i = 0U; i < src->n; i++) ix->f[i] = src->f[femu_fsi_rotated(i, front, src->n)];
  ix->n = src->n;
  ix->prefix = src->prefix;
  return ix;
}

static const fsi_index_t *fsi_index_from_def(const femu_fs_index_def_t *d, femu_arena_t *arena) {
  fsi_index_t *ix = fsi_index_new(femu_slice_from_cstr(d->collection_group), d->collection_group_scope, d->field_count, arena);
  if (ix == NULL) return NULL;
  for (size_t i = 0U; i < d->field_count; i++) {
    const fsi_path_t *p = fsi_path_from_canonical(d->fields[i].path, femu_fsi_text_length((const uint8_t *)d->fields[i].path), arena);
    if (p == NULL) return NULL;
    fsi_index_push(ix, p, d->fields[i].mode, d->fields[i].dimension);
  }
  return ix;
}

static bool fsi_index_to_def(const fsi_index_t *ix, femu_arena_t *arena, femu_fs_index_def_t *out) {
  memset(out, 0, sizeof(*out));
  size_t length = femu_fsi_array_slots(ix->group.len, 1U, SIZE_MAX);
  size_t slots = femu_fsi_array_slots(ix->n, 0U, SIZE_MAX / sizeof(femu_fs_index_field_t));
  if (length == 0U || slots == 0U) return false;
  char *group = (char *)femu_arena_alloc(arena, length);
  femu_fs_index_field_t *fields = (femu_fs_index_field_t *)femu_arena_alloc(arena, slots * sizeof(*fields));
  if (group == NULL || fields == NULL) return false;
  const uint8_t *source = ix->group.len == 0U ? (const uint8_t *)"" : ix->group.ptr;
  if (!femu_svc_copy_text((uint8_t *)group, length, source, ix->group.len)) return false;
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
  const femu_fs_index_def_t *const *defs; /* the definitions `comp` was read from */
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
  fsi_modes_t r = {3U, k_builtin_modes};
  size_t best = 0U;
  bool found = false;
  /* Reverse order resolves equal keys in favor of the last declaration. */
  for (size_t i = set->nover; i-- > 0U;) {
    const fsi_override_t *o = &set->over[i];
    size_t depth = o->field->nseg;
    if (!femu_fsi_override_candidate(depth, field->nseg, found, best) || !femu_slice_eq(o->group, collection)) continue;
    bool prefix = true;
    for (size_t s = 0U; s < depth && prefix; s++) prefix = femu_slice_eq(o->field->segs[s], field->segs[s]);
    if (!prefix) continue;
    r.n = o->n;
    r.m = o->modes;
    best = depth;
    found = true;
    if (best == field->nseg) break;
  }
  return r;
}

static bool fsi_modes_have(fsi_modes_t m, bool group, femu_fs_index_mode_t mode, uint32_t dim) {
  for (size_t i = 0U; i < m.n; i++) {
    if (m.m[i].group == group && femu_fs_index_mode_same((uint32_t)m.m[i].mode, m.m[i].dimension, (uint32_t)mode, dim)) return true;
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

#ifndef C2PULSE
_Static_assert(FEMU_FILTER_FIELD == 0 && FEMU_FILTER_UNARY == 1 && FEMU_FILTER_AND == 2 && FEMU_FILTER_OR == 3, "source filter kinds");
_Static_assert(FSI_FIELD == 0 && FSI_UNARY == 1 && FSI_AND == 2 && FSI_OR == 3, "canonical filter kinds");
_Static_assert(FEMU_VAL_NULL == 0 && FEMU_VAL_BOOL == 1 && FEMU_VAL_INT64 == 2 && FEMU_VAL_DOUBLE == 3 && FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_STRING == 5 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7, "scalar value tags");
_Static_assert(FEMU_VAL_GEOPOINT == 8 && FEMU_VAL_ARRAY == 9 && FEMU_VAL_VECTOR == 10 && FEMU_VAL_MAP == 11, "structured value tags");
_Static_assert(FEMU_AGG_COUNT == 1 && FEMU_AGG_SUM == 2 && FEMU_AGG_AVG == 3, "source aggregation modes");
_Static_assert(FEMU_MAX_VECTOR_DIMENSIONS == 2048U, "Firestore vector bound");
#endif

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
_Static_assert(FSI_AGG_COUNT == 0 && FSI_AGG_SUM == 1 && FSI_AGG_AVG == 2, "planner aggregation modes");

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

/* Structural `Value` equality (a NaN equals nothing, an integer never equals a double). */
static bool fsi_value_eq(const femu_value_t *a, const femu_value_t *b) {
  switch (femu_fsi_value_action((uint32_t)a->kind, (uint32_t)b->kind)) {
    case FEMU_VAL_NULL: return true;
    case FEMU_VAL_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_VAL_TIMESTAMP:
      return femu_fsi_timestamp_equal(a->u.timestamp_val.seconds, a->u.timestamp_val.nanos, b->u.timestamp_val.seconds, b->u.timestamp_val.nanos);
    case FEMU_VAL_STRING: return femu_slice_eq(a->u.slice_val, b->u.slice_val);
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
  uint32_t compare = femu_fsi_filter_comparison((uint32_t)a->kind, (uint32_t)b->kind, a->op, b->op, a->n, b->n);
  if (compare == FEMU_FSI_UNEQUAL) return false;
  if (compare == FEMU_FSI_COMPARE_FIELD) return fsi_path_eq(a->path, b->path) && fsi_value_eq(a->value, b->value);
  if (compare == FEMU_FSI_COMPARE_UNARY) return fsi_path_eq(a->path, b->path);
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_filter_eq(a->kids[i], b->kids[i])) return false;
  }
  return true;
}

/* `canonical_filter_cmp`. */
static int fsi_filter_cmp(const fsi_filter_t *a, const fsi_filter_t *b) {
  if (a->kind != b->kind) return femu_fs_count_order((size_t)a->kind, (size_t)b->kind);
  if (a->kind == FSI_FIELD || a->kind == FSI_UNARY) {
    int path = fsi_path_cmp(a->path, b->path);
    int value = 0;
    if (path == 0 && a->op == b->op && a->kind == FSI_FIELD) {
      value = femu_storage_bytes_cmp(a->vkey.ptr, a->vkey.len, b->vkey.ptr, b->vkey.len);
    }
    return femu_fsi_key_order(a->kind == FSI_FIELD, path, (size_t)a->op, (size_t)b->op, value);
  }
  size_t n = a->n < b->n ? a->n : b->n;
  for (size_t i = 0U; i < n; i++) {
    int c = fsi_filter_cmp(a->kids[i], b->kids[i]);
    if (c != 0) return c;
  }
  return femu_fs_count_order(a->n, b->n);
}

/* Stable insertion sort (`sort_by` is stable; qsort is not). */
static void fsi_sort_filters(fsi_filter_t **items, size_t n) {
  for (size_t i = 1U; i < n; i++) {
    fsi_filter_t *x = items[i];
    if (fsi_filter_cmp(items[i - 1U], x) <= 0) continue;
    size_t lo = 0U, hi = i - 1U, j = hi / 2U;
    while (lo < hi) j = femu_fsi_stable_slot(lo, hi, fsi_filter_cmp(items[j], x), false, &lo, &hi);
    memmove(items + j + 1U, items + j, (i - j) * sizeof(*items));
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
  uint32_t kind = depth > 64U ? 0U : (uint32_t)src->kind;
  uint32_t stage = femu_fsi_filter_stage(kind, depth, kind == FEMU_FILTER_OR ? src->sub_count : 0U);
  if (stage == FEMU_FSI_REJECT) {
    c->unplanned = true;
    return NULL;
  }
  if (stage == FEMU_FSI_FIELD || stage == FEMU_FSI_UNARY) {
    fsi_filter_t *f = fsi_filter_alloc(c);
    if (f == NULL) return NULL;
    f->path = fsi_path_of(src->field_path, c->arena);
    if (f->path == NULL) {
      c->unplanned = true;
      return NULL;
    }
    if (stage == FEMU_FSI_FIELD) {
      f->kind = FSI_FIELD;
      f->op = fsi_map_op(src->fop);
      f->value = &src->value;
      if (f->op < 0 || femu_encode_order_key(&src->value, c->arena, &f->vkey) != FEMU_CODEC_OK) {
        c->unplanned = true;
        return NULL;
      }
      bool array = src->value.kind == FEMU_VAL_ARRAY;
      if (!femu_fsi_has_operand(f->op, array, array ? src->value.u.array_val.count : 0U)) {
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
  bool is_and = stage == FEMU_FSI_AND;
  size_t cap = 0U;
  size_t slots = femu_fsi_array_slots(src->sub_count, 1U, SIZE_MAX / sizeof(fsi_filter_t *));
  if (slots == 0U) {
    c->oom = true;
    return NULL;
  }
  fsi_filter_t **kids_c = (fsi_filter_t **)femu_arena_alloc(c->arena, slots * sizeof(fsi_filter_t *));
  if (kids_c == NULL) {
    c->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < src->sub_count; i++) {
    kids_c[i] = fsi_canonicalize(c, &src->subfilters[i], depth + 1U);
    if (kids_c[i] == NULL) return NULL;
    cap = femu_fsi_flatten_cap((uint32_t)kids_c[i]->kind, is_and, kids_c[i]->n, cap, SIZE_MAX / sizeof(fsi_filter_t *));
  }
  size_t padded = femu_fsi_array_slots(cap, 1U, SIZE_MAX / sizeof(fsi_filter_t *));
  if (padded == 0U) {
    c->oom = true;
    return NULL;
  }
  fsi_filter_t **flat = (fsi_filter_t **)femu_arena_alloc(c->arena, padded * sizeof(fsi_filter_t *));
  if (flat == NULL) {
    c->oom = true;
    return NULL;
  }
  size_t n = 0U;
  for (size_t i = 0U; i < src->sub_count; i++) {
    fsi_filter_t *k = kids_c[i];
    uint32_t action = femu_fsi_flatten((uint32_t)k->kind, is_and, k->n);
    if (action == FEMU_FSI_SPLICE) {
      for (size_t j = 0U; j < k->n; j++) flat[n++] = k->kids[j];
    } else if (action == FEMU_FSI_KEEP) {
      flat[n++] = k;
    }
  }
  fsi_filter_t *out = fsi_filter_alloc(c);
  if (out == NULL) return NULL;
  fsi_sort_filters(flat, n);
  size_t m = 0U;
  for (size_t i = 0U; i < n; i++) {
    if (m > 0U && fsi_filter_eq(flat[m - 1U], flat[i])) continue;
    flat[m++] = flat[i];
  }
  uint32_t result = femu_fsi_filter_result(is_and, m);
  if (result == FEMU_FSI_ONLY_CHILD) return flat[0];
  out->kind = (fsi_kind_t)result;
  out->kids = m == 0U ? NULL : flat;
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

static bool fsi_dnf_of(fsi_ctx_t *c, fsi_filter_t *f, fsi_dnf_t *out) {
  out->n = 0U;
  out->d = NULL;
  if (f == NULL) {
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, sizeof(fsi_conj_t));
    if (out->d == NULL) return !(c->oom = true);
    out->d[0].n = 0U;
    out->d[0].atoms = NULL;
    out->n = 1U;
    return true;
  }
  uint32_t stage = femu_fsi_dnf_stage((uint32_t)f->kind, f->op);
  if (stage == FEMU_FSI_EXPAND_IN || stage == FEMU_FSI_EXPAND_ARRAY) {
    size_t items = f->value->u.array_val.count;
    size_t slots = femu_fsi_array_slots(items, 0U, SIZE_MAX / sizeof(fsi_conj_t));
    if (slots == 0U) return !(c->oom = true);
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, slots * sizeof(fsi_conj_t));
    if (out->d == NULL) return !(c->oom = true);
    for (size_t i = 0U; i < items; i++) {
      fsi_filter_t *a = fsi_filter_alloc(c);
      fsi_filter_t **atoms = (fsi_filter_t **)femu_arena_alloc(c->arena, sizeof(fsi_filter_t *));
      if (a == NULL || atoms == NULL) return !(c->oom = true);
      a->kind = FSI_FIELD;
      a->path = f->path;
      if (stage == FEMU_FSI_EXPAND_IN) {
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
  if (stage == FEMU_FSI_ATOM) {
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, sizeof(fsi_conj_t));
    fsi_filter_t **atoms = (fsi_filter_t **)femu_arena_alloc(c->arena, sizeof(fsi_filter_t *));
    if (out->d == NULL || atoms == NULL) return !(c->oom = true);
    atoms[0] = f;
    out->d[0].n = 1U;
    out->d[0].atoms = atoms;
    out->n = 1U;
    return true;
  }
  if (stage == FEMU_FSI_UNION) {
    size_t slots = femu_fsi_array_slots(f->n, 1U, SIZE_MAX / sizeof(fsi_dnf_t));
    if (slots == 0U) return !(c->oom = true);
    fsi_dnf_t *parts = (fsi_dnf_t *)femu_arena_alloc(c->arena, slots * sizeof(fsi_dnf_t));
    if (parts == NULL) return !(c->oom = true);
    size_t total = 0U;
    for (size_t i = 0U; i < f->n; i++) {
      if (!fsi_dnf_of(c, f->kids[i], &parts[i])) return false;
      total = femu_fsi_dnf_union(total, parts[i].n);
      if (total > FEMU_FSI_DNF_LIMIT) {
        c->unplanned = true;
        return false;
      }
    }
    size_t capacity = femu_fsi_array_slots(total, 1U, SIZE_MAX / sizeof(fsi_conj_t));
    if (capacity == 0U) return !(c->oom = true);
    out->d = (fsi_conj_t *)femu_arena_alloc(c->arena, capacity * sizeof(fsi_conj_t));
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
    size_t total = femu_fsi_dnf_product(acc.n, child.n);
    if (total > FEMU_FSI_DNF_LIMIT) {
      c->unplanned = true;
      return false;
    }
    fsi_dnf_t next;
    next.n = 0U;
    size_t capacity = femu_fsi_array_slots(total, 1U, SIZE_MAX / sizeof(fsi_conj_t));
    if (capacity == 0U) return !(c->oom = true);
    next.d = (fsi_conj_t *)femu_arena_alloc(c->arena, capacity * sizeof(fsi_conj_t));
    if (next.d == NULL) return !(c->oom = true);
    for (size_t a = 0U; a < acc.n; a++) {
      for (size_t b = 0U; b < child.n; b++) {
        size_t limit = SIZE_MAX / sizeof(fsi_filter_t *);
        size_t len = femu_fsi_terms(acc.d[a].n, child.d[b].n, limit);
        if (len == limit) return !(c->oom = true);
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

/* A small ordered set of paths (`BTreeSet<FieldPath>`). */
typedef struct {
  size_t n;
  const fsi_path_t **p;
} fsi_paths_t;

static bool fsi_list_has(const fsi_path_t *const *list, size_t n, const fsi_path_t *p) {
  for (size_t i = 0U; i < n; i++) {
    if (fsi_path_eq(list[i], p)) return true;
  }
  return false;
}

/* Inserts in path order unless present. `s->p` holds room for one more. */
static void fsi_paths_insert(fsi_paths_t *s, const fsi_path_t *p) {
  if (fsi_list_has(s->p, s->n, p)) return;
  size_t lo = 0U, hi = s->n, at = hi / 2U;
  while (lo < hi) at = femu_fsi_stable_slot(lo, hi, fsi_path_cmp(s->p[at], p), false, &lo, &hi);
  if (at < s->n) memmove(s->p + at + 1U, s->p + at, (s->n - at) * sizeof(*s->p));
  s->p[at] = p;
  s->n++;
}

static size_t fsi_filter_leaves(const fsi_filter_t *f) {
  if (f == NULL) return 0U;
  if (f->kind == FSI_FIELD || f->kind == FSI_UNARY) return 1U;
  size_t n = 0U;
  for (size_t i = 0U; i < f->n; i++) n = femu_fsi_terms(n, fsi_filter_leaves(f->kids[i]), SIZE_MAX);
  return n;
}

static void fsi_collect_inequalities(const fsi_filter_t *f, fsi_paths_t *out) {
  if (f == NULL) return;
  if (f->kind == FSI_FIELD || f->kind == FSI_UNARY) {
    if (femu_fs_filter_role((uint32_t)f->kind, f->op) == FEMU_FS_FILTER_INEQUALITY) fsi_paths_insert(out, f->path);
  } else {
    for (size_t i = 0U; i < f->n; i++) fsi_collect_inequalities(f->kids[i], out);
  }
}

/* `Query::inequality_fields`. */
static bool fsi_inequality_fields(fsi_ctx_t *c, const fsi_query_t *q, fsi_paths_t *out) {
  size_t cap = femu_fsi_array_slots(fsi_filter_leaves(q->filter), 1U, SIZE_MAX / sizeof(fsi_path_t *));
  if (cap == 0U) return !(c->oom = true);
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
  size_t cap = femu_fsi_order_slots(q->norder, ineq.n, 0U, SIZE_MAX / sizeof(fsi_order_t));
  if (cap == 0U) return !(c->oom = true);
  fsi_order_t *o = (fsi_order_t *)femu_arena_alloc(c->arena, cap * sizeof(fsi_order_t));
  if (o == NULL) return !(c->oom = true);
  size_t n = 0U;
  for (size_t i = 0U; i < q->norder; i++) o[n++] = q->order[i];
  bool last_desc = q->norder > 0U && q->order[q->norder - 1U].desc;
  for (size_t i = 0U; i < ineq.n; i++) {
    bool name = fsi_is_name(ineq.p[i]);
    bool explicit_order = false;
    for (size_t k = 0U; !name && k < q->norder; k++) explicit_order |= fsi_path_eq(q->order[k].path, ineq.p[i]);
    uint32_t mode = femu_fsi_extend_order(name, explicit_order, last_desc);
    if (mode != 0U) {
      o[n].path = ineq.p[i];
      o[n].desc = mode == FEMU_FS_INDEX_DESCENDING;
      n++;
    }
  }
  bool has_name = false;
  for (size_t i = 0U; i < n; i++) has_name |= fsi_is_name(o[i].path);
  if (!has_name) {
    o[n].path = &k_name_path;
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
  size_t capacity;
} fsi_req_t;

static bool fsi_requirement_for(fsi_ctx_t *c, const fsi_conj_t *d, const fsi_order_t *eff, size_t neff, size_t extra,
                                fsi_req_t *r) {
  memset(r, 0, sizeof(*r));
  size_t slots = femu_fsi_array_slots(d->n, 1U, SIZE_MAX / sizeof(fsi_path_t *));
  if (slots == 0U) return !(c->oom = true);
  r->eq = (const fsi_path_t **)femu_arena_alloc(c->arena, slots * sizeof(fsi_path_t *));
  r->capacity = femu_fsi_order_slots(neff, 0U, extra, SIZE_MAX / sizeof(fsi_order_t));
  if (r->capacity == 0U) return !(c->oom = true);
  r->order = (fsi_order_t *)femu_arena_alloc(c->arena, r->capacity * sizeof(fsi_order_t));
  if (r->eq == NULL || r->order == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < d->n; i++) {
    const fsi_filter_t *a = d->atoms[i];
    uint32_t role = femu_fs_filter_role((uint32_t)a->kind, a->op);
    if (role == FEMU_FS_FILTER_EQUALITY) {
      if (!fsi_is_name(a->path) && !fsi_list_has(r->eq, r->neq, a->path)) r->eq[r->neq++] = a->path;
    } else if (role == FEMU_FS_FILTER_CONTAINS) {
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
  size_t paths = femu_fsi_array_slots(nagg, 1U, SIZE_MAX / sizeof(fsi_path_t *));
  if (paths == 0U) return !(c->oom = true);
  fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, paths * sizeof(fsi_path_t *));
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
    size_t move;
    if (!femu_fsi_aggregate_shift(r->norder, at, r->capacity, &move)) return !(c->oom = true);
    memmove(&r->order[at + 1U], &r->order[at], move * sizeof(fsi_order_t));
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
  size_t slots = femu_fsi_array_slots(r->neq, 1U, SIZE_MAX / sizeof(fsi_path_t *));
  const fsi_path_t **eq = slots == 0U ? NULL : (const fsi_path_t **)femu_arena_alloc(c->arena, slots * sizeof(fsi_path_t *));
  if (eq == NULL) {
    c->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < r->neq; i++) eq[i] = r->eq[i];
  if (r->neq > 1U) qsort(eq, r->neq, sizeof(fsi_path_t *), fsi_path_ptr_cmp);
  return eq;
}

/* `required_index`. */
static fsi_index_t *fsi_required_index(fsi_ctx_t *c, const fsi_req_t *r, femu_slice_t collection, bool group) {
  size_t cap = femu_fsi_required_slots(r->neq, r->norder, false, SIZE_MAX / sizeof(fsi_field_t));
  fsi_index_t *ix = cap == 0U ? NULL : fsi_index_new(collection, group, cap, c->arena);
  const fsi_path_t **eq = fsi_sorted_eq(c, r);
  if (ix == NULL || eq == NULL) {
    c->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < r->neq; i++) fsi_index_push(ix, eq[i], FEMU_FS_INDEX_ASCENDING, 0U);
  if (r->contains != NULL) fsi_index_push(ix, r->contains, FEMU_FS_INDEX_CONTAINS, 0U);
  ix->prefix = ix->n;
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

/* Single-field indexes end with the name. Recorded carriers end with the membership field. */
static fsi_index_t *fsi_single_field_index(fsi_ctx_t *c, femu_slice_t collection, bool group, const fsi_path_t *field,
                                           femu_fs_index_mode_t mode, femu_fs_index_mode_t name_mode, const fsi_path_t *contains) {
  size_t slots;
  uint32_t tail = femu_fsi_single_tail(contains != NULL, (uint32_t)name_mode, &slots);
  fsi_index_t *ix = fsi_index_new(collection, group, slots, c->arena);
  if (ix == NULL) {
    c->oom = true;
    return NULL;
  }
  fsi_index_push(ix, field, mode, 0U);
  fsi_index_push(ix, contains == NULL ? &k_name_path : contains, (femu_fs_index_mode_t)tail, 0U);
  return ix;
}

/* `automatic_index_for`. */
static fsi_index_t *fsi_automatic_index(fsi_ctx_t *c, const fsi_req_t *r, const fsi_set_t *set, femu_slice_t collection,
                                        bool group) {
  const fsi_path_t *touched = NULL;
  for (size_t i = 0U; i < r->neq; i++) {
    bool same = touched != NULL && fsi_path_eq(touched, r->eq[i]);
    if (femu_fsi_touch(false, touched != NULL, same) == FEMU_FSI_MULTIPLE_PATHS) return NULL;
    if (touched == NULL) touched = r->eq[i];
  }
  if (r->contains != NULL) {
    bool same = touched != NULL && fsi_path_eq(touched, r->contains);
    if (femu_fsi_touch(false, touched != NULL, same) == FEMU_FSI_MULTIPLE_PATHS) return NULL;
    touched = r->contains;
  }
  for (size_t i = 0U; i < r->norder; i++) {
    bool name = fsi_is_name(r->order[i].path);
    bool same = !name && touched != NULL && fsi_path_eq(touched, r->order[i].path);
    uint32_t action = femu_fsi_touch(name, touched != NULL, same);
    if (action == FEMU_FSI_MULTIPLE_PATHS) return NULL;
    if (action == FEMU_FSI_TOUCH_PATH) touched = r->order[i].path;
  }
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
    fsi_index_push(ix, &k_name_path, name_mode, 0U);
    return ix;
  }
  if (fsi_is_exempt(set, collection, touched, group)) return NULL;
  const fsi_order_t *ordered = NULL;
  for (size_t i = 0U; i < r->norder && ordered == NULL; i++) {
    if (fsi_path_eq(r->order[i].path, touched)) ordered = &r->order[i];
  }
  fsi_modes_t have = fsi_single_field_modes(set, collection, touched);
  femu_fs_index_mode_t mode = (femu_fs_index_mode_t)femu_fs_automatic_mode(
      r->contains != NULL, ordered != NULL, ordered != NULL && ordered->desc, name_desc,
      fsi_modes_have(have, group, FEMU_FS_INDEX_CONTAINS, 0U), fsi_modes_have(have, group, FEMU_FS_INDEX_ASCENDING, 0U),
      fsi_modes_have(have, group, FEMU_FS_INDEX_DESCENDING, 0U));
  if ((uint32_t)mode == 0U) return NULL;
  return fsi_single_field_index(c, collection, group, touched, mode, name_mode, NULL);
}

/* One field of an index's prefix: whether `r` asks for it. `seen` tells whether the array field was taken. */
static bool fsi_prefix_step(const fsi_field_t *field, const fsi_req_t *r, bool *seen, uint32_t *tail) {
  uint32_t mode = (uint32_t)field->mode;
  bool equality = fsi_mode_ordered(field->mode) && fsi_list_has(r->eq, r->neq, field->path);
  bool member = mode == FEMU_FS_INDEX_CONTAINS && r->contains != NULL && fsi_path_eq(field->path, r->contains);
  return femu_fsi_prefix_field(mode, equality, member, *seen, seen, tail);
}

/* `composite_fields_serve`. Production takes the equalities and the array field in any order, as long as they
 * stand before the ordered fields. */
static bool fsi_composite_serves(const fsi_index_t *ix, const fsi_req_t *r, femu_slice_t collection, bool group) {
  bool required = r->contains != NULL;
  size_t pos;
  if (!femu_fsi_composite_prefix(femu_slice_eq(ix->group, collection), ix->cg, group, ix->n, r->neq, required, &pos)) return false;
  bool seen = false;
  uint32_t tail = 0U;
  for (size_t i = 0U; i < pos; i++) {
    if (!fsi_prefix_step(&ix->f[i], r, &seen, &tail)) return false;
  }
  if (seen != required) return false;
  for (size_t i = 0U; i < r->neq; i++) {
    bool found = false;
    for (size_t k = 0U; k < pos && !found; k++) found = fsi_mode_ordered(ix->f[k].mode) && fsi_path_eq(ix->f[k].path, r->eq[i]);
    if (!found) return false;
  }
  size_t next = 0U;
  bool have_last = tail != 0U;
  femu_fs_index_mode_t last = have_last ? (femu_fs_index_mode_t)tail : FEMU_FS_INDEX_ASCENDING;
  for (size_t i = pos; i < ix->n; i++) {
    if (fsi_is_name(ix->f[i].path)) continue;
    while (next < r->norder && fsi_is_name(r->order[next].path)) next++;
    bool same = next < r->norder && fsi_path_eq(ix->f[i].path, r->order[next].path);
    if (!femu_fsi_order_match(next, r->norder, same, (uint32_t)ix->f[i].mode, same && r->order[next].desc)) return false;
    next++;
    have_last = true;
    last = ix->f[i].mode;
  }
  while (next < r->norder && fsi_is_name(r->order[next].path)) next++;
  if (next < r->norder) return false;
  size_t name = pos;
  while (name < ix->n && !fsi_is_name(ix->f[name].path)) name++;
  return femu_fs_name_direction_ok(name < ix->n, name < ix->n ? (uint32_t)ix->f[name].mode : 0U, have_last, (uint32_t)last,
                                   (uint32_t)fsi_mode_for(fsi_requested_name_desc(r)));
}

/* --- Merges --- */

/* `fields` are the equalities the member covers, `array` whether it covers the array filter too, and `weight` their
 * number. */
typedef struct {
  fsi_paths_t fields;
  bool array;
  size_t weight;
  const fsi_index_t *index;
} fsi_cand_t;

static bool fsi_paths_subset(const fsi_paths_t *a, const fsi_paths_t *b) {
  for (size_t i = 0U; i < a->n; i++) {
    if (!fsi_list_has(b->p, b->n, a->p[i])) return false;
  }
  return true;
}

typedef struct {
  size_t n;
  const fsi_index_t **ix;
} fsi_members_t;

static bool fsi_members_alloc(fsi_ctx_t *c, fsi_members_t *m, size_t cap) {
  m->n = 0U;
  size_t slots = femu_fsi_array_slots(cap, 1U, SIZE_MAX / sizeof(fsi_index_t *));
  if (slots == 0U) return !(c->oom = true);
  m->ix = (const fsi_index_t **)femu_arena_alloc(c->arena, slots * sizeof(fsi_index_t *));
  if (m->ix == NULL) return !(c->oom = true);
  return true;
}

/* A composite as a member of a merge: it serves, on its own, the part of `asked` that its prefix holds. */
static bool fsi_merge_member(fsi_ctx_t *c, const fsi_index_t *ix, const fsi_req_t *asked, femu_slice_t collection, bool group,
                             fsi_cand_t *cd) {
  size_t served = 0U;
  uint32_t tail;
  cd->array = false;
  while (served < ix->n && fsi_prefix_step(&ix->f[served], asked, &cd->array, &tail)) served++;
  if (served == 0U) return false;
  fsi_req_t sub;
  memset(&sub, 0, sizeof(sub));
  sub.eq = (const fsi_path_t **)femu_arena_alloc(c->arena, served * sizeof(fsi_path_t *));
  cd->fields.n = 0U;
  cd->fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, served * sizeof(fsi_path_t *));
  if (sub.eq == NULL || cd->fields.p == NULL) {
    c->oom = true;
    return false;
  }
  for (size_t k = 0U; k < served; k++) {
    if (!fsi_mode_ordered(ix->f[k].mode)) continue;
    sub.eq[sub.neq++] = ix->f[k].path;
    fsi_paths_insert(&cd->fields, ix->f[k].path);
  }
  if (!femu_fsi_merge_candidate(served, cd->fields.n, cd->array, &cd->weight)) return false;
  sub.contains = cd->array ? asked->contains : NULL;
  sub.order = asked->order;
  sub.norder = asked->norder;
  cd->index = ix;
  return fsi_composite_serves(ix, &sub, collection, group);
}

/* An automatic index as a member of a merge: it covers the equality on `field`, or with `array` the array filter. */
static bool fsi_merge_automatic(fsi_ctx_t *c, const fsi_path_t *field, bool array, const fsi_index_t *index, fsi_cand_t *cd) {
  cd->fields.n = 0U;
  cd->fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, sizeof(fsi_path_t *));
  if (cd->fields.p == NULL || index == NULL) return !(c->oom = true);
  if (!array) cd->fields.p[cd->fields.n++] = field;
  cd->array = array;
  cd->weight = 1U;
  cd->index = index;
  return true;
}

/* `merged_indexes_for`. */
static bool fsi_merged_indexes(fsi_ctx_t *c, const fsi_req_t *r, const fsi_set_t *set, femu_slice_t collection, bool group,
                               fsi_members_t *out) {
  if (!femu_fsi_merge_possible(r->neq, r->contains != NULL, r->eq_ordered)) return false;
  size_t fields = femu_fsi_array_slots(r->neq, 2U, SIZE_MAX / sizeof(fsi_path_t *));
  size_t cand_cap = femu_fsi_array_slots(set->ncomp, fields, SIZE_MAX / sizeof(fsi_cand_t));
  if (fields == 0U || cand_cap == 0U) return !(c->oom = true);
  fsi_cand_t *cands = (fsi_cand_t *)femu_arena_alloc(c->arena, cand_cap * sizeof(fsi_cand_t));
  if (cands == NULL) return !(c->oom = true);
  bool name_only = true;
  for (size_t i = 0U; i < r->norder; i++) name_only &= fsi_is_name(r->order[i].path);
  bool shared = r->contains != NULL && fsi_list_has(r->eq, r->neq, r->contains);
  bool array = femu_fsi_merge_separate(r->contains != NULL, shared, name_only);
  fsi_req_t asked = *r;
  if (!femu_fsi_merge_carries(r->contains != NULL, name_only)) asked.contains = NULL;
  size_t nc = 0U;
  for (size_t i = 0U; i < set->ncomp; i++) {
    if (fsi_merge_member(c, set->comp[i], &asked, collection, group, &cands[nc])) nc++;
    if (c->oom) return false;
  }
  /* Largest first, stable. */
  for (size_t i = 1U; i < nc; i++) {
    fsi_cand_t x = cands[i];
    if (cands[i - 1U].weight >= x.weight) continue;
    size_t lo = 0U, hi = i - 1U, j = hi / 2U;
    while (lo < hi) {
      int cmp = femu_fs_count_order(cands[j].weight, x.weight);
      j = femu_fsi_stable_slot(lo, hi, cmp, true, &lo, &hi);
    }
    memmove(cands + j + 1U, cands + j, (i - j) * sizeof(*cands));
    cands[j] = x;
  }
  if (name_only) {
    femu_fs_index_mode_t name_mode = fsi_mode_for(fsi_requested_name_desc(r));
    const fsi_path_t **eq = fsi_sorted_eq(c, r);
    if (eq == NULL) return false;
    for (size_t i = 0U; i < r->neq; i++) {
      bool exempt = fsi_is_exempt(set, collection, eq[i], group);
      bool enabled = !exempt && fsi_has_mode(set, collection, eq[i], group, name_mode, 0U);
      if (femu_fsi_member_allowed(false, (uint32_t)name_mode, exempt, enabled)) {
        const fsi_index_t *ix = fsi_single_field_index(c, collection, group, eq[i], name_mode, name_mode, NULL);
        if (!fsi_merge_automatic(c, eq[i], false, ix, &cands[nc])) return false;
        nc++;
      }
    }
    bool exempt = r->contains == NULL || fsi_is_exempt(set, collection, r->contains, group);
    bool enabled = !exempt && fsi_has_mode(set, collection, r->contains, group, FEMU_FS_INDEX_CONTAINS, 0U);
    if (femu_fsi_member_allowed(true, (uint32_t)name_mode, exempt, enabled)) {
      const fsi_index_t *ix = fsi_single_field_index(c, collection, group, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode, NULL);
      if (!fsi_merge_automatic(c, r->contains, array, ix, &cands[nc])) return false;
      nc++;
    }
  }
  fsi_paths_t covered;
  bool array_covered = false;
  covered.n = 0U;
  covered.p = (const fsi_path_t **)femu_arena_alloc(c->arena, fields * sizeof(fsi_path_t *));
  if (covered.p == NULL || !fsi_members_alloc(c, out, nc)) return !(c->oom = true);
  for (size_t i = 0U; i < nc; i++) {
    if (!femu_fsi_merge_adds(fsi_paths_subset(&cands[i].fields, &covered), cands[i].array, array_covered)) continue;
    for (size_t k = 0U; k < cands[i].fields.n; k++) fsi_paths_insert(&covered, cands[i].fields.p[k]);
    array_covered |= cands[i].array;
    out->ix[out->n++] = cands[i].index;
  }
  return femu_fsi_merge_complete(r->neq, covered.n, array, array_covered);
}

/* --- The recorded stage-B shapes (`RecordedShape`) --- */

typedef enum { ER_NONE = 0, ER_DESCENDING_NAME, ER_EITHER_NAME, ER_ORDERED_GROUP_COMPOSITE } fsi_eq_refusal_t;

/* The numbers that femu_fs_index_rules.h uses. */
_Static_assert(FSI_FIELD == 0 && FSI_UNARY == 1 && OP_EQ == 0 && OP_NE == 1 && OP_GTE == 5 && OP_AC == 6 && OP_IN == 7 &&
                   OP_ACA == 8 && OP_NIN == 9 && UOP_NULL == 0 && UOP_NAN == 1 && UOP_NOT_NULL == 2 && UOP_NOT_NAN == 3,
               "filter kinds");
_Static_assert(ER_NONE == 0 && ER_DESCENDING_NAME == 1 && ER_EITHER_NAME == 2 && ER_ORDERED_GROUP_COMPOSITE == 3, "equality refusals");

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
_Static_assert(RM_DESCENDING == 1 && RM_DESCENDING_MEMBER == 2 && RM_GROUP_DESCENDING_PAIR == 3 && RM_DESCENDING_TRIPLE == 4 &&
                   RM_COUNT_PAIR == 5 && RM_SHARED_ASCENDING == 6 && RM_CARRIER == 7 && RM_CARRIER_OR_REVERSE_AUTOMATIC == 8 &&
                   RM_REVERSE_AUTOMATIC == 9 && RM_SHARED_ARRAY_PATH == 10,
               "femu_fs_merge_shape and femu_fs_merge_stage");

typedef struct {
  fsi_rmerge_t merge;
  fsi_eq_refusal_t eq_refusal;
} fsi_shape_t;

static bool fsi_ordinary_value(const femu_value_t *v) {
  return femu_fs_ordinary(v->kind == FEMU_VAL_NULL, v->kind == FEMU_VAL_DOUBLE,
                          v->kind == FEMU_VAL_DOUBLE && v->u.double_val != v->u.double_val);
}

/* `conjunction_atoms`: the field filters of a conjunction (nested ands included). */
static bool fsi_conjunction_atoms(const fsi_filter_t *f, const fsi_filter_t **atoms, size_t *n, size_t cap) {
  uint32_t step = femu_fsi_conjunction_step((uint32_t)f->kind, *n, cap);
  if (step == FEMU_FSI_ATOM_ADD) {
    atoms[(*n)++] = f;
    return true;
  }
  if (step == FEMU_FSI_ATOM_CHILDREN) {
    for (size_t i = 0U; i < f->n; i++) {
      if (!fsi_conjunction_atoms(f->kids[i], atoms, n, cap)) return false;
    }
    return true;
  }
  return false;
}

/* `recorded_merge_shape`. */
static fsi_rmerge_t fsi_recorded_merge_shape(fsi_ctx_t *c, const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                             size_t nagg) {
  bool count = false;
  if (aggregation && nagg > 0U) {
    if (!fsi_count_only(nagg, (uint32_t)aggs[0].kind, aggs[0].has_up_to)) return RM_NONE;
    count = true;
  }
  if (q->filter == NULL) return RM_NONE;
  size_t cap = femu_fsi_plan_slots(fsi_filter_leaves(q->filter), SIZE_MAX / sizeof(fsi_filter_t *), SIZE_MAX / sizeof(fsi_path_t *), SIZE_MAX / sizeof(bool));
  if (cap == 0U) {
    c->oom = true;
    return RM_NONE;
  }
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
    bool single = a->op == OP_ACA && a->value->kind == FEMU_VAL_ARRAY && a->value->u.array_val.count == 1U &&
                  fsi_ordinary_value(&a->value->u.array_val.items[0]);
    uint32_t role = femu_fs_atom_role(a->op, fsi_is_name(a->path), fsi_ordinary_value(a->value), single);
    if (role == 0U) return RM_NONE;
    if (role == 1U) {
      if (fsi_list_has(eq, neq, a->path)) return RM_NONE;
      eq_array[neq] = a->value->kind == FEMU_VAL_ARRAY;
      eq[neq++] = a->path;
    } else {
      if (member != NULL) return RM_NONE;
      member = a->path;
      any = role == 3U;
    }
  }
  uint32_t order = femu_fs_explicit_name(q->norder, q->norder > 0U && fsi_is_name(q->order[0].path),
                                         q->norder > 0U && q->order[0].desc);
  if (order == 3U) return RM_NONE;
  uint32_t shared = 0U;
  for (size_t i = 0U; member != NULL && i < neq && shared == 0U; i++) {
    if (fsi_path_eq(eq[i], member)) shared = eq_array[i] ? 1U : 2U;
  }
  return (fsi_rmerge_t)femu_fs_merge_shape(order, q->group, count, any, neq, member != NULL, shared);
}

static const fsi_path_t *fsi_ordinary_equality_field(const fsi_filter_t *f) {
  bool plain = f->kind == FSI_FIELD && !fsi_is_name(f->path);
  return femu_fsi_equality_match((uint32_t)f->kind, f->op, plain, plain && fsi_ordinary_value(f->value)) ? f->path : NULL;
}

/* `recorded_equality_refusal`. */
static fsi_eq_refusal_t fsi_recorded_equality_refusal(const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                                      size_t nagg) {
  bool no_aggs = !aggregation || nagg == 0U;
  bool two = q->norder > 1U, first_desc = q->norder > 0U && q->order[0].desc;
  bool second_name = two && fsi_is_name(q->order[1].path);
  if (femu_fs_ordered_composite(q->filter != NULL, q->group, no_aggs, q->norder, q->norder > 0U && fsi_is_name(q->order[0].path),
                                first_desc, second_name, two && q->order[1].desc)) {
    return ER_ORDERED_GROUP_COMPOSITE;
  }
  if (q->filter == NULL) return ER_NONE;
  bool name_only = true;
  for (size_t i = 0U; i < q->norder; i++) name_only &= fsi_is_name(q->order[i].path);
  const fsi_path_t *field = fsi_ordinary_equality_field(q->filter);
  if (field != NULL) {
    bool first_field = q->norder > 0U && fsi_path_eq(q->order[0].path, field);
    return (fsi_eq_refusal_t)femu_fs_equality_refusal(no_aggs, !no_aggs && fsi_count_only(nagg, (uint32_t)aggs[0].kind, aggs[0].has_up_to), name_only, q->norder,
                                                      first_field, first_desc, second_name);
  }
  if (!name_only || !no_aggs) return ER_NONE;
  const fsi_filter_t *f = q->filter;
  bool recorded = false;
  uint32_t probe = femu_fsi_recorded_equality((uint32_t)f->kind, f->op, f->n);
  if (probe == FEMU_FSI_RECORDED_IN) {
    bool array = f->value->kind == FEMU_VAL_ARRAY;
    size_t count = array ? f->value->u.array_val.count : 0U;
    bool ordinary = count == 1U && fsi_ordinary_value(&f->value->u.array_val.items[0]);
    recorded = femu_fsi_singleton_decision(array, count, ordinary, fsi_is_name(f->path));
  } else if (probe == FEMU_FSI_RECORDED_NULL) {
    recorded = !fsi_is_name(f->path);
  } else if (probe == FEMU_FSI_RECORDED_PAIR) {
    const fsi_path_t *l = fsi_ordinary_equality_field(f->kids[0]);
    const fsi_path_t *r = fsi_ordinary_equality_field(f->kids[1]);
    recorded = l != NULL && r != NULL && fsi_path_eq(l, r);
  }
  return recorded ? ER_DESCENDING_NAME : ER_NONE;
}

/* --- The recorded decisions --- */

typedef enum { DD_SCAN_INDEX = 0, DD_SCAN_MERGE, DD_ASSUMED, DD_MISSING } fsi_dd_kind_t;
_Static_assert(DD_SCAN_INDEX == 0 && DD_SCAN_MERGE == 1 && DD_ASSUMED == 2 && DD_MISSING == 3, "disjunct decisions");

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
  bool pair = base->n == 2U;
  bool refused_group = femu_fsi_group_refusal(e->group, requested_desc, (uint32_t)shape.eq_refusal, base->n,
                                              pair ? (uint32_t)base->f[0].mode : 0U, pair && fsi_is_name(base->f[1].path),
                                              pair ? (uint32_t)base->f[1].mode : 0U, base->cg);
  if (refused_group && fsi_is_exempt(e->set, e->collection, base->f[0].path, false)) {
    FSI_FOR_COLLECTION(e, i, ix) {
      if (fsi_composite_serves(ix, r, e->collection, e->group) && !fsi_index_eq(ix, base)) return false;
    }
    return true;
  }
  bool recorded = femu_fs_refusal_recorded(requested_desc, (uint32_t)shape.eq_refusal);
  if (!femu_fsi_recorded_pair(recorded, r->neq, r->contains != NULL, base->n, base->n > 0U ? (uint32_t)base->f[0].mode : 0U, requested_desc)) return false;
  for (size_t i = 0U; i < r->norder; i++) {
    if (!fsi_is_name(r->order[i].path)) return false;
  }
  const fsi_index_t *autom = fsi_automatic_index(c, r, e->set, e->collection, e->group);
  if (autom == NULL || !fsi_index_eq(autom, base)) return false;
  for (size_t i = 0U; i < e->set->ncomp; i++) {
    if (fsi_composite_serves(e->set->comp[i], r, e->collection, e->group)) return false;
  }
  return true;
}

/* The index of the catalog that is `want`, or a carrier `want` with its two fields exchanged; NULL when there is none. */
static const fsi_index_t *fsi_catalog_entry(const fsi_env_t *e, const fsi_index_t *want) {
  FSI_FOR_COLLECTION(e, i, ix) {
    if (fsi_index_eq(ix, want)) return ix;
    if (ix->cg != want->cg || want->n < 2U ||
        !femu_fsi_carrier_swapped(ix->n, want->n, (uint32_t)want->f[0].mode, (uint32_t)want->f[1].mode)) continue;
    bool swapped = true;
    for (size_t k = 0U; k < 2U; k++) {
      const fsi_field_t *x = &ix->f[k], *y = &want->f[1U - k];
      swapped = swapped && fsi_path_eq(x->path, y->path) && femu_fs_index_mode_same((uint32_t)x->mode, x->dim, (uint32_t)y->mode, y->dim);
    }
    if (swapped) return ix;
  }
  return NULL;
}

/* `RelevantConfiguration::for_fields(..).matches(..)`. */
static bool fsi_catalog_matches(const fsi_env_t *e, const fsi_path_t *const *fields, size_t nfields,
                                const fsi_index_t *const *composites, size_t ncomposites, const fsi_modes_t *modes) {
  size_t actual = 0U;
  for (size_t i = 0U; i < e->set->ncomp; i++) {
    femu_slice_t group = e->set->comp[i]->group;
    if (femu_svc_same(group.ptr, group.len, e->collection.ptr, e->collection.len)) actual++;
  }
  if (actual != ncomposites) return false;
  for (size_t k = 0U; k < ncomposites; k++) {
    if (fsi_catalog_entry(e, composites[k]) == NULL) return false;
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
_Static_assert(RO_NO_CARRIER == 0 && RO_UNAVAILABLE == 1 && RO_MEMBERS == 2 && RO_MEMBERS_FOR_UNSERVED == 3, "carrier outcomes");

/* `recorded_merge_outcome`. */
static fsi_ro_kind_t fsi_recorded_merge_outcome(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, bool group,
                                                fsi_members_t *out) {
  const fsi_path_t *contains = r->contains;
  bool name_only = true;
  for (size_t i = 0U; i < r->norder; i++) name_only &= fsi_is_name(r->order[i].path);
  if (!femu_fsi_recorded_possible(contains != NULL, r->neq, r->eq_ordered, name_only)) return RO_UNAVAILABLE;
  bool name_desc = fsi_requested_name_desc(r);
  femu_fs_index_mode_t name_mode = fsi_mode_for(name_desc);
  const fsi_path_t **fields = fsi_sorted_eq(c, r);
  if (fields == NULL || !fsi_members_alloc(c, out, r->neq + 1U)) return RO_UNAVAILABLE;
  /* `automatic`: the enabled automatic index of a field in a mode. */
#define FSI_AUTOMATIC(field, mode)                                                                                        \
  ((!fsi_is_exempt(e->set, e->collection, (field), group) && fsi_has_mode(e->set, e->collection, (field), group, (mode), 0U)) \
       ? fsi_single_field_index(c, e->collection, group, (field), (mode), name_mode, NULL)                                       \
       : NULL)
  /* Covered equality fields; the contains cover is always part of `covered`. */
  const fsi_path_t **covered = (const fsi_path_t **)femu_arena_alloc(c->arena, (r->neq + 1U) * sizeof(fsi_path_t *));
  if (covered == NULL) {
    c->oom = true;
    return RO_UNAVAILABLE;
  }
  size_t ncovered = 0U;
  fsi_ro_kind_t result = RO_MEMBERS;
  if (name_desc) {
    const fsi_index_t *first = FSI_AUTOMATIC(contains, FEMU_FS_INDEX_CONTAINS);
    if (first == NULL) return RO_UNAVAILABLE;
    out->ix[out->n++] = first;
  } else {
    const fsi_index_t *carrier = NULL;
    size_t carrier_served = 0U;
    bool unqualified = false;
    for (size_t form = 0U; form < 2U && carrier == NULL; form++) {
      FSI_FOR_COLLECTION(e, i, ix) {
        size_t served = 0U, equalities;
        bool seen = false;
        uint32_t tail;
        while (served < ix->n && fsi_prefix_step(&ix->f[served], r, &seen, &tail)) served++;
        bool array_last = seen && ix->f[served - 1U].mode == FEMU_FS_INDEX_CONTAINS;
        if (!femu_fsi_carrier_probe(served, seen, array_last, form == 0U, &equalities)) continue;
        fsi_req_t sub;
        memset(&sub, 0, sizeof(sub));
        const fsi_path_t **sub_eq = (const fsi_path_t **)femu_arena_alloc(c->arena, equalities * sizeof(fsi_path_t *));
        if (sub_eq == NULL) {
          c->oom = true;
          return RO_UNAVAILABLE;
        }
        bool ascending_prefix = true;
        for (size_t k = 0U; k < served; k++) {
          if (ix->f[k].mode == FEMU_FS_INDEX_CONTAINS) continue;
          /* A repeated equality leaves the prefix one field short, and the index does not serve. */
          if (!fsi_list_has(sub_eq, sub.neq, ix->f[k].path)) sub_eq[sub.neq++] = ix->f[k].path;
          ascending_prefix &= ix->f[k].mode == FEMU_FS_INDEX_ASCENDING;
        }
        sub.eq = sub_eq;
        sub.contains = contains;
        sub.order = r->order;
        sub.norder = r->norder;
        bool serves = !ix->cg && ascending_prefix && fsi_composite_serves(ix, &sub, e->collection, false);
        uint32_t pick = femu_fsi_pick_carrier(ix->cg, ascending_prefix, serves, carrier != NULL);
        if (pick == FEMU_FSI_UNQUALIFIED) {
          unqualified = true;
          continue;
        }
        if (pick == FEMU_FSI_AMBIGUOUS) return RO_UNAVAILABLE;
        carrier = ix;
        carrier_served = served;
      }
    }
    result = (fsi_ro_kind_t)femu_fsi_merge_result(carrier != NULL, unqualified);
    if (carrier == NULL) return result;
    out->ix[out->n++] = carrier;
    for (size_t k = 0U; k < carrier_served; k++) {
      if (carrier->f[k].mode == FEMU_FS_INDEX_CONTAINS) continue;
      if (!fsi_list_has(covered, ncovered, carrier->f[k].path)) covered[ncovered++] = carrier->f[k].path;
    }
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
  return result;
}

/* `recorded_merge`. */
static bool fsi_recorded_merge(fsi_ctx_t *c, const fsi_req_t *r, const fsi_env_t *e, fsi_rmerge_t kase, fsi_members_t *out) {
  const fsi_path_t *contains = r->contains;
  uint32_t stage = femu_fs_merge_stage((uint32_t)kase, contains != NULL, r->neq);
  if (stage == 0U) return false;
  bool group = e->group;
  static const femu_fs_sf_mode_t k_both_asc[2] = {{false, FEMU_FS_INDEX_ASCENDING, 0U}, {true, FEMU_FS_INDEX_ASCENDING, 0U}};
  const fsi_modes_t none = {0U, NULL};
  const fsi_modes_t builtin = {3U, k_builtin_modes};
  if (stage == 1U) {
    const fsi_path_t *equality = r->eq[0];
    const fsi_index_t *member =
        fsi_single_field_index(c, e->collection, false, equality, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_DESCENDING, NULL);
    if (member == NULL) return false;
    const fsi_path_t *fields[3] = {equality, contains, &k_name_path};
    const fsi_modes_t modes[3] = {none, builtin, builtin};
    if (fsi_catalog_matches(e, fields, 3U, &member, 1U, modes)) {
      if (!fsi_members_alloc(c, out, 2U)) return false;
      out->ix[out->n++] =
          fsi_single_field_index(c, e->collection, false, contains, FEMU_FS_INDEX_CONTAINS, FEMU_FS_INDEX_DESCENDING, NULL);
      out->ix[out->n++] = member;
      return !c->oom;
    }
  }
  if (stage == 2U) {
    const fsi_path_t *e1 = r->eq[0];
    const fsi_path_t *e2 = r->eq[1];
    fsi_index_t *asc = fsi_single_field_index(c, e->collection, false, e1, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING, contains);
    fsi_index_t *second = fsi_single_field_index(c, e->collection, false, e2, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING, contains);
    if (asc == NULL || second == NULL) return false;
    const fsi_path_t *fields[3] = {e1, e2, contains};
    const fsi_modes_t empty3[3] = {none, none, none};
    const fsi_index_t *pair[2] = {asc, second};
    if (!group && fsi_catalog_matches(e, fields, 3U, pair, 2U, empty3)) {
      if (!fsi_members_alloc(c, out, 2U)) return false;
      out->ix[out->n++] = fsi_catalog_entry(e, second);
      out->ix[out->n++] = fsi_catalog_entry(e, asc);
      return true;
    }
    if (kase == RM_CARRIER_OR_REVERSE_AUTOMATIC) {
      fsi_index_t *desc = fsi_single_field_index(c, e->collection, false, e1, FEMU_FS_INDEX_DESCENDING, FEMU_FS_INDEX_ASCENDING, contains);
      fsi_index_t *group_carrier = fsi_single_field_index(c, e->collection, true, e1, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING, contains);
      fsi_index_t *remainder =
          fsi_single_field_index(c, e->collection, group, e2, FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_ASCENDING, NULL);
      if (desc == NULL || group_carrier == NULL || remainder == NULL) return false;
      const fsi_modes_t modes[3] = {none, builtin, none};
      const fsi_index_t *asc_desc[2] = {asc, desc};
      const fsi_index_t *desc_only = desc;
      if (!group && (fsi_catalog_matches(e, fields, 3U, asc_desc, 2U, modes) ||
                     fsi_catalog_matches(e, fields, 3U, &desc_only, 1U, modes))) {
        fsi_index_push(desc, &k_name_path, FEMU_FS_INDEX_ASCENDING, 0U);
        if (!fsi_members_alloc(c, out, 2U)) return false;
        out->ix[out->n++] = desc;
        out->ix[out->n++] = remainder;
        return true;
      }
      const fsi_modes_t group_modes[3] = {none, {2U, k_both_asc}, none};
      const fsi_index_t *gc = group_carrier;
      if (fsi_catalog_matches(e, fields, 3U, &gc, 1U, group_modes)) {
        if (!fsi_members_alloc(c, out, 2U)) return false;
        out->ix[out->n++] = fsi_catalog_entry(e, group_carrier);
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
    ordered.ix[ordered.n++] = fsi_single_field_index(c, e->collection, false, fields[i], name_mode, name_mode, NULL);
  }
  if (c->oom) return false;
  uint32_t shape = femu_fsi_plan_shape((uint32_t)kase, r->neq, r->contains != NULL);
  if (shape == FEMU_FSI_PLAN_SHARED) {
    if (!fsi_members_eq(&ordered, base) ||
        !fsi_has_mode(e->set, e->collection, r->contains, false, FEMU_FS_INDEX_CONTAINS, 0U)) {
      return false;
    }
    /* Stable sort by "is the array field" (false first). */
    fsi_members_t sorted;
    if (!fsi_members_alloc(c, &sorted, ordered.n + 1U)) return false;
    sorted.ix[sorted.n++] =
        fsi_single_field_index(c, e->collection, false, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode, NULL);
    for (int pass = 0; pass < 2; pass++) {
      for (size_t i = 0U; i < ordered.n; i++) {
        bool is_array = fsi_path_eq(ordered.ix[i]->f[0].path, r->contains);
        if (is_array == (pass == 1)) sorted.ix[sorted.n++] = ordered.ix[i];
      }
    }
    *out = sorted;
    return !c->oom;
  }
  if (shape == FEMU_FSI_PLAN_REVERSE) {
    if (r->contains != NULL) {
      ordered.ix[ordered.n++] =
          fsi_single_field_index(c, e->collection, false, r->contains, FEMU_FS_INDEX_CONTAINS, name_mode, NULL);
    }
    if (c->oom || !fsi_members_eq(&ordered, base)) return false;
    if (kase == RM_CARRIER_OR_REVERSE_AUTOMATIC) {
      fsi_members_t members;
      fsi_ro_kind_t k = fsi_recorded_merge_outcome(c, r, e, false, &members);
      uint32_t replay = femu_fsi_replay_carrier((uint32_t)k);
      if (replay == 0U) return false;
      if (replay == FEMU_FSI_USE_CARRIER) {
        *out = members;
        return true;
      }
    }
    for (size_t i = 0U, j = ordered.n; i < j / 2U; i++) {
      const fsi_index_t *t = ordered.ix[i];
      size_t partner = femu_fsi_reversed_slot(j, i);
      ordered.ix[i] = ordered.ix[partner];
      ordered.ix[partner] = t;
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
  uint32_t source = femu_fsi_merge_source((uint32_t)base.kind, e->group);
  if (r->contains != NULL) {
    const fsi_path_t *array = r->contains;
    bool array_first = false;
    uint32_t probe = femu_fsi_array_probe((uint32_t)shape.merge, r->neq, source == FEMU_FSI_RECORDED_MERGE);
    if (probe == FEMU_FSI_ARRAY_DESCENDING && fsi_is_exempt(e->set, e->collection, r->eq[0], false) &&
        fsi_is_exempt(e->set, e->collection, array, false)) {
      array_first = base.kind == DD_SCAN_INDEX;
      FSI_FOR_COLLECTION(e, i, ix) {
        bool array_last = ix->n > 0U && ix->f[ix->n - 1U].mode == FEMU_FS_INDEX_CONTAINS;
        if (femu_fsi_blocks_array_first(fsi_composite_serves(ix, r, e->collection, false), ix->cg, ix->n, array_last)) array_first = false;
      }
    } else if (probe == FEMU_FSI_ARRAY_SHARED) {
      array_first = true;
      for (size_t i = 0U; i < r->neq && array_first; i++) {
        fsi_modes_t m = fsi_single_field_modes(e->set, e->collection, r->eq[i]);
        uint32_t coll = 0U;
        uint32_t only = FEMU_FS_INDEX_ASCENDING;
        for (size_t k = 0U; k < m.n; k++) {
          coll = femu_fsi_catalog_mode(m.m[k].group, coll, only, (uint32_t)m.m[k].mode, &only);
        }
        bool is_array = fsi_path_eq(r->eq[i], array);
        array_first = femu_fsi_shared_mode(coll, is_array, only);
      }
      FSI_FOR_COLLECTION(e, i, ix) {
        for (size_t k = 0U; k < ix->n; k++) {
          if (fsi_path_eq(ix->f[k].path, array)) array_first = false;
        }
      }
    } else if (probe == FEMU_FSI_ARRAY_REVERSE) {
      if (fsi_is_exempt(e->set, e->collection, r->eq[0], false) &&
          fsi_has_mode(e->set, e->collection, array, false, FEMU_FS_INDEX_CONTAINS, 0U)) {
        const fsi_index_t *want =
            fsi_single_field_index(c, e->collection, false, r->eq[0], FEMU_FS_INDEX_ASCENDING, FEMU_FS_INDEX_DESCENDING, NULL);
        for (size_t i = 0U; want != NULL && i < e->set->ncomp && !array_first; i++) {
          array_first = fsi_index_eq(e->set->comp[i], want);
        }
      }
    } else if (probe == FEMU_FSI_ARRAY_GROUP) {
      if (fsi_is_exempt(e->set, e->collection, array, e->group)) {
        FSI_FOR_COLLECTION(e, i, ix) {
          if (ix->n == 0U || array_first) continue;
          const fsi_field_t *member = &ix->f[ix->n - 1U];
          size_t prefix = ix->n - 1U;
          bool ok = femu_fsi_array_member(ix->cg, e->group, fsi_path_eq(member->path, array), (uint32_t)member->mode, ix->n, r->neq);
          for (size_t k = 0U; ok && k < prefix; k++) {
            bool equality = fsi_list_has(r->eq, r->neq, ix->f[k].path);
            bool exempt = equality && fsi_is_exempt(e->set, e->collection, ix->f[k].path, e->group);
            ok = femu_fsi_array_prefix((uint32_t)ix->f[k].mode, equality, exempt);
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
        fsi_index_t *rot = fsi_index_copy(d.index, r->neq, c->arena);
        if (rot == NULL) {
          c->oom = true;
          return d;
        }
        d.index = rot;
      }
      return d;
    }
  }
  fsi_members_t members;
  bool have = false;
  if (source == FEMU_FSI_RECORDED_MERGE) {
    have = fsi_recorded_merge(c, r, e, shape.merge, &members);
  } else if (source == FEMU_FSI_RECORDED_PLAN) {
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
  size_t cap = femu_fsi_required_slots(r.neq, r.norder, true, SIZE_MAX / sizeof(fsi_field_t));
  fsi_index_t *req = cap == 0U ? NULL : fsi_index_new(e->collection, e->group, cap, c->arena);
  const fsi_path_t **eq = fsi_sorted_eq(c, &r);
  if (req == NULL || eq == NULL) {
    c->oom = true;
    return out;
  }
  for (size_t i = 0U; i < r.neq; i++) {
    uint32_t mode = femu_fsi_vector_field(fsi_path_eq(eq[i], q->vector_field), false, false, false);
    if (mode != 0U) fsi_index_push(req, eq[i], (femu_fs_index_mode_t)mode, 0U);
  }
  if (r.contains != NULL && !fsi_path_eq(r.contains, q->vector_field)) fsi_index_push(req, r.contains, FEMU_FS_INDEX_CONTAINS, 0U);
  req->prefix = req->n;
  for (size_t i = 0U; i < r.norder; i++) {
    bool name = fsi_is_name(r.order[i].path);
    uint32_t mode = femu_fsi_vector_field(!name && fsi_path_eq(r.order[i].path, q->vector_field), true, name, r.order[i].desc);
    if (mode != 0U) fsi_index_push(req, r.order[i].path, (femu_fs_index_mode_t)mode, 0U);
  }
  fsi_index_push(req, q->vector_field, FEMU_FS_INDEX_VECTOR, q->dim);
  bool automatic = req->n == 1U && fsi_has_mode(e->set, e->collection, q->vector_field, e->group, FEMU_FS_INDEX_VECTOR, q->dim);
  const fsi_index_t *catalog = NULL;
  femu_fs_index_def_t wanted;
  if (!fsi_index_to_def(req, c->arena, &wanted)) {
    c->oom = true;
    return out;
  }
  for (size_t i = 0U; !automatic && catalog == NULL && i < e->set->ncomp; i++) {
    if (femu_slice_eq(e->set->comp[i]->group, e->collection) && femu_fs_index_answers(e->set->defs[i], &wanted, req->prefix)) {
      catalog = e->set->comp[i];
    }
  }
  bool use_catalog;
  out.kind = (fsi_dd_kind_t)femu_fsi_vector_choice(req->n, automatic, catalog != NULL, fsi_assumes_missing(e->policy), &use_catalog);
  out.index = use_catalog ? catalog : req;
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
  size_t slots = femu_fsi_order_slots(src->order_count, 0U, 0U, SIZE_MAX / sizeof(fsi_order_t));
  if (slots == 0U) return !(c->oom = true);
  q->order = (fsi_order_t *)femu_arena_alloc(c->arena, slots * sizeof(fsi_order_t));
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
    q->dim = femu_fsi_vector_dimensions(q->vector_field != NULL, src->find_nearest.query_dim_count);
    if (q->dim == 0U) {
      c->unplanned = true;
      return false;
    }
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
  size_t paths = femu_fsi_array_slots(nagg, 1U, SIZE_MAX / sizeof(fsi_path_t *));
  if (paths == 0U) return !(c->oom = true);
  fields.p = (const fsi_path_t **)femu_arena_alloc(c->arena, paths * sizeof(fsi_path_t *));
  size_t slots = femu_fsi_order_slots(q->norder, ineq.n, nagg, SIZE_MAX / sizeof(fsi_order_t));
  if (slots == 0U) return !(c->oom = true);
  out->order = (fsi_order_t *)femu_arena_alloc(c->arena, slots * sizeof(fsi_order_t));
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
      uint32_t mode = femu_fsi_extend_order(fsi_is_name(f), present, desc);
      if (mode == 0U) continue;
      out->order[out->norder].path = f;
      out->order[out->norder].desc = mode == FEMU_FS_INDEX_DESCENDING;
      out->norder++;
    }
  }
  return true;
}

/* --- Production's display order for the console link (`observation_2a_suggestion`) --- */

static bool fsi_recorded_array_suggestion(const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs, size_t nagg,
                                          const fsi_index_t *req) {
  /* fields = [equalities..., contains, name] */
  bool name = req->n != 0U && fsi_is_name(req->f[req->n - 1U].path);
  if (!femu_fsi_link_header(req->n, name, req->n >= 2U ? (uint32_t)req->f[req->n - 2U].mode : 0U)) return false;
  size_t nfields = req->n - 1U;
  const fsi_field_t *contains = &req->f[nfields - 1U];
  size_t neq = nfields - 1U;
  femu_fs_index_mode_t name_mode = req->f[req->n - 1U].mode;
  for (size_t i = 0U; i < neq; i++) {
    if (req->f[i].mode != FEMU_FS_INDEX_ASCENDING) return false;
  }
  for (size_t i = 0U; i < q->norder; i++) {
    if (!fsi_is_name(q->order[i].path)) return false;
  }
  bool no_aggs = !aggregation || nagg == 0U;
  bool count = !no_aggs && fsi_count_only(nagg, (uint32_t)aggs[0].kind, aggs[0].has_up_to);
  if (!femu_fs_array_equalities_ok(req->cg, (uint32_t)name_mode, no_aggs, count, neq)) return false;
  if (q->filter == NULL || q->filter->kind != FSI_AND) return false;
  const fsi_filter_t *f = q->filter;
  if (f->n != neq + 1U) return false;
  bool array_matches = false;
  for (size_t i = 0U; i < f->n && !array_matches; i++) {
    const fsi_filter_t *k = f->kids[i];
    if (k->kind != FSI_FIELD || !fsi_path_eq(k->path, contains->path)) continue;
    uint32_t action = femu_fsi_array_operand(k->op, count, neq);
    if (action == FEMU_FSI_PLAIN_OPERAND) {
      array_matches = fsi_ordinary_value(k->value);
    } else if (action == FEMU_FSI_SINGLE_OPERAND) {
      array_matches = k->value->kind == FEMU_VAL_ARRAY && k->value->u.array_val.count == 1U &&
                      fsi_ordinary_value(&k->value->u.array_val.items[0]);
    }
  }
  if (!array_matches) return false;
  for (size_t i = 0U; i < neq; i++) {
    bool found = false;
    for (size_t k = 0U; k < f->n && !found; k++) {
      const fsi_filter_t *ch = f->kids[k];
      bool path = ch->kind == FSI_FIELD && fsi_path_eq(ch->path, req->f[i].path);
      found = femu_fsi_equality_match((uint32_t)ch->kind, ch->op, path, path && fsi_ordinary_value(ch->value));
    }
    if (!found) return false;
  }
  return true;
}

static const fsi_index_t *fsi_observation_2a(fsi_ctx_t *c, const fsi_query_t *q, bool aggregation, const fsi_agg_t *aggs,
                                             size_t nagg, const fsi_set_t *set, const fsi_index_t *req) {
  uint32_t link = femu_fsi_link_stage(req->n, req->n > 0U && fsi_is_name(req->f[req->n - 1U].path));
  if (link == 0U) return NULL;
  const fsi_field_t *name = &req->f[req->n - 1U];
  bool no_aggs = !aggregation || nagg == 0U;
  if (link == FEMU_FSI_LINK_PAIR) {
    /* `descending_equality_suggestion` */
    const fsi_field_t *equality = &req->f[0];
    if (!femu_fs_descending_pair(req->cg, no_aggs, (uint32_t)equality->mode, (uint32_t)name->mode, q->norder,
                                 q->norder > 0U && q->order[0].desc) ||
        !fsi_path_eq(q->order[0].path, equality->path)) {
      return NULL;
    }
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
  fsi_index_t *s = fsi_index_copy(req, req->n - 2U, c->arena);
  if (s == NULL) {
    c->oom = true;
    return NULL;
  }
  return s;
}

/* --- The planner --- */

_Thread_local femu_fs_charge_cache_t *femu_fs_charge_cache;

static bool fsi_read_set(fsi_ctx_t *c, const femu_fs_index_set_t *src, fsi_set_t *set, femu_fs_charge_cache_t *cache) {
  memset(set, 0, sizeof(*set));
  if (src == NULL || (!src->composite_count && !src->override_count)) return true;
  size_t composites = femu_fsi_array_slots(src->composite_count, 1U, SIZE_MAX / sizeof(fsi_index_t *));
  size_t overrides = femu_fsi_array_slots(src->override_count, 1U, SIZE_MAX / sizeof(fsi_override_t));
  if (composites == 0U || overrides == 0U) return !(c->oom = true);
  set->comp = (const fsi_index_t **)femu_arena_alloc(c->arena, composites * sizeof(fsi_index_t *));
  set->over = (fsi_override_t *)femu_arena_alloc(c->arena, overrides * sizeof(fsi_override_t));
  if (set->comp == NULL || set->over == NULL) return !(c->oom = true);
  set->defs = src->composites;
  for (size_t i = 0U; i < src->composite_count; i++) {
    const femu_fs_index_def_t *def = src->composites[i];
    const fsi_index_t *ix = NULL;
    if (femu_fs_cache_slot(i, FEMU_FS_CHARGE_SLOTS, cache != NULL)) {
      if (cache->definition[i] == def) {
        ix = cache->parsed[i];
      } else if (!cache->definition[i] && !cache->arena.allocation_failed &&
                 (cache->arena.head || femu_arena_init_bounded(&cache->arena, 4096U, 1048576U))) {
        ix = fsi_index_from_def(def, &cache->arena);
        if (ix) {
          cache->definition[i] = def;
          cache->parsed[i] = ix;
        }
      }
    }
    if (!ix) ix = fsi_index_from_def(def, c->arena);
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
      d->field = fsi_path_from_canonical(o->field, femu_fsi_text_length((const uint8_t *)o->field), c->arena);
      if (d->field == NULL) return !(c->oom = true);
    }
    d->n = o->mode_count;
    d->modes = o->modes;
  }
  return true;
}

static bool fsi_read_aggs(fsi_ctx_t *c, const femu_aggregation_t *aggs, size_t n, fsi_agg_t **out) {
  size_t cap = femu_fsi_array_slots(n, 1U, SIZE_MAX / sizeof(fsi_agg_t));
  if (cap == 0U) return !(c->oom = true);
  *out = (fsi_agg_t *)femu_arena_alloc(c->arena, cap * sizeof(fsi_agg_t));
  if (*out == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < n; i++) {
    fsi_agg_t *a = &(*out)[i];
    memset(a, 0, sizeof(*a));
    bool bounded = aggs[i].op == FEMU_AGG_COUNT && aggs[i].has_up_to;
    a->kind = (fsi_agg_kind_t)femu_fsi_aggregation((uint32_t)aggs[i].op, bounded, &a->has_up_to);
    if (a->kind != FSI_AGG_COUNT) {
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
  size_t slots = femu_fsi_scan_length((uint32_t)d->kind, d->members.n, SIZE_MAX / sizeof(femu_fs_index_def_t), &scan->merge);
  if (slots == 0U) return !(c->oom = true);
  scan->count = slots - 1U;
  scan->indexes = (femu_fs_index_def_t *)femu_arena_alloc(c->arena, slots * sizeof(femu_fs_index_def_t));
  if (scan->indexes == NULL) return !(c->oom = true);
  for (size_t i = 0U; i < scan->count; i++) {
    const fsi_index_t *ix = scan->merge ? d->members.ix[i] : d->index;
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
  bool read = fsi_read_query(c, query, &q) && fsi_read_set(c, src_set, &set, NULL) && fsi_read_aggs(c, aggs, nagg, &fa);
  uint32_t input = femu_fsi_plan_input(read, c->oom || arena->allocation_failed, q.collection.len);
  if (input == FEMU_FSI_INPUT_OOM) return false;
  if (input == FEMU_FSI_INPUT_UNPLANNED) return true;
  if (input == FEMU_FSI_INPUT_KINDLESS) {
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
  if (!fsi_dnf_of(c, plan_q.filter, &dnf)) return !c->oom;
  fsi_order_t *eff = NULL;
  size_t neff = 0U;
  if (!fsi_effective_order(c, &plan_q, &eff, &neff)) return false;
  fsi_env_t env = {&set, q.collection, q.group, policy};
  fsi_shape_t shape = {RM_NONE, ER_NONE};
  uint32_t type = femu_fsi_query_type(plan_q.nearest, aggregation);
  if (type != FEMU_FSI_QUERY_NEAREST) {
    shape.merge = fsi_recorded_merge_shape(c, &plan_q, aggregation, fa, nagg);
    shape.eq_refusal = fsi_recorded_equality_refusal(&plan_q, aggregation, fa, nagg);
  }
  size_t slots = femu_fsi_plan_slots(dnf.n, SIZE_MAX / sizeof(femu_fs_planned_scan_t), SIZE_MAX / sizeof(femu_fs_index_def_t), SIZE_MAX / sizeof(fsi_index_t *));
  if (slots == 0U) return false;
  out->scans = (femu_fs_planned_scan_t *)femu_arena_alloc(arena, slots * sizeof(femu_fs_planned_scan_t));
  out->missing = (femu_fs_index_def_t *)femu_arena_alloc(arena, slots * sizeof(femu_fs_index_def_t));
  const fsi_index_t **missing = (const fsi_index_t **)femu_arena_alloc(arena, slots * sizeof(fsi_index_t *));
  if (c->oom || out->scans == NULL || out->missing == NULL || missing == NULL) return false;
  const fsi_index_t *first_missing = NULL;
  const fsi_index_t *first_assumed = NULL;
  bool any_merge = false;
  size_t nmissing = 0U;
  for (size_t i = 0U; i < dnf.n; i++) {
    fsi_dd_t d;
    if (type == FEMU_FSI_QUERY_NEAREST) {
      d = fsi_decide_nearest(c, &dnf.d[i], eff, neff, &plan_q, &env);
    } else {
      fsi_req_t r;
      bool ok = type == FEMU_FSI_QUERY_AGGREGATE ? fsi_requirement_for_aggregation(c, &dnf.d[i], eff, neff, fa, nagg, &r)
                            : fsi_requirement_for(c, &dnf.d[i], eff, neff, 0U, &r);
      if (!ok) return false;
      d = fsi_decide_disjunct(c, &r, &env, shape);
    }
    if (c->oom) return false;
    bool collect;
    uint32_t next = femu_fsi_scan_action((uint32_t)d.kind, &collect);
    if (collect) {
      bool seen = false;
      for (size_t k = 0U; k < nmissing && !seen; k++) seen = fsi_index_eq(missing[k], d.index);
      size_t end;
      uint32_t marker = femu_fsi_missing_step((uint32_t)d.kind, seen, first_assumed != NULL, first_missing != NULL, nmissing, dnf.n, &end);
      if (marker == FEMU_FSI_MISSING_FULL) return false;
      if (end != nmissing) missing[nmissing] = d.index;
      nmissing = end;
      if (marker == FEMU_FSI_FIRST_MISSING) first_missing = d.index;
      if (marker == FEMU_FSI_FIRST_ASSUMED) first_assumed = d.index;
    }
    any_merge |= next == FEMU_FSI_SCAN_MEMBERS;
    if (next != FEMU_FSI_SCAN_NONE) {
      fsi_dd_t scan = d;
      scan.kind = next == FEMU_FSI_SCAN_MEMBERS ? DD_SCAN_MERGE : DD_SCAN_INDEX;
      if (!fsi_put_scan(c, &scan, &out->scans[out->scan_count++])) return false;
    }
  }
  for (size_t k = 0U; k < nmissing; k++) {
    if (!fsi_index_to_def(missing[k], arena, &out->missing[k])) return false;
  }
  out->missing_count = nmissing;
  bool keep_scans, compute_link;
  out->kind = (femu_fs_plan_kind_t)femu_fsi_plan_outcome(first_missing != NULL, first_assumed != NULL, any_merge,
                                                         plan_q.nearest, &keep_scans, &compute_link);
  if (!keep_scans) out->scan_count = 0U;
  if (out->kind == FEMU_FS_PLAN_MISSING) {
    if (!fsi_index_to_def(first_missing, arena, &out->requirement)) return false;
    out->requirement_prefix = first_missing->prefix;
    /* The console link: production's display order for the recorded shapes (canonical query, raw aggregations). */
    const fsi_index_t *link = compute_link ? fsi_observation_2a(c, &q, aggregation, fa, nagg, &set, first_missing) : NULL;
    if (c->oom) return false;
    return fsi_index_to_def(link != NULL ? link : first_missing, arena, &out->link);
  }
  if (out->kind == FEMU_FS_PLAN_ASSUMED) return fsi_index_to_def(first_assumed, arena, &out->requirement);
  return true;
}

/* --- Refusal texts (`index_messages.rs`) --- */

typedef struct {
  uint8_t *p;
  size_t n, cap;
  bool oom;
} fsi_buf_t;

static void fsi_buf_put(fsi_buf_t *b, const void *data, size_t len) {
  if (b->oom || len == 0U) return;
  if (len > b->cap - b->n) {
    size_t cap = femu_svc_buffer_capacity(b->cap, b->n, len, SIZE_MAX);
    uint8_t *p = cap != 0U ? (uint8_t *)realloc(b->p, cap) : NULL;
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

static void fsi_buf_str(fsi_buf_t *b, const char *s) { fsi_buf_put(b, s, femu_fsi_text_length((const uint8_t *)s)); }

static void fsi_buf_byte(fsi_buf_t *b, uint8_t v) { fsi_buf_put(b, &v, 1U); }

static void fsi_buf_varint(fsi_buf_t *b, uint64_t v) {
  uint8_t text[10];
  fsi_buf_put(b, text, femu_storage_varint_put(v, text, 0U));
}

static const char *fsi_buf_finish(fsi_buf_t *b, femu_arena_t *arena) {
  size_t size = b->oom ? 0U : femu_fs_message_capacity(b->n, 0U, SIZE_MAX);
  char *out = size == 0U ? NULL : (char *)femu_arena_alloc(arena, size);
  const uint8_t *source = b->n == 0U ? (const uint8_t *)"" : b->p;
  if (out != NULL && !femu_svc_copy_text((uint8_t *)out, size, source, b->n)) out = NULL;
  free(b->p);
  b->p = NULL;
  return out;
}

/* `google.firestore.admin.v1.Index.IndexField`, then the field 3 entry of the enclosing Index. */
static void fsi_pb_field(fsi_buf_t *b, const char *path, femu_fs_index_mode_t mode) {
  fsi_buf_t f = {NULL, 0U, 0U, false};
  size_t plen = femu_fsi_text_length((const uint8_t *)path);
  if (plen > 0U) {
    fsi_buf_byte(&f, 0x0AU);
    fsi_buf_varint(&f, plen);
    fsi_buf_put(&f, path, plen);
  }
  uint32_t member = femu_fs_mode_member((uint32_t)mode);
  if (member != 0U) {
    fsi_buf_byte(&f, (uint8_t)(member / 256U));
    fsi_buf_varint(&f, member % 256U);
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
  size_t nlen = femu_fsi_text_length((const uint8_t *)name);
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
  /* Groups of three bytes make four characters each, so a run of whole groups is encoded on its own. */
  size_t i = 0U;
  while (!pb.oom && i < pb.n) {
    uint8_t text[64];
    size_t next = femu_fsi_blob_next(i, pb.n);
    fsi_buf_put(out, text, femu_svc_base64url(pb.p + i, next - i, text));
    i = next;
  }
  out->oom |= pb.oom;
  free(pb.p);
}

/* The console page of a database's indexes (`console`). */
static void fsi_put_console(fsi_buf_t *b, femu_slice_t project, femu_slice_t database) {
  fsi_buf_str(b, "https://console.firebase.google.com/v1/r/project/");
  fsi_buf_put(b, project.ptr, project.len);
  static const uint8_t default_database[] = "(default)";
  if (femu_svc_same(database.ptr, database.len, default_database, sizeof(default_database) - 1U)) {
    fsi_buf_str(b, "/firestore/indexes");
  } else {
    fsi_buf_str(b, "/firestore/databases/");
    fsi_buf_put(b, database.ptr, database.len);
    fsi_buf_str(b, "/indexes");
  }
}

static char *fsi_db_name(femu_slice_t project, femu_slice_t database, const char *tail, const char *group, const char *last) {
  size_t tail_len = femu_fsi_text_length((const uint8_t *)tail);
  size_t group_len = femu_fsi_text_length((const uint8_t *)group);
  size_t last_len = femu_fsi_text_length((const uint8_t *)last);
  size_t len = femu_fsi_name_capacity(project.len, database.len, tail_len, group_len, last_len, INT_MAX, SIZE_MAX);
  if (len == 0U) return NULL;
  char *s = (char *)malloc(len);
  if (s != NULL) {
    (void)snprintf(s, len, "projects/%.*s/databases/%.*s%s%s%s", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr, tail, group, last);
  }
  return s;
}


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
    uint32_t mode = femu_fsi_command_mode(fsi_is_name_cstr((const uint8_t *)f->path), (uint32_t)f->mode);
    if (mode == 0U) continue;
    if (!first) fsi_buf_byte(&b, ' ');
    first = false;
    char head[96];
    switch (mode) {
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
  bool first = r->field_count != 0U;
  bool second = r->field_count == 2U;
  uint32_t single = femu_fsi_console_mode(r->field_count, first && fsi_is_name_cstr((const uint8_t *)r->fields[0].path),
                                            first ? (uint32_t)r->fields[0].mode : 0U,
                                            second && fsi_is_name_cstr((const uint8_t *)r->fields[1].path),
                                            second ? (uint32_t)r->fields[1].mode : 0U);
  if (single != 0U) {
    const char *path = r->fields[0].path;
    femu_fs_index_mode_t mode = r->fields[0].mode;
    const char *kind = single == FEMU_FS_INDEX_DESCENDING ? "DESC" : (single == FEMU_FS_INDEX_CONTAINS ? "CONTAINS" : "ASC");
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
      size_t len = femu_fs_message_capacity(femu_fsi_text_length((const uint8_t *)name), femu_fsi_text_length((const uint8_t *)path), SIZE_MAX);
      if (len != 0U) full = (char *)malloc(len);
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
  size_t tlen = femu_fs_message_capacity(femu_fsi_text_length((const uint8_t *)index_id), sizeof("/indexes/") - 1U, SIZE_MAX);
  char *tail = tlen == 0U ? NULL : (char *)malloc(tlen);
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
  bool named = false;
  size_t vector = SIZE_MAX, n = d->field_count;
  for (size_t i = 0U; i < n; i++) {
    named = named || fsi_is_name_cstr((const uint8_t *)d->fields[i].path);
    if (vector == SIZE_MAX && d->fields[i].mode == FEMU_FS_INDEX_VECTOR) vector = i;
  }
  *name_at = named ? SIZE_MAX : femu_fs_name_at(vector != SIZE_MAX, vector, n);
  bool descending = !named && femu_fs_name_descending(vector != SIZE_MAX, n, n > 0U ? (uint32_t)d->fields[n - 1U].mode : 0U);
  *name_mode = fsi_mode_for(descending);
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
  size_t src = femu_fs_implied_source(i, at != SIZE_MAX, at);
  *path = d->fields[src].path;
  *m = d->fields[src].mode;
  *dim = d->fields[src].dimension;
}

static bool fsi_index_answers(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b, size_t prefix, bool exact_scope) {
  if (!femu_fsi_text_equal((const uint8_t *)a->collection_group, (const uint8_t *)b->collection_group)) return false;
  bool has_vector = false;
  for (size_t i = 0U; i < b->field_count && !has_vector; i++) has_vector = b->fields[i].mode == FEMU_FS_INDEX_VECTOR;
  if (!femu_fsi_answers_scope(a->collection_group_scope, b->collection_group_scope, exact_scope, has_vector)) return false;
  size_t at_a, at_b;
  femu_fs_index_mode_t ma, mb;
  fsi_implied_name(a, &at_a, &ma);
  fsi_implied_name(b, &at_b, &mb);
  size_t na;
  if (!femu_fsi_summary_count(a->field_count, at_a != SIZE_MAX, b->field_count, at_b != SIZE_MAX, SIZE_MAX, &na)) return false;
  size_t any_order = prefix < na ? prefix : na;
  for (size_t i = 0U; i < na; i++) {
    const char *pa, *pb;
    femu_fs_index_mode_t fa, fb;
    uint32_t da, db;
    fsi_implied_field(b, at_b, mb, i, &pb, &fb, &db);
    if (i < any_order) {
      /* As many distinct fields on both sides: each wanted one found is every one of them, once. */
      bool found = false;
      for (size_t k = 0U; k < any_order && !found; k++) {
        fsi_implied_field(a, at_a, ma, k, &pa, &fa, &da);
        found = femu_fsi_prefix_covers((uint32_t)fb, (uint32_t)fa, femu_fsi_text_equal((const uint8_t *)pa, (const uint8_t *)pb), has_vector);
      }
      if (!found) return false;
      continue;
    }
    fsi_implied_field(a, at_a, ma, i, &pa, &fa, &da);
    if (!femu_fsi_text_equal((const uint8_t *)pa, (const uint8_t *)pb) || !femu_fs_index_mode_same((uint32_t)fa, da, (uint32_t)fb, db)) return false;
  }
  return true;
}

bool femu_fs_index_answers(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b, size_t prefix) {
  return fsi_index_answers(a, b, prefix, false);
}

bool femu_fs_index_same_with_implied_name(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b) {
  return fsi_index_answers(a, b, 0U, true);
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
    has_name |= fsi_is_name_cstr((const uint8_t *)f->path);
    uint32_t mode = femu_fsi_property_step((uint32_t)f->mode, last_desc, &last_desc);
    if (mode == 0U) {
      vector = f;
      continue;
    }
    if (!first) fsi_buf_str(&b, ", ");
    first = false;
    fsi_buf_str(&b, f->path);
    if (mode == FEMU_FS_INDEX_ASCENDING) fsi_buf_str(&b, " ASC");
    else if (mode == FEMU_FS_INDEX_DESCENDING) fsi_buf_str(&b, " DESC");
    else fsi_buf_str(&b, " ARRAY_CONTAINS");
  }
  uint32_t implied = femu_fsi_property_tail(has_name, vector != NULL, last_desc);
  if (implied != 0U) {
    if (!first) fsi_buf_str(&b, ", ");
    first = false;
    fsi_buf_str(&b, implied == FEMU_FS_INDEX_DESCENDING ? "__name__ DESC" : "__name__ ASC");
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

bool femu_fs_index_dnf(const femu_structured_query_t *query, femu_arena_t *arena, femu_fs_disjunct_t **out, size_t *count) {
  fsi_ctx_t ctx = {arena, false, false};
  fsi_query_t q;
  *out = NULL;
  *count = 0U;
  if (!fsi_read_query(&ctx, query, &q)) return false;
  fsi_dnf_t dnf;
  if (!fsi_dnf_of(&ctx, q.filter, &dnf)) return false;
  size_t slots = femu_fsi_array_slots(dnf.n, 1U, SIZE_MAX / sizeof(femu_fs_disjunct_t));
  if (slots == 0U) return false;
  femu_fs_disjunct_t *d = (femu_fs_disjunct_t *)femu_arena_alloc(arena, slots * sizeof(*d));
  if (d == NULL) return false;
  for (size_t i = 0U; i < dnf.n; i++) {
    size_t n = dnf.d[i].n;
    size_t cap = femu_fsi_array_slots(n, 1U, SIZE_MAX / sizeof(femu_query_filter_t));
    if (cap == 0U) return false;
    femu_query_filter_t *atoms = (femu_query_filter_t *)femu_arena_alloc(arena, cap * sizeof(*atoms));
    if (atoms == NULL) return false;
    size_t scans = 1U;
    for (size_t k = 0U; k < n; k++) {
      const fsi_filter_t *a = dnf.d[i].atoms[k];
      memset(&atoms[k], 0, sizeof(atoms[k]));
      atoms[k].field_path = femu_slice_from_cstr(a->path->canon);
      if (a->kind == FSI_FIELD) {
        atoms[k].kind = FEMU_FILTER_FIELD;
        atoms[k].fop = (femu_query_fop_t)femu_fsi_field_op(a->op);
        atoms[k].value = *a->value;
        scans = femu_fsi_scan_count(scans, a->op, a->op == OP_NIN ? a->value->u.array_val.count : 0U);
      } else {
        atoms[k].kind = FEMU_FILTER_UNARY;
        atoms[k].uop = (femu_query_uop_t)femu_fsi_unary_op(a->op);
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

_Static_assert(FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION == 0 && FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP == 1 &&
               FEMU_FS_ENTRY_COMPOSITE_COLLECTION == 2 && FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP == 3, "index charge scopes");
_Static_assert(FEMU_FS_CHARGE_OK == 0, "successful index charge");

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
    bool simple = femu_fs_segment_simple(segs[s].ptr, segs[s].len);
    uint64_t escapes = simple ? 0U : (uint64_t)femu_fs_segment_escapes(segs[s].ptr, segs[s].len);
    total = femu_fsi_canonical_step(total, (uint64_t)segs[s].len, simple, escapes);
  }
  return total;
}

typedef struct {
  femu_slice_t key;
  const femu_value_t *value;
} fsu_item_t;

static int fsu_item_cmp(const void *a, const void *b) {
  femu_slice_t left = ((const fsu_item_t *)a)->key, right = ((const fsu_item_t *)b)->key;
  return femu_storage_bytes_cmp(left.ptr, left.len, right.ptr, right.len);
}

/* The distinct elements of the array `arr` in the canonical value order (`BTreeSet<IndexValue>`: 1 and 1.0 are one
 * element). NULL with `u->oom` when the arena ran out. */
static fsu_item_t *fsu_distinct(fsu_ctx_t *u, const femu_value_t *arr, size_t *out_n) {
  size_t n = arr->u.array_val.count;
  *out_n = 0U;
  size_t slots = femu_fsi_array_slots(n, 0U, SIZE_MAX / sizeof(fsu_item_t));
  fsu_item_t *items = slots == 0U ? NULL : (fsu_item_t *)femu_arena_alloc(u->arena, slots * sizeof(fsu_item_t));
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
    if (m > 0U && femu_svc_same(items[m - 1U].key.ptr, items[m - 1U].key.len, items[i].key.ptr, items[i].key.len)) continue;
    items[m++] = items[i];
  }
  *out_n = m;
  return items;
}

static int fsu_entry_cmp(const void *a, const void *b) {
  femu_slice_t left = (*(const femu_map_entry_t *const *)a)->key, right = (*(const femu_map_entry_t *const *)b)->key;
  return femu_storage_bytes_cmp(left.ptr, left.len, right.ptr, right.len);
}

/* `IndexSet::automatic_usage`: each field of `map` in name order (the reference's `BTreeMap`), at the path
 * `segs[0..depth)` and its name, under the modes `single_field_modes` gives it; a map's own fields after it. */
static bool fsu_automatic(fsu_ctx_t *u, const femu_value_t *map, femu_slice_t *segs, size_t depth) {
  size_t n = map->u.map_val.count;
  if (n == 0U) return true;
  const femu_map_entry_t *entries = map->u.map_val.entries;
  const femu_map_entry_t **order = NULL;
  for (size_t i = 1U; i < n; i++) {
    if (femu_slice_cmp(entries[i - 1U].key, entries[i].key) < 0) continue;
    size_t slots = femu_fsi_array_slots(n, 0U, SIZE_MAX / sizeof(*order));
    if (!slots || !(order = femu_arena_alloc(u->arena, slots * sizeof(*order)))) {
      u->oom = true;
      return false;
    }
    for (size_t j = 0U; j < n; j++) order[j] = &entries[j];
    qsort(order, n, sizeof(*order), fsu_entry_cmp);
    break;
  }
  for (size_t i = 0U; i < n; i++) {
    const femu_map_entry_t *entry = order ? order[i] : &entries[i];
    const femu_value_t *value = entry->value;
    segs[depth] = entry->key;
    fsi_path_t field = {"", depth + 1U, segs};
    fsi_modes_t modes = fsi_single_field_modes(u->set, u->collection, &field);
    uint64_t field_bytes = fsu_canonical_bytes(segs, depth + 1U);
    for (size_t m = 0U; m < modes.n; m++) {
      femu_fs_entry_scope_t scope = (femu_fs_entry_scope_t)femu_fsi_scope(false, modes.m[m].group);
      uint64_t count;
      uint32_t action = femu_fsi_charge_action(true, (uint32_t)modes.m[m].mode, (uint32_t)value->kind, false, &count);
      if (action == FEMU_FSI_OMIT_ENTRY) continue;
      if (action == FEMU_FSI_ADD_VALUE) {
        if (!fsu_add(&u->usage, &u->verdict, scope, u->name_bytes, u->parent_bytes, field_bytes, fsu_indexed(value), count)) return false;
        continue;
      }
      size_t k = 0U;
      fsu_item_t *items = fsu_distinct(u, value, &k);
      if (items == NULL) return false;
      for (size_t e = 0U; e < k; e++) {
        /* Automatic membership indexes have both document-name directions: two entries per element. */
        if (!fsu_add(&u->usage, &u->verdict, scope, u->name_bytes, u->parent_bytes, field_bytes, fsu_indexed(items[e].value), count)) return false;
      }
    }
    /* The decoders refuse values nested deeper than `FEMU_MAX_NESTING_DEPTH`, so `segs` has room. */
    size_t next = femu_fsi_descend((uint32_t)value->kind, depth, FEMU_MAX_NESTING_DEPTH);
    if (next != 0U && !fsu_automatic(u, value, segs, next)) return false;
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
      femu_slice_t key = at->u.map_val.entries[i].key;
      if (femu_svc_same(key.ptr, key.len, path->segs[s].ptr, path->segs[s].len)) next = at->u.map_val.entries[i].value;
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
  uint64_t count = 0U;
  const femu_value_t *array = NULL;
  for (size_t i = 0U; i < ix->n; i++) {
    bool is_name = fsi_is_name(ix->f[i].path);
    const femu_value_t *v = is_name ? NULL : fsu_get_field(fields, ix->f[i].path);
    uint64_t indexed = (v != NULL && ix->f[i].mode != FEMU_FS_INDEX_CONTAINS) ? fsu_indexed(v) : 0U;
    uint32_t step = femu_fsi_composite_step(is_name, v != NULL, (uint32_t)ix->f[i].mode,
                                            v == NULL ? 0U : (uint32_t)v->kind, indexed, values, count, &values, &count);
    if (step == FEMU_FSI_COMPOSITE_OMIT) return true;
    if (step == FEMU_FSI_COMPOSITE_ARRAY) array = v;
  }
  if (count == 0U) return true;
  femu_fs_entry_scope_t scope = (femu_fs_entry_scope_t)femu_fsi_scope(true, ix->cg);
  if (array == NULL) return fsu_add(&u->usage, &u->verdict, scope, u->name_bytes, u->parent_bytes, 0U, values, count);
  size_t k = 0U;
  fsu_item_t *items = fsu_distinct(u, array, &k);
  if (items == NULL) return false;
  for (size_t e = 0U; e < k; e++) {
    uint64_t bytes = femu_fs_charge_add(values, fsu_indexed(items[e].value));
    if (!fsu_add(&u->usage, &u->verdict, scope, u->name_bytes, u->parent_bytes, 0U, bytes, count)) return false;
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
  size_t id_at = femu_svc_after_last(rel.ptr, 0U, rel.len, '/');
  if (id_at == 0U) return true; /* never: a valid document path has a collection */
  size_t coll_at = femu_svc_after_last(rel.ptr, 0U, id_at - 1U, '/');
  size_t collection, tail;
  if (!femu_fsi_parent_offsets(coll_at, id_at, rel.len, &collection, &tail)) return true;
  u->collection = femu_slice_from_bytes(rel.ptr + coll_at, collection);
  u->parent_bytes = femu_fs_parent_bytes(u->name_bytes, tail, coll_at > 0U);
  fsi_ctx_t c = {u->arena, false, false};
  fsi_set_t set;
  if (!fsi_read_set(&c, src, &set, femu_fs_charge_cache)) {
    u->oom = true;
    return false;
  }
  u->set = &set;
  femu_slice_t segs[FEMU_MAX_NESTING_DEPTH + 1U];
  if (!fsu_automatic(u, fields, segs, 0U)) return false;
  for (size_t i = 0U; i < set.ncomp; i++) {
    femu_slice_t group = set.comp[i]->group;
    if (femu_svc_same(group.ptr, group.len, u->collection.ptr, u->collection.len) && !fsu_composite(u, set.comp[i], fields)) return false;
  }
  return true;
}

static const char *fsu_text(const fsu_ctx_t *u, femu_slice_t relative) {
  switch (u->verdict) {
    case FEMU_FS_CHARGE_TOO_MANY_ENTRIES: {
      size_t cap = femu_fsi_refusal_capacity(relative.len, INT_MAX, SIZE_MAX);
      if (cap == 0U) return NULL;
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

/* The refusal text of `u`, or NULL; an arena too small for the text is reported as exhausted. */
static const char *fsu_answer(fsu_ctx_t *u, femu_slice_t relative, bool *out_oom) {
  const char *text = u->oom ? NULL : fsu_text(u, relative);
  return femu_fsi_answer_result(u->oom, (uint32_t)u->verdict, text != NULL, out_oom) ? text : NULL;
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
    u.verdict = femu_fsi_usage_finish_verdict(&u.usage, femu_fs_document_name_size(doc_name), femu_fs_field_value_size(fields));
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
    u.verdict = femu_fsi_delete_charge_verdict(route, u.usage.total_bytes, femu_fs_document_name_size(doc_name), femu_fs_field_value_size(fields));
  }
  return fsu_answer(&u, relative, out_oom);
}
