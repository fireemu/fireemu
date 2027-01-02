/* --- `StructuredQuery` Evaluator (Memcomparable Order Keys + Composite Filters + Cursors) --- */

#include "femu_fs_query_decisions.h"
#include "femu_order_key_decide.h"
#include "femu_fsi_catalog_steps.h"
#include "femu_fs_query_shape.h"
#include "femu_fs_query_execution.h"
#include "femu_fs_query_topk.h"
#include "femu_fs_raw_row.h"
#include "femu_fs_read_fast.h"
#include "femu_fs_query_index.h"
#include "femu_fs_assertion_gate.h"
#include "femu_fs_query_zigzag.h"
#include "femu_fs_query_metrics.h"
#include "femu_fs_query_debug.h"
#include "femu_fs_query_explain.h"

_Static_assert(FEMU_VAL_NULL == 0 && FEMU_VAL_BOOL == 1 && FEMU_VAL_INT64 == 2 && FEMU_VAL_DOUBLE == 3 &&
               FEMU_VAL_TIMESTAMP == 4 && FEMU_VAL_STRING == 5 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7 &&
               FEMU_VAL_GEOPOINT == 8 && FEMU_VAL_ARRAY == 9 && FEMU_VAL_VECTOR == 10 && FEMU_VAL_MAP == 11,
               "Query ranks follow the Firestore value tags");
_Static_assert(FEMU_QOP_LESS_THAN == 1 && FEMU_QOP_LESS_THAN_OR_EQUAL == 2 && FEMU_QOP_GREATER_THAN == 3 &&
               FEMU_QOP_GREATER_THAN_OR_EQUAL == 4 && FEMU_QOP_EQUAL == 5 && FEMU_QOP_NOT_EQUAL == 6 &&
               FEMU_QOP_ARRAY_CONTAINS == 7 && FEMU_QOP_IN == 8 && FEMU_QOP_ARRAY_CONTAINS_ANY == 9 && FEMU_QOP_NOT_IN == 10,
               "Query comparison and membership policies follow the field operator tags");
_Static_assert(FEMU_FILTER_FIELD == 0 && FEMU_FILTER_UNARY == 1 && FEMU_FILTER_AND == 2 && FEMU_FILTER_OR == 3 &&
               FEMU_UOP_IS_NAN == 2 && FEMU_UOP_IS_NULL == 3 && FEMU_UOP_IS_NOT_NAN == 4 && FEMU_UOP_IS_NOT_NULL == 5,
               "Filter shape and unary policies follow the query tags");
_Static_assert(FEMU_CODEC_OK == 0 && FEMU_CODEC_ERR_OOM == 1, "Numeric twins distinguish failed encoding from allocation failure");
_Static_assert(FEMU_MAX_VECTOR_DIMENSIONS == 2048 && FEMU_DIST_EUCLIDEAN == 1 && FEMU_DIST_COSINE == 2 && FEMU_DIST_DOT_PRODUCT == 3,
               "Nearest-neighbor validation follows the supported measures and dimension limit");

/* Scratch space of the arena: a document of a scan, the keys of a list and the keys of one comparison, one in another. */
enum { kFsDocCkpt = 0x46530001, kFsKeyListCkpt = 0x46530002, kFsKeyCkpt = 0x46530003 };

static bool fs_val_is_nan(const femu_value_t *v) {
  return v != NULL && v->kind == FEMU_VAL_DOUBLE && isnan(v->u.double_val);
}

static int fs_cmp_values_checked(const femu_value_t *a,
                                 const femu_value_t *b,
                                 femu_arena_t *arena,
                                 bool *io_oom) {
  if (a->kind == FEMU_VAL_INT64 && b->kind == FEMU_VAL_INT64) {
    return (a->u.int64_val > b->u.int64_val) - (a->u.int64_val < b->u.int64_val);
  }
  femu_slice_t ka, kb;
  bool scratch = femu_arena_checkpoint(arena, kFsKeyCkpt);
  femu_codec_err_t ea = femu_encode_order_key(a, arena, &ka);
  femu_codec_err_t eb = ea == FEMU_CODEC_OK ? femu_encode_order_key(b, arena, &kb) : ea;
  uint32_t status = femu_fs_query_key_status(ea, eb);
  int order = status == 1U ? femu_compare_order_keys(ka, kb) : 0;
  if (scratch) (void)femu_arena_restore(arena, kFsKeyCkpt);
  if (status == 2U && io_oom != NULL) *io_oom = true;
  return order;
}

/* --- One list of values looked up by many ---
 * The values of the list are encoded once and sorted; each value looked up is encoded into scratch space that is given
 * back at once. So N values against M take the memory of M keys and one more, not of N times M. */

typedef struct {
  femu_slice_t key;
  size_t index; /* Its place in the list. */
} fs_value_key_t;

static int fs_value_key_cmp(const void *a, const void *b) {
  const fs_value_key_t *x = (const fs_value_key_t *)a, *y = (const fs_value_key_t *)b;
  int order = femu_compare_order_keys(x->key, y->key);
  return order ? order : (x->index > y->index) - (x->index < y->index);
}

/* The keys of `values` by key and then place, or false when out of memory. A value without a key equals nothing and is
 * left out; so, for a query, are null and NaN. */
static bool fs_value_keys(const femu_value_t *values, size_t count, bool query, femu_arena_t *arena, fs_value_key_t **out,
                          size_t *out_count) {
  *out = NULL;
  *out_count = 0U;
  if (count == 0U) return true;
  if (count > SIZE_MAX / sizeof(**out)) return false;
  fs_value_key_t *keys = (fs_value_key_t *)femu_arena_alloc(arena, count * sizeof(*keys));
  if (keys == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint8_t rank = fs_val_type_rank(values[i].kind);
    if (query && femu_fs_query_comparison(FEMU_QOP_EQUAL, rank, rank, fs_val_is_nan(&values[i])) != 2U) continue;
    femu_codec_err_t error = femu_encode_order_key(&values[i], arena, &keys[n].key);
    if (error == FEMU_CODEC_ERR_OOM) return false;
    if (error == FEMU_CODEC_OK) keys[n++].index = i;
  }
  qsort(keys, n, sizeof(*keys), fs_value_key_cmp);
  *out = keys;
  *out_count = n;
  return true;
}

typedef struct fs_query_list {
  const femu_query_filter_t *filter;
  fs_value_key_t *keys;
  size_t count;
  struct fs_query_list *next;
} fs_query_list_t;

/* Only the scan-local cache arena owns these entries. Missing entries use lazy evaluation. */
static void fs_prepare_lists(const femu_query_filter_t *f, femu_arena_t *arena, fs_query_list_t **head) {
  if (arena->allocation_failed) return;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) fs_prepare_lists(&f->subfilters[i], arena, head);
    return;
  }
  if (f->kind != FEMU_FILTER_FIELD) return;
  bool single = femu_fs_scalar_key(f->fop) || f->fop == FEMU_QOP_ARRAY_CONTAINS;
  if (!single && (f->value.kind != FEMU_VAL_ARRAY ||
      (f->fop != FEMU_QOP_IN && f->fop != FEMU_QOP_NOT_IN && f->fop != FEMU_QOP_ARRAY_CONTAINS_ANY))) return;
  size_t n = single ? 1U : f->value.u.array_val.count;
  const femu_value_t *items = single ? &f->value : f->value.u.array_val.items;
  if (!n || !femu_fs_query_array_fits(n, 0U, SIZE_MAX / sizeof(fs_value_key_t))) return;
  if (f->fop == FEMU_QOP_NOT_IN) {
    for (size_t i = 0U; i < n; i++) if (items[i].kind == FEMU_VAL_NULL) return;
  }
  if (!femu_arena_checkpoint(arena, kFsKeyListCkpt)) return;
  fs_query_list_t *entry = femu_arena_alloc(arena, sizeof(*entry));
  if (!entry || !fs_value_keys(items, n, true, arena, &entry->keys, &entry->count)) {
    (void)femu_arena_restore(arena, kFsKeyListCkpt);
    return;
  }
  entry->filter = f;
  entry->next = *head;
  *head = entry;
}

/* The first of `keys` equal to `value`, or `count`. */
static size_t fs_value_keys_find(const fs_value_key_t *keys, size_t count, const femu_value_t *value, femu_arena_t *arena,
                                 bool *io_oom) {
  if (count == 0U) return 0U;
  femu_slice_t key;
  bool scratch = femu_arena_checkpoint(arena, kFsKeyCkpt);
  femu_codec_err_t error = femu_encode_order_key(value, arena, &key);
  size_t found = count;
  if (error == FEMU_CODEC_OK) {
    size_t lo = 0U, hi = count, at = count / 2U;
    while (lo < hi) at = femu_fsi_stable_slot(lo, hi, femu_compare_order_keys(keys[at].key, key) < 0 ? -1 : 1, false, &lo, &hi);
    if (lo < count && femu_compare_order_keys(keys[lo].key, key) == 0) found = lo;
  }
  if (scratch) (void)femu_arena_restore(arena, kFsKeyCkpt);
  if (error == FEMU_CODEC_ERR_OOM && io_oom != NULL) *io_oom = true;
  return found;
}

/* Whether a query takes one of `values` for equal to one of `wanted`. */
static bool fs_query_lists(const femu_value_t *values, size_t count, const femu_value_t *wanted, size_t wanted_count,
                           femu_arena_t *arena, bool *io_oom, const fs_query_list_t *list) {
  fs_value_key_t *keys;
  size_t key_count;
  bool oom = false, found = false;
  bool scratch = !list && femu_arena_checkpoint(arena, kFsKeyListCkpt);
  if (list) {
    keys = list->keys;
    key_count = list->count;
  } else if (!fs_value_keys(wanted, wanted_count, true, arena, &keys, &key_count)) oom = true;
  for (size_t i = 0U; !oom && !found && key_count > 0U && i < count; i++) {
    uint8_t rank = fs_val_type_rank(values[i].kind);
    if (femu_fs_query_comparison(FEMU_QOP_EQUAL, rank, rank, fs_val_is_nan(&values[i])) != 2U) continue;
    found = fs_value_keys_find(keys, key_count, &values[i], arena, &oom) < key_count;
  }
  if (scratch) (void)femu_arena_restore(arena, kFsKeyListCkpt);
  if (oom && io_oom != NULL) *io_oom = true;
  return found && !oom;
}

static bool fs_values_query_eq_checked(const femu_value_t *a,
                                       const femu_value_t *b,
                                       femu_arena_t *arena,
                                       bool *io_oom) {
  uint32_t action = femu_fs_query_comparison(FEMU_QOP_EQUAL, fs_val_type_rank(a->kind), fs_val_type_rank(b->kind),
                                              fs_val_is_nan(a) || fs_val_is_nan(b));
  if (action != 2U) return false;
  int c = fs_cmp_values_checked(a, b, arena, io_oom);
  return femu_fs_query_match(FEMU_QOP_EQUAL, c, io_oom != NULL && *io_oom);
}

static const femu_value_t *resolve_doc_field_or_name(const femu_fs_doc_t *doc,
                                                     femu_slice_t fp,
                                                     femu_value_t *name_tmp) {
  if (fp.len > 0U && femu_fs_query_name(fp.ptr, fp.len)) {
    memset(name_tmp, 0, sizeof(*name_tmp));
    name_tmp->kind = FEMU_VAL_REFERENCE;
    name_tmp->u.slice_val = doc->name;
    return name_tmp;
  }
  return lookup_field_path(&doc->fields_map, fp);
}

static bool eval_query_filter_checked(const femu_fs_doc_t *doc,
                                      const femu_query_filter_t *f,
                                      femu_arena_t *arena,
                                      bool *io_oom, const fs_query_list_t *lists) {
  if (f == NULL) return true;
  if (io_oom != NULL && *io_oom) return false;
  switch (f->kind) {
    case FEMU_FILTER_AND:
      for (size_t i = 0U; i < f->sub_count; i++) {
        if (!eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom, lists)) return false;
      }
      return true;
    case FEMU_FILTER_OR:
      for (size_t i = 0U; i < f->sub_count; i++) {
        bool m = eval_query_filter_checked(doc, &f->subfilters[i], arena, io_oom, lists);
        if (io_oom != NULL && *io_oom) return false;
        if (m) return true;
      }
      return false;
    case FEMU_FILTER_UNARY: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      return femu_fs_query_unary(f->uop, fv != NULL, fv != NULL && fv->kind == FEMU_VAL_NULL, fs_val_is_nan(fv));
    }
    case FEMU_FILTER_FIELD: {
      femu_value_t ntmp;
      const femu_value_t *fv = resolve_doc_field_or_name(doc, f->field_path, &ntmp);
      if (fv == NULL) return false;
      /* A null operand matches nothing under any operator (`store.rs` eval_filter); the unary
       * IS_NULL / IS_NOT_NULL filters are how null is asked for. */
      if (f->value.kind == FEMU_VAL_NULL) return false;
      const fs_query_list_t *list = lists;
      if (fv->kind == FEMU_VAL_INT64 && f->value.kind == FEMU_VAL_INT64) list = NULL;
      while (list && list->filter != f) list = list->next;
      switch (f->fop) {
        case FEMU_QOP_EQUAL:
        case FEMU_QOP_NOT_EQUAL:
        case FEMU_QOP_LESS_THAN:
        case FEMU_QOP_LESS_THAN_OR_EQUAL:
        case FEMU_QOP_GREATER_THAN:
        case FEMU_QOP_GREATER_THAN_OR_EQUAL: {
          uint32_t action = femu_fs_query_comparison(f->fop, fs_val_type_rank(fv->kind), fs_val_type_rank(f->value.kind),
                                                      fs_val_is_nan(fv) || fs_val_is_nan(&f->value));
          if (action != 2U) return action == 1U;
          int c;
          if (list && list->count) {
            femu_slice_t key;
            bool scratch = femu_arena_checkpoint(arena, kFsKeyCkpt);
            femu_codec_err_t error = femu_encode_order_key(fv, arena, &key);
            c = error == FEMU_CODEC_OK ? femu_compare_order_keys(key, list->keys[0].key) : 0;
            if (scratch) (void)femu_arena_restore(arena, kFsKeyCkpt);
            if (error == FEMU_CODEC_ERR_OOM && io_oom) *io_oom = true;
          } else {
            c = fs_cmp_values_checked(fv, &f->value, arena, io_oom);
          }
          return femu_fs_query_match(f->fop, c, io_oom != NULL && *io_oom);
        }
        case FEMU_QOP_ARRAY_CONTAINS: {
          if (!femu_fs_query_membership(f->fop, fv->kind, f->value.kind)) return false;
          return fs_query_lists(fv->u.array_val.items, fv->u.array_val.count, &f->value, 1U, arena, io_oom, list);
        }
        case FEMU_QOP_IN: {
          if (!femu_fs_query_membership(f->fop, fv->kind, f->value.kind)) return false;
          return fs_query_lists(fv, 1U, f->value.u.array_val.items, f->value.u.array_val.count, arena, io_oom, list);
        }
        case FEMU_QOP_NOT_IN: {
          if (!femu_fs_query_membership(f->fop, fv->kind, f->value.kind)) return false;
          for (size_t i = 0U; !list && i < f->value.u.array_val.count; i++) {
            /* A null candidate makes NOT_IN match nothing */
            if (f->value.u.array_val.items[i].kind == FEMU_VAL_NULL) return false;
          }
          bool m = fs_query_lists(fv, 1U, f->value.u.array_val.items, f->value.u.array_val.count, arena, io_oom, list);
          return !m && !(io_oom != NULL && *io_oom);
        }
        case FEMU_QOP_ARRAY_CONTAINS_ANY: {
          if (!femu_fs_query_membership(f->fop, fv->kind, f->value.kind)) return false;
          return fs_query_lists(fv->u.array_val.items, fv->u.array_val.count, f->value.u.array_val.items,
                                f->value.u.array_val.count, arena, io_oom, list);
        }
      }
    }
  }
  return false;
}

typedef struct {
  femu_fs_doc_t doc;
  femu_slice_t raw;
  femu_slice_t composite_sort_key;
} query_cand_t;

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* Documents visited and rows returned as stored so far, and the plain path (a full scan, a full sort, every value
 * decoded) to compare with. */
static _Thread_local size_t s_fs_query_visits;
static _Thread_local size_t s_fs_query_raw_rows;
size_t femu_fs_debug_query_visits(void) { return s_fs_query_visits; }
size_t femu_fs_debug_query_raw_rows(void) { return s_fs_query_raw_rows; }
void femu_fs_debug_query_reference(bool on) { s_fs_query_reference = on; }
#endif

typedef struct {
  const femu_aggregation_t *aggs;
  size_t count;
  uint64_t matched_rows;
  bool sum_is_double[5];
  femu_i128_t sum_int[5];
  double sum_f64[5];
  uint64_t avg_cnt[5];
} fs_fold_t;

/* The caller has checked required fields. No pointer into document scratch escapes. */
static void fs_fold_row(fs_fold_t *state, const femu_value_t *fields) {
  const femu_aggregation_t *aggs = state->aggs;
  state->matched_rows++;

  for (size_t i = 0U; i < state->count; i++) {
    if (aggs[i].op == FEMU_AGG_COUNT) continue;
    const femu_value_t *fv = lookup_field_path(fields, aggs[i].field_path);
    if (fv == NULL) continue;
    uint32_t step = femu_fs_query_sum_step(fv->kind, state->sum_is_double[i]);
    if (step == 0U) continue;
    state->avg_cnt[i]++;
    if (step == 1U) {
      femu_fs_sum_add(state->sum_int[i].hi, state->sum_int[i].lo, fv->u.int64_val, &state->sum_int[i].hi, &state->sum_int[i].lo);
    } else if (step == 2U) {
      state->sum_f64[i] += (double)fv->u.int64_val;
    } else {
      if (step == 3U) {
        state->sum_is_double[i] = true;
        state->sum_f64[i] = (double)femu_i128_to_native(state->sum_int[i]);
      }
      state->sum_f64[i] += fv->u.double_val;
    }
  }
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t parent_rel;
  femu_slice_t collection_id;
  bool all_descendants;
  const femu_structured_query_t *q;
  const femu_query_order_t *eff_orders;
  size_t eff_order_count;
  femu_slice_t start_key, end_key;
  size_t prefix_len;
  bool start_in_tree, end_in_tree;
  bool natural; /* the scan yields the rows in result order */
  bool bounded; /* `cands` is a heap of at most `window` rows */
  bool kept;    /* the document of this visit is among `cands` */
  uint64_t window;
  fs_query_list_t *lists;
  fs_fold_t *stream;
  bool count_without_fields;
  bool existence_only;
  bool selective;
  bool aggregate;
  femu_slice_t wanted[8];
  size_t wanted_count;
  query_cand_t *cands;
  size_t count;
  size_t cap;
  bool oom;
} query_scan_ctx_t;

static bool build_composite_order_key(const femu_query_order_t *orders,
                                      const query_scan_ctx_t *scan,
                                      size_t order_cnt,
                                      const femu_fs_doc_t *doc,
                                      const femu_value_t *cursor_vals, /* non-NULL for cursor key */
                                      size_t cursor_cnt,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_key,
                                      bool *out_oom) {
  if (out_oom != NULL) *out_oom = false;
  uint8_t sfast[256];
  size_t sfast_len = 0U;
  svc_buf_t b;
  bool use_buffer = false;
  size_t n = doc != NULL ? order_cnt : cursor_cnt;
  for (size_t i = 0U; i < n; i++) {
    femu_value_t ntmp;
    femu_fs_doc_t view;
    const femu_value_t *v = NULL;
    if (doc != NULL) {
      /* A reference encodes independent segments. Only omit the common collection path
       * for order components beyond both cursors. Field values always stay intact. */
      size_t skip = femu_fs_query_name_skip(scan->prefix_len, doc->name.len, i,
                                             scan->q->start_at.value_count, scan->q->end_at.value_count);
#ifdef FEMU_TEST_ALLOC_COUNTERS
      if (s_fs_query_reference) skip = 0U;
#endif
      view.name = femu_slice_from_bytes(doc->name.ptr + skip, doc->name.len - skip);
      view.fields_map = doc->fields_map;
      v = resolve_doc_field_or_name(&view, orders[i].field_path, &ntmp);
      if (v == NULL) {
        if (use_buffer) sbuf_free(&b);
        return false; /* Firestore `orderBy` excludes documents missing any ordered field! */
      }
    } else {
      v = &cursor_vals[i];
    }
    femu_slice_t fk;
    femu_codec_err_t cerr = femu_encode_order_key(v, arena, &fk);
    if (cerr != FEMU_CODEC_OK) {
      if (cerr == FEMU_CODEC_ERR_OOM && out_oom != NULL) *out_oom = true;
      if (use_buffer) sbuf_free(&b);
      return false;
    }
    _Static_assert(sizeof(sfast) == 256U, "Query stack buffer size matches the append proof");
    if (femu_fs_query_key_room(use_buffer, sfast_len, fk.len)) {
      if (!orders[i].descending) {
        memcpy(sfast + sfast_len, fk.ptr, fk.len);
        sfast_len += fk.len;
        sfast[sfast_len++] = 0x00U;
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          sfast[sfast_len++] = (uint8_t)~fk.ptr[k];
        }
        sfast[sfast_len++] = 0xFFU;
      }
    } else {
      if (!use_buffer) {
        size_t reserve = femu_fs_query_key_reserve(sfast_len, fk.len, SIZE_MAX);
        if (reserve == 0U) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
        sbuf_init(&b, arena, reserve);
        (void)sbuf_put(&b, sfast, sfast_len);
        use_buffer = true;
      }
      if (!orders[i].descending) {
        if (!sbuf_put(&b, fk.ptr, fk.len) || !sbuf_put_byte(&b, 0x00U)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      } else {
        for (size_t k = 0U; k < fk.len; k++) {
          if (!sbuf_put_byte(&b, (uint8_t)~fk.ptr[k])) {
            if (out_oom != NULL) *out_oom = true;
            sbuf_free(&b);
            return false;
          }
        }
        if (!sbuf_put_byte(&b, 0xFFU)) {
          if (out_oom != NULL) *out_oom = true;
          sbuf_free(&b);
          return false;
        }
      }
    }
  }
  if (!use_buffer) {
    *out_key = femu_svc_arena_dup(arena, femu_slice_from_bytes(sfast, sfast_len));
    if (sfast_len > 0U && out_key->ptr == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    return true;
  }
  if (!sbuf_finish_arena(&b, out_key)) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  return true;
}

static bool doc_matches_collection_scope(const femu_doc_path_view_t *vw,
                                         femu_slice_t parent_rel,
                                         femu_slice_t collection_id,
                                         bool all_descendants) {
  femu_slice_t rel = vw->relative_path;
  if (parent_rel.len > 0U) {
    if (rel.len == 0U || !femu_fs_query_has_child(rel.ptr, rel.len, parent_rel.len) ||
        memcmp(rel.ptr, parent_rel.ptr, parent_rel.len) != 0) return false;
    rel = femu_slice_from_bytes(rel.ptr + parent_rel.len + 1U, rel.len - parent_rel.len - 1U);
  }
  if (rel.len == 0U) return false;
  size_t doc_start = femu_fs_query_last_start(rel.ptr, rel.len);
  if (doc_start <= 1U) return false;
  size_t end = doc_start - 1U;
  size_t start = femu_fs_query_last_start(rel.ptr, end);
  femu_slice_t col = femu_slice_from_bytes(rel.ptr + start, end - start);
  return femu_fs_query_scope(all_descendants, start, collection_id.len, femu_slice_eq(col, collection_id));
}

static bool cursor_allows_key(femu_slice_t doc_skey,
                              femu_slice_t cur_skey,
                              bool is_start,
                              bool before) {
  /* `cur_skey` may be a prefix of `doc_skey` when cursor specifies fewer columns than `eff_orders` */
  size_t pfx = femu_fs_query_cursor_prefix(doc_skey.len, cur_skey.len);
  int c = pfx > 0U ? memcmp(doc_skey.ptr, cur_skey.ptr, pfx) : 0;
  return femu_fs_query_cursor_allows(c, is_start, before);
}

static int cmp_query_cand(const void *a, const void *b) {
  const query_cand_t *ca = (const query_cand_t *)a;
  const query_cand_t *cb = (const query_cand_t *)b;
  return femu_slice_cmp(ca->composite_sort_key, cb->composite_sort_key);
}

static void query_heap_up(query_cand_t *cands, size_t at) {
  query_cand_t row = cands[at];
  while (at > 0U) {
    size_t parent = femu_fs_topk_parent(at);
    if (cmp_query_cand(&row, &cands[parent]) <= 0) break;
    cands[at] = cands[parent];
    at = parent;
  }
  cands[at] = row;
}

static void query_heap_down(query_cand_t *cands, size_t count) {
  query_cand_t row = cands[0];
  size_t at = 0U;
  for (;;) {
    size_t right;
    size_t next = femu_fs_topk_children(at, count, &right);
    if (right < count && cmp_query_cand(&cands[right], &cands[next]) > 0) next = right;
    if (next >= count || cmp_query_cand(&cands[next], &row) <= 0) break;
    cands[at] = cands[next];
    at = next;
  }
  cands[at] = row;
}

static bool query_scan_visit(query_scan_ctx_t *ctx, femu_slice_t key, femu_slice_t val) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  s_fs_query_visits++;
#endif
  if (ctx->prefix_len) {
    /* The B-tree bounds already establish the exact collection prefix. */
    if (key.len <= ctx->prefix_len || memchr(key.ptr + ctx->prefix_len, '/', key.len - ctx->prefix_len)) return true;
  } else {
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(key, &vw) != FEMU_PATH_OK ||
        !doc_matches_collection_scope(&vw, ctx->parent_rel, ctx->collection_id, ctx->all_descendants)) return true;
  }

  femu_fs_doc_t doc = {0};
  bool step_oom = false;
  bool partial = ctx->selective && femu_svc_document_format(val.ptr, val.len) == 2U;
  /* With no predicate or ordered field, the empty projection only checks the FPB2 payload length. */
  if (partial && ctx->count_without_fields) {
    uint32_t limit;
    if (femu_tail_pb_doc_limit_u32(val.len - 28U, &limit)) ctx->stream->matched_rows++;
    return true;
  }
  doc.name = key;
  bool decoded = partial
      ? decode_pb_doc_entries(femu_slice_from_bytes(val.ptr + 28U, val.len - 28U), 1U, false, ctx->arena,
                              NULL, &doc.fields_map, &step_oom, ctx->wanted, ctx->wanted_count, true)
      : decode_stored_doc_bytes_ex(key, val, ctx->arena, &doc, &step_oom);
  if (!decoded) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true;
  }

  bool matched = eval_query_filter_checked(&doc, ctx->q->where, ctx->arena, &step_oom, ctx->lists);
  if (step_oom) {
    ctx->oom = true;
    return false;
  }
  if (!matched) {
    return true;
  }

  femu_slice_t skey = {0};
  if (ctx->existence_only) {
    /* An unbounded fold still excludes missing order fields, but never compares their values. */
    for (size_t i = 0U; i < ctx->eff_order_count; i++) {
      femu_value_t tmp;
      if (!resolve_doc_field_or_name(&doc, ctx->eff_orders[i].field_path, &tmp)) return true;
    }
  } else if (!ctx->natural && !build_composite_order_key(
          ctx->eff_orders, ctx, ctx->eff_order_count, &doc, NULL, 0U, ctx->arena, &skey, &step_oom)) {
    if (step_oom) {
      ctx->oom = true;
      return false;
    }
    return true; /* Missing ordered field -> excluded */
  }

  if (!ctx->start_in_tree && ctx->q->start_at.present &&
      !cursor_allows_key(skey, ctx->start_key, true, ctx->q->start_at.before)) return true;
  if (!ctx->end_in_tree && ctx->q->end_at.present &&
      !cursor_allows_key(skey, ctx->end_key, false, ctx->q->end_at.before)) return true;

  if (ctx->stream) {
    for (size_t i = 0U; i < ctx->stream->count; i++) {
      if (ctx->stream->aggs[i].op != FEMU_AGG_COUNT &&
          lookup_field_path(&doc.fields_map, ctx->stream->aggs[i].field_path) == NULL) return true;
    }
    fs_fold_row(ctx->stream, &doc.fields_map);
    return true;
  }

  query_cand_t row = {.doc = doc, .raw = partial && !ctx->aggregate ? val : (femu_slice_t){0}, .composite_sort_key = skey};
  bool full = ctx->bounded && ctx->count > 0U && ctx->count >= ctx->window;
  uint32_t step = femu_fs_topk_step(ctx->bounded, ctx->count, ctx->window, full ? cmp_query_cand(&row, &ctx->cands[0]) : 0);
  if (step == 0U) return true;
  if (step == 2U) {
    ctx->kept = true;
    ctx->cands[0] = row;
    query_heap_down(ctx->cands, ctx->count);
    return true;
  }
  if (ctx->count >= ctx->cap) {
    size_t ncap = femu_fs_query_grow(ctx->cap, SIZE_MAX / sizeof(query_cand_t));
    if (ncap == 0U) {
      ctx->oom = true;
      return false;
    }
    query_cand_t *nc = femu_arena_realloc(ctx->arena, ctx->cands, ctx->cap * sizeof(*nc),
                                          ncap * sizeof(*nc), _Alignof(query_cand_t));
    if (nc == NULL) {
      ctx->oom = true;
      return false;
    }
    ctx->cands = nc;
    ctx->cap = ncap;
  }
  ctx->kept = true;
  ctx->cands[ctx->count++] = row;
  if (ctx->bounded) query_heap_up(ctx->cands, ctx->count - 1U);
  return femu_fs_topk_scan_more(ctx->natural, ctx->q->has_limit, ctx->count, ctx->window);
}

/* A document that is not a result gives back the memory it was decoded and compared in, so a scan holds its results only. */
static bool query_scan_visit_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  query_scan_ctx_t *ctx = (query_scan_ctx_t *)user_ctx;
  ctx->kept = false;
  bool scratch = femu_arena_checkpoint(ctx->arena, kFsDocCkpt);
  bool more = query_scan_visit(ctx, key, val);
  if (scratch && !ctx->kept) (void)femu_arena_restore(ctx->arena, kFsDocCkpt);
  return more;
}

static int cmp_query_path(const void *a, const void *b) {
  const query_cand_t *ca = (const query_cand_t *)a;
  const query_cand_t *cb = (const query_cand_t *)b;
  return femu_fs_path_order_bytes(ca->doc.name.ptr, ca->doc.name.len, cb->doc.name.ptr, cb->doc.name.len);
}

/* Returns `true` iff `v` is an `Int64` or `Double` that shares an identical Firestore canonical
 * order key with a value of the opposite numeric type (`Int(1)` <-> `Float(1.0)`), populating
 * both runtime CEL representations so `list` authorization verifies ALL reachable types! */
static bool fs_number_cross_type_twin(const femu_value_t *v,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out_primary,
                                      femu_cel_val_t *out_twin,
                                      bool *io_oom) {
  memset(out_primary, 0, sizeof(*out_primary));
  memset(out_twin, 0, sizeof(*out_twin));
  if (v->kind == FEMU_VAL_INT64) {
    out_primary->kind = FEMU_CEL_VAL_INT;
    out_primary->u.int_v = v->u.int64_val;
    femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = (double)v->u.int64_val};
    femu_slice_t k1, k2;
    femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
    femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&dv, arena, &k2) : e1;
    uint32_t action = femu_fs_query_twin(e1, e2, e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2));
    if (action == 2U) {
      if (io_oom != NULL) *io_oom = true;
      return false;
    }
    if (action == 1U) {
      out_twin->kind = FEMU_CEL_VAL_FLOAT;
      out_twin->u.float_v = dv.u.double_val;
      return true;
    }
    return false;
  }
  if (v->kind == FEMU_VAL_DOUBLE) {
    double d = v->u.double_val;
    out_primary->kind = FEMU_CEL_VAL_FLOAT;
    out_primary->u.float_v = d;
    if (isfinite(d) && trunc(d) == d &&
        d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
      femu_value_t iv = {.kind = FEMU_VAL_INT64, .u.int64_val = (int64_t)d};
      femu_slice_t k1, k2;
      femu_codec_err_t e1 = femu_encode_order_key(v, arena, &k1);
      femu_codec_err_t e2 = (e1 == FEMU_CODEC_OK) ? femu_encode_order_key(&iv, arena, &k2) : e1;
      uint32_t action = femu_fs_query_twin(e1, e2, e1 == FEMU_CODEC_OK && e2 == FEMU_CODEC_OK && femu_slice_eq(k1, k2));
      if (action == 2U) {
        if (io_oom != NULL) *io_oom = true;
        return false;
      }
      if (action == 1U) {
        out_twin->kind = FEMU_CEL_VAL_INT;
        out_twin->u.int_v = iv.u.int64_val;
        return true;
      }
    }
    return false;
  }
  return false;
}

static bool fs_composite_has_ambiguous_number(const femu_value_t *v, femu_arena_t *arena, bool *io_oom) {
  femu_cel_val_t p, t;
  uint32_t action = femu_fs_query_number_walk(v->kind);
  if (action == 1U) {
    return fs_number_cross_type_twin(v, arena, &p, &t, io_oom);
  }
  if (action == 2U) {
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (fs_composite_has_ambiguous_number(&v->u.array_val.items[i], arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  if (action == 3U) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (fs_composite_has_ambiguous_number(v->u.map_val.entries[i].value, arena, io_oom)) return true;
      if (io_oom != NULL && *io_oom) return false;
    }
    return false;
  }
  return false;
}

/* --- What a query proves of the documents it returns (reference `rules.rs` `abstract_resource`) ---
 * The filter is taken one disjunct of its DNF at a time, by number, so no cross product is built. The atoms of a
 * disjunct gather in a tree of field path segments, and the tree becomes the `resource.data` its rule is judged on. */

/* One comparison a disjunct holds a field to. */
typedef struct {
  femu_slice_t field_path;
  uint32_t form; /* What `femu_fs_query_proof_atom` makes of its operator. */
  const femu_value_t *value;
} fs_proof_atom_t;

/* How many disjuncts `f` has (reference `dnf_of`). An empty `in` matches nothing and stays one unconstrained disjunct. */
static uint64_t fs_proof_branches(const femu_query_filter_t *f) {
  if (f == NULL) return 1U;
  if (f->kind != FEMU_FILTER_AND && f->kind != FEMU_FILTER_OR) {
    bool field = f->kind == FEMU_FILTER_FIELD, array = field && f->value.kind == FEMU_VAL_ARRAY;
    uint64_t rows = femu_fs_query_leaf_rows(field, field ? f->fop : 0U, array, array ? f->value.u.array_val.count : 0U);
    return rows == 0U ? 1U : rows;
  }
  uint64_t rows = f->kind == FEMU_FILTER_AND ? 1U : 0U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    uint64_t child = fs_proof_branches(&f->subfilters[i]);
    rows = f->kind == FEMU_FILTER_AND ? femu_fs_sat_mul_u64(rows, child) : femu_fs_sat_add_u64(rows, child);
  }
  return rows == 0U ? 1U : rows;
}

/* Appends the atoms of disjunct `branch` of `f` to `out`, which holds a leaf count of them. */
static void fs_proof_atoms(const femu_query_filter_t *f, uint64_t branch, fs_proof_atom_t *out, size_t *count) {
  if (f == NULL) return;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t child = fs_proof_branches(&f->subfilters[i]);
      if (f->kind == FEMU_FILTER_AND) {
        fs_proof_atoms(&f->subfilters[i], branch % child, out, count);
        branch /= child;
      } else if (branch < child) {
        fs_proof_atoms(&f->subfilters[i], branch, out, count);
        return;
      } else {
        branch -= child;
      }
    }
    return;
  }
  bool field = f->kind == FEMU_FILTER_FIELD;
  bool listed = field && f->value.kind == FEMU_VAL_ARRAY && f->value.u.array_val.count > 0U;
  fs_proof_atom_t *atom = &out[(*count)++];
  atom->field_path = f->field_path;
  atom->form = femu_fs_query_proof_atom(f->kind, field ? f->fop : (uint32_t)f->uop, listed);
  atom->value = femu_fs_query_proof_expands(atom->form) ? &f->value.u.array_val.items[branch] : &f->value;
}

typedef struct fs_proof_item {
  uint32_t form;
  const femu_value_t *value;
  struct fs_proof_item *next;
} fs_proof_item_t;

/* A field of the documents, or a map on the way to one. */
typedef struct fs_proof_node {
  femu_slice_t key;
  struct fs_proof_node *first, *last, *next;
  size_t children;
  const femu_value_t *exact;
  bool conflicted; /* Equal to two values, which no document is. */
  fs_proof_item_t *items;
} fs_proof_node_t;

/* A number the documents may hold as an integer or as a double: the proof answers for each. `only_alt` leaves the
 * value as it is unless its alternative is taken. */
typedef struct {
  femu_cel_val_t *slot;
  femu_cel_val_t primary, alternative;
  bool only_alt;
} fs_proof_twin_t;

enum { FS_PROOF_TWINS = 4 };

typedef struct {
  femu_arena_t *arena;
  fs_proof_twin_t twins[FS_PROOF_TWINS];
  size_t twin_count;
  bool oom;
} fs_proof_t;

/* The node of `path` under `root`, created with every map above it. NULL for the document name, which is no field, when out
 * of memory, or when the path does not decode, which leaves the field out of the proof. */
static fs_proof_node_t *fs_proof_field(fs_proof_t *proof, fs_proof_node_t *root, femu_slice_t path) {
  if (femu_fs_query_name(path.ptr, path.len)) return NULL;
  uint8_t scratch[FS_PATH_SCRATCH];
  size_t pos = 0U;
  fs_proof_node_t *node = root;
  while (pos < path.len) {
    femu_slice_t segment;
    if (!fs_next_field_segment(path, &pos, scratch, sizeof(scratch), &segment, NULL)) return NULL;
    fs_proof_node_t *child = node->first;
    while (child != NULL && !femu_slice_eq(child->key, segment)) child = child->next;
    if (child == NULL) {
      child = (fs_proof_node_t *)femu_arena_calloc(proof->arena, 1U, sizeof(*child));
      if (child != NULL && segment.ptr == scratch) segment = femu_svc_arena_dup(proof->arena, segment);
      if (child == NULL || (segment.len > 0U && segment.ptr == NULL)) {
        proof->oom = true;
        return NULL;
      }
      child->key = segment;
      if (node->last != NULL) node->last->next = child;
      else node->first = child;
      node->last = child;
      node->children++;
    }
    node = child;
  }
  return node == root ? NULL : node;
}

static void fs_proof_hold(fs_proof_t *proof, fs_proof_node_t *node, uint32_t form, const femu_value_t *value) {
  fs_proof_item_t *item = (fs_proof_item_t *)femu_arena_alloc(proof->arena, sizeof(*item));
  if (item == NULL) {
    proof->oom = true;
    return;
  }
  item->form = form;
  item->value = value;
  item->next = node->items;
  node->items = item;
}

static const femu_value_t k_fs_proof_null = {.kind = FEMU_VAL_NULL};

/* Adds what `atom` says of its field. The field itself is one every result has, whatever its filter says of it. */
static void fs_proof_add(fs_proof_t *proof, fs_proof_node_t *root, const fs_proof_atom_t *atom) {
  fs_proof_node_t *node = fs_proof_field(proof, root, atom->field_path);
  if (node == NULL) return;
  const femu_value_t *value = atom->value;
  switch (atom->form) {
    case FEMU_FS_PROOF_NULL:
      value = &k_fs_proof_null;
      /* fall through */
    case FEMU_FS_PROOF_EQUAL:
    case FEMU_FS_PROOF_EQUAL_ITEM:
      if (node->exact == NULL) {
        node->exact = value;
      } else if (!(node->exact->kind == FEMU_VAL_NULL && value->kind == FEMU_VAL_NULL) &&
                 !fs_values_query_eq_checked(node->exact, value, proof->arena, &proof->oom)) {
        node->conflicted = true;
      }
      return;
    case FEMU_FS_PROOF_EXCLUDE_LIST:
      for (size_t i = 0U; i < value->u.array_val.count && !proof->oom; i++) {
        fs_proof_hold(proof, node, FEMU_FS_PROOF_EXCLUDE, &value->u.array_val.items[i]);
      }
      return;
    case FEMU_FS_PROOF_ABOVE:
    case FEMU_FS_PROOF_AT_LEAST:
    case FEMU_FS_PROOF_BELOW:
    case FEMU_FS_PROOF_AT_MOST:
      if (femu_fs_query_proof_class(value->kind, value->kind == FEMU_VAL_DOUBLE && isnan(value->u.double_val)) == 0U) return;
      fs_proof_hold(proof, node, atom->form, value);
      return;
    case FEMU_FS_PROOF_EXCLUDE:
    case FEMU_FS_PROOF_HOLDS:
      fs_proof_hold(proof, node, atom->form, value);
      return;
    case FEMU_FS_PROOF_HOLDS_ITEM:
      fs_proof_hold(proof, node, FEMU_FS_PROOF_HOLDS, value);
      return;
    default:
      return;
  }
}

/* A value the documents hold somewhere, as a constant: undetermined when a number inside it may have two forms, which
 * the elements of a list or a map distinguish. */
static void fs_proof_constant(fs_proof_t *proof, const femu_value_t *value, femu_cel_val_t *out) {
  bool composite = value->kind == FEMU_VAL_ARRAY || value->kind == FEMU_VAL_MAP;
  if (composite && fs_composite_has_ambiguous_number(value, proof->arena, &proof->oom)) {
    *out = (femu_cel_val_t){.kind = FEMU_CEL_VAL_SOFT_ERR};
    return;
  }
  if (!femu_cel_val_from_firestore(value, proof->arena, out)) proof->oom = true;
}

/* The value a field is equal to. A number that an integer and a double can both hold becomes a twin, and a zero also
 * its other sign; past the room for twins it stays undetermined. */
static void fs_proof_exact(fs_proof_t *proof, const femu_value_t *value, femu_cel_val_t *out) {
  femu_cel_val_t primary, twin;
  if (!fs_number_cross_type_twin(value, proof->arena, &primary, &twin, &proof->oom)) {
    if (!proof->oom) fs_proof_constant(proof, value, out);
    return;
  }
  double real = primary.kind == FEMU_CEL_VAL_FLOAT ? primary.u.float_v : twin.u.float_v;
  _Static_assert(FS_PROOF_TWINS == 4, "femu_fs_query_proof_twins counts them");
  size_t need = femu_fs_query_proof_twins(proof->twin_count, real == 0.0);
  if (need == 0U) {
    *out = (femu_cel_val_t){.kind = FEMU_CEL_VAL_SOFT_ERR};
    return;
  }
  *out = primary;
  proof->twins[proof->twin_count++] = (fs_proof_twin_t){out, primary, twin, false};
  if (need == 2U) {
    femu_cel_val_t other = {.kind = FEMU_CEL_VAL_FLOAT};
    other.u.float_v = -real;
    proof->twins[proof->twin_count++] = (fs_proof_twin_t){out, primary, other, true};
  }
}

/* The `count` items of `node` that make up `shape`, as a value. */
static void fs_proof_items(fs_proof_t *proof, const fs_proof_node_t *node, uint32_t shape, size_t count, femu_cel_val_t *out) {
  static const char *const texts[] = {">", ">=", "<", "<=", "!="};
  bool list = shape == FEMU_FS_SHAPE_LIST;
  femu_cel_val_t *values = (femu_cel_val_t *)femu_arena_calloc(proof->arena, count, sizeof(*values));
  femu_cel_kv_t *entries = list ? NULL : (femu_cel_kv_t *)femu_arena_calloc(proof->arena, count, sizeof(*entries));
  if (values == NULL || (!list && entries == NULL)) {
    proof->oom = true;
    return;
  }
  size_t n = 0U;
  for (const fs_proof_item_t *item = node->items; item != NULL && !proof->oom; item = item->next) {
    if (!femu_fs_query_proof_selects(shape, item->form)) continue;
    if (list) {
      fs_proof_constant(proof, item->value, &values[n]);
    } else {
      if (!femu_cel_val_from_firestore(item->value, proof->arena, &values[n])) proof->oom = true;
      entries[n].key = femu_slice_from_cstr(texts[item->form - FEMU_FS_PROOF_ABOVE]);
      entries[n].val = &values[n];
    }
    n++;
  }
  memset(out, 0, sizeof(*out));
  if (list) {
    out->kind = FEMU_CEL_VAL_PARTIAL_LIST;
    out->u.list_v.items = values;
    out->u.list_v.count = n;
  } else {
    out->kind = FEMU_CEL_VAL_BOUNDED;
    out->u.map_v.entries = entries;
    out->u.map_v.count = n;
  }
}

/* `resource.data`, or the part of it below `node`, as every document of the disjunct has it. */
static void fs_proof_value(fs_proof_t *proof, const fs_proof_node_t *node, bool root, femu_cel_val_t *out) {
  size_t ranges = 0U, excluded = 0U, known = 0U;
  uint32_t class = 0U;
  bool mixed = false;
  for (const fs_proof_item_t *item = node->items; item != NULL; item = item->next) {
    if (item->form == FEMU_FS_PROOF_EXCLUDE) {
      excluded++;
    } else if (item->form == FEMU_FS_PROOF_HOLDS) {
      known++;
    } else {
      uint32_t c = femu_fs_query_proof_class(item->value->kind, false);
      mixed = mixed || (ranges > 0U && c != class);
      class = c;
      ranges++;
    }
  }
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_CEL_VAL_SOFT_ERR;
  switch (femu_fs_query_proof_shape(node->conflicted, node->exact != NULL, root || node->children > 0U, ranges, mixed, known, excluded)) {
    case FEMU_FS_SHAPE_EXACT:
      fs_proof_exact(proof, node->exact, out);
      return;
    case FEMU_FS_SHAPE_BOUNDED:
      fs_proof_items(proof, node, FEMU_FS_SHAPE_BOUNDED, ranges + excluded, out);
      return;
    case FEMU_FS_SHAPE_LIST:
      fs_proof_items(proof, node, FEMU_FS_SHAPE_LIST, known, out);
      return;
    case FEMU_FS_SHAPE_MAP:
      break;
    default:
      return;
  }
  femu_cel_kv_t *entries = (femu_cel_kv_t *)femu_arena_calloc(proof->arena, node->children + 1U, sizeof(*entries));
  femu_cel_val_t *values = (femu_cel_val_t *)femu_arena_calloc(proof->arena, node->children + 3U, sizeof(*values));
  if (entries == NULL || values == NULL) {
    proof->oom = true;
    return;
  }
  size_t n = 0U;
  for (const fs_proof_node_t *child = node->first; child != NULL && !proof->oom; child = child->next, n++) {
    fs_proof_value(proof, child, false, &values[n]);
    entries[n].key = child->key;
    entries[n].val = &values[n];
  }
  out->kind = root ? FEMU_CEL_VAL_QUERY_DATA : FEMU_CEL_VAL_PARTIAL_MAP;
  out->u.map_v.entries = entries;
  out->u.map_v.count = n;
  if (root || excluded == 0U || proof->oom) return;
  /* The map is also none of the values excluded for it as a whole. */
  femu_cel_val_t *known_part = &values[node->children + 1U], *none_of = &values[node->children + 2U];
  *known_part = *out;
  fs_proof_items(proof, node, FEMU_FS_SHAPE_MAP, excluded, none_of);
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING;
  out->u.diff_v.lhs_map = known_part;
  out->u.diff_v.rhs_map = none_of;
}

/* A document some disjunct names with `__name__ ==`. */
typedef struct fs_proof_name {
  femu_slice_t name;
  struct fs_proof_name *next;
} fs_proof_name_t;

/* Everything the proofs of one query share. */
typedef struct {
  femu_services_t *svc;
  femu_slice_t project_id, database_id;
  const femu_structured_query_t *query;
  const femu_cow_btree_t *read_tree; /* What a transaction or a read time reads, or NULL. */
  const femu_cow_btree_t *tree;      /* What the query reads. */
  const femu_cel_auth_t *auth;
  femu_i128_t now;
  femu_arena_t *arena;
  const femu_cel_ruleset_t *rules;
  bool direct; /* A listing of the children of one document. */
  svc_read_budget_t budget; /* `get()` and `exists()` of the whole query (`rules.rs` `AggregateReader`). */
  femu_cel_val_t request_query; /* One `request.query` for every proof (`rules.rs:1299`, `rules.rs:1472`). */
  fs_proof_atom_t *atoms; /* Room for the atoms of one disjunct. */
  size_t atom_count;
  fs_proof_name_t *names; /* The distinct documents named so far. */
} fs_query_proof_t;

/* The documents the current disjunct names, added to `p->names`: how many distinct ones, or zero when one of them is
 * not a document of the query's scope (reference `name_plan`). */
static size_t fs_proof_named(fs_query_proof_t *p, bool *oom) {
  fs_proof_name_t *branch = NULL;
  size_t count = 0U;
  for (size_t i = 0U; i < p->atom_count; i++) {
    const fs_proof_atom_t *atom = &p->atoms[i];
    if (!femu_fs_query_proof_names(atom->form, atom->value->kind) ||
        !femu_fs_query_name(atom->field_path.ptr, atom->field_path.len)) {
      continue;
    }
    femu_slice_t name = atom->value->u.slice_val;
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(name, &vw) != FEMU_PATH_OK || !femu_slice_eq(vw.project_id, p->project_id) ||
        !femu_slice_eq(vw.database_id, p->database_id) ||
        !doc_matches_collection_scope(&vw, p->query->parent_doc, p->query->collection_id,
                                      !p->direct && p->query->all_descendants)) {
      return 0U;
    }
    const fs_proof_name_t *seen = branch;
    while (seen != NULL && !femu_slice_eq(seen->name, name)) seen = seen->next;
    if (seen != NULL) continue;
    fs_proof_name_t *node = (fs_proof_name_t *)femu_arena_alloc(p->arena, sizeof(*node));
    if (node == NULL) {
      *oom = true;
      return 0U;
    }
    *node = (fs_proof_name_t){name, branch};
    branch = node;
    count++;
  }
  while (branch != NULL) {
    fs_proof_name_t *next = branch->next;
    const fs_proof_name_t *seen = p->names;
    while (seen != NULL && !femu_slice_eq(seen->name, branch->name)) seen = seen->next;
    if (seen == NULL) {
      branch->next = p->names;
      p->names = branch;
    }
    branch = next;
  }
  return count;
}

/* Judges a `list` of the stored document `name` (reference `authorize_exact_names`). */
static femu_svc_err_t fs_authorize_named(fs_query_proof_t *p, femu_slice_t name) {
  femu_doc_path_view_t vw;
  if (femu_firestore_parse_document_path(name, &vw) != FEMU_PATH_OK) return FEMU_SVC_ERR_PERMISSION_DENIED;
  femu_fs_doc_t doc;
  bool exists = false;
  if (!load_stored_doc(p->tree, name, p->arena, &exists, &doc)) return FEMU_SVC_ERR_OOM;
  return check_firestore_rules_query(p->svc,
                                     &vw,
                                     FEMU_CEL_METHOD_LIST,
                                     p->auth,
                                     false,
                                     p->now,
                                     exists ? &doc.fields_map : NULL,
                                     false,
                                     NULL,
                                     p->query->has_limit,
                                     (int64_t)p->query->limit,
                                     p->query->offset > 0U,
                                     (int64_t)p->query->offset,
                                     p->read_tree,
                                     NULL,
                                     FEMU_CEL_DOC_READS_MULTI, /* `list`: the multi-document budget */
                                     &p->budget,
                                     true, /* `rules.rs:1477`: missing doc + `resource` read -> deny */
                                     &p->request_query, NULL,
                                     p->arena);
}

/* The collection a query reads, below its parent document. The collection alone when there is no memory for both. */
static femu_slice_t fs_query_path(const femu_structured_query_t *query, femu_arena_t *arena) {
  femu_slice_t path = query->collection_id;
  if (query->parent_doc.len == 0U) return path;
  femu_sbuf_t joined;
  femu_sbuf_init(&joined, arena, query->parent_doc.len + path.len + 2U);
  (void)femu_sbuf_put(&joined, query->parent_doc.ptr, query->parent_doc.len);
  (void)femu_sbuf_put_byte(&joined, '/');
  (void)femu_sbuf_put(&joined, path.ptr, path.len);
  (void)femu_sbuf_finish_arena(&joined, &path);
  return path;
}

/* The path every result of the query has, in `segs`: the unknown parts are the query-proof markers. Zero when it does
 * not fit. */
static size_t fs_proof_path(const fs_query_proof_t *p, femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS]) {
  const femu_structured_query_t *query = p->query;
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = p->database_id;
  segs[scnt++] = femu_slice_from_cstr("documents");
  size_t pos = 0U;
  while (pos < query->parent_doc.len) {
    if (scnt + 4U > FEMU_CEL_MAX_PATH_SEGS) return 0U;
    size_t st = pos;
    pos = femu_fs_byte_at(query->parent_doc.ptr, query->parent_doc.len, pos, '/');
    if (pos > st) segs[scnt++] = femu_slice_from_bytes(query->parent_doc.ptr + st, pos - st);
    if (pos < query->parent_doc.len && query->parent_doc.ptr[pos] == '/') pos++;
  }
  if (query->all_descendants) segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_PREFIX);
  if (query->collection_id.len > 0U) {
    segs[scnt++] = query->collection_id;
  } else if (p->direct) {
    /* A kindless direct listing leaves both child segments unknown. */
    segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT);
  }
  segs[scnt++] = femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT);
  return scnt;
}

/* Proves the current disjunct from its constraints, for both forms of every number it may hold as either. */
static femu_svc_err_t fs_authorize_disjunct(fs_query_proof_t *p) {
  fs_proof_t proof;
  memset(&proof, 0, sizeof(proof));
  proof.arena = p->arena;
  fs_proof_node_t root;
  memset(&root, 0, sizeof(root));
  for (size_t i = 0U; i < p->atom_count && !proof.oom; i++) fs_proof_add(&proof, &root, &p->atoms[i]);
  /* A result has every field the query orders by (reference `require_result_fields`). */
  for (size_t i = 0U; i < p->query->order_count && !proof.oom; i++) {
    fs_proof_atom_t ordered = {p->query->order_by[i].field_path, FEMU_FS_PROOF_PRESENT, NULL};
    fs_proof_add(&proof, &root, &ordered);
  }
  femu_cel_val_t data;
  fs_proof_value(&proof, &root, true, &data);
  if (proof.oom) return FEMU_SVC_ERR_OOM;

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = fs_proof_path(p, segs);
  if (scnt == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  femu_cel_val_t unk_val = {.kind = FEMU_CEL_VAL_SOFT_ERR};
  femu_cel_kv_t res_ents[3] = {
      {femu_slice_from_cstr("data"), &data},
      {femu_slice_from_cstr("id"), &unk_val},
      {femu_slice_from_cstr("__name__"), &unk_val}};
  femu_cel_val_t abs_res;
  memset(&abs_res, 0, sizeof(abs_res));
  abs_res.kind = FEMU_CEL_VAL_MAP;
  abs_res.u.map_v.entries = res_ents;
  abs_res.u.map_v.count = 3U;

  uint32_t combos = femu_fs_query_combinations(proof.twin_count);
  if (combos == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  for (uint32_t mask = 0U; mask < combos; mask++) {
    for (size_t a = 0U; a < proof.twin_count; a++) {
      const fs_proof_twin_t *twin = &proof.twins[a];
      bool alternative = ((mask >> a) & 1U) != 0U;
      if (alternative) *twin->slot = twin->alternative;
      else if (!twin->only_alt) *twin->slot = twin->primary;
    }

    svc_rules_lookup_ctx_t lctx = {p->svc, p->project_id, p->read_tree, NULL, &p->budget};
    femu_cel_eval_req_t ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.service = FEMU_CEL_SERVICE_FIRESTORE;
    ereq.method = FEMU_CEL_METHOD_LIST;
    ereq.path_segs = segs;
    ereq.path_seg_count = scnt;
    ereq.request_time = femu_fs_rules_request_time(p->svc, p->now, fs_timeline_lookup(p->svc, p->project_id, p->database_id));
    if (p->auth != NULL) ereq.auth = *p->auth;
    ereq.has_existing_resource = true;
    ereq.existing_resource = &abs_res;
    ereq.include_request_resource = false;
    ereq.has_query_limit = p->query->has_limit;
    ereq.query_limit = (int64_t)p->query->limit;
    ereq.has_query_offset = p->query->offset > 0U;
    ereq.query_offset = (int64_t)p->query->offset;
    ereq.request_query = &p->request_query;
    ereq.abstract_path = true;
    /* A query's rule may read as many documents as a multi-document request (reference `eval.rs` 733-742). */
    ereq.max_doc_reads = FEMU_CEL_DOC_READS_MULTI;
    ereq.doc_lookup = svc_doc_lookup_cb;
    ereq.non_document_access_fails = p->svc->profile.kind == FEMU_PROFILE_STRICT;
    ereq.doc_lookup_ctx = &lctx;

    femu_cel_eval_res_t eres;
    if (femu_rules_evaluate(p->svc, p->rules, p->project_id, &ereq, p->arena, &eres) != FEMU_CEL_OK) {
      return FEMU_SVC_ERR_OOM;
    }
    uint32_t denial = femu_fs_query_rule_result(p->budget.exceeded, eres.decision == FEMU_CEL_DECISION_ALLOW);
    if (denial != 0U) {
      fs_rules_log_denial(p->svc, "firestore", FEMU_CEL_METHOD_LIST, fs_query_path(p->query, p->arena), p->database_id, p->auth,
                          denial == 2U ? "read budget exceeded" : "no allow rule matched");
      return FEMU_SVC_ERR_PERMISSION_DENIED;
    }
  }
  return FEMU_SVC_OK;
}

static size_t fs_filter_leaf_count(const femu_query_filter_t *f);

/* Authorize a `list` query purely from its scope + `where` constraints (`rules.rs:1278`), independent of stored
 * documents, `offset`, or `limit`. Every disjunct has to pass: one that names a single document is judged on that
 * document as it is stored, any other is proven from its constraints. */
static femu_svc_err_t authorize_query_from_constraints(femu_services_t *svc,
                                                       femu_slice_t project_id,
                                                       femu_slice_t database_id,
                                                       const femu_structured_query_t *query,
                                                       const femu_cow_btree_t *read_tree_override,
                                                       const femu_cel_auth_t *auth,
                                                       bool bypass_rules,
                                                       femu_i128_t now,
                                                       femu_arena_t *arena,
                                                       bool kindless_direct_list) {
  if (bypass_rules) return FEMU_SVC_OK;
  const femu_cel_ruleset_t *rules = femu_services_firestore_ruleset(svc, project_id, database_id);
  if (rules == NULL) {
    if (!svc->profile.refuse_without_ruleset) return FEMU_SVC_OK;
    svc->unruled_denials.firestore++;
    femu_rules_note_denial(svc, "firestore", FEMU_CEL_METHOD_LIST, fs_query_path(query, arena), database_id, auth, FEMU_DIAG_NO_RULES);
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }

  uint64_t branches = fs_proof_branches(query->where);
  size_t leaves = fs_filter_leaf_count(query->where);
  /* A query of more disjuncts is refused before it gets here. */
  if (femu_fs_query_expansion_limit(branches, true) == 1U) return FEMU_SVC_ERR_INVALID_ARGUMENT;

  fs_query_proof_t p;
  memset(&p, 0, sizeof(p));
  p.svc = svc;
  p.project_id = project_id;
  p.database_id = database_id;
  p.query = query;
  p.read_tree = read_tree_override;
  p.tree = read_tree_override != NULL ? read_tree_override : svc->firestore_store;
  p.auth = auth;
  p.now = now;
  p.arena = arena;
  p.rules = rules;
  p.direct = kindless_direct_list;
  p.atoms = (fs_proof_atom_t *)femu_arena_calloc(arena, leaves + 1U, sizeof(*p.atoms));
  uint8_t *named = (uint8_t *)femu_arena_calloc(arena, (size_t)branches, 1U);
  if (p.atoms == NULL || named == NULL || !build_request_query_value(database_id, query, arena, &p.request_query)) {
    return FEMU_SVC_ERR_OOM;
  }

  bool unnamed = false, oom = false;
  for (uint64_t b = 0U; b < branches; b++) {
    p.atom_count = 0U;
    fs_proof_atoms(query->where, b, p.atoms, &p.atom_count);
    size_t names = fs_proof_named(&p, &oom);
    if (oom) return FEMU_SVC_ERR_OOM;
    unnamed = unnamed || names == 0U;
    named[b] = names == 1U;
  }
  for (const fs_proof_name_t *name = p.names; name != NULL; name = name->next) {
    femu_svc_err_t err = fs_authorize_named(&p, name->name);
    if (err != FEMU_SVC_OK) return err;
  }
  for (uint64_t b = 0U; b < branches; b++) {
    if (femu_fs_query_name_decides(svc->profile.kind == FEMU_PROFILE_STRICT, named[b] != 0U, unnamed)) continue;
    p.atom_count = 0U;
    fs_proof_atoms(query->where, b, p.atoms, &p.atom_count);
    femu_svc_err_t err = fs_authorize_disjunct(&p);
    if (err != FEMU_SVC_OK) return err;
  }
  return FEMU_SVC_OK;
}

static int cmp_field_path_canonical(femu_slice_t a, femu_slice_t b) {
  size_t left = 0U, right = 0U;
  uint8_t left_scratch[FS_PATH_SCRATCH], right_scratch[FS_PATH_SCRATCH];
  while (left < a.len && right < b.len) {
    femu_slice_t x, y, x_raw, y_raw;
    bool x_decoded = fs_next_field_segment(a, &left, left_scratch, sizeof(left_scratch), &x, &x_raw);
    bool y_decoded = fs_next_field_segment(b, &right, right_scratch, sizeof(right_scratch), &y, &y_raw);
    /* Callers pass paths that passed fs_field_path_is_valid, whose segments always decode; order any other path by its
     * spelling so the order stays total. */
    if (!x_decoded || !y_decoded) return femu_slice_cmp(a, b);
    int c = femu_slice_cmp(x, y);
    if (c != 0) return c;
  }
  return femu_fs_query_path_tail(left, a.len, right, b.len);
}

static int cmp_field_path_qsort(const void *a, const void *b) {
  return cmp_field_path_canonical(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* Field, unary and empty composite filters of `f`: a bound on its distinct inequality fields. */
static size_t fs_filter_leaf_count(const femu_query_filter_t *f) {
  uint32_t action = femu_fs_query_leaf_action(f != NULL, f != NULL ? f->kind : 0U);
  if (action != 2U) return action;
  size_t n = 0U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    n = femu_fs_query_width(true, n, fs_filter_leaf_count(&f->subfilters[i]), SIZE_MAX);
  }
  return n;
}

/* Appends the distinct inequality fields of `f` to `out_fps`, which holds a leaf count of them. */
static void collect_inequality_fields(const femu_query_filter_t *f, femu_slice_t *out_fps, size_t *io_cnt) {
  if (f == NULL) return;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      collect_inequality_fields(&f->subfilters[i], out_fps, io_cnt);
    }
    return;
  }
  uint32_t op = f->kind == FEMU_FILTER_FIELD ? f->fop : f->kind == FEMU_FILTER_UNARY ? f->uop : 0U;
  if (!femu_fs_query_inequality(f->kind, op, f->field_path.len)) return;
  for (size_t i = 0U; i < *io_cnt; i++) {
    if (cmp_field_path_canonical(out_fps[i], f->field_path) == 0) return;
  }
  out_fps[(*io_cnt)++] = f->field_path;
}

/* The distinct inequality fields of `f` in field path order, in `arena`, however many there are
 * (the reference only observes its 10-field limit under its default profile). False when out of
 * memory. */
static bool fs_sorted_inequality_fields(const femu_query_filter_t *f,
                                        femu_arena_t *arena,
                                        femu_slice_t **out_fps,
                                        size_t *out_cnt) {
  *out_fps = NULL;
  *out_cnt = 0U;
  size_t leaves = fs_filter_leaf_count(f);
  if (leaves == 0U) return true;
  if (!femu_fs_query_array_fits(leaves, 0U, SIZE_MAX / sizeof(femu_slice_t))) return false;
  femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, leaves * sizeof(femu_slice_t));
  if (fps == NULL) return false;
  size_t cnt = 0U;
  collect_inequality_fields(f, fps, &cnt);
  // tmt:ignore[comparison-boundary] sorting one field changes nothing
  if (cnt > 1U) {
    qsort(fps, cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  *out_fps = fps;
  *out_cnt = cnt;
  return true;
}

typedef struct {
  femu_fs_doc_t doc;
  double distance;
  femu_slice_t name_order_key;
  bool descending_dist;
} nearest_cand_t;

static int cmp_nearest_cand(const void *a, const void *b) {
  const nearest_cand_t *ca = (const nearest_cand_t *)a;
  const nearest_cand_t *cb = (const nearest_cand_t *)b;
  int distance = femu_fs_query_distance(ca->distance < cb->distance, ca->distance > cb->distance, ca->descending_dist);
  if (distance != 0) return distance;
  /* Ties broken by canonical `__name__` ascending (`store.rs:7640`) */
  return femu_slice_cmp(ca->name_order_key, cb->name_order_key);
}

static const char kCosineZero[] = "Cannot compute cosine distance against a vector with a magnitude of zero.";

static bool fs_field_path_is_valid(femu_slice_t fp);

static femu_svc_err_t validate_find_nearest_clause(femu_services_t *svc, const femu_structured_query_t *query) {
  const femu_find_nearest_t *fn = &query->find_nearest;
  uint32_t shape = femu_fs_query_vector(fn->present, query->collection_id.len, fn->present ? fn->vector_field.len : 0U,
                                        fn->present ? fn->query_dim_count : 0U, fn->present && fn->query_dims != NULL);
  if (shape == 0U) return FEMU_SVC_OK;
  if (shape == 1U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (shape == 2U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cannot have a zero length vector.");
  const char *invalid = "findNearest query vector must contain between 1 and 2048 finite dimensions";
  if (shape == 3U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, invalid);
  for (size_t i = 0U; i < fn->query_dim_count; i++) {
    if (!isfinite(fn->query_dims[i])) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, invalid);
    }
  }
  uint32_t threshold = femu_fs_query_threshold(fn->measure, femu_find_nearest_valid_limit((int64_t)fn->limit),
                                               fn->has_distance_threshold && !isfinite(fn->distance_threshold));
  if (threshold == 1U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (threshold == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "distanceThreshold must be a finite number.");
  }
  if (!fs_field_path_is_valid(fn->vector_field)) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (fn->distance_result_field.len > 0U) {
    if (femu_slice_eq(fn->distance_result_field, femu_slice_from_cstr("__name__")))
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The distanceResultField.property.name \"__name__\" is reserved.");
    if (svc->profile.kind == FEMU_PROFILE_STRICT)
      return (memchr(fn->distance_result_field.ptr, 0, fn->distance_result_field.len) == NULL &&
              femu_firestore_validate_field_name(fn->distance_result_field, false) == FEMU_PATH_OK)
                 ? FEMU_SVC_OK
                 : FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!fs_field_path_is_valid(fn->distance_result_field))
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    femu_slice_t segs[32];
    uint8_t segs_scratch[FS_PATH_SCRATCH];
    size_t scnt = split_field_path(fn->distance_result_field, segs, segs_scratch);
    if (scnt == 0U || scnt > FEMU_MAX_NESTING_DEPTH + 1U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    for (size_t s = 0U; s < scnt; s++) {
      if (femu_firestore_validate_field_name(segs[s], false) != FEMU_PATH_OK) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
  }
  return FEMU_SVC_OK;
}

#include "femu_fs_query_validation.inc"
#include "femu_fs_query_execution.inc"
#include "femu_fs_query_explain.inc"
#include "femu_fs_request_auth.inc"
#include "femu_fs_query_json.inc"
