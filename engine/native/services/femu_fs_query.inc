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
      return femu_firestore_validate_field_name(fn->distance_result_field, false) == FEMU_PATH_OK ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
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

/* --- StructuredQuery validation (reference `decode.rs` decode_structured_query_in and
 * `query.rs` canonicalize_emulator). Every refusal here is INVALID_ARGUMENT. --- */

#define FEMU_FS_MAX_DISJUNCTIONS 30U

bool femu_services_canonical_field_path(femu_slice_t field_path, femu_arena_t *arena, femu_slice_t *out) {
  return fs_field_path_is_valid(field_path) && canonical_field_path(field_path, arena, out);
}

/* `FieldPath::parse` (`field_path.rs`): dot-separated segments, each either
 * `[A-Za-z_][A-Za-z0-9_]*` or backtick-quoted with only `` \` `` and `\\` as escapes. */
#include "femu_fs_query_fault.h"
#include "femu_fs_query_paths.h"
#include "femu_fs_query_reference.h"

_Static_assert(SIZE_MAX <= UINT64_MAX, "Path positions must fit in the diagnostic record");
_Static_assert(FS_FP_OK == 0 && FS_FP_EMPTY == 1 && FS_FP_EMPTY_SEGMENT == 2 && FS_FP_UNQUOTED == 3 &&
               FS_FP_UNTERMINATED == 4 && FS_FP_CONTROL == 5 && FS_FP_RESERVED == 6 &&
               FS_FP_SEGMENT_TOO_LONG == 7 && FS_FP_TOO_LONG == 8 && FEMU_FS_MAX_PATH_BYTES == 1500,
               "Path diagnostics follow the scanner's fault codes and decoded length limit");
_Static_assert(FEMU_MAX_NESTING_DEPTH == 20, "Timestamp descent follows the value decoder's limit");

static bool fs_field_path_scan(femu_slice_t fp, fs_fp_fault_t *fault, bool rest_mask) {
  fs_fp_fault_t ignored;
  if (fault == NULL) fault = &ignored;
  fault->kind = FS_FP_OK;
  if (fp.len == 0U) return fs_fp_fail(fault, (fs_fp_fault_t){.kind = FS_FP_EMPTY});
  size_t i = 0U;
  size_t segment = 0U;
  size_t total = 0U;
  fs_fp_fault_t first_invalid_segment = {.kind = FS_FP_OK};
  for (;;) {
    // tmt:ignore[comparison-boundary,comparison-margin] i > len differs only by reading past the trailing segment
    if (i >= fp.len || fp.ptr[i] == '.') {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_EMPTY_SEGMENT, segment, i, 0U});
    }
    size_t st = i;
    size_t seg_len;
    size_t raw_len;
    size_t control = SIZE_MAX;
    if (fp.ptr[i] == '`') {
      st = ++i;
      size_t escapes, control_at, control_escapes;
      i = femu_fs_fp_quoted_scan(fp.ptr, fp.len, st, &escapes, &control_at, &control_escapes);
      /* The scan stops at a backslash that escapes nothing, after the first control character it passed. */
      uint32_t quote_fault = femu_fs_query_quote_fault(rest_mask, control_at < fp.len, i < fp.len && fp.ptr[i] == 92U, i == fp.len);
      if (quote_fault != FS_FP_OK) {
        size_t offset = quote_fault == FS_FP_CONTROL ? control_at : quote_fault == FS_FP_UNTERMINATED ? st - 1U : i;
        return fs_fp_fail(fault, (fs_fp_fault_t){(fs_fp_fault_kind_t)quote_fault, segment, offset, 0U});
      }
      if (control_at < fp.len) control = control_at - st - control_escapes;
      raw_len = i - st;
      seg_len = raw_len - escapes;
      i++; /* closing backtick */
      if (i < fp.len && fp.ptr[i] != '.') return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_UNQUOTED, segment, i, 0U});
    } else {
      i = femu_fs_fp_ident_end(fp.ptr, fp.len, st);
      if (i < fp.len && fp.ptr[i] != '.') {
        fs_fp_fault_kind_t kind = femu_fs_fp_control_at(fp.ptr, fp.len, i) ? FS_FP_CONTROL : FS_FP_UNQUOTED;
        return fs_fp_fail(fault, (fs_fp_fault_t){kind, segment, i, 0U});
      }
      seg_len = i - st;
      raw_len = seg_len;
    }

    /* Escapes cannot change the underscores delimiting a reserved segment. */
    bool reserved = raw_len > 0U && femu_fs_reserved_name(fp.ptr + st, raw_len);
    uint32_t kind = femu_fs_query_segment_fault(seg_len, control != SIZE_MAX, reserved,
                                                reserved && femu_fs_query_name(fp.ptr + st, raw_len));
    uint32_t action = femu_fs_query_segment_action(kind, rest_mask, first_invalid_segment.kind);
    if (action != 0U) {
      fs_fp_fault_t invalid = {(fs_fp_fault_kind_t)kind, segment, kind == FS_FP_CONTROL ? control : st,
                               kind == FS_FP_SEGMENT_TOO_LONG ? seg_len : 0U};
      if (action == 1U) return fs_fp_fail(fault, invalid);
      first_invalid_segment = invalid;
    }
    total += seg_len;
    if (!rest_mask && total > FEMU_FS_MAX_PATH_BYTES) {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, st, total});
    }
    if (i == fp.len) break;
    i++; /* dot */
    total++;
    segment++;
  }
  if (first_invalid_segment.kind != FS_FP_OK) return fs_fp_fail(fault, first_invalid_segment);
  if (rest_mask && !femu_fs_rest_mask_length_allowed(total)) {
    return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, i, total});
  }
  fault->bytes = total;
  return true;
}

static bool fs_field_path_is_valid(femu_slice_t fp) { return fs_field_path_scan(fp, NULL, false); }

/* Use the complete grammar pass for FieldPath::parse. Unlike a REST mask, a stored path may be exactly 1500 bytes. */
bool femu_services_config_field_path(femu_slice_t path, femu_arena_t *arena, femu_slice_t *out, char *reason, size_t cap) {
  fs_fp_fault_t fault;
  bool ok = fs_field_path_scan(path, &fault, true);
  if (femu_fs_query_config_path(ok, fault.kind, (size_t)fault.bytes)) {
    if (canonical_field_path(path, arena, out)) return true;
    snprintf(reason, cap, "out of memory");
    return false;
  }
  switch (fault.kind) {
    case FS_FP_EMPTY: snprintf(reason, cap, "field path is empty"); break;
    case FS_FP_EMPTY_SEGMENT: snprintf(reason, cap, "field path segment %zu is empty", (size_t)fault.segment); break;
    case FS_FP_UNQUOTED: snprintf(reason, cap, "character at byte %zu must be backtick-quoted", (size_t)fault.offset); break;
    case FS_FP_UNTERMINATED: snprintf(reason, cap, "unterminated backtick quote at byte %zu", (size_t)fault.offset); break;
    case FS_FP_CONTROL: snprintf(reason, cap, "control character at byte %zu", (size_t)fault.offset); break;
    case FS_FP_RESERVED: snprintf(reason, cap, "segment %zu matches the reserved pattern __.*__", (size_t)fault.segment); break;
    case FS_FP_SEGMENT_TOO_LONG:
      snprintf(reason, cap, "segment %zu is %zu bytes, maximum is 1500", (size_t)fault.segment, (size_t)fault.bytes);
      break;
    case FS_FP_TOO_LONG: snprintf(reason, cap, "field path is %zu bytes, maximum is 1500", (size_t)fault.bytes); break;
    case FS_FP_OK: break;
  }
  return false;
}


static const char *fs_property_path_grammar_error(femu_arena_t *arena, femu_slice_t fp, bool limit_echo) {
  bool cut = false;
  int n = limit_echo ? (int)femu_fs_echo_len(fp.ptr, fp.len, &cut) : (int)fp.len;
  return fs_fmt(arena,
                "Invalid property path \"%.*s%s\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), "
                "and quoted property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)",
                n, (const char *)fp.ptr, cut ? "..." : "");
}

/* Production's refusal of a property path (`query_messages.rs` `property_path_error`); NULL for a path that parses. */
static const char *fs_field_path_refusal(femu_arena_t *arena, femu_slice_t fp) {
  fs_fp_fault_t fault;
  if (fs_field_path_scan(fp, &fault, false)) return NULL;
  bool cut = false;
  int n;
  uint32_t message = femu_fs_query_path_message(fault.kind, fault.offset < fp.len && fp.ptr[fault.offset] == '[');
  if (message == 1U) return "Invalid empty property path string.";
  if (message == 2U) return "property path is longer than 1500 bytes.";
  if (message == 3U) {
    /* Quote the raw dot-delimited piece with the reported index, including any backticks. */
    size_t st = 0U;
    for (size_t k = 0U; st <= fp.len; k++) {
      size_t end = femu_fs_fp_dot_at(fp.ptr, fp.len, st);
      if (k == fault.segment) {
        femu_slice_t piece = femu_slice_from_bytes(fp.ptr + st, end - st);
        n = (int)femu_fs_echo_len(piece.ptr, piece.len, &cut);
        return fs_fmt(arena, "Invalid reserved name in field path %.*s%s", n, (const char *)piece.ptr, cut ? "..." : "");
      }
      if (end == fp.len) break;
      st = end + 1U;
    }
  }
  if (message == 4U) return "Invalid property path";
  return fs_property_path_grammar_error(arena, fp, true);
}

const char *femu_fs_admin_field_error(femu_arena_t *arena, femu_slice_t path) {
  return fs_field_path_refusal(arena, path);
}

/* REST GetDocument and writes use the shared decoder; list syntax is checked separately below. */
static const char *fs_rest_mask_fault_message(femu_arena_t *arena, femu_slice_t path, fs_fp_fault_t fault) {
  switch (femu_fs_query_mask_message(fault.kind, path.len)) {
    case FS_FP_EMPTY: return "invalid field path: field path is empty";
    case 9U: return fs_property_path_grammar_error(arena, path, false);
    case FS_FP_EMPTY_SEGMENT:
      return fs_fmt(arena, "invalid field path: field path segment %zu is empty", (size_t)fault.segment);
    case FS_FP_UNQUOTED: return fs_fmt(arena, "invalid field path: character at byte %zu must be backtick-quoted", (size_t)fault.offset);
    case FS_FP_UNTERMINATED: return fs_fmt(arena, "invalid field path: unterminated backtick quote at byte %zu", (size_t)fault.offset);
    case FS_FP_CONTROL: return fs_fmt(arena, "invalid field path: control character at byte %zu", (size_t)fault.offset);
    case FS_FP_RESERVED: return fs_fmt(arena, "invalid field path: segment %zu matches the reserved pattern __.*__", (size_t)fault.segment);
    case FS_FP_SEGMENT_TOO_LONG:
      return fs_fmt(arena, "invalid field path: segment %zu is %zu bytes, maximum is 1500", (size_t)fault.segment, (size_t)fault.bytes);
    case FS_FP_TOO_LONG: return "property path is longer than 1500 bytes.";
    case FS_FP_OK: return NULL;
  }
  return NULL;
}

static femu_svc_err_t fs_rest_mask_check(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask, bool list) {
  fs_fp_fault_t first_length_fault = {.kind = FS_FP_OK};
  for (size_t i = 0U; i < mask->count; i++) {
    femu_slice_t path = mask->field_paths[i];
    fs_fp_fault_t fault;
    if (fs_field_path_scan(path, &fault, true)) continue;
    uint32_t action = femu_fs_query_mask_action(list, fault.kind, first_length_fault.kind);
    if (action == 1U) first_length_fault = fault;
    if (action == 1U || action == 2U) continue;
    if (action == 3U || action == 4U) {
      const char *problem = action == 3U ? "Invalid empty property path string." : fs_property_path_grammar_error(arena, path, true);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    }
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_rest_mask_fault_message(arena, path, fault));
  }
  if (first_length_fault.kind != FS_FP_OK) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_rest_mask_fault_message(arena, (femu_slice_t){0}, first_length_fault));
  }
  return FEMU_SVC_OK;
}

/* Whether the strict profile refuses a write's update mask, leaving production's text: a path that does not parse
 * (`fs_field_path_refusal`), or one of 1,500 decoded bytes or more (reference adapter-grpc `encode.rs`
 * `decode_mask`: "Production accepts 1,499 decoded field-path bytes in a mask but rejects 1,500; the stored-field
 * path limit is a distinct inclusive boundary"). The emulator profile keeps its own bound and text. */
static bool fs_update_mask_refused(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask) {
  if (svc->profile.kind != FEMU_PROFILE_STRICT) return false;
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    femu_slice_t fp = mask->field_paths[i];
    fs_fp_fault_t fault;
    if (!fs_field_path_scan(fp, &fault, false)) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, fp));
      return true;
    }
    if (!femu_fs_rest_mask_length_allowed((size_t)fault.bytes)) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "property path is longer than 1500 bytes.");
      return true;
    }
  }
  return false;
}

static bool fs_mask_paths_are_valid(const femu_fs_mask_t *mask) {
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    if (!fs_field_path_is_valid(mask->field_paths[i])) return false;
  }
  return true;
}

/* The document a query, listing or collection-id listing hangs below: empty for the database
 * root, else `collection/document` pairs whose every segment is a valid id. */
static bool fs_parent_doc_is_valid(femu_slice_t rel) {
  if (rel.len == 0U) return true;
  size_t start = 0U;
  bool document = false;
  for (;;) {
    size_t end = femu_fs_byte_at(rel.ptr, rel.len, start, '/');
    femu_slice_t id = femu_slice_from_bytes(rel.ptr + start, end - start);
    uint64_t key;
    bool valid = femu_fs_query_key_segment(femu_firestore_validate_id(id), !document, femu_ok_numeric_id(id.ptr, id.len, &key));
    uint32_t step = femu_fs_query_parent_step(valid, end == rel.len, document);
    if (step != 1U) return step == 2U;
    start = end + 1U;
    document = !document;
  }
}

static bool fs_value_timestamps_in_range(const femu_value_t *v, uint32_t depth) {
  if (v == NULL) return true;
  uint32_t action = femu_fs_query_timestamp_action(v->kind, depth);
  if (action == 1U) return femu_fs_timestamp_seconds_ok(v->u.timestamp_val.seconds);
  if (action == 2U) {
    // tmt:ignore[comparison-boundary,comparison-margin] i <= count only reads one item past the array
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!fs_value_timestamps_in_range(&v->u.array_val.items[i], depth + 1U)) return false;
    }
  } else if (action == 3U) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (!fs_value_timestamps_in_range(v->u.map_val.entries[i].value, depth + 1U)) return false;
    }
  }
  return true;
}

/* Whether a reference names something below the documents of the database the request addresses. */
static bool fs_reference_within(femu_slice_t name, femu_slice_t project, femu_slice_t database) {
  const femu_slice_t parts[] = {femu_slice_from_cstr("projects/"), project, femu_slice_from_cstr("/databases/"), database,
                                femu_slice_from_cstr("/documents/")};
  size_t at = 0U;
  for (size_t i = 0U; i < sizeof(parts) / sizeof(*parts); ++i) {
    if (parts[i].len == 0U) continue;
    if (name.len == 0U || !femu_fs_query_reference_piece(name.ptr, name.len, at, parts[i].ptr, parts[i].len)) return false;
    at += parts[i].len;
  }
  return true;
}

/* The database part of a caller's reference, as a refusal may quote it: everything before the fourth `/`. One that is
 * longer than any real name, or holds a control character, is not repeated, so that no caller writes our log lines. */
static femu_slice_t fs_quotable_database(femu_slice_t name) {
  size_t end = name.len == 0U ? 0U : femu_fs_query_database_end(name.ptr, name.len);
  if (end == 161U) return femu_slice_from_cstr("[unprintable reference]");
  return femu_slice_from_bytes(name.ptr, end);
}

/* Whether `name`, already known to lie in a database, has the shape of a document name: pairs of a collection and an ID,
 * or one of the two bounds of a collection that the Admin SDK's `recursiveDelete` compares with. */
static bool fs_reference_names_document(femu_slice_t name) {
  _Static_assert(FEMU_PATH_OK == 0 && FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED == 7, "femu_fs_query_key_segment names these faults");
  size_t after_database;
  size_t start = femu_svc_document_start(name.ptr, name.len, &after_database);
  if (start == 0U) return false;
  size_t segments = femu_svc_document_segments(name.ptr, start, name.len);
  if (segments % 2U != 0U || femu_svc_name_limit(segments, name.len - start) != 0U) return false;
  bool collection = true;
  for (size_t at = start; at <= name.len; ++at) {
    size_t end = femu_svc_find(name.ptr, at, name.len, '/');
    const uint8_t *segment = name.ptr + at;
    size_t bytes = femu_fs_query_key_bytes(segment, end - at, collection);
    uint64_t number;
    uint32_t fault = (uint32_t)femu_firestore_validate_id(femu_slice_from_bytes(segment, bytes));
    if (!femu_fs_query_key_segment(fault, collection, femu_ok_numeric_id(segment, bytes, &number))) return false;
    collection = !collection;
    at = end;
  }
  return true;
}

/* A reference used as a document key must lie in the database the request addresses. Production also refuses one that
 * names no document; the emulator profile compares it as it is. */
static bool fs_reference_in_database(const femu_value_t *value, femu_slice_t project, femu_slice_t database, bool production,
                                     femu_arena_t *arena, const char **why) {
  bool is_reference = value->kind == FEMU_VAL_REFERENCE;
  femu_slice_t name = is_reference ? value->u.slice_val : (femu_slice_t){0};
  bool same_database = is_reference && fs_reference_within(name, project, database);
  bool parsed = same_database && production && fs_reference_names_document(name);
  uint32_t action = femu_fs_query_reference_action(is_reference, same_database, production, parsed);
  if (action == 0U) return true;
  if (action == 1U) {
    *why = "__key__ filter value must be a Key";
    return false;
  }
  if (action == 2U) {
    femu_slice_t other = fs_quotable_database(name);
    *why = fs_fmt(arena, "The request was for database 'projects/%.*s/databases/%.*s' but was attempting to access database '%.*s'",
                  (int)project.len, (const char *)project.ptr, (int)database.len, (const char *)database.ptr,
                  (int)other.len, (const char *)other.ptr);
    return false;
  }
  static const char kName[] = "Document name ";
  *why = fs_doc_name_refusal(arena, name, true);
  if (*why && strncmp(*why, kName, sizeof(kName) - 1U) == 0 && strstr(*why, "\" lacks \"/\" "))
    *why = fs_fmt(arena, "Document parent name %s", *why + sizeof(kName) - 1U);
  return false;
}

/* Cursor values that stand where `__name__` is ordered are document keys too. */
static const char *fs_cursor_key_refusal(const femu_structured_query_t *query, const femu_query_order_t *orders, size_t order_count,
                                         femu_slice_t project, femu_slice_t database) {
  const femu_query_cursor_t *const cursors[] = {&query->start_at, &query->end_at};
  for (size_t c = 0U; c < sizeof(cursors) / sizeof(*cursors); ++c) {
    if (!cursors[c]->present) continue;
    size_t count = femu_fs_query_cursor_prefix(order_count, cursors[c]->value_count);
    for (size_t i = 0U; i < count; ++i) {
      const femu_value_t *value = &cursors[c]->values[i];
      femu_slice_t field = orders[i].field_path;
      if (field.len > 0U && femu_fs_query_name(field.ptr, field.len) && value->kind == FEMU_VAL_REFERENCE &&
          !fs_reference_within(value->u.slice_val, project, database))
        return "The cursor key is in a different database than the query";
    }
  }
  return NULL;
}

/* Production's refusal of a cursor key that is no document of the database: a collection in its own words. */
static const char *fs_cursor_document_refusal(const femu_value_t *value, femu_arena_t *arena) {
  static const char *const kNotDocument = "Cursor __key__ value is not a document reference.";
  if (value->kind != FEMU_VAL_REFERENCE) return kNotDocument;
  femu_slice_t name = value->u.slice_val;
  femu_doc_path_view_t view;
  if (femu_firestore_parse_document_path(name, &view) == FEMU_PATH_OK) return NULL;
  if (name.len == 0U || !femu_fs_query_cursor_collection(name.ptr, name.len)) return kNotDocument;
  bool cut;
  int n = (int)femu_fs_echo_len(name.ptr, name.len, &cut);
  const char *text = fs_fmt(arena, "Document parent name \"%.*s%s\" lacks \"/\" at index %zu.", n, (const char *)name.ptr, cut ? "..." : "", name.len);
  return text ? text : kNotDocument;
}

static bool fs_value_structural_eq(const femu_value_t *a, const femu_value_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_VAL_NULL: return true;
    case FEMU_VAL_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_VAL_TIMESTAMP:
      return femu_fs_query_timestamp_equal(a->u.timestamp_val.seconds, a->u.timestamp_val.nanos,
                                            b->u.timestamp_val.seconds, b->u.timestamp_val.nanos);
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE: return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!fs_value_structural_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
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
        const femu_value_t *bv = NULL;
        for (size_t j = 0U; j < b->u.map_val.count; j++) {
          if (femu_slice_eq(a->u.map_val.entries[i].key, b->u.map_val.entries[j].key)) {
            bv = b->u.map_val.entries[j].value;
            break;
          }
        }
        if (bv == NULL || a->u.map_val.entries[i].value == NULL ||
            !fs_value_structural_eq(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
    default: return femu_fs_stored_equal(a, b);
  }
}

static bool fs_filter_leaf_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a->kind != b->kind || !femu_fs_query_leaf_kind(a->kind) || cmp_field_path_canonical(a->field_path, b->field_path) != 0) return false;
  if (a->kind == FEMU_FILTER_UNARY) return a->uop == b->uop;
  return a->fop == b->fop && fs_value_structural_eq(&a->value, &b->value);
}

/* Canonicalization drops a leaf that repeats an earlier sibling. */
static bool fs_filter_child_is_duplicate(const femu_query_filter_t *parent, size_t idx) {
  if (!femu_fs_query_leaf_kind(parent->subfilters[idx].kind)) return false;
  for (size_t k = 0U; k < idx; k++) {
    if (fs_filter_leaf_eq(&parent->subfilters[k], &parent->subfilters[idx])) return true;
  }
  return false;
}

typedef struct {
  size_t negations;   /* NOT_EQUAL, NOT_IN, IS_NOT_NAN, IS_NOT_NULL over the whole tree */
  bool has_not_in;
  bool has_in_or_any; /* IN or ARRAY_CONTAINS_ANY */
  bool has_or;        /* an OR that keeps two or more distinct children */
  bool kindless;
  bool production;    /* given: production's own refusals apply */
} fs_filter_census_t;

/* Indexed by the proved diagnostic slot for a field operator. */
static const char *const kFsQueryOperatorNames[] = {"ARRAY_CONTAINS", "IN", "NOT_IN", "ARRAY_CONTAINS_ANY"};
_Static_assert(sizeof(kFsQueryOperatorNames) / sizeof(*kFsQueryOperatorNames) == 4U, "Array operator diagnostics");
_Static_assert(FEMU_MAX_FIELD_NAME_BYTES == 1500, "Nested map keys use the stored field name limit");

/* `*why`: production's text for the refusal (NULL: none recorded), formatted in `arena`. */
static bool fs_value_has_overlong_key(const femu_value_t *value, size_t key_len) {
  uint32_t action = femu_fs_query_key_walk(key_len <= FEMU_MAX_FIELD_NAME_BYTES && value != NULL ? value->kind : 0U, key_len);
  if (action == 1U) return true;
  if (action == 3U) {
    for (size_t i = 0U; i < value->u.map_val.count; i++) {
      const femu_map_entry_t *entry = &value->u.map_val.entries[i];
      if (fs_value_has_overlong_key(entry->value, entry->key.len)) return true;
    }
  } else if (action == 2U) {
    for (size_t i = 0U; i < value->u.array_val.count; i++) {
      if (fs_value_has_overlong_key(&value->u.array_val.items[i], 0U)) return true;
    }
  }
  return false;
}

static bool fs_query_map_size_valid(femu_slice_t path, const femu_value_t *value, femu_arena_t *arena) {
  if (!fs_value_has_overlong_key(value, 0U)) return true;
  if (!fs_field_path_is_valid(path)) return true;
  femu_slice_t field;
  if (canonical_field_path(path, arena, &field))
    s_fs_map_detail = fs_fmt(arena, "value for %.*s is too large to be used in a query", (int)field.len, (const char *)field.ptr);
  return false;
}

static bool fs_validate_filter_node(const femu_query_filter_t *f,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    uint32_t depth,
                                    fs_filter_census_t *census,
                                    femu_arena_t *arena,
                                    const char **why) {
  if (f == NULL) return true;
  // tmt:ignore[comparison-boundary,integer-threshold] parse_json_filter and pb_parse_filter_msg refuse filters nested more than 16 deep
  if (depth > 32U) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    size_t distinct = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      distinct++;
      if (!fs_validate_filter_node(&f->subfilters[i], proj, db, depth + 1U, census, arena, why)) return false;
    }
    census->has_or = femu_fs_query_disjunction(f->kind, distinct, census->has_or);
    return true;
  }
  if (!fs_field_path_is_valid(f->field_path)) {
    *why = fs_field_path_refusal(arena, f->field_path);
    return false;
  }
  if (census->production) {
    bool key = cmp_field_path_canonical(f->field_path, femu_slice_from_cstr("__name__")) == 0;
    if (key && f->kind == FEMU_FILTER_UNARY) {
      *why = "__key__ filter value must be a Key";
      return false;
    }
    if (key && (f->fop == FEMU_QOP_ARRAY_CONTAINS || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY)) {
      *why = "the name __key__ is reserved";
      return false;
    }
    if (!key && census->kindless) {
      *why = fs_fmt(arena, "kind is required for filter: %.*s", (int)f->field_path.len, (const char *)f->field_path.ptr);
      return false;
    }
  }
  uint32_t effect = femu_fs_query_census(f->kind, f->kind == FEMU_FILTER_UNARY ? (uint32_t)f->uop : (uint32_t)f->fop);
  if (f->kind == FEMU_FILTER_UNARY) {
    if (effect == 1U) census->negations++;
    return true;
  }
  if (!fs_value_timestamps_in_range(&f->value, 0U)) return false;
  bool array = f->value.kind == FEMU_VAL_ARRAY;
  uint32_t operand = femu_fs_query_operand(f->fop, array, array ? f->value.u.array_val.count : 0U);
  if (operand == 1U) {
    *why = fs_fmt(arena, "'%s' requires an ArrayValue.", kFsQueryOperatorNames[femu_fs_query_operator_slot(f->fop)]);
    return false;
  }
  if (operand == 2U) {
    *why = fs_fmt(arena, "'%s' requires an non-empty ArrayValue.", kFsQueryOperatorNames[femu_fs_query_operator_slot(f->fop)]);
    return false;
  }
  if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
    /* "__key__ filter value must be a Key", and a key of this database. */
    if (f->value.kind == FEMU_VAL_ARRAY) {
      const femu_value_t *items = f->value.u.array_val.items;
      const size_t count = f->value.u.array_val.count;
      /* The references of a list are checked before the kinds of its other items. */
      bool keys = operand == 3U;
      for (size_t i = 0U; i < count; i++) {
        if (items[i].kind != FEMU_VAL_REFERENCE) keys = false;
        else if (!fs_reference_in_database(&items[i], proj, db, census->production, arena, why)) return false;
      }
      if (!keys) {
        *why = "__key__ filter value must be a Key";
        return false;
      }
    } else if (!fs_reference_in_database(&f->value, proj, db, census->production, arena, why)) {
      return false;
    }
  }
  if (effect == 1U || effect == 2U) census->negations++;
  if (effect == 2U) census->has_not_in = true;
  if (effect == 3U) census->has_in_or_any = true;
  return true;
}

/* A long IN or ARRAY_CONTAINS_ANY takes priority over any NOT_IN violation. Remember an excessive NOT_IN during the same traversal. */
static const femu_query_filter_t *fs_filter_overfull_in(const femu_query_filter_t *f, bool *overfull_not_in) {
  if (f == NULL) return NULL;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      const femu_query_filter_t *hit = fs_filter_overfull_in(&f->subfilters[i], overfull_not_in);
      if (hit != NULL) return hit;
    }
    return NULL;
  }
  if (f->kind != FEMU_FILTER_FIELD) return NULL;
  bool in = f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY;
  if ((!in && f->fop != FEMU_QOP_NOT_IN) || f->value.kind != FEMU_VAL_ARRAY) return NULL;
  size_t count = f->value.u.array_val.count;
  if (!in && !femu_fs_query_not_in_ok(count)) *overfull_not_in = true;
  return in && femu_fs_in_values_overfull(count) ? f : NULL;
}

/* The most filters of operator `op` that any one disjunction holds. */
static size_t fs_filter_max_per_disjunction(const femu_query_filter_t *f, femu_query_fop_t op) {
  if (f == NULL) return 0U;
  if (f->kind == FEMU_FILTER_AND) {
    size_t sum = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      sum = femu_fs_query_width(true, sum, fs_filter_max_per_disjunction(&f->subfilters[i], op), SIZE_MAX);
    }
    return sum;
  }
  if (f->kind == FEMU_FILTER_OR) {
    size_t best = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      size_t m = fs_filter_max_per_disjunction(&f->subfilters[i], op);
      best = femu_fs_query_width(false, best, m, SIZE_MAX);
    }
    return best;
  }
  return (f->kind == FEMU_FILTER_FIELD && f->fop == op) ? 1U : 0U;
}

static bool fs_filter_tree_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a == b) return true;
  if (a == NULL || b == NULL) return false;
  bool equal_count = a->kind == b->kind && !femu_fs_query_leaf_kind(a->kind) && a->sub_count == b->sub_count;
  uint32_t action = femu_fs_query_tree_action(a->kind, b->kind, equal_count);
  if (action == 0U) return false;
  if (action == 1U) return fs_filter_leaf_eq(a, b);
  for (size_t i = 0U; i < a->sub_count; i++) {
    bool found = false;
    for (size_t j = 0U; j < b->sub_count; j++) {
      if (fs_filter_tree_eq(&a->subfilters[i], &b->subfilters[j])) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

static bool fs_canonicalize_filter(const femu_query_filter_t *f,
                                   femu_arena_t *arena,
                                   const femu_query_filter_t **out) {
  *out = NULL;
  if (f == NULL) return true;
  if (femu_fs_query_leaf_kind(f->kind)) {
    *out = f;
    return true;
  }
  size_t cap = 0U;
  const femu_query_filter_t **kids = NULL;
  if (f->sub_count > 0U) {
    if (!femu_fs_query_array_fits(f->sub_count, 0U, SIZE_MAX / sizeof(*kids))) return false;
    kids = (const femu_query_filter_t **)femu_arena_alloc(arena, f->sub_count * sizeof(*kids));
    if (kids == NULL) return false;
  }
  size_t flat_cap = 0U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (!fs_canonicalize_filter(&f->subfilters[i], arena, &kids[i])) return false;
    if (kids[i] == NULL) continue;
    size_t width = femu_fs_query_flat_width(f->kind, kids[i]->kind, kids[i]->kind == f->kind ? kids[i]->sub_count : 0U);
    if (!femu_fs_query_array_fits(flat_cap, width, SIZE_MAX / sizeof(femu_query_filter_t))) return false;
    flat_cap += width;
  }
  if (flat_cap == 0U) return true;
  femu_query_filter_t *flat =
      (femu_query_filter_t *)femu_arena_alloc(arena, flat_cap * sizeof(femu_query_filter_t));
  if (flat == NULL) return false;
  for (size_t i = 0U; i < f->sub_count; i++) {
    const femu_query_filter_t *c = kids[i];
    if (c == NULL) continue;
    bool flatten = c->kind == f->kind;
    const femu_query_filter_t *items = flatten ? c->subfilters : c;
    size_t count = femu_fs_query_flat_width(f->kind, c->kind, flatten ? c->sub_count : 0U);
    for (size_t j = 0U; j < count; j++) {
      bool dup = false;
      if (flat_cap <= 256U) {
        for (size_t k = 0U; k < cap; k++) {
          if (fs_filter_tree_eq(&flat[k], &items[j])) {
            dup = true;
            break;
          }
        }
      }
      if (!dup) flat[cap++] = items[j];
    }
  }
  if (cap == 0U) return true;
  if (cap == 1U) {
    *out = &flat[0];
    return true;
  }
  femu_query_filter_t *node = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (node == NULL) return false;
  memset(node, 0, sizeof(*node));
  node->kind = f->kind;
  node->subfilters = flat;
  node->sub_count = cap;
  *out = node;
  return true;
}

/* Exact DNF disjunction count and total filter occurrences across all disjunctions on a canonical filter. */
static void fs_filter_dnf_stats(const femu_query_filter_t *f, uint64_t *out_disj, uint64_t *out_comps) {
  if (f == NULL) {
    *out_disj = 1U;
    *out_comps = 0U;
    return;
  }
  if (f->kind == FEMU_FILTER_AND) {
    uint64_t d = 1U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      c = femu_fs_dnf_and_comps(c, d, cc, cd);
      d = femu_fs_sat_mul_u64(d, cd);
    }
    *out_disj = d;
    *out_comps = c;
    return;
  }
  if (f->kind == FEMU_FILTER_OR) {
    uint64_t d = 0U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      d = femu_fs_sat_add_u64(d, cd);
      c = femu_fs_sat_add_u64(c, cc);
    }
    *out_disj = d == 0U ? 1U : d;
    *out_comps = c;
    return;
  }
  bool field = f->kind == FEMU_FILTER_FIELD;
  bool array = field && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) && f->value.kind == FEMU_VAL_ARRAY;
  uint64_t rows = femu_fs_query_leaf_rows(field, field ? f->fop : 0U, array, array ? f->value.u.array_val.count : 0U);
  *out_disj = rows;
  *out_comps = rows;
}

/* Per-disjunction counts for (total, has_ac, has_aca, has_both) in a canonical filter's DNF. */
static void fs_filter_ac_combo_stats(const femu_query_filter_t *f,
                                     uint64_t *out_total,
                                     uint64_t *out_ac,
                                     uint64_t *out_aca,
                                     uint64_t *out_both) {
  if (f == NULL) {
    *out_total = 1U;
    *out_ac = 0U;
    *out_aca = 0U;
    *out_both = 0U;
    return;
  }
  if (f->kind == FEMU_FILTER_OR) {
    uint64_t t = 0U, ac = 0U, aca = 0U, both = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t ct = 0U, cac = 0U, caca = 0U, cboth = 0U;
      fs_filter_ac_combo_stats(&f->subfilters[i], &ct, &cac, &caca, &cboth);
      t = femu_fs_sat_add_u64(t, ct);
      ac = femu_fs_sat_add_u64(ac, cac);
      aca = femu_fs_sat_add_u64(aca, caca);
      both = femu_fs_sat_add_u64(both, cboth);
    }
    *out_total = t == 0U ? 1U : t;
    *out_ac = ac;
    *out_aca = aca;
    *out_both = both;
    return;
  }
  if (f->kind == FEMU_FILTER_AND) {
    /* Track counts of disjunctions in 4 disjoint classes: none, only_ac, only_aca, both. */
    uint64_t n0 = 1U, nac = 0U, naca = 0U, nboth = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t ct = 0U, cac = 0U, caca = 0U, cboth = 0U;
      fs_filter_ac_combo_stats(&f->subfilters[i], &ct, &cac, &caca, &cboth);
      uint64_t co_ac = cac >= cboth ? (cac - cboth) : 0U;
      uint64_t co_aca = caca >= cboth ? (caca - cboth) : 0U;
      uint64_t c0 = femu_fs_query_remaining(ct, co_ac, co_aca, cboth);
      uint64_t next0 = femu_fs_sat_mul_u64(n0, c0);
      uint64_t next_ac = femu_fs_sat_add_u64(
          femu_fs_sat_add_u64(femu_fs_sat_mul_u64(n0, co_ac), femu_fs_sat_mul_u64(nac, c0)),
          femu_fs_sat_mul_u64(nac, co_ac));
      uint64_t next_aca = femu_fs_sat_add_u64(
          femu_fs_sat_add_u64(femu_fs_sat_mul_u64(n0, co_aca), femu_fs_sat_mul_u64(naca, c0)),
          femu_fs_sat_mul_u64(naca, co_aca));
      uint64_t next_tot = femu_fs_sat_mul_u64(femu_fs_sat_add_u64(femu_fs_sat_add_u64(n0, nac), femu_fs_sat_add_u64(naca, nboth)), ct);
      uint64_t non_both = femu_fs_sat_add_u64(femu_fs_sat_add_u64(next0, next_ac), next_aca);
      uint64_t next_both = next_tot >= non_both ? (next_tot - non_both) : 0U;
      n0 = next0;
      nac = next_ac;
      naca = next_aca;
      nboth = next_both;
    }
    *out_total = femu_fs_sat_add_u64(femu_fs_sat_add_u64(n0, nac), femu_fs_sat_add_u64(naca, nboth));
    *out_ac = femu_fs_sat_add_u64(nac, nboth);
    *out_aca = femu_fs_sat_add_u64(naca, nboth);
    *out_both = nboth;
    return;
  }
  bool field = f->kind == FEMU_FILTER_FIELD;
  bool array = field && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) && f->value.kind == FEMU_VAL_ARRAY;
  *out_total = femu_fs_query_array_rows(field, field ? f->fop : 0U, array, array ? f->value.u.array_val.count : 0U,
                                        out_ac, out_aca);
  *out_both = 0U;
}

_Static_assert(FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS == 64 && FEMU_FS_MAX_DISJUNCTIONS == 30, "Standard query reporting limits");

static void fs_record_observed_limit_warning(femu_services_t *svc, uint8_t kind) {
  if (svc != NULL && femu_fs_query_warning_room(svc->observed_limit_warning_count, 1U) != 0U) {
    svc->observed_limit_warnings[svc->observed_limit_warning_count++] = kind;
  }
}


static void fs_append_normalized_field_path(femu_sbuf_t *sb, femu_slice_t fp) {
  size_t position = 0U;
  uint8_t scratch[FS_PATH_SCRATCH];
  while (position < fp.len) {
    if (position) (void)femu_sbuf_put_byte(sb, '.');
    femu_slice_t segment, raw;
    if (!fs_next_field_segment(fp, &position, scratch, sizeof(scratch), &segment, &raw)) {
      /* Its escapes are already the canonical ones: put it back as written. */
      (void)femu_sbuf_put_byte(sb, '`');
      (void)femu_sbuf_put(sb, raw.ptr, raw.len);
      (void)femu_sbuf_put_byte(sb, '`');
      continue;
    }
    if (femu_fs_simple_ident(segment.ptr, segment.len)) {
      (void)femu_sbuf_put(sb, segment.ptr, segment.len);
    } else {
      (void)femu_sbuf_put_byte(sb, '`');
      for (size_t j = 0U; j < segment.len; j++) {
        uint8_t b = segment.ptr[j];
        if (femu_fs_segment_escape(b)) (void)femu_sbuf_put_byte(sb, '\\');
        (void)femu_sbuf_put_byte(sb, b);
      }
      (void)femu_sbuf_put_byte(sb, '`');
    }
  }
}

/* Production's refusal of a collection id in a query's `from` (`query_messages.rs` `collection_id_error`); NULL when
 * production's text is not known. */
static const char *fs_collection_id_refusal(femu_arena_t *arena, femu_slice_t id) {
  bool cut = false;
  int n = (int)femu_fs_echo_len(id.ptr, id.len, &cut);
  switch (femu_fs_collection_refusal(id.ptr, id.len)) {
    case 1U: return "The query kind is longer than 1500 bytes.";
    case 2U:
      return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it contains \"/\".", n, (const char *)id.ptr,
                    cut ? "..." : "");
    case 3U:
      return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it is reserved.", n, (const char *)id.ptr,
                    cut ? "..." : "");
    default: return NULL;
  }
}

/* Whether `f` holds an `or` without sub-filters (bounded by the parsers' nesting limit). */
static bool fs_filter_has_empty_or(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  uint32_t action = femu_fs_query_empty_action(f->kind, f->kind == FEMU_FILTER_OR ? f->sub_count : 0U);
  if (action != 2U) return action == 1U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (fs_filter_has_empty_or(&f->subfilters[i])) return true;
  }
  return false;
}

static bool fs_filter_has_key_equality(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_has_key_equality(&f->subfilters[i])) return true;
    }
    return false;
  }
  return femu_fs_query_key_equality(f->kind, f->kind == FEMU_FILTER_FIELD ? f->fop : 0U) &&
         cmp_field_path_canonical(f->field_path, femu_slice_from_cstr("__name__")) == 0;
}

static femu_svc_err_t validate_structured_query_shape(femu_services_t *svc,
                                                      femu_arena_t *arena,
                                                      const femu_structured_query_t *q,
                                                      femu_slice_t proj,
                                                      femu_slice_t db) {
  /* The empty collection ID is the kindless selector. */
  if (q->collection_id.len != 0U && femu_firestore_validate_id(q->collection_id) != FEMU_PATH_OK) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_collection_id_refusal(arena, q->collection_id));
  }
  if (!fs_parent_doc_is_valid(q->parent_doc)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  /* Production refuses an empty `or`; an empty `and` constrains nothing (reference `query.rs` canonicalize_composite). */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && fs_filter_has_empty_or(q->where)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Composite filter must have at least one sub-filter.");
  }
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  fs_filter_census_t census;
  memset(&census, 0, sizeof(census));
  census.production = svc->profile.kind == FEMU_PROFILE_STRICT;
  census.kindless = q->collection_id.len == 0U;
  const char *why = NULL;
  if (!fs_validate_filter_node(canon, proj, db, 0U, &census, arena, &why)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, why);
  }
  for (size_t i = 0U; i < q->order_count; i++) {
    femu_slice_t field = q->order_by[i].field_path;
    if (census.production && fs_field_path_is_valid(field)) {
      if (census.kindless && (q->order_by[i].descending || cmp_field_path_canonical(field, femu_slice_from_cstr("__name__")) != 0))
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
      for (size_t j = 0U; j < i; j++) {
        if (cmp_field_path_canonical(field, q->order_by[j].field_path) == 0)
          return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
              fs_fmt(arena, "order by clause cannot contain duplicate fields %.*s", (int)field.len, (const char *)field.ptr));
      }
    }
    if (!fs_field_path_is_valid(field)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->order_by[i].field_path));
    }
  }
  for (size_t i = 0U; i < q->select_mask.count; i++) {
    if (!fs_field_path_is_valid(q->select_mask.field_paths[i])) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->select_mask.field_paths[i]));
    }
  }
  for (size_t i = 0U; i < q->start_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->start_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  for (size_t i = 0U; i < q->end_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->end_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint32_t conflict = femu_fs_query_conflict(census.negations, census.has_not_in, census.has_in_or_any, census.has_or);
  if (conflict == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "Only a single 'NOT_EQUAL', 'NOT_IN', 'IS_NOT_NAN', or 'IS_NOT_NULL' filter allowed per query.");
  }
  if (conflict == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "'NOT_IN' cannot be used in the same query with 'IN', 'ARRAY_CONTAINS_ANY' or 'OR'.");
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query_limits(femu_services_t *svc,
                                                       femu_arena_t *arena,
                                                       const femu_structured_query_t *q,
                                                       size_t explicit_order_count) {
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  uint64_t disj = 1U;
  uint64_t filter_comps = 0U;
  fs_filter_dnf_stats(canon, &disj, &filter_comps);
  uint32_t expansion = femu_fs_query_expansion_limit(disj, svc->profile.firestore_enterprise);
  if (expansion == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "query expands to %llu disjunctions (bound 4096)",
                                  (unsigned long long)disj));
  }
  if (expansion == 2U) return FEMU_SVC_OK;

  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(canon, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  if (ineq_cnt > 0U && fs_filter_has_key_equality(canon)) {
    bool key_in_ineq = false;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (cmp_field_path_canonical(ineq_fps[i], femu_slice_from_cstr("__name__")) == 0) {
        key_in_ineq = true;
        break;
      }
    }
    if (!key_in_ineq) {
      return fs_record_error(
          svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
          "Equality on key is not allowed if there are other inequality fields and key does not appear in inequalities.");
    }
  }

  bool enforce = femu_fs_query_limit_refuses(svc->profile.enforce_limits, 2U);
  bool overfull_not_in = false;
  const femu_query_filter_t *overfull = fs_filter_overfull_in(canon, &overfull_not_in);
  if (overfull != NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "'%s' supports up to 30 comparison values.", kFsQueryOperatorNames[femu_fs_query_operator_slot(overfull->fop)]));
  }
  if (overfull_not_in) {
    if (femu_fs_query_limit_refuses(enforce, svc->profile.kind == FEMU_PROFILE_EMULATOR ? 1U : 2U)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "'NOT_IN' supports up to 10 comparison values.");
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_NOT_IN);
  }
  if (expansion == 3U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "Too many disjunctions after normalization. Result had %llu disjunctions which is more than the maximum of 30",
                                  (unsigned long long)disj));
  }
  if (fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS) > 1U ||
      fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS_ANY) > 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
  }
  {
    uint64_t ac_tot = 0U, ac_cnt = 0U, aca_cnt = 0U, combo_cnt = 0U;
    fs_filter_ac_combo_stats(canon, &ac_tot, &ac_cnt, &aca_cnt, &combo_cnt);
    if (combo_cnt > 0U) {
      if (enforce) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                               "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
      }
      uint64_t warnings = femu_fs_query_warning_room(svc->observed_limit_warning_count, combo_cnt);
      for (uint64_t wi = 0U; wi < warnings; wi++) {
        fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_ARRAY_COMBO);
      }
    }
  }
  if (!femu_fs_query_inequality_ok(ineq_cnt)) {
    if (enforce) {
      femu_sbuf_t sb;
      femu_sbuf_init(&sb, arena, 256U);
      for (size_t i = 0U; i < ineq_cnt; i++) {
        if (i != 0U) (void)femu_sbuf_puts(&sb, ", ");
        fs_append_normalized_field_path(&sb, ineq_fps[i]);
      }
      femu_slice_t joined;
      if (!femu_sbuf_finish_arena(&sb, &joined)) return FEMU_SVC_ERR_OOM;
      bool cut = false;
      int n = (int)femu_fs_echo_len(joined.ptr, joined.len, &cut);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query contains %zu distinct inequality fields: [%.*s%s]. A query may not have "
                                    "more than 10 distinct inequality fields.",
                                    ineq_cnt, n, (const char *)joined.ptr, cut ? "..." : ""));
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS);
  }
  uint64_t parent_path = q->parent_doc.len > 0U ? 1ULL : 0ULL;
  uint64_t total_comps = femu_fs_sat_add_u64(femu_fs_sat_add_u64(filter_comps, (uint64_t)explicit_order_count), parent_path);
  if (!femu_fs_query_components_ok(total_comps)) {
    if (enforce) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query may not have more than 100 filters + sort orders + ancestor total. "
                                    "Currently there are %llu filters, %zu sort orders, and %s ancestor filter.",
                                    (unsigned long long)filter_comps, explicit_order_count,
                                    parent_path == 0ULL ? "no" : "one"));
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_COMPONENTS);
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query(femu_services_t *svc,
                                                femu_arena_t *arena,
                                                const femu_structured_query_t *q,
                                                femu_slice_t proj,
                                                femu_slice_t db) {
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, q, proj, db);
  if (err != FEMU_SVC_OK) return err;
  return validate_structured_query_limits(svc, arena, q, q->order_count);
}

_Static_assert(FEMU_AGG_COUNT == 1 && FEMU_AGG_SUM == 2 && FEMU_AGG_AVG == 3, "Aggregate operand tags");

/* A projection with no paths keeps no field; `__name__` in a projection contributes none. */
static bool apply_query_projection(const femu_structured_query_t *q,
                                   uint32_t projection,
                                   const femu_value_t *src_map,
                                   femu_arena_t *arena,
                                   femu_value_t *out_map) {
  if (src_map->kind == FEMU_VAL_BYTES) {
    *out_map = *src_map;
    return true;
  }
  if (projection == 1U) {
    memset(out_map, 0, sizeof(*out_map));
    out_map->kind = FEMU_VAL_MAP;
    return true;
  }
  return apply_projection_mask(src_map, &q->select_mask, arena, out_map);
}

/* PartitionQuery checks the same effective order and cursor arity before planning, even on an empty page. */
static femu_svc_err_t fs_prepare_query_order(femu_services_t *svc,
                                             femu_slice_t project,
                                             femu_slice_t database,
                                             const femu_structured_query_t *query,
                                             femu_arena_t *arena,
                                             femu_query_order_t **out_orders,
                                             size_t *out_count) {
  /* Build effective `orderBy` (`query.rs:782`):
   * 1. Explicit `query->order_by` clauses.
   * 2. Implicit distinct inequality fields (`<, <=, >, >=, !=, NOT_IN, IS_NOT_NULL, IS_NOT_NAN`)
   *    in canonical `FieldPath` order (excluding `__name__`), inheriting `last_desc`.
   * 3. Trailing `__name__` tiebreaker inheriting `last_desc` if not already present. */
  /* No bound on either count (the reference has none): the array holds them all. */
  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  size_t capacity = femu_fs_query_order_capacity(query->order_count, ineq_cnt, 1U, SIZE_MAX / sizeof(femu_query_order_t));
  if (capacity == 0U) return FEMU_SVC_ERR_OOM;
  femu_query_order_t *eff_orders =
      (femu_query_order_t *)femu_arena_alloc(arena, capacity * sizeof(femu_query_order_t));
  if (eff_orders == NULL) return FEMU_SVC_ERR_OOM;
  size_t eff_cnt = 0U;
  size_t first_name = SIZE_MAX;
  for (size_t i = 0U; i < query->order_count; i++) {
    eff_orders[eff_cnt++] = query->order_by[i];
    femu_slice_t path = query->order_by[i].field_path;
    if (first_name == SIZE_MAX && path.len != 0U && femu_fs_query_name(path.ptr, path.len)) first_name = i;
  }
  // tmt:ignore[comparison-boundary] eff_cnt >= 0 only reads before eff_orders when there is no explicit order
  bool last_desc = (eff_cnt > 0U) ? eff_orders[eff_cnt - 1U].descending : false;

  for (size_t i = 0U; i < ineq_cnt; i++) {
    if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
    bool already = false;
    for (size_t k = 0U; k < query->order_count; k++) {
      if (cmp_field_path_canonical(query->order_by[k].field_path, ineq_fps[i]) == 0) {
        already = true;
        break;
      }
    }
    if (!already) {
      eff_orders[eff_cnt].field_path = ineq_fps[i];
      eff_orders[eff_cnt].descending = last_desc;
      eff_cnt++;
    }
  }

  uint32_t key_position = femu_fs_query_key_position(first_name, eff_cnt);
  if (key_position == 1U) {
    eff_orders[eff_cnt].field_path = femu_slice_from_cstr("__name__");
    eff_orders[eff_cnt].descending = last_desc;
    eff_cnt++;
  } else if (key_position == 2U && !query->fields_after_key) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
  }

  {
    /* Production positions a cursor against the explicit order only; the emulator profile counts the implied order
     * as well (reference `query.rs` canonicalize). */
    const char *foreign = fs_cursor_key_refusal(query, eff_orders, eff_cnt, project, database);
    if (foreign) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, foreign);
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    size_t arity = strict ? query->order_count : eff_cnt;
    if (!femu_fs_aggregate_cursor_fits(arity, query->start_at.present ? query->start_at.value_count : 0U,
                                      query->end_at.present ? query->end_at.value_count : 0U)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
    }
    if (strict) {
      const femu_query_cursor_t *const cursors[] = {&query->start_at, &query->end_at};
      for (size_t c = 0U; c < sizeof(cursors) / sizeof(cursors[0]); c++) {
        const femu_query_cursor_t *cursor = cursors[c];
        if (!cursor->present) continue;
        for (size_t i = 0U; i < cursor->value_count; i++) {
          if (!femu_slice_eq(eff_orders[i].field_path, femu_slice_from_cstr("__name__"))) continue;
          const char *refusal = fs_cursor_document_refusal(&cursor->values[i], arena);
          if (refusal) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, refusal);
        }
      }
    }
  }

  *out_orders = eff_orders;
  *out_count = eff_cnt;
  return FEMU_SVC_OK;
}

static bool fs_raw_map(const uint8_t *b, size_t at, size_t end, uint32_t depth, femu_arena_t *arena);

/* Whether decoding the stored value in [first, last) and encoding it again gives the same bytes. */
static bool fs_raw_value(const uint8_t *b, size_t first, size_t last, uint32_t depth, femu_arena_t *arena) {
  size_t body, start;
  uint32_t form = femu_fs_raw_form(b, first, last, &body);
  if (form <= 1U) return form == 1U;
  if (form == 2U) return femu_fs_raw_integer(b, body, last);
  if (femu_fs_raw_span(b, body, last, &start) != last) return false;
  if (form == 3U || (form == 4U && b[first] == 42U)) {
    return start == last || femu_utf8_validate(b + start, last - start);
  }
  if (form == 4U) return true;
  if (form == 5U) {
    /* A timestamp or a point is short, and its ranges and omitted zeros are the codec's to judge. */
    femu_value_t value = {0};
    if (fs_decode_pb_value(femu_slice_from_bytes(b + first, last - first), arena, &value) != FEMU_CODEC_OK) return false;
    svc_buf_t again;
    sbuf_init(&again, arena, 32U);
    bool same = encode_pb_value_mode(&again, &value, depth, false) && !again.oom && again.len == last - first &&
                memcmp(again.buf, b + first, again.len) == 0;
    sbuf_free(&again);
    return same;
  }
  if (depth >= FEMU_MAX_NESTING_DEPTH) return false;
  if (form == 7U) return fs_raw_map(b, start, last, depth, arena);
  while (start < last) {
    size_t item, item_end;
    if (b[start] != 10U || (item_end = femu_fs_raw_span(b, start + 1U, last, &item)) == 0U ||
        !fs_raw_value(b, item, item_end, depth + 1U, arena)) return false;
    start = item_end;
  }
  return true;
}

/* The entries of a nested map: ascending keys that a stored document may hold, or the two entries of a vector. */
static bool fs_raw_map(const uint8_t *b, size_t at, size_t end, uint32_t depth, femu_arena_t *arena) {
  static const uint8_t type[] = "\x0a\x19\x0a\x08__type__\x12\x0d\x8a\x01\x0a__vector__";
  size_t key, key_end, value, last;
  if (end - at > sizeof(type) - 1U && memcmp(b + at, type, sizeof(type) - 1U) == 0) {
    at += sizeof(type) - 1U;
    last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value);
    size_t body, items;
    return last == end && key_end - key == 5U && memcmp(b + key, "value", 5U) == 0 &&
           femu_fs_raw_form(b, value, last, &body) == 6U && femu_fs_raw_span(b, body, last, &items) == last &&
           femu_fs_raw_doubles(b, items, last);
  }
  femu_slice_t before = {0};
  while (at < end) {
    if ((last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value)) == 0U) return false;
    femu_slice_t name = femu_slice_from_bytes(b + key, key_end - key);
    if ((before.ptr && femu_slice_cmp(before, name) >= 0) || (name.len && !femu_utf8_validate(name.ptr, name.len)) ||
        femu_fs_map_key_classify(name, value < last && b[value] == 16U) != 0U ||
        !fs_raw_value(b, value, last, depth + 1U, arena)) return false;
    before = name;
    at = last;
  }
  return true;
}

static bool fs_raw_wanted(femu_slice_t name, const femu_slice_t *mask, size_t count) {
  if (!mask) return true;
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(mask[i], name)) return true;
  }
  return false;
}

/* The stored entries of a row, or those the mask names, for `femu_fs_doc_to_pb` to copy. False leaves the row to the
 * decoder: its bytes are not the ones an encoder writes, or there is no memory for the selected ones. */
static bool fs_raw_row(femu_slice_t entries, bool validate_all, const femu_slice_t *mask, size_t mask_count, femu_arena_t *arena,
                       femu_value_t *out) {
  const uint8_t *b = entries.ptr;
  size_t kept = 0U, first = 0U, end = 0U, hits = 0U;
  femu_slice_t selected[8];
  size_t key, key_end, value, last;
  femu_slice_t before = {0};
  for (size_t at = 0U; at < entries.len; at = last) {
    if ((last = femu_fs_raw_entry(b, at, entries.len, &key, &key_end, &value)) == 0U) return false;
    femu_slice_t name = femu_slice_from_bytes(b + key, key_end - key);
    if (before.ptr && femu_slice_cmp(before, name) >= 0) return false;
    before = name;
    /* Stop mask lookups after all hits, but still reject duplicate or malformed suffixes. */
    bool wanted = !mask || (hits < mask_count && fs_raw_wanted(name, mask, mask_count));
    if ((wanted || validate_all) && !fs_raw_value(b, value, last, 0U, arena)) return false;
    if (!wanted) continue;
    if (mask) {
      if (hits < sizeof(selected) / sizeof(selected[0])) selected[hits] = femu_slice_from_bytes(b + at, last - at);
      hits++;
    }
    if (!kept) first = at;
    end = last;
    kept += last - at;
  }
  /* A contiguous projection borrows a single span, even if it starts after skipped fields. */
  if (end - first == kept) {
    if (first) b += first;
  } else {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, kept + 1U);
    if (!copy) return false;
    size_t size = 0U;
    if (hits <= sizeof(selected) / sizeof(selected[0])) {
      for (size_t i = 0U; i < hits; i++) {
        memcpy(copy + size, selected[i].ptr, selected[i].len);
        size += selected[i].len;
      }
    } else {
      for (size_t at = first; at < end; at = last) {
        last = femu_fs_raw_entry(b, at, end, &key, &key_end, &value);
        if (!fs_raw_wanted(femu_slice_from_bytes(b + key, key_end - key), mask, mask_count)) continue;
        memcpy(copy + size, b + at, last - at);
        size += last - at;
      }
    }
    b = copy;
  }
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_VAL_BYTES;
  out->u.slice_val = femu_slice_from_bytes(b, kept);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  s_fs_query_raw_rows++;
#endif
  return true;
}

static void fs_prepare_scan(query_scan_ctx_t *ctx, bool fold, uint32_t prefix, bool borrow_rows, fs_fold_t *state, femu_arena_t *cache) {
  const femu_structured_query_t *query = ctx->q;
  size_t eff_cnt = ctx->eff_order_count;
  uint32_t mode = femu_fs_fold_mode(fold, query->start_at.present, query->end_at.present, prefix);
  ctx->existence_only = mode != 0U;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (!s_fs_query_reference)
#endif
  {
    /* Optional keys must never consume the request budget or set its sticky OOM flag. */
    if (query->where && femu_fs_default_budget(ctx->arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U) &&
        femu_arena_init_bounded(cache, 4096U, 64U * 1024U)) {
      fs_prepare_lists(query->where, cache, &ctx->lists);
    }
    if (mode == 2U) ctx->stream = state;
  }
  /* Aggregate normalization has already inserted every SUM/AVG operand into the effective order. */
  const femu_query_filter_t *filters = query->where;
  size_t filter_count = filters ? 1U : 0U;
  if (filters && (filters->kind == FEMU_FILTER_AND || filters->kind == FEMU_FILTER_OR)) {
    filter_count = filters->sub_count;
    filters = filters->subfilters;
  }
  size_t capacity = sizeof(ctx->wanted) / sizeof(ctx->wanted[0]);
  ctx->selective = !query->find_nearest.present && eff_cnt <= capacity && filter_count <= capacity - eff_cnt &&
                   (ctx->aggregate || borrow_rows || query->has_limit || query->offset || query->where ||
                    query->start_at.present || query->end_at.present);
  for (size_t i = 0U; ctx->selective && i < eff_cnt + filter_count; i++) {
    if (i >= eff_cnt && filters[i - eff_cnt].kind != FEMU_FILTER_FIELD && filters[i - eff_cnt].kind != FEMU_FILTER_UNARY) {
      ctx->selective = false;
      break;
    }
    femu_slice_t path = i < eff_cnt ? ctx->eff_orders[i].field_path : filters[i - eff_cnt].field_path;
    if (!path.len || memchr(path.ptr, '.', path.len) || memchr(path.ptr, '`', path.len)) ctx->selective = false;
    else if (!femu_fs_query_name(path.ptr, path.len)) ctx->wanted[ctx->wanted_count++] = path;
  }
  bool count_only = ctx->stream != NULL;
  for (size_t i = 0U; count_only && i < ctx->stream->count; i++) {
    if (ctx->stream->aggs[i].op != FEMU_AGG_COUNT) count_only = false;
  }
  ctx->count_without_fields = count_only && !query->where && !ctx->wanted_count && ctx->selective;
}

static femu_svc_err_t fs_consume_query(femu_services_t *svc,
                                       femu_slice_t project_id,
                                       femu_slice_t database_id,
                                       const femu_structured_query_t *query,
                                       const femu_cow_btree_t *read_tree_override,
                                       bool apply_select,
                                       const femu_cel_auth_t *auth,
                                       bool bypass_rules,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_fs_doc_t **out_docs,
                                       size_t *out_count,
                                       size_t *out_skipped,
                                       bool aggregate,
                                       size_t explicit_order_count,
                                       bool skip_limits, bool borrow_rows, fs_fold_t *state) {
  if (svc == NULL || query == NULL || arena == NULL || out_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (out_docs != NULL) *out_docs = NULL;
  *out_count = 0U;
  if (out_skipped != NULL) *out_skipped = 0U;

  femu_svc_err_t shape_err = validate_structured_query_shape(svc, arena, query, project_id, database_id);
  if (shape_err != FEMU_SVC_OK) return shape_err;

  femu_svc_err_t fn_err = validate_find_nearest_clause(svc, query);
  if (fn_err != FEMU_SVC_OK) return fn_err;

  femu_query_order_t *eff_orders = NULL;
  size_t eff_cnt = 0U;
  femu_svc_err_t order_err = fs_prepare_query_order(svc, project_id, database_id, query, arena, &eff_orders, &eff_cnt);
  if (order_err != FEMU_SVC_OK) return order_err;

  if (!skip_limits) {
    uint8_t saved_warn_cnt = svc->observed_limit_warning_count;
    femu_svc_err_t lim_err = validate_structured_query_limits(svc, arena, query, explicit_order_count);
    if (lim_err != FEMU_SVC_OK) return lim_err;
    if (aggregate) svc->observed_limit_warning_count = saved_warn_cnt;
  }

  /* Authorize `list` from query constraints first (`rules.rs:1278`), independent of stored data or `offset`/`limit`! */
  femu_svc_err_t qauth_err = authorize_query_from_constraints(
      svc, project_id, database_id, query, read_tree_override, auth, bypass_rules, now, arena, false);
  if (qauth_err != FEMU_SVC_OK) {
    return qauth_err;
  }

  femu_slice_t start_key = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t end_key = femu_slice_from_bytes(NULL, 0U);
  if (query->start_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders, NULL,
                                   eff_cnt,
                                   NULL,
                                   query->start_at.values,
                                   query->start_at.value_count,
                                   arena,
                                   &start_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  if (query->end_at.present) {
    bool cur_oom = false;
    if (!build_composite_order_key(eff_orders, NULL,
                                   eff_cnt,
                                   NULL,
                                   query->end_at.values,
                                   query->end_at.value_count,
                                   arena,
                                   &end_key,
                                   &cur_oom)) {
      return cur_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }

  /* A zero-capped aggregation needs the same validation and authorization, without reading documents. */
  if (out_docs == NULL) return FEMU_SVC_OK;

  /* Tight B+Tree prefix scan bounds over `"projects/{p}/databases/{db}/documents/..."`, in the arena: a parent path
   * and a collection id of up to 1500 bytes each fit. */
  const char *pfx;
  uint32_t prefix = femu_fs_query_scan_prefix(query->all_descendants, query->collection_id.len, query->parent_doc.len);
  if (prefix != 0U) {
    if (prefix == 2U) {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->parent_doc.len, (const char *)query->parent_doc.ptr, (int)query->collection_id.len,
                   (const char *)query->collection_id.ptr);
    } else {
      pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s/", (int)project_id.len,
                   (const char *)project_id.ptr, (int)database_id.len, (const char *)database_id.ptr,
                   (int)query->collection_id.len, (const char *)query->collection_id.ptr);
    }
  } else {
    pfx = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/", (int)project_id.len, (const char *)project_id.ptr,
                 (int)database_id.len, (const char *)database_id.ptr);
  }
  if (pfx == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = strlen(pfx);
  if (n == 0U || n == SIZE_MAX) return FEMU_SVC_ERR_OOM;
  char *pfx_hi = (char *)femu_arena_alloc(arena, n + 1U);
  if (pfx_hi == NULL) return FEMU_SVC_ERR_OOM;
  memcpy(pfx_hi, pfx, n + 1U);
  pfx_hi[n - 1U] = '0'; /* `'/' + 1` */

  query_scan_ctx_t sctx;
  memset(&sctx, 0, sizeof(sctx));
  sctx.arena = arena;
  sctx.parent_rel = query->parent_doc;
  sctx.collection_id = query->collection_id;
  sctx.all_descendants = query->all_descendants;
  sctx.q = query;
  sctx.start_key = start_key;
  sctx.end_key = end_key;
  sctx.eff_orders = eff_orders;
  sctx.eff_order_count = eff_cnt;

  const femu_cow_btree_t *scan_tree =
      read_tree_override != NULL ? read_tree_override : svc->firestore_store;
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_hi, n)};
  bool fold = femu_fs_fold_scan_order(aggregate, query->find_nearest.present, query->has_limit, query->offset);
  sctx.prefix_len = prefix ? n : 0U;
  sctx.aggregate = aggregate;
  bool by_name = prefix && eff_cnt == 1U && femu_fs_query_name(eff_orders[0].field_path.ptr, eff_orders[0].field_path.len);
  /* Byte-order limits and cursor bounds are safe only if the collection has no numeric ID candidates. */
  if (by_name) {
    const char *first = fs_fmt(arena, "%s__id", pfx);
    const char *after = fs_fmt(arena, "%s__ie", pfx);
    if (!first || !after) return FEMU_SVC_ERR_OOM;
    femu_range_bound_t begin = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(first)};
    femu_range_bound_t end = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(after)};
    by_name = femu_btree_range_scan(scan_tree, begin, end, false, 0U, 1U, NULL, NULL) == 0U;
  }
#ifdef FEMU_TEST_ALLOC_COUNTERS
  by_name = by_name && !s_fs_query_reference;
#endif
  sctx.start_in_tree = !query->start_at.present;
  sctx.end_in_tree = !query->end_at.present;
  if (by_name) {
    bool *translated[] = {&sctx.start_in_tree, &sctx.end_in_tree};
    const femu_query_cursor_t *bounds[] = {&query->start_at, &query->end_at};
    for (size_t i = 0U; i < 2U; i++) {
      const femu_query_cursor_t *cur = bounds[i];
      if (!cur->present || cur->value_count != 1U || cur->values[0].kind != FEMU_VAL_REFERENCE) continue;
      femu_slice_t ref = cur->values[0].u.slice_val;
      if (ref.len <= n || memcmp(ref.ptr, pfx, n) || memchr(ref.ptr + n, '/', ref.len - n)) continue;
      /* Numeric IDs come before every string ID and in the order of their numbers, not in the order of the stored keys. */
      uint64_t number;
      if (femu_ok_numeric_id(ref.ptr + n, ref.len - n, &number)) continue;
      uint32_t endpoint = femu_fs_query_endpoint(i == 0U, cur->before, eff_orders[0].descending);
      femu_range_bound_t bound = {(endpoint & 2U) ? FEMU_BOUND_INCLUDED : FEMU_BOUND_EXCLUDED, ref};
      if (endpoint & 1U) lo = bound;
      else hi = bound;
      *translated[i] = true;
    }
  }
  sctx.natural = by_name && sctx.start_in_tree && sctx.end_in_tree;
  sctx.window = femu_fs_topk_window(query->offset, query->limit);
  sctx.bounded = femu_fs_topk_bounded(query->has_limit, fold, sctx.natural);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  sctx.bounded = sctx.bounded && !s_fs_query_reference;
#endif
  femu_arena_t cache = {0};
  fs_prepare_scan(&sctx, fold, prefix, borrow_rows, state, &cache);
  (void)femu_btree_range_scan(scan_tree, lo, hi, sctx.natural && eff_orders[0].descending, 0U, 0U, query_scan_visit_cb, &sctx);
  femu_arena_destroy(&cache);
  if (sctx.oom) {
    return FEMU_SVC_ERR_OOM;
  }

  if (sctx.stream) return FEMU_SVC_OK;
  uint32_t sort = femu_fs_query_sort(sctx.count, fold || sctx.natural, prefix);
  if (sort == 1U) {
    qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_cand);
  } else if (sort == 2U) {
    /* Different parents can sort differently as path components and as slash-delimited keys. */
    qsort(sctx.cands, sctx.count, sizeof(query_cand_t), cmp_query_path);
  }

  femu_fs_doc_t *stage_arr = NULL;
  if (sctx.count > 0U) {
    if (!femu_fs_query_array_fits(sctx.count, 0U, SIZE_MAX / sizeof(*stage_arr))) {
      return FEMU_SVC_ERR_OOM;
    }
    stage_arr = (femu_fs_doc_t *)femu_arena_alloc(arena, sctx.count * sizeof(femu_fs_doc_t));
    if (stage_arr == NULL) {
      return FEMU_SVC_ERR_OOM;
    }
  }

  /* The synchronous gRPC encoder consumes these slices before releasing the read tree. */
  const femu_slice_t *mask = NULL;
  if (borrow_rows && apply_select && query->select_mask.count) {
    mask = query->select_mask.field_paths;
    for (size_t i = 0U; i < query->select_mask.count; i++) {
      if (!mask[i].len || memchr(mask[i].ptr, '.', mask[i].len) || memchr(mask[i].ptr, '`', mask[i].len)) {
        mask = NULL;
        break;
      }
    }
  }
  /* Rows that go straight to that encoder keep their stored bytes, unless a later stage needs their fields. */
  uint32_t projection = apply_select ? femu_fs_query_projection(query->select_present, query->select_mask.count) : 0U;
  bool raw_rows = borrow_rows && !query->find_nearest.present && (projection == 0U || mask != NULL);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  raw_rows = raw_rows && !s_fs_query_reference;
#endif
  size_t skipped = 0U;
  size_t staged_cnt = 0U;
  for (size_t i = 0U; i < sctx.count; i++) {
    uint32_t window = femu_fs_query_window(skipped, query->offset, staged_cnt, query->has_limit,
                                           query->has_limit ? query->limit : 0U);
    if (window == 1U) {
      skipped++;
      continue;
    }
    if (window == 2U) break;
    query_cand_t *cand = &sctx.cands[i];
    if (cand->raw.len && borrow_rows) {
      femu_slice_t raw = cand->raw;
      femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&cand->doc.create_time.seconds, (uint8_t *)&cand->doc.create_time.nanos);
      femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&cand->doc.update_time.seconds, (uint8_t *)&cand->doc.update_time.nanos);
      femu_slice_t entries = femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U);
      if ((!raw_rows || !fs_raw_row(entries, false, mask, query->select_mask.count, arena, &cand->doc.fields_map)) &&
          !decode_pb_doc_entries(entries, 1U, false, arena, NULL,
                                 &cand->doc.fields_map, NULL, mask, query->select_mask.count, true)) {
        return FEMU_SVC_ERR_OOM;
      }
    } else if (cand->raw.len && !decode_stored_doc_bytes_ex(cand->doc.name, cand->raw, arena, &cand->doc, NULL)) {
      return FEMU_SVC_ERR_OOM;
    }
    stage_arr[staged_cnt++] = cand->doc;
  }
  if (out_skipped != NULL) *out_skipped = skipped;

  /* Optional `findNearest` vector search stage (`store.rs:5998-6120`):
   * Evaluates distances over `stage_arr`, skips missing / non-vector / mismatched-dimension /
   * zero-norm-cosine rows, filters by `distance_threshold`, orders by distance + `__name__ ASC`,
   * truncates to `find_nearest.limit`, and injects `distanceResultField` prior to `select`. */
  if (query->find_nearest.present) {
    const femu_find_nearest_t *fn = &query->find_nearest;
    if (fn->measure == FEMU_DIST_COSINE && svc->profile.kind == FEMU_PROFILE_STRICT) {
      size_t d = fn->query_dim_count;
      while (d && fn->query_dims[d - 1] == 0.0) --d;
      if (!d) return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kCosineZero);
    }
    nearest_cand_t *ncands = NULL;
    size_t ncnt = 0U;
    if (staged_cnt > 0U) {
      if (!femu_fs_query_array_fits(staged_cnt, 0U, SIZE_MAX / sizeof(*ncands))) return FEMU_SVC_ERR_OOM;
      ncands = femu_arena_alloc_aligned(arena, staged_cnt * sizeof(*ncands), _Alignof(nearest_cand_t));
      if (ncands == NULL) return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < staged_cnt; i++) {
      const femu_value_t *vf = lookup_field_path(&stage_arr[i].fields_map, fn->vector_field);
      if (vf == NULL || !femu_fs_query_vector_matches(vf->kind, vf->kind == FEMU_VAL_VECTOR ? vf->u.vector_val.count : 0U,
                                                       fn->query_dim_count)) {
        continue;
      }
      const double *vd = vf->u.vector_val.dims;
      double dist = 0.0;
      bool zero = fn->measure == FEMU_DIST_COSINE;
      for (size_t d = 0U; zero && d < fn->query_dim_count; d++) zero = vd[d] == 0.0;
      uint32_t action = femu_fs_query_vector_action(fn->measure, zero, svc->profile.kind == FEMU_PROFILE_STRICT);
      if (action == 0U) continue;
      if (action == 4U) {
        return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kCosineZero);
      }
      if (action == 2U) {
        if (!femu_vector_cosine(vd, fn->query_dims, fn->query_dim_count, &dist)) continue;
      } else if (action == 1U) {
        if (!femu_vector_euclidean(vd, fn->query_dims, fn->query_dim_count, &dist)) continue;
      } else if (!femu_vector_dot(vd, fn->query_dims, fn->query_dim_count, &dist)) {
        continue;
      }
      if (!femu_fs_query_distance_passes(fn->measure, fn->has_distance_threshold,
                                         fn->has_distance_threshold && dist >= fn->distance_threshold,
                                         fn->has_distance_threshold && dist <= fn->distance_threshold)) continue;

      femu_value_t nref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = stage_arr[i].name};
      femu_slice_t nkey;
      if (femu_encode_order_key(&nref, arena, &nkey) != FEMU_CODEC_OK) {
        return FEMU_SVC_ERR_OOM;
      }
      ncands[ncnt].doc = stage_arr[i];
      ncands[ncnt].distance = dist;
      ncands[ncnt].name_order_key = nkey;
      ncands[ncnt].descending_dist = (fn->measure == FEMU_DIST_DOT_PRODUCT);
      ncnt++;
    }

    if (ncnt > 1U) {
      qsort(ncands, ncnt, sizeof(nearest_cand_t), cmp_nearest_cand);
    }
    if (ncnt > (size_t)fn->limit) {
      ncnt = (size_t)fn->limit;
    }

    femu_slice_t dr_segs[32];

    uint8_t dr_segs_scratch[FS_PATH_SCRATCH];
    size_t dr_scnt = 0U;
    if (fn->distance_result_field.len > 0U) {
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        dr_segs[0] = fn->distance_result_field;
        dr_scnt = 1U;
      } else {
        dr_scnt = split_field_path(fn->distance_result_field, dr_segs, dr_segs_scratch);
      }
    }
    uint32_t distance = femu_fs_query_distance_projection(dr_scnt, projection);
    bool inject_dist = distance == 1U;
    if (distance == 2U) {
      /* `store.rs:5968-5976`: project first, then inject `distanceResultField` iff projection covers it */
      inject_dist = false;
      for (size_t m = 0U; m < query->select_mask.count; m++) {
        femu_slice_t msegs[32];
        uint8_t msegs_scratch[FS_PATH_SCRATCH];
        size_t msc = split_field_path(query->select_mask.field_paths[m], msegs, msegs_scratch);
        if (msc > 0U && msc <= dr_scnt) {
          bool pfx_match = true;
          for (size_t s = 0U; s < msc; s++) {
            if (!femu_slice_eq(msegs[s], dr_segs[s])) {
              pfx_match = false;
              break;
            }
          }
          if (pfx_match) {
            inject_dist = true;
            break;
          }
        }
      }
    }
    for (size_t i = 0U; i < ncnt; i++) {
      femu_fs_doc_t nd = ncands[i].doc;
      if (projection != 0U) {
        femu_value_t pmap;
        if (!apply_query_projection(query, projection, &nd.fields_map, arena, &pmap)) {
          return FEMU_SVC_ERR_OOM;
        }
        nd.fields_map = pmap;
      }
      if (inject_dist) {
        femu_value_t dv = {.kind = FEMU_VAL_DOUBLE, .u.double_val = ncands[i].distance};
        if (!map_set_path(&nd.fields_map, dr_segs, dr_scnt, &dv, arena)) {
          return FEMU_SVC_ERR_OOM;
        }
      }
      stage_arr[i] = nd;
    }
    staged_cnt = ncnt;
  } else if (projection != 0U) {
    for (size_t i = 0U; i < staged_cnt; i++) {
      femu_value_t pmap;
      if (!apply_query_projection(query, projection, &stage_arr[i].fields_map, arena, &pmap)) {
        return FEMU_SVC_ERR_OOM;
      }
      stage_arr[i].fields_map = pmap;
    }
  }

  *out_docs = stage_arr;
  *out_count = staged_cnt;
  return FEMU_SVC_OK;
}

static femu_svc_err_t femu_fs_run_query_ex(femu_services_t *svc,
                                           femu_slice_t project_id,
                                           femu_slice_t database_id,
                                           const femu_structured_query_t *query,
                                           const femu_cow_btree_t *read_tree_override,
                                           bool apply_select,
                                           const femu_cel_auth_t *auth,
                                           bool bypass_rules,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_fs_doc_t **out_docs,
                                           size_t *out_count,
                                           size_t *out_skipped) {
  return fs_consume_query(svc, project_id, database_id, query, read_tree_override, apply_select,
                          auth, bypass_rules, now, arena, out_docs, out_count, out_skipped, false,
                          query != NULL ? query->order_count : 0U, false, false, NULL);
}

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count) {
  if (out_docs == NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  return femu_fs_run_query_ex(
      svc, project_id, database_id, query, NULL, true, auth, bypass_rules, now, arena, out_docs, out_count, NULL);
}

static bool fs_all_counts_capped_at_zero(const femu_aggregation_t *aggs, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (!femu_agg_is_zero_count(aggs[i].op == FEMU_AGG_COUNT, aggs[i].has_up_to, aggs[i].up_to)) return false;
  }
  return true;
}

static femu_svc_err_t prepare_aggregation_query_plan(femu_services_t *svc,
                                                     const femu_structured_query_t *query,
                                                     const femu_aggregation_t *aggs,
                                                     size_t agg_count,
                                                     femu_arena_t *arena,
                                                     femu_structured_query_t *out_norm_q,
                                                     femu_slice_t out_aliases[5],
                                                     femu_slice_t out_req_fields[5],
                                                     size_t *out_req_field_cnt) {
  if (query == NULL || aggs == NULL || arena == NULL || out_norm_q == NULL ||
      out_req_field_cnt == NULL || agg_count == 0U || agg_count > 5U) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }

  size_t req_field_cnt = 0U;
  size_t unnamed_idx = 0U;
  femu_slice_t seen_aliases[5];
  for (size_t i = 0U; i < agg_count; i++) {
    bool count = aggs[i].op == FEMU_AGG_COUNT;
    bool field = aggs[i].op == FEMU_AGG_SUM || aggs[i].op == FEMU_AGG_AVG;
    bool capped = count && aggs[i].has_up_to;
    femu_slice_t path = field ? aggs[i].field_path : (femu_slice_t){0};
    uint32_t operand = femu_fs_query_aggregate_operand(aggs[i].op, capped, capped ? aggs[i].up_to : 0,
                                                       path.len, path.len > 0U && femu_fs_query_name(path.ptr, path.len));
    if (operand == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (operand == 3U) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Aggregations are not supported for the property: __key__");
    }
    if (operand == 2U) {
      bool seen_rf = false;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (cmp_field_path_canonical(out_req_fields[r], aggs[i].field_path) == 0) {
          seen_rf = true;
          break;
        }
      }
      if (!seen_rf) {
        out_req_fields[req_field_cnt++] = aggs[i].field_path;
      }
    }

    static const char *const generated[] = {"field_1", "field_2", "field_3", "field_4", "field_5"};
    femu_slice_t alias = aggs[i].alias;
    unnamed_idx = femu_fs_query_alias_ordinal(unnamed_idx, alias.len);
    if (alias.len == 0U) alias = femu_slice_from_cstr(generated[unnamed_idx - 1U]);
    int error = femu_fs_alias_error(alias.ptr, alias.len);
    if (error == 1) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The property.name is longer than 1500 bytes.");
    if (error == 2) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
        fs_fmt(arena, "The property.name \"%.*s\" is reserved.", (int)alias.len, (const char *)alias.ptr));
    seen_aliases[i] = alias;
    for (size_t prev = 0U; prev < i; prev++) {
      if (femu_slice_eq(seen_aliases[prev], alias)) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                               fs_fmt(arena, "Aggregation aliases contain duplicate alias: %.*s.", (int)alias.len,
                                      (const char *)alias.ptr));
      }
    }
    if (out_aliases != NULL) {
      out_aliases[i] = femu_svc_arena_dup(arena, alias);
      if (out_aliases[i].ptr == NULL) return FEMU_SVC_ERR_OOM;
    }
  }

  /* Validate cursor arity against explicit `order_by` BEFORE appending aggregation fields (`store.rs:387-395`) */
  if (!femu_fs_aggregate_cursor_fits(query->order_count,
                                     query->start_at.present ? query->start_at.value_count : 0U,
                                     query->end_at.present ? query->end_at.value_count : 0U)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cursor has too many values.");
  }

  *out_norm_q = *query;
  if (req_field_cnt > 1U) {
    qsort(out_req_fields, req_field_cnt, sizeof(femu_slice_t), cmp_field_path_qsort);
  }
  if (req_field_cnt > 0U) {
    femu_slice_t *ineq_fps = NULL;
    size_t ineq_cnt = 0U;
    if (!fs_sorted_inequality_fields(query->where, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
    size_t capacity = femu_fs_query_order_capacity(query->order_count, ineq_cnt, req_field_cnt, SIZE_MAX / sizeof(femu_query_order_t));
    if (capacity == 0U) return FEMU_SVC_ERR_OOM;
    femu_query_order_t *norm_orders = (femu_query_order_t *)femu_arena_alloc(arena, capacity * sizeof(femu_query_order_t));
    if (norm_orders == NULL) return FEMU_SVC_ERR_OOM;
    size_t n_ord = 0U;
    for (size_t i = 0U; i < query->order_count; i++) {
      norm_orders[n_ord++] = query->order_by[i];
    }
    bool last_desc = n_ord > 0U && norm_orders[n_ord - 1U].descending;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (femu_slice_eq(ineq_fps[i], femu_slice_from_cstr("__name__"))) continue;
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, ineq_fps[i]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = ineq_fps[i];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    size_t key = n_ord;
    for (size_t k = 0U; k < n_ord; k++) {
      if (!femu_slice_eq(norm_orders[k].field_path, femu_slice_from_cstr("__name__"))) continue;
      if (femu_fs_query_key_position(k, n_ord) == 2U) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "order by clause cannot contain more fields after the key");
      }
      key = k;
    }
    size_t own_ord = n_ord;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      /* Skip synthetic `distanceResultField` injected by `findNearest` (`store.rs:5975`) */
      if (query->find_nearest.present && query->find_nearest.distance_result_field.len > 0U &&
          cmp_field_path_canonical(out_req_fields[r], query->find_nearest.distance_result_field) == 0) {
        continue;
      }
      bool present = false;
      for (size_t k = 0U; k < n_ord; k++) {
        if (cmp_field_path_canonical(norm_orders[k].field_path, out_req_fields[r]) == 0) {
          present = true;
          break;
        }
      }
      if (!present) {
        norm_orders[n_ord].field_path = out_req_fields[r];
        norm_orders[n_ord].descending = last_desc;
        n_ord++;
      }
    }
    out_norm_q->fields_after_key = femu_fs_fields_after_key(key, own_ord, n_ord);
    out_norm_q->order_by = norm_orders;
    out_norm_q->order_count = n_ord;
  }
  *out_req_field_cnt = req_field_cnt;
  return FEMU_SVC_OK;
}

/* Explain options of a query: none, plan only (`analyze` false), or analyze. */
typedef enum { FS_EXPLAIN_NONE = 0, FS_EXPLAIN_PLAN = 1, FS_EXPLAIN_ANALYZE = 2 } fs_explain_t;

_Static_assert(FEMU_FS_INDEX_ASCENDING == 1 && FEMU_FS_INDEX_DESCENDING == 2 && FEMU_FS_INDEX_CONTAINS == 3 &&
               FEMU_FS_INDEX_VECTOR == 4, "Index fields use their declared mode tags");
_Static_assert(FEMU_FS_INDEX_POLICY_PRODUCTION == 0 && FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT == 1 &&
               FEMU_FS_INDEX_POLICY_EMULATOR == 2 && FEMU_FS_PLAN_MISSING == 2, "Planner policy and missing index tags");

/* `explainOptions` of a REST query body (`explain_options_from_json`: `analyze` is a boolean, absent means false). */
static fs_explain_t fs_json_explain(const femu_json_val_t *body) {
  const femu_json_val_t *o = femu_json_object_get(body, femu_slice_from_cstr("explainOptions"));
  bool present = o != NULL && o->kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *a = present ? femu_json_object_get(o, femu_slice_from_cstr("analyze")) : NULL;
  /* The transcoder also accepts true as a string. */
  bool flag = a != NULL && a->kind == FEMU_JSON_BOOL && a->u.bool_val;
  bool text = a != NULL && a->kind == FEMU_JSON_STRING && femu_slice_eq(a->u.str_val, femu_slice_from_cstr("true"));
  return (fs_explain_t)femu_fs_query_explain_mode(present, flag, text);
}

static void fs_index_mode_json(femu_sbuf_t *buf, const femu_fs_index_field_t *field) {
  static const char *const modes[] = {"\"order\":\"ASCENDING\"", "\"order\":\"DESCENDING\"", "\"arrayConfig\":\"CONTAINS\""};
  uint32_t mode = femu_fs_query_index_slot(field->mode);
  if (mode == 3U) {
    char text[96];
    int written = snprintf(text, sizeof(text), "\"vectorConfig\":{\"dimension\":%u,\"flat\":{}}", (unsigned)field->dimension);
    if (!femu_fs_query_formatted(written, sizeof(text))) {
      buf->oom = true;
      return;
    }
    (void)femu_sbuf_puts(buf, text);
  } else {
    (void)femu_sbuf_puts(buf, modes[mode]);
  }
}

static size_t fs_index_fragment(femu_sbuf_t *buf, const femu_fs_index_def_t *index) {
  const femu_fs_index_field_t *fields = index->fields;
  size_t offset = 0U;
  size_t count = index->field_count;
  bool candidate = index->collection_group_scope && count > 0U && count <= 2U;
  bool first_key = candidate && fields[0].mode != FEMU_FS_INDEX_VECTOR && strcmp(fields[0].path, "__name__") == 0;
  bool last_key = candidate && count == 2U && !first_key && fields[0].mode != FEMU_FS_INDEX_VECTOR && strcmp(fields[1].path, "__name__") == 0;
  bool single = femu_fs_query_single_index(index->collection_group_scope, count, candidate ? fields[0].mode : 0U,
                                            first_key, last_key ? fields[1].mode : 0U, last_key);
  (void)femu_sbuf_puts(buf, "{\"collectionGroup\":");
  (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(index->collection_group));
  if (single) {
    (void)femu_sbuf_puts(buf, ",\"fieldPath\":");
    (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(fields[0].path));
    (void)femu_sbuf_puts(buf, ",\"indexes\":[{\"queryScope\":\"COLLECTION\",\"order\":\"ASCENDING\"},"
                         "{\"queryScope\":\"COLLECTION\",\"order\":\"DESCENDING\"},{\"queryScope\":\"COLLECTION\",\"arrayConfig\":\"CONTAINS\"},");
    offset = buf->len;
    (void)femu_sbuf_puts(buf, "{\"queryScope\":\"COLLECTION_GROUP\",");
    fs_index_mode_json(buf, fields);
    (void)femu_sbuf_put_byte(buf, '}');
  } else {
    (void)femu_sbuf_puts(buf, index->collection_group_scope ? ",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[" :
                                                            ",\"queryScope\":\"COLLECTION\",\"fields\":[");
    for (size_t i = 0U; i < index->field_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(buf, ',');
      (void)femu_sbuf_puts(buf, "{\"fieldPath\":");
      (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(fields[i].path));
      (void)femu_sbuf_put_byte(buf, ',');
      fs_index_mode_json(buf, &fields[i]);
      (void)femu_sbuf_put_byte(buf, '}');
    }
  }
  (void)femu_sbuf_puts(buf, "]}");
  return offset;
}

/* The report ledger is independent of snapshots and document resets. A query counts at most once toward overflow. */
static void fs_report_missing(femu_services_t *svc, femu_slice_t project, femu_slice_t db, const femu_fs_plan_t *plan,
                              femu_arena_t *arena) {
  if (project.len > FEMU_MAX_PROJECT_DB_ID_BYTES || db.len > FEMU_MAX_PROJECT_DB_ID_BYTES) return;
  for (size_t i = 0U; i < plan->missing_count; i++) {
    femu_sbuf_t buf;
    femu_sbuf_init(&buf, arena, 256U);
    size_t override_offset = fs_index_fragment(&buf, &plan->missing[i]);
    if (!femu_sbuf_put_byte(&buf, 0U)) {
      femu_sbuf_free(&buf);
      return;
    }
    femu_missing_report_t **tail = &svc->missing_reports;
    size_t count = 0U;
    femu_missing_report_t *overflow = NULL;
    bool seen = false;
    while (*tail != NULL) {
      femu_missing_report_t *r = *tail;
      if (r->dropped == 0U) count++;
      if (femu_slice_eq(project, femu_slice_from_cstr(r->project))) {
        if (r->dropped > 0U) overflow = r;
        else if (femu_slice_eq(db, femu_slice_from_cstr(r->database)) && strcmp((char *)buf.buf, r->fragment) == 0)
          seen = true;
      }
      tail = &r->next;
    }
    uint32_t action = femu_fs_query_report_action(seen, count, overflow != NULL);
    if (action == 0U) {
      femu_sbuf_free(&buf);
      continue;
    }
    if (action == 3U) {
      overflow->dropped = femu_fs_sat_add_u64(overflow->dropped, 1U);
      femu_sbuf_free(&buf);
      return;
    }
    femu_missing_report_t *r = calloc(1U, sizeof(*r));
    if (r == NULL) {
      femu_sbuf_free(&buf);
      return;
    }
    memcpy(r->project, project.ptr, project.len);
    if (action == 2U) {
      r->dropped = 1U;
      *tail = r;
      femu_sbuf_free(&buf);
      return;
    }
    memcpy(r->database, db.ptr, db.len);
    r->override_offset = override_offset;
    const char *message = femu_fs_index_missing_message(project, db, &plan->missing[i], plan->multiple_inequalities, arena);
    size_t offset = buf.len;
    if (message == NULL || !femu_sbuf_put(&buf, message, strlen(message) + 1U)) {
      femu_sbuf_free(&buf);
      free(r);
      return;
    }
    /* The report survives the request arena. Only a new report needs an owned copy. */
    r->fragment = malloc(buf.len);
    if (r->fragment == NULL) {
      femu_sbuf_free(&buf);
      free(r);
      return;
    }
    memcpy(r->fragment, buf.buf, buf.len);
    femu_sbuf_free(&buf);
    r->message = r->fragment + offset;
    *tail = r;
  }
}

/* Production's refusal of an aggregation whose fields would follow `__name__` in the index: no such index exists. */
static const char *fs_key_index_message(const femu_structured_query_t *q, femu_arena_t *arena) {
  const char *fields = "";
  for (size_t i = q->order_count; i > 0U && !femu_slice_eq(q->order_by[i - 1U].field_path, femu_slice_from_cstr("__name__")); i--) {
    femu_slice_t path = q->order_by[i - 1U].field_path;
    fields = fs_fmt(arena, "%.*s%s%s", (int)path.len, (const char *)path.ptr, fields[0] == '\0' ? "" : ", ", fields);
    if (!fields) return NULL;
  }
  return fs_fmt(arena, "This query requires an index with fields [%s] after __name__ and Firestore does not currently support "
                       "such an index. Please try the query again with additional ordering on those fields.", fields);
}

/* The composite-index check of the strict profile (reference `gateway.rs` `validate_canonical_query` and `local.rs`
 * `index_rejection`): a query no index serves is refused with production's text, which names the index an Admin create
 * still builds, or one that was deleted. A query the other checks refuse is left to them (they run first in the
 * reference). `plan` (optional) receives the plan. */
static femu_svc_err_t fs_index_gate(femu_services_t *svc,
                                    bool assertion_session, bool worker,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *query,
                                    bool aggregation,
                                    const femu_aggregation_t *aggs,
                                    size_t agg_count,
                                    fs_explain_t explain,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    femu_fs_plan_t *plan) {
  femu_fs_plan_t local;
  femu_fs_plan_t *p = plan != NULL ? plan : &local;
  memset(p, 0, sizeof(*p));
  p->kind = FEMU_FS_PLAN_UNPLANNED;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  uint32_t choice = femu_fs_query_index_policy(strict, svc->profile.firestore_enterprise, explain != FS_EXPLAIN_NONE,
                                               svc->profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE);
  uint32_t assertion = femu_fs_assertion_index(assertion_session, worker,
                                               explain != FS_EXPLAIN_NONE, strict,
                                               svc->profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE);
  if (assertion == 3U) {
    FEMU_TRIAGE_COUNT_IF(svc, assertion_port_write, true);
    return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
  }
  if (choice == 3U && !assertion) return FEMU_SVC_OK;
  /* Only a query the other checks accept is planned; their refusal comes from the runner. */
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  uint8_t saved_warn_cnt = svc->observed_limit_warning_count;
  femu_svc_err_t shape = validate_structured_query(svc, arena, query, proj, db);
  /* Strict cursors bind only to explicit clauses. Let the runner report an invalid
   * cursor before a missing index can mask the structural error. */
  if (shape == FEMU_SVC_OK && strict && !aggregation &&
      !femu_fs_aggregate_cursor_fits(query->order_count,
                                     query->start_at.present ? query->start_at.value_count : 0U,
                                     query->end_at.present ? query->end_at.value_count : 0U)) {
    shape = FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool message_oom = false;
  const char *unindexable = NULL;
  if (shape == FEMU_SVC_OK && aggregation) {
    femu_structured_query_t norm_q;
    femu_slice_t req_fields[5];
    size_t req_cnt = 0U;
    shape = prepare_aggregation_query_plan(svc, query, aggs, agg_count, arena, &norm_q, NULL, req_fields, &req_cnt);
    if (shape == FEMU_SVC_OK && choice == FEMU_FS_INDEX_POLICY_PRODUCTION && norm_q.fields_after_key) {
      unindexable = fs_key_index_message(&norm_q, arena);
      message_oom = unindexable == NULL;
    }
  }
  if (shape == FEMU_SVC_OK) {
    shape = validate_find_nearest_clause(svc, query);
  }
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  svc->observed_limit_warning_count = saved_warn_cnt;
  if (shape != FEMU_SVC_OK) return FEMU_SVC_OK;
  if (message_oom) return FEMU_SVC_ERR_OOM;
  if (unindexable != NULL) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, unindexable);
  if (choice == 3U) return FEMU_SVC_OK;
  femu_fs_index_set_t set;
  if (!femu_fs_admin_planning_set(svc, proj, db, now, arena, &set)) return FEMU_SVC_ERR_OOM;
  femu_fs_index_policy_t policy = (femu_fs_index_policy_t)choice;
  if (!femu_fs_index_plan(query, aggregation, aggs, agg_count, &set, policy, arena, p)) return FEMU_SVC_ERR_OOM;
  if (assertion == 2U && p->kind == FEMU_FS_PLAN_MISSING) p->kind = FEMU_FS_PLAN_ASSUMED;
  if (!assertion && policy != FEMU_FS_INDEX_POLICY_EMULATOR && p->missing_count > 0U)
    fs_report_missing(svc, proj, db, p, arena);
  uint32_t refusal = femu_fs_query_index_refusal(p->kind, explain);
  if (refusal == 0U) return FEMU_SVC_OK;
  ++svc->rejected_missing_indexes;
  femu_strict_divergences_t *div = FEMU_DIVERGENCES(svc);
  if (svc->strict_divergences.daemon) femu_triage_note(true, div, &div->world_missing_indexes, 0U, NULL);
  if (!(atomic_fetch_or(&div->noted, FEMU_NOTE_INDEX) & FEMU_NOTE_INDEX))
    fprintf(stderr, "note: FAILED_PRECONDITION: missing Firestore index; re-run with --write-missing-indexes to record missing indexes.%s%s For standalone fireemu exec use --firestore-assertion-port --firestore-assertion-env.\n",
            svc->profile.firestore_assertion_port
                ? " Add application indexes to firestore.indexes.json. For test-only queries use the assertion port (world.firestore.assertAddress)."
                : "",
            svc->profile.production_exact ? "" : " For test-only reads on the main port use world.firestore.assertHeaders.");
  if (refusal == 1U) return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, FEMU_FS_PLAN_ONLY_MISSING_INDEX);
  char id[16];
  const char *message;
  if (femu_fs_admin_building_index(svc, proj, db, &p->requirement, p->requirement_prefix, now, id)) {
    message = femu_fs_index_building_message(proj, db, id, &p->requirement, arena);
  } else if (femu_fs_admin_deleted_index(svc, proj, db, &p->requirement, p->requirement_prefix, id)) {
    message = femu_fs_index_deleted_message(proj, db, id, &p->requirement, arena);
  } else {
    message = femu_fs_index_missing_message(proj, db, &p->link, p->multiple_inequalities, arena);
  }
  return fs_fail(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, message);
}

/* --- Explain (reference `service/explain.rs`) --- */

/* What an analyzed query did (`ExplainExecution`). */
typedef struct {
  int64_t results_returned;
  uint64_t entries;
  bool has_index_entries;
  uint64_t index_entries;
  uint64_t duration_ns;
} fs_explain_exec_t;

/* At most this many plan entries are reported (`MAX_PLAN_ENTRIES`). */
#define FS_EXPLAIN_MAX_PLAN_ENTRIES 1024U
_Static_assert(FS_EXPLAIN_MAX_PLAN_ENTRIES == 1024U && FEMU_FS_PLAN_USE_INDEX == 0 && FEMU_FS_PLAN_MERGE == 1 &&
               FEMU_FS_PLAN_ASSUMED == 3, "Explain summary capacity and planned modes");

static uint64_t fs_monotonic_ns(void) {
  struct timespec ts = {0};
  bool ok = clock_gettime(CLOCK_MONOTONIC, &ts) == 0;
  return femu_fs_query_clock(ok, (uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

/* `zig_zag_entries`: the index entries a zig-zag join of the members reads; each list holds a member's entries as
 * ascending positions in the shared order. `needed` 0 runs to the end. */
static uint64_t fs_zig_zag_entries(uint64_t **lists, const size_t *lens, size_t members, uint64_t needed, femu_arena_t *arena) {
  if (members == 0U || !femu_fs_query_array_fits(members, 1U, SIZE_MAX / sizeof(size_t)) ||
      !femu_fs_query_array_fits(members, 1U, SIZE_MAX / sizeof(uint64_t))) return 0U;
  size_t *cursor = (size_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(size_t));
  uint64_t *current = (uint64_t *)femu_arena_alloc(arena, (members + 1U) * sizeof(uint64_t));
  bool *has = (bool *)femu_arena_alloc(arena, (members + 1U) * sizeof(bool));
  if (cursor == NULL || current == NULL || has == NULL) return 0U;
  memset(cursor, 0, (members + 1U) * sizeof(size_t));
  memset(has, 0, (members + 1U) * sizeof(bool));
  uint64_t target = 0U;
  uint64_t entries = 0U, matches = 0U;
  for (;;) {
    bool aligned = true;
    for (size_t i = 0U; i < members; i++) {
      if (!has[i] || current[i] < target) {
        if (cursor[i] == lens[i]) return entries;
        cursor[i] = femu_fs_query_seek(lists[i], lens[i], cursor[i], target);
        if (cursor[i] >= lens[i]) return entries;
        current[i] = lists[i][cursor[i]];
        has[i] = true;
        entries++;
      }
      if (current[i] > target) {
        target = current[i];
        aligned = false;
      }
    }
    bool all = aligned;
    for (size_t i = 0U; all && i < members; i++) all = current[i] == target;
    if (!all) continue;
    matches++;
    if (needed > 0U && matches >= needed) return entries;
    for (size_t i = 0U; i < members; i++) {
      cursor[i]++;
      if (cursor[i] >= lens[i]) return entries;
      current[i] = lists[i][cursor[i]];
      entries++;
    }
    for (size_t i = 0U; i < members; i++) {
      if (current[i] > target) target = current[i];
    }
  }
}

/* `member_atom`: an atom a merge member serves with its prefix; `*contains` for `array-contains(-any)`. */
static bool fs_explain_member_atom(const femu_query_filter_t *f, bool *contains) {
  bool name = f->field_path.len > 0U && femu_fs_query_name(f->field_path.ptr, f->field_path.len);
  uint32_t op = f->kind == FEMU_FILTER_FIELD ? (uint32_t)f->fop : f->kind == FEMU_FILTER_UNARY ? (uint32_t)f->uop : 0U;
  uint32_t member = femu_fs_query_member(name, f->kind, op);
  if (member == 0U) return false;
  *contains = member == 2U;
  return true;
}

/* Whether a path is both a contains field of one member and an ordered field of another (`split_array_member_paths`). */
static bool fs_explain_split_path(const femu_fs_planned_scan_t *scan, femu_slice_t path) {
  uint32_t state = 0U;
  for (size_t m = 0U; m < scan->count; m++) {
    for (size_t k = 0U; k < scan->indexes[m].field_count; k++) {
      const femu_fs_index_field_t *f = &scan->indexes[m].fields[k];
      if (!femu_slice_eq(path, femu_slice_from_cstr(f->path))) continue;
      state = femu_fs_query_split_step(f->mode, state == 1U, state == 2U);
      if (state == 3U) return true;
    }
  }
  return false;
}

/* `member_filters`: the atoms member `m` (or, with `m` NULL, the shared order alone) satisfies. */
static size_t fs_explain_member_filters(const femu_fs_index_def_t *m,
                                        const femu_fs_disjunct_t *d,
                                        const femu_fs_planned_scan_t *scan,
                                        femu_query_filter_t *out) {
  size_t n = 0U;
  for (size_t i = 0U; i < d->count; i++) {
    bool contains = false;
    bool keep = true;
    if (fs_explain_member_atom(&d->atoms[i], &contains)) {
      keep = false;
      bool split = m != NULL && fs_explain_split_path(scan, d->atoms[i].field_path);
      for (size_t k = 0U; m != NULL && k < m->field_count; k++) {
        bool same = femu_slice_eq(d->atoms[i].field_path, femu_slice_from_cstr(m->fields[k].path));
        if (femu_fs_query_served(same, split, m->fields[k].mode, contains)) {
          keep = true;
        }
      }
    }
    if (keep) out[n++] = d->atoms[i];
  }
  return n;
}

/* `disjunct_query` run to the end: the documents of the query restricted to `atoms`, in its order. */
static femu_svc_err_t fs_explain_scan(femu_services_t *svc,
                                      femu_slice_t proj,
                                      femu_slice_t db,
                                      const femu_cow_btree_t *rtree,
                                      const femu_structured_query_t *q,
                                      femu_query_filter_t *atoms,
                                      size_t n,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_fs_doc_t **docs,
                                      size_t *count) {
  femu_structured_query_t sub = *q;
  femu_query_filter_t *and_f = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (and_f == NULL) return FEMU_SVC_ERR_OOM;
  memset(and_f, 0, sizeof(*and_f));
  and_f->kind = FEMU_FILTER_AND;
  and_f->subfilters = atoms;
  and_f->sub_count = n;
  sub.where = n == 0U ? NULL : (n == 1U ? &atoms[0] : and_f);
  sub.has_limit = false;
  sub.limit = 0U;
  sub.offset = 0U;
  sub.find_nearest.present = false;
  sub.select_present = false;
  size_t skipped = 0U;
  const char *saved_detail = svc->fs_err_detail;
  femu_svc_err_t saved_code = svc->fs_err_detail_code;
  femu_svc_err_t err = femu_fs_run_query_ex(svc, proj, db, &sub, rtree, false, NULL, true, now, arena, docs, count, &skipped);
  svc->fs_err_detail = saved_detail;
  svc->fs_err_detail_code = saved_code;
  return err;
}

/* `index_entries`: the index entries the plan's scans read. */
static femu_svc_err_t fs_explain_index_entries(femu_services_t *svc,
                                               femu_slice_t proj,
                                               femu_slice_t db,
                                               const femu_cow_btree_t *rtree,
                                               const femu_structured_query_t *q,
                                               bool aggregation,
                                               const femu_aggregation_t *aggs,
                                               size_t agg_count,
                                               const femu_fs_plan_t *plan,
                                               femu_i128_t now,
                                               femu_arena_t *arena,
                                               uint64_t *out) {
  *out = 0U;
  femu_fs_disjunct_t *dnf = NULL;
  size_t dn = 0U;
  if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return FEMU_SVC_ERR_OOM;
  bool capped = aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT && aggs[0].has_up_to;
  if (capped && aggs[0].up_to < 0) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  bool has_cap = q->has_limit || capped;
  uint64_t cap = femu_fs_query_entry_cap(q->has_limit, q->has_limit ? q->limit : 0U, q->offset,
                                         capped, capped ? aggs[0].up_to : 0);
  uint64_t total = 0U;
  for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
    const femu_fs_planned_scan_t *scan = &plan->scans[i];
    const femu_fs_disjunct_t *d = &dnf[i];
    uint64_t entries = 0U;
    if (!scan->merge) {
      femu_fs_doc_t *docs = NULL;
      size_t dc = 0U;
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, d->atoms, d->count, now, arena, &docs, &dc);
      if (err != FEMU_SVC_OK) return err;
      const femu_fs_index_field_t *vector = NULL;
      for (size_t k = 0U; scan->count > 0U && k < scan->indexes[0].field_count; k++) {
        if (scan->indexes[0].fields[k].mode == FEMU_FS_INDEX_VECTOR) vector = &scan->indexes[0].fields[k];
      }
      if (vector == NULL) {
        entries = dc;
      } else {
        for (size_t k = 0U; k < dc; k++) {
          const femu_value_t *v = lookup_field_path(&docs[k].fields_map, femu_slice_from_cstr(vector->path));
          if (v != NULL && femu_fs_query_vector_matches(v->kind, v->kind == FEMU_VAL_VECTOR ? v->u.vector_val.count : 0U,
                                                       vector->dimension)) entries++;
        }
      }
      entries = femu_fs_query_entries(entries, has_cap, cap, !aggregation);
    } else {
      if (!femu_fs_query_array_fits(d->count, 1U, SIZE_MAX / sizeof(femu_query_filter_t)) ||
          !femu_fs_query_array_fits(scan->count, 1U, SIZE_MAX / sizeof(uint64_t *)) ||
          !femu_fs_query_array_fits(scan->count, 1U, SIZE_MAX / sizeof(size_t))) return FEMU_SVC_ERR_OOM;
      femu_query_filter_t *buf = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
      uint64_t **lists = (uint64_t **)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(uint64_t *));
      size_t *lens = (size_t *)femu_arena_alloc(arena, (scan->count + 1U) * sizeof(size_t));
      if (buf == NULL || lists == NULL || lens == NULL) return FEMU_SVC_ERR_OOM;
      femu_fs_doc_t *order = NULL;
      size_t on = 0U;
      size_t bn = fs_explain_member_filters(NULL, d, scan, buf);
      femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, buf, bn, now, arena, &order, &on);
      if (err != FEMU_SVC_OK) return err;
      for (size_t m = 0U; m < scan->count; m++) {
        femu_query_filter_t *mb = (femu_query_filter_t *)femu_arena_alloc(arena, (d->count + 1U) * sizeof(femu_query_filter_t));
        if (mb == NULL) return FEMU_SVC_ERR_OOM;
        size_t mn = fs_explain_member_filters(&scan->indexes[m], d, scan, mb);
        femu_fs_doc_t *mdocs = NULL;
        size_t mc = 0U;
        err = fs_explain_scan(svc, proj, db, rtree, q, mb, mn, now, arena, &mdocs, &mc);
        if (err != FEMU_SVC_OK) return err;
        if (!femu_fs_query_array_fits(mc, 1U, SIZE_MAX / sizeof(uint64_t))) return FEMU_SVC_ERR_OOM;
        lists[m] = (uint64_t *)femu_arena_alloc(arena, (mc + 1U) * sizeof(uint64_t));
        if (lists[m] == NULL) return FEMU_SVC_ERR_OOM;
        lens[m] = 0U;
        /* Positions in the shared order; both lists are in the same order, so one forward walk maps them. */
        size_t p = 0U;
        for (size_t k = 0U; k < mc; k++) {
          size_t start = p;
          while (p < on && !femu_slice_eq(order[p].name, mdocs[k].name)) p++;
          if (p < on) {
            lists[m][lens[m]++] = p++;
          } else {
            p = start;
          }
        }
      }
      entries = fs_zig_zag_entries(lists, lens, scan->count, has_cap ? cap : 0U, arena);
    }
    total += entries;
  }
  *out = total;
  return FEMU_SVC_OK;
}

/* What an explain answers (`ExplainMetrics`), computed once and written as JSON or protobuf. */
typedef struct {
  const char *properties;
  bool group_scope;
} fs_explain_used_t;

typedef struct {
  fs_explain_used_t *used;
  size_t used_count;
  bool has_exec;
  int64_t results_returned;
  uint64_t duration_ns;
  uint64_t reads; /* 0: omitted */
  fs_explain_debug_t debug;
} fs_explain_metrics_t;

static bool fs_explain_add_used(fs_explain_metrics_t *m, const char *properties, bool group_scope) {
  if (!femu_fs_query_array_fits(m->used_count, 1U, FS_EXPLAIN_MAX_PLAN_ENTRIES)) return true;
  m->used[m->used_count].properties = properties != NULL ? properties : "()";
  m->used[m->used_count].group_scope = group_scope;
  m->used_count++;
  return true;
}

/* `explain_metrics`: `exec` NULL for a plan-only explain. */
static bool fs_explain_metrics(const femu_structured_query_t *q,
                               bool aggregation,
                               const femu_aggregation_t *aggs,
                               size_t agg_count,
                               const femu_fs_plan_t *plan,
                               const fs_explain_exec_t *exec,
                               femu_arena_t *arena,
                               fs_explain_metrics_t *m) {
  memset(m, 0, sizeof(*m));
  bool empty = q->has_limit && q->limit == 0U;
  uint32_t mode = femu_fs_query_plan_mode(plan->kind, aggregation, empty);
  if (exec != NULL) {
    m->has_exec = true;
    m->results_returned = exec->results_returned;
    m->duration_ns = exec->duration_ns;
  }
  if (mode != 0U) {
    femu_fs_disjunct_t *dnf = NULL;
    size_t dn = 0U;
    if (!femu_fs_index_dnf(q, arena, &dnf, &dn)) return false;
    size_t total = 0U;
    for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
      total = femu_fs_query_plan_count(total, dnf[i].scans, plan->scans[i].count);
    }
    m->used = (fs_explain_used_t *)femu_arena_alloc(arena, (total + 1U) * sizeof(fs_explain_used_t));
    if (m->used == NULL) return false;
    if (mode == 2U) {
      for (size_t i = 0U; i < dn && i < plan->scan_count; i++) {
        for (size_t s = 0U; s < dnf[i].scans; s++) {
          for (size_t k = 0U; k < plan->scans[i].count; k++) {
            const femu_fs_index_def_t *ix = &plan->scans[i].indexes[k];
            (void)fs_explain_add_used(m, femu_fs_index_properties(ix, arena), ix->collection_group_scope);
          }
        }
      }
    }
    if (exec != NULL) {
      uint64_t entries = exec->has_index_entries ? exec->index_entries : 0U;
      uint64_t scanned, documents, billable, reads, knn = 0U;
      bool has_knn = false;
      if (aggregation) {
        scanned = femu_fs_query_aggregate_scans(empty, entries, &billable);
        documents = 0U;
        reads = femu_fs_query_blocks(billable, false);
      } else if (q->find_nearest.present) {
        reads = femu_fs_query_vector_reads(exec->results_returned, entries, &documents);
        scanned = entries;
        billable = 0U;
        has_knn = true;
        knn = entries;
      } else if (empty) {
        scanned = documents = billable = reads = 0U;
      } else {
        scanned = entries;
        documents = exec->entries;
        billable = 0U;
        reads = exec->entries;
      }
      m->reads = femu_fs_query_bill(true, reads);
      fs_explain_set_debug(&m->debug, scanned, documents, billable, has_knn, knn, reads == 0U);
    }
    return true;
  }
  /* `unplanned_metrics`: only the unconstrained collection name scan is modeled. */
  m->used = (fs_explain_used_t *)femu_arena_alloc(arena, sizeof(fs_explain_used_t));
  if (m->used == NULL) return false;
  bool count_only = aggregation && agg_count == 1U && aggs[0].op == FEMU_AGG_COUNT;
  bool name_order = q->order_count == 1U && femu_slice_eq(q->order_by[0].field_path, femu_slice_from_cstr("__name__"));
  bool name_desc = q->order_count == 1U && q->order_by[0].descending;
  bool modeled = femu_fs_query_modeled(aggregation, count_only, q->all_descendants, q->where != NULL, q->find_nearest.present,
                                       q->start_at.present || q->end_at.present, q->order_count, name_order);
  if (modeled && (aggregation || !empty)) (void)fs_explain_add_used(m, name_desc ? "(__name__ DESC)" : "(__name__ ASC)", false);
  if (exec != NULL) {
    uint64_t entries = exec->entries;
    if (count_only && aggs[0].has_up_to) {
      if (aggs[0].up_to < 0) return false;
      uint64_t c = femu_fs_query_entry_cap(false, 0U, q->offset, true, aggs[0].up_to);
      entries = femu_fs_query_entries(entries, true, c, false);
    }
    uint64_t documents = aggregation ? 0U : entries;
    uint64_t billable = aggregation ? entries : 0U;
    uint64_t reads = aggregation ? femu_fs_query_blocks(entries, false) : entries;
    m->reads = femu_fs_query_bill(modeled, reads);
    if (modeled) {
      fs_explain_set_debug(&m->debug, aggregation ? (entries > 0U ? entries : 1U) : entries, documents, billable, false, 0U,
                           reads == 0U);
    }
  }
  return true;
}

static void fs_explain_put_u64(svc_buf_t *b, const char *key, uint64_t v, bool first) {
  char tmp[96];
  int n = snprintf(tmp, sizeof(tmp), "%s\"%s\":\"%" PRIu64 "\"", first ? "" : ",", key, v);
  if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
  else (void)sbuf_put(b, tmp, (size_t)n);
}

/* `"explainMetrics":{...}` */
static void fs_explain_put_json(svc_buf_t *b, const fs_explain_metrics_t *m) {
  (void)sbuf_puts(b, "\"explainMetrics\":{\"planSummary\":{");
  for (size_t i = 0U; i < m->used_count; i++) {
    (void)sbuf_puts(b, i == 0U ? "\"indexesUsed\":[{\"properties\":" : ",{\"properties\":");
    (void)sbuf_put_json_str(b, femu_slice_from_cstr(m->used[i].properties));
    (void)sbuf_puts(b, m->used[i].group_scope ? ",\"query_scope\":\"Collection group\"}"
                                              : ",\"query_scope\":\"Collection\"}");
  }
  if (m->used_count > 0U) (void)sbuf_put_byte(b, ']');
  (void)sbuf_put_byte(b, '}');
  if (m->has_exec) {
    char tmp[96];
    (void)sbuf_puts(b, ",\"executionStats\":{");
    if (m->results_returned != 0) {
      int n = snprintf(tmp, sizeof(tmp), "\"resultsReturned\":\"%" PRId64 "\",", m->results_returned);
      if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
      else (void)sbuf_put(b, tmp, (size_t)n);
    }
    uint64_t nanos;
    uint64_t secs = femu_fs_query_duration(m->duration_ns, &nanos);
    int n = snprintf(tmp, sizeof(tmp), "\"executionDuration\":\"%" PRIu64 ".%09" PRIu64 "s\"", secs, nanos);
    if (!femu_fs_query_formatted(n, sizeof(tmp))) b->oom = true;
    else (void)sbuf_put(b, tmp, (size_t)n);
    if (m->reads > 0U) fs_explain_put_u64(b, "readOperations", m->reads, false);
    if (m->debug.has_debug) {
      (void)sbuf_puts(b, ",\"debugStats\":{");
      fs_explain_put_u64(b, "index_entries_scanned", m->debug.scanned, true);
      fs_explain_put_u64(b, "documents_scanned", m->debug.documents, false);
      (void)sbuf_puts(b, ",\"billing_details\":{");
      fs_explain_put_u64(b, "index_entries_billable", m->debug.billable, true);
      fs_explain_put_u64(b, "documents_billable", m->debug.documents, false);
      fs_explain_put_u64(b, "min_query_cost", m->debug.min_query_cost ? 1U : 0U, false);
      fs_explain_put_u64(b, "small_ops", 0U, false);
      if (m->debug.has_knn) fs_explain_put_u64(b, "knn_vector_index_entries_billable", m->debug.knn, false);
      (void)sbuf_puts(b, "}}");
    }
    (void)sbuf_put_byte(b, '}');
  }
  (void)sbuf_put_byte(b, '}');
}

/* `inner` as the length-delimited field `field_no` of `b`; `inner` is freed. */
static void fs_pb_put_msg(svc_buf_t *b, uint32_t field_no, svc_buf_t *inner) {
  if (inner->oom) b->oom = true;
  (void)sbuf_put_tag_len(b, field_no, inner->len);
  (void)sbuf_put(b, inner->buf, inner->len);
  sbuf_free(inner);
}

static void fs_pb_put_str(svc_buf_t *b, uint32_t field_no, const char *s) {
  size_t n = strlen(s);
  (void)sbuf_put_tag_len(b, field_no, n);
  (void)sbuf_put(b, s, n);
}

/* One `google.protobuf.Struct` field (`1: map<string, Value>`) holding `value` (a `Value` message, freed). */
static void fs_pb_struct_field(svc_buf_t *st, const char *key, svc_buf_t *value) {
  svc_buf_t e;
  sbuf_init(&e, st->arena, 32U);
  fs_pb_put_str(&e, 1U, key);
  fs_pb_put_msg(&e, 2U, value);
  fs_pb_put_msg(st, 1U, &e);
}

/* A Struct field whose value is the decimal string of `v` (`Value { 3: string_value }`). */
static void fs_pb_struct_u64(svc_buf_t *st, const char *key, uint64_t v) {
  char tmp[32];
  int written = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
  if (!femu_fs_query_formatted(written, sizeof(tmp))) {
    st->oom = true;
    return;
  }
  svc_buf_t value;
  sbuf_init(&value, st->arena, 32U);
  fs_pb_put_str(&value, 3U, tmp);
  fs_pb_struct_field(st, key, &value);
}

/* A Struct field whose value is the Struct `inner` (`Value { 5: struct_value }`, freed). */
static void fs_pb_struct_struct(svc_buf_t *st, const char *key, svc_buf_t *inner) {
  svc_buf_t value;
  if (!femu_fs_query_array_fits(inner->len, 8U, SIZE_MAX)) {
    st->oom = true;
    sbuf_free(inner);
    return;
  }
  sbuf_init(&value, st->arena, inner->len + 8U);
  fs_pb_put_msg(&value, 5U, inner);
  fs_pb_struct_field(st, key, &value);
}

/* `ExplainMetrics { 1: PlanSummary { 1: repeated Struct indexes_used }, 2: ExecutionStats { 1: results_returned,
 * 3: Duration execution_duration, 4: read_operations, 5: Struct debug_stats } }` as field `field_no` of `b`. */
static void fs_explain_put_pb(svc_buf_t *b, uint32_t field_no, const fs_explain_metrics_t *m) {
  femu_arena_t *arena = b->arena;
  svc_buf_t metrics, summary;
  sbuf_init(&metrics, arena, 128U);
  sbuf_init(&summary, arena, 64U);
  for (size_t i = 0U; i < m->used_count; i++) {
    svc_buf_t used, value;
    sbuf_init(&used, arena, 64U);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].properties);
    fs_pb_struct_field(&used, "properties", &value);
    sbuf_init(&value, arena, 32U);
    fs_pb_put_str(&value, 3U, m->used[i].group_scope ? "Collection group" : "Collection");
    fs_pb_struct_field(&used, "query_scope", &value);
    fs_pb_put_msg(&summary, 1U, &used);
  }
  fs_pb_put_msg(&metrics, 1U, &summary);
  if (m->has_exec) {
    svc_buf_t stats;
    sbuf_init(&stats, arena, 128U);
    if (m->results_returned != 0) {
      (void)sbuf_put_byte(&stats, 0x08U);
      (void)sbuf_put_varint(&stats, (uint64_t)m->results_returned);
    }
    svc_buf_t duration;
    sbuf_init(&duration, arena, 16U);
    uint64_t nanos;
    uint64_t secs = femu_fs_query_duration(m->duration_ns, &nanos);
    if (secs > 0U) {
      (void)sbuf_put_byte(&duration, 0x08U);
      (void)sbuf_put_varint(&duration, secs);
    }
    if (nanos > 0U) {
      (void)sbuf_put_byte(&duration, 0x10U);
      (void)sbuf_put_varint(&duration, nanos);
    }
    fs_pb_put_msg(&stats, 3U, &duration);
    if (m->reads > 0U) {
      (void)sbuf_put_byte(&stats, 0x20U);
      (void)sbuf_put_varint(&stats, m->reads);
    }
    if (m->debug.has_debug) {
      svc_buf_t debug, billing;
      sbuf_init(&debug, arena, 128U);
      sbuf_init(&billing, arena, 128U);
      fs_pb_struct_u64(&debug, "index_entries_scanned", m->debug.scanned);
      fs_pb_struct_u64(&debug, "documents_scanned", m->debug.documents);
      fs_pb_struct_u64(&billing, "index_entries_billable", m->debug.billable);
      fs_pb_struct_u64(&billing, "documents_billable", m->debug.documents);
      fs_pb_struct_u64(&billing, "min_query_cost", m->debug.min_query_cost ? 1U : 0U);
      fs_pb_struct_u64(&billing, "small_ops", 0U);
      if (m->debug.has_knn) fs_pb_struct_u64(&billing, "knn_vector_index_entries_billable", m->debug.knn);
      fs_pb_struct_struct(&debug, "billing_details", &billing);
      fs_pb_put_msg(&stats, 5U, &debug);
    }
    fs_pb_put_msg(&metrics, 2U, &stats);
  }
  fs_pb_put_msg(b, field_no, &metrics);
}

/* `"explainMetrics":{...}` (`explain_metrics`): `exec` NULL for a plan-only explain. */
static bool fs_explain_put(svc_buf_t *b,
                           const femu_structured_query_t *q,
                           bool aggregation,
                           const femu_aggregation_t *aggs,
                           size_t agg_count,
                           const femu_fs_plan_t *plan,
                           const fs_explain_exec_t *exec,
                           femu_arena_t *arena) {
  fs_explain_metrics_t m;
  if (!fs_explain_metrics(q, aggregation, aggs, agg_count, plan, exec, arena, &m)) return false;
  fs_explain_put_json(b, &m);
  return true;
}

/* What an analyzed aggregation read: the documents the query matches (up to its limit and offset) and the index
 * entries of its plan. */
static femu_svc_err_t fs_explain_aggregation_exec(femu_services_t *svc,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_cow_btree_t *rtree,
                                                  const femu_structured_query_t *q,
                                                  const femu_aggregation_t *aggs,
                                                  size_t agg_count,
                                                  const femu_fs_plan_t *plan,
                                                  uint64_t started,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  fs_explain_exec_t *exec) {
  fs_explain_exec_t e = {1, 0U, false, 0U, 0U};
  femu_fs_doc_t *docs = NULL;
  size_t dc = 0U;
  femu_svc_err_t err = fs_explain_scan(svc, proj, db, rtree, q, (femu_query_filter_t *)q->where, q->where != NULL ? 1U : 0U,
                                       now, arena, &docs, &dc);
  if (err != FEMU_SVC_OK) return err;
  uint64_t cap = femu_fs_query_entry_cap(q->has_limit, q->has_limit ? q->limit : 0U, q->offset, false, 0);
  e.entries = femu_fs_query_entries(dc, q->has_limit, cap, false);
  if (plan->scan_count > 0U) {
    err = fs_explain_index_entries(svc, proj, db, rtree, q, true, aggs, agg_count, plan, now, arena, &e.index_entries);
    if (err != FEMU_SVC_OK) return err;
    e.has_index_entries = true;
  }
  e.duration_ns = femu_fs_query_elapsed(started, fs_monotonic_ns());
  *exec = e;
  return FEMU_SVC_OK;
}

/* `ExplainOptions { 1: bool analyze }` of a gRPC request: present means at least a plan. */
static bool fs_pb_explain_options(femu_slice_t pb, fs_explain_t *out) {
  *out = FS_EXPLAIN_PLAN;
  if (pb.len > UINT32_MAX) return false;
  uint32_t pos = 0U, lim = (uint32_t)pb.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) return false;
    uint32_t action = femu_fs_query_option_tag(pos, next, lim, fno, wt);
    if (action == 0U) return false;
    pos = next;
    if (action == 1U) {
      uint64_t v = 0U;
      uint32_t after = 0U;
      if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb.ptr, lim, pos, lim, &v, &after) != 0U) return false;
      pos = after;
      *out = (fs_explain_t)femu_fs_query_explain_mode(true, v != 0U, false);
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb.ptr, lim, wt, pos, lim, &sn) != 0U) return false;
      pos = sn;
    }
  }
  return true;
}

/* The REST answer of an explained aggregation (`local.rs` `run_aggregation_query_with_stats`): the plan alone, or the
 * result with the metrics of what it read. */
static femu_svc_err_t fs_reply_aggregation_explain(femu_services_t *svc,
                                                   femu_slice_t proj,
                                                   femu_slice_t db,
                                                   const femu_cow_btree_t *rtree,
                                                   const femu_structured_query_t *q,
                                                   const femu_aggregation_t *aggs,
                                                   size_t agg_count,
                                                   const femu_fs_plan_t *plan,
                                                   fs_explain_t explain,
                                                   const femu_map_entry_t *ents,
                                                   size_t ent_count,
                                                   femu_i128_t read_ns,
                                                   femu_slice_t new_tx_b64,
                                                   uint64_t started,
                                                   femu_i128_t now,
                                                   femu_arena_t *arena,
                                                   femu_slice_t *out_body) {
  svc_buf_t rb;
  sbuf_init(&rb, arena, 512U);
  (void)sbuf_put_byte(&rb, '[');
  (void)sbuf_put_byte(&rb, '{');
  fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
  uint32_t layout = femu_fs_query_reply_layout(explain, new_tx_b64.len);
  if (layout >= 2U) {
    femu_svc_err_t err = fs_explain_aggregation_exec(svc, proj, db, rtree, q, aggs, agg_count, plan, started, now, arena,
                                                     &exec);
    if (err != FEMU_SVC_OK) {
      sbuf_free(&rb);
      return err;
    }
    char rtime[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
    (void)sbuf_puts(&rb, "\"result\":{\"aggregateFields\":{");
    for (size_t i = 0U; i < ent_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_put_json_str(&rb, ents[i].key);
      (void)sbuf_put_byte(&rb, ':');
      if (!write_value_json(&rb, ents[i].value)) rb.oom = true;
    }
    (void)sbuf_puts(&rb, "}},\"readTime\":\"");
    (void)sbuf_puts(&rb, rtime);
    (void)sbuf_puts(&rb, "\",");
  }
  if (layout == 1U || layout == 3U) {
    (void)sbuf_puts(&rb, "\"transaction\":\"");
    (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
    (void)sbuf_puts(&rb, "\",");
  }
  if (!fs_explain_put(&rb, q, true, aggs, agg_count, plan, layout >= 2U ? &exec : NULL, arena)) {
    rb.oom = true;
  }
  (void)sbuf_puts(&rb, "}]");
  return sbuf_finish_arena(&rb, out_body) ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

femu_svc_err_t femu_fs_run_aggregation_query(femu_services_t *svc,
                                             femu_slice_t project_id,
                                             femu_slice_t database_id,
                                             const femu_structured_query_t *query,
                                             const femu_aggregation_t *aggs,
                                             size_t agg_count,
                                             const femu_cow_btree_t *read_tree_override,
                                             const femu_cel_auth_t *auth,
                                             bool bypass_rules,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_map_entry_t **out_agg_entries,
                                             size_t *out_agg_count) {
  if (svc == NULL || query == NULL || aggs == NULL || arena == NULL ||
      out_agg_entries == NULL || out_agg_count == NULL) {
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  *out_agg_entries = NULL;
  *out_agg_count = 0U;

  femu_slice_t aliases[5];
  femu_slice_t req_fields[5];
  size_t req_field_cnt = 0U;
  femu_structured_query_t norm_q;
  femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
      query, aggs, agg_count, arena, &norm_q, aliases, req_fields, &req_field_cnt);
  if (perr != FEMU_SVC_OK) return perr;

  /* `findNearest` applies `select` projection before folding aggregations (`store.rs:5968, 6518`),
   * whereas ordinary queries fold unprojected documents (`store.rs:6531`)! */
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  fs_fold_t state = {.aggs = aggs, .count = agg_count};
  bool zero_count = fs_all_counts_capped_at_zero(aggs, agg_count);
  femu_svc_err_t qerr = fs_consume_query(
      svc, project_id, database_id, &norm_q, read_tree_override, norm_q.find_nearest.present, auth, bypass_rules,
      now, arena, zero_count ? NULL : &docs, &dcnt, NULL, true, query->order_count, false, false, &state);
  if (qerr != FEMU_SVC_OK) return qerr;

  femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_map_entry_t));
  femu_value_t *vals = (femu_value_t *)femu_arena_alloc(arena, agg_count * sizeof(femu_value_t));
  if (ents == NULL || vals == NULL) return FEMU_SVC_ERR_OOM;

  /* Filter `docs` by `required_fields` index existence (`store.rs:6480-6534`):
   * Documents missing any `SUM`/`AVG` target field are excluded from ALL aggregations in the query! */
  for (size_t d = 0U; d < dcnt; d++) {
    if (!norm_q.find_nearest.present) {
      bool all_req_exist = true;
      for (size_t r = 0U; r < req_field_cnt; r++) {
        if (lookup_field_path(&docs[d].fields_map, req_fields[r]) == NULL) {
          all_req_exist = false;
          break;
        }
      }
      if (!all_req_exist) continue;
    }
    fs_fold_row(&state, &docs[d].fields_map);
  }

  for (size_t i = 0U; i < agg_count; i++) {
    memset(&vals[i], 0, sizeof(vals[i]));
    bool fits = aggs[i].op == FEMU_AGG_SUM && !state.sum_is_double[i] && femu_fs_sum_fits_i64(state.sum_int[i].hi, state.sum_int[i].lo);
    vals[i].kind = (femu_val_kind_t)femu_fs_query_aggregate_result(aggs[i].op, state.sum_is_double[i], fits, state.avg_cnt[i],
                                                                       svc->profile.firestore_enterprise, state.matched_rows);
    if (aggs[i].op == FEMU_AGG_COUNT) {
      vals[i].u.int64_val = femu_agg_clamp_up_to(state.matched_rows, aggs[i].has_up_to, aggs[i].up_to);
    } else if (vals[i].kind == FEMU_VAL_INT64) {
      vals[i].u.int64_val = (int64_t)femu_i128_to_native(state.sum_int[i]);
    } else if (vals[i].kind == FEMU_VAL_DOUBLE) {
      double total = state.sum_is_double[i] ? state.sum_f64[i] : (double)femu_i128_to_native(state.sum_int[i]);
      vals[i].u.double_val = aggs[i].op == FEMU_AGG_SUM ? total : total / (double)state.avg_cnt[i];
    }
    ents[i].key = aliases[i];
    ents[i].value = &vals[i];
  }

  *out_agg_entries = ents;
  *out_agg_count = agg_count;
  return FEMU_SVC_OK;
}

#include "femu_fs_request_policy.h"
#include "femu_fs_query_policy.h"
#include "femu_fs_response_policy.h"
#include "femu_fs_transform_policy.h"
#include "femu_fs_tx_policy.h"
#include "femu_fs_staging_policy.h"
#include "femu_fs_timeline_policy.h"
#include "femu_fs_path_policy.h"
#include "femu_svc_ascii.h"

/* --- Auth Service (Identity Toolkit REST + Secure Token JWT) --- */

_Static_assert(FEMU_SVC_OK == 0 && FEMU_SVC_ERR_OOM == 1 && FEMU_SVC_ERR_PERMISSION_DENIED == 7, "Credential status codes");
_Static_assert(FEMU_BEARER_OK == 0 && FEMU_BEARER_MALFORMED == 1 && FEMU_BEARER_ISSUER == 5 && FEMU_BEARER_AUDIENCE == 6, "Bearer verdict codes");
/* The caller a verified session token names: `request.auth` from its claims. `false`: out of memory. */
bool femu_rules_auth_from_claims(const femu_json_val_t *claims, femu_arena_t *arena, femu_cel_auth_t *out_auth) {
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  femu_value_t fv_tok;
  femu_cel_val_t *cel_tok = (femu_cel_val_t *)femu_arena_alloc(arena, sizeof(femu_cel_val_t));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || cel_tok == NULL ||
      !plain_json_to_fs_value_ex(claims, arena, &fv_tok, NULL) || !femu_cel_val_from_firestore(&fv_tok, arena, cel_tok)) {
    return false;
  }
  out_auth->present = true;
  out_auth->uid = femu_svc_arena_dup(arena, jsub->u.str_val);
  if (jsub->u.str_val.len > 0U && out_auth->uid.ptr == NULL) return false;
  out_auth->token_map = cel_tok;
  return true;
}

/* A token of a session that signs its tokens (`auth.idTokenSigning: session-rsa`), verified against the session key
 * and judged for `audience` at `now` (`femu_bearer.h`; reference `jwt.rs` `decode_token` with the store's signer,
 * `validate_token_claims`): the strict profile reads the times as production does, the emulator profile only `exp`.
 * `*out_verdict` says why a token was refused. */
static bool auth_session_token_caller(const femu_services_t *svc, bool firestore,
                                      femu_slice_t tok,
                                      femu_slice_t audience,
                                      femu_i128_t now,
                                      int64_t expiry_leeway_secs,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      femu_bearer_verdict_t *out_verdict,
                                      bool *out_store_unavailable,
                                      femu_bearer_result_t *out_signed_result) {
  femu_bearer_policy_t policy = {audience, femu_services_i128_to_ts(now).seconds, expiry_leeway_secs,
                                 svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED};
  femu_bearer_result_t scratch;
  femu_bearer_result_t *verified = out_signed_result != NULL ? out_signed_result : &scratch;
  *out_verdict = femu_bearer_decode(svc, tok, arena, verified);
  if (*out_verdict != FEMU_BEARER_OK) return false;
  const femu_json_val_t *aud = femu_json_object_get(&verified->claims, femu_slice_from_cstr("aud"));
  if (firestore && svc->profile.auth_allow_cross_project_id_tokens && aud && aud->kind == FEMU_JSON_STRING &&
      aud->u.str_val.len && !femu_slice_eq(aud->u.str_val, audience)) {
    verified->cross_project = true;
    policy.project = aud->u.str_val;
    policy.strict_times = true;
    policy.expiry_leeway_secs = 0;
  }
  /* The token is judged against the store of the project it is for (`store_for`): a named session's own. The store
   * is swapped in for the verification only and put back before returning. */
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, policy.project, arena, &store)) {
    if (out_store_unavailable != NULL) *out_store_unavailable = true;
    *out_verdict = FEMU_BEARER_MALFORMED;
    return false;
  }
  *out_verdict = femu_bearer_check_claims(svc, &policy, arena, verified);
  if (*out_verdict == FEMU_BEARER_OK && (verified->cross_project || store.restored_tokens)) {
    *out_verdict = femu_bearer_check_account(svc, arena, verified);
  }
  femu_session_store_leave(scoped, &store);
  bool materialized = *out_verdict == FEMU_BEARER_OK && femu_rules_auth_from_claims(&verified->claims, arena, out_auth);
  *out_verdict = (femu_bearer_verdict_t)femu_fs_claim_result(*out_verdict, materialized);
  return *out_verdict == FEMU_BEARER_OK;
}

/* Signing sessions accept their own tokens only. Other sessions admit an unsigned token with this project's audience and a string subject, without consulting account or time claims. */
static bool auth_extract_bearer_checked(const femu_services_t *svc,
                                        femu_slice_t auth_header,
                                        femu_slice_t audience,
                                        femu_i128_t now,
                                        int64_t expiry_leeway_secs,
                                        femu_arena_t *arena,
                                        femu_cel_auth_t *out_auth,
                                        bool *out_is_admin_bypass,
                                        bool *out_store_unavailable) {
  bool signs = femu_bearer_session_signs(svc);
  memset(out_auth, 0, sizeof(*out_auth));
  if (out_is_admin_bypass != NULL) *out_is_admin_bypass = false;
  uint32_t kind = femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len);
  if (kind == 0U) return true;
  if (kind == 1U) return false;
  if (kind == 2U) {
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    return true;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  if (signs) {
    femu_bearer_verdict_t verdict;
    return auth_session_token_caller(svc, false, tok, audience, now, expiry_leeway_secs, arena, out_auth, &verdict,
                                     out_store_unavailable, NULL);
  }
  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
  if (jaud == NULL || jaud->kind != FEMU_JSON_STRING || audience.len == 0U || !femu_slice_eq(jaud->u.str_val, audience)) return false;
  const femu_json_val_t *jsub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) return false;
  return femu_rules_auth_from_claims(&jv.payload, arena, out_auth);
}

/* `auth_extract_bearer_checked` for the emulator's own project. */
bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, svc->project_id, now, 0, arena, out_auth, out_is_admin_bypass, NULL);
}

/* `auth_extract_bearer_checked` for the project a request names; an empty `project` is the emulator's own. */
bool femu_auth_extract_bearer_for_project(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  return auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                     out_auth, out_is_admin_bypass, NULL);
}

femu_svc_err_t femu_auth_extract_bearer_for_project_status(const femu_services_t *svc,
                                          femu_slice_t auth_header,
                                          femu_slice_t project,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_cel_auth_t *out_auth,
                                          bool *out_is_admin_bypass) {
  bool store_unavailable = false;
  bool accepted = auth_extract_bearer_checked(svc, auth_header, project.len > 0U ? project : svc->project_id, now, 0, arena,
                                               out_auth, out_is_admin_bypass, &store_unavailable);
  return (femu_svc_err_t)femu_fs_credential_result(accepted, store_unavailable, arena->allocation_failed);
}

/* Production's refusal texts for a credential (reference adapter-grpc `rules.rs`). */
static const char kFsExpiredCredentials[] = "Missing or invalid authentication.";
/* How long past `exp` Firestore still honours an ID token (reference `FIRESTORE_EXPIRY_LEEWAY_SECONDS`). */
#define FS_TOKEN_EXPIRY_LEEWAY_SECS 30
static const char kFsInvalidCredentials[] =
    "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid "
    "authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.";

/* A whole-number claim (`JsonValue::as_i64`). */
static bool fs_claim_i64(const femu_json_val_t *claims, const char *name, int64_t *out) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* The caller an `Authorization` value names on Firestore under the strict profile (reference adapter-grpc `rules.rs`
 * `principal_from_authorization_with_project` with `TokenAcceptance::Verified`; core-auth `jwt.rs`
 * `verify_firestore_rules_token`, `validate_token_claims`, `check_auth_time` and `mock_fallback`): an unsigned token
 * (this build issues no signed one) of this project's issuer and audience, naming a subject, with whole-number
 * `iat` and `auth_time` not in the future and an `exp` less than 30 s past (the account is not read, as Firestore
 * does not); failing that, while unsigned ID tokens are allowed, the SDK's mock token of this project's audience
 * naming a subject. A tenant claim is not judged (the reference verifies it against that tenant's store, or the
 * project's once the tenant is removed). On refusal `*out_err` and the detail are production's: an expired token
 * UNAUTHENTICATED, a value that is no JWT the front end's OAuth text, the rest PERMISSION_DENIED. */
static bool fs_extract_bearer_verified(femu_services_t *svc,
                                       femu_slice_t auth_header,
                                       femu_slice_t project,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_cel_auth_t *out_auth,
                                       bool *out_is_admin_bypass,
                                       femu_svc_err_t *out_err,
                                       bool probe,
                                       femu_bearer_result_t *out_signed_result) {
  memset(out_auth, 0, sizeof(*out_auth));
  *out_is_admin_bypass = false;
  *out_err = FEMU_SVC_OK;
  uint32_t kind = femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len);
  if (kind == 0U) return true;
  *out_err = fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED, "Missing or insufficient permissions.");
  if (kind == 1U) return false;
  if (kind == 2U) {
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    *out_is_admin_bypass = true;
    return true;
  }
  femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
  size_t first = femu_svc_find(tok.ptr, 0U, tok.len, '.');
  size_t second = first < tok.len ? femu_svc_find(tok.ptr, first + 1U, tok.len, '.') : tok.len;
  size_t third = second < tok.len ? femu_svc_find(tok.ptr, second + 1U, tok.len, '.') : tok.len;
  uint32_t shape = femu_fs_jwt_shape(tok.len, first, second, third);
  if (shape == 0U) {
    /* A bearer value that is not a JWT is taken for an OAuth access token by the front end. */
    *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsInvalidCredentials);
    return false;
  }
  femu_bearer_result_t local;
  if (!out_signed_result) out_signed_result = &local;
  const femu_json_val_t *claims;
  if (femu_bearer_session_signs(svc)) {
    /* A signing session: only its own RS256 token, and no mock token (`mock_fallback`). Firestore honours a token
     * 30 s past `exp` (`FIRESTORE_EXPIRY_LEEWAY_SECONDS`); only an expired token is UNAUTHENTICATED. */
    femu_bearer_verdict_t verdict;
    if (!auth_session_token_caller(svc, true, tok, project, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth, &verdict,
                                   NULL, out_signed_result)) {
      claims = out_signed_result->decoded ? &out_signed_result->claims : NULL;
      if (verdict == FEMU_BEARER_EXPIRED) {
        if (!probe && svc->profile.kind == FEMU_PROFILE_STRICT) FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
        *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
      goto refused;
    }
    svc->fs_err_detail = NULL;
    *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_jwt_verified_t jv;
  if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) != FEMU_CRYPTO_OK ||
      !femu_slice_eq(jv.alg, femu_slice_from_cstr("none")) || jv.payload.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  claims = &jv.payload;
  const femu_json_val_t *jaud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  const femu_json_val_t *jsub = femu_json_object_get(claims, femu_slice_from_cstr("sub"));
  if (jaud && jaud->kind == FEMU_JSON_STRING && jaud->u.str_val.len && !femu_slice_eq(jaud->u.str_val, project)) {
    if (!svc->profile.auth_allow_cross_project_id_tokens) goto refused;
    bool valid = false;
    if (femu_slice_eq(jaud->u.str_val, svc->project_id) || femu_session_is_named(svc, jaud->u.str_val)) {
      femu_bearer_result_t foreign = {.claims = *claims, .decoded = true, .cross_project = true};
      femu_bearer_policy_t policy = {jaud->u.str_val, femu_services_i128_to_ts(now).seconds, 0, true};
      femu_session_store_scope_t store;
      if (!femu_session_store_enter(svc, policy.project, arena, &store)) return false;
      valid = femu_bearer_check_claims(svc, &policy, arena, &foreign) == FEMU_BEARER_OK &&
              femu_bearer_check_account(svc, arena, &foreign) == FEMU_BEARER_OK;
      femu_session_store_leave(svc, &store);
    }
    if (!valid) {
      bool permitted = svc->profile.auth_allow_unsigned_id_tokens;
      femu_slice_t raw;
      bool sdk_header = permitted && shape == 2U &&
                        femu_base64url_decode(femu_slice_from_bytes(tok.ptr, first), arena, &raw) == FEMU_CRYPTO_OK &&
                        femu_slice_eq(raw, femu_slice_from_cstr("{\"alg\":\"none\",\"type\":\"JWT\"}"));
      bool sub_ok = jsub != NULL && jsub->kind == FEMU_JSON_STRING;
      if (!femu_fs_mock_allowed(permitted, shape, sdk_header, true, sub_ok)) return false;
    }
    goto accepted;
  }
  bool aud_ok = project.len > 0U && jaud != NULL && jaud->kind == FEMU_JSON_STRING && femu_slice_eq(jaud->u.str_val, project);
  bool sub_ok = jsub != NULL && jsub->kind == FEMU_JSON_STRING;

  static const char kIssuerPrefix[] = "https://securetoken.google.com/";
  size_t prefix_len = sizeof(kIssuerPrefix) - 1U;
  const femu_json_val_t *jiss = femu_json_object_get(claims, femu_slice_from_cstr("iss"));
  bool verified = jiss != NULL && jiss->kind == FEMU_JSON_STRING && femu_fs_issuer_span(jiss->u.str_val.len, prefix_len, project.len) &&
                  memcmp(jiss->u.str_val.ptr, kIssuerPrefix, prefix_len) == 0 &&
                  memcmp(jiss->u.str_val.ptr + prefix_len, project.ptr, project.len) == 0 && aud_ok;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  int64_t exp_at = 0, issued_at = 0, auth_time = 0;
  bool expired = false;
  /* A tenant's token must name a tenant the project made (one that exists, or that left in this run), and a named
   * session's token its current epoch, judged before the expiry (`WrongTenant`, `WrongSessionEpoch`) against the
   * project's own store (`store_for`). */
  if (verified) {
    femu_session_store_scope_t store;
    if (!femu_session_store_enter(svc, project, arena, &store)) return false;
    if (femu_bearer_unsigned_claims_refused(svc, project, claims, arena)) verified = false;
    if (verified && store.restored_tokens) {
      femu_bearer_result_t restored = {.claims = *claims, .decoded = true};
      if (femu_bearer_check_account(svc, arena, &restored) != FEMU_BEARER_OK) {
        femu_session_store_leave(svc, &store);
        return false;
      }
    }
    femu_session_store_leave(svc, &store);
  }
  if (verified) {
    bool has_exp = fs_claim_i64(claims, "exp", &exp_at);
    bool has_iat = fs_claim_i64(claims, "iat", &issued_at);
    bool has_auth = fs_claim_i64(claims, "auth_time", &auth_time);
    uint32_t times = femu_fs_unsigned_times(now_secs, has_exp, exp_at, has_iat, issued_at, sub_ok, has_auth, auth_time);
    verified = times == 1U;
    expired = times == 2U;
  }

  if (!verified) {
    /* The mock-token fallback (`mock_fallback`): only the SDK's exact shape, while unsigned ID tokens are allowed. */
    bool permitted = svc->profile.auth_allow_unsigned_id_tokens;
    femu_slice_t raw;
    bool sdk_header = permitted && shape == 2U &&
                      femu_base64url_decode(femu_slice_from_bytes(tok.ptr, first), arena, &raw) == FEMU_CRYPTO_OK &&
                      femu_slice_eq(raw, femu_slice_from_cstr("{\"alg\":\"none\",\"type\":\"JWT\"}"));
    if (!femu_fs_mock_allowed(permitted, shape, sdk_header, aud_ok, sub_ok)) {
      if (expired) {
        if (!probe && svc->profile.kind == FEMU_PROFILE_STRICT) FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
        *out_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
      return false;
    }
  }

accepted:
  if (!femu_rules_auth_from_claims(claims, arena, out_auth)) return false;
  svc->fs_err_detail = NULL;
  *out_err = FEMU_SVC_OK;
  return true;

refused:
  if (claims && femu_fs_note_refusal(probe, svc->fs_cross_project_noted, svc->profile.kind == FEMU_PROFILE_STRICT,
                                     svc->profile.auth_allow_cross_project_id_tokens)) {
    const femu_json_val_t *aud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
    if (aud && aud->kind == FEMU_JSON_STRING && aud->u.str_val.len && !femu_slice_eq(aud->u.str_val, project)) {
      svc->fs_cross_project_noted = true;
      fprintf(stderr, "note: Firestore rejected an ID token for another project. For multi-project worker tests, "
                      "set auth.allowCrossProjectIdTokens = true or FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS=true.\n");
    }
  }
  return false;
}

/* While `auth.allowCrossProjectIdTokens` is set, the caller that a token of a project other than `audience` names,
 * verified against its own project. For a token that the caller's own reading has refused; it leaves no error text. */
static bool fs_extract_cross_project(femu_services_t *svc,
                                     femu_slice_t auth_header,
                                     femu_slice_t audience,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     femu_cel_auth_t *out_auth,
                                     bool *out_is_admin_bypass) {
  if (!svc->profile.auth_allow_cross_project_id_tokens ||
      femu_fs_bearer_kind(auth_header.len ? auth_header.ptr : (const uint8_t *)"", auth_header.len) != 3U ||
      !femu_bearer_names_other_project(svc, femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U), audience,
                                       arena)) {
    return false;
  }
  femu_svc_err_t ignored;
  bool accepted =
      fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, &ignored, false, NULL);
  svc->fs_err_detail = NULL;
  return accepted;
}

bool femu_auth_extract_storage_bearer(femu_services_t *svc,
                                      femu_slice_t auth_header,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_cel_auth_t *out_auth,
                                      bool *out_is_admin_bypass) {
  return femu_auth_extract_bearer(svc, auth_header, now, arena, out_auth, out_is_admin_bypass) ||
         fs_extract_cross_project(svc, auth_header, svc->project_id, now, arena, out_auth, out_is_admin_bypass);
}

/* The caller of a Firestore request: the strict profile verifies the token (`fs_extract_bearer_verified`); the
 * emulator profile reads it as `auth_extract_bearer_checked` does, refusing with UNAUTHENTICATED. What the emulator
 * profile refuses may still be another project's token, so allowing those never refuses a token. */
static bool fs_extract_bearer(femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_slice_t project,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass,
                              femu_svc_err_t *out_err,
                              bool probe,
                              femu_bearer_result_t *out_signed_result) {
  bool bypass = svc != NULL && svc->rules_disabled;
  uint32_t route = femu_fs_routed_auth(bypass, !bypass && svc->profile.token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED,
                                      !bypass && svc->profile.auth_allow_unsigned_id_tokens);
  if (route == 0U) {
    if (out_auth != NULL) memset(out_auth, 0, sizeof(*out_auth));
    if (out_is_admin_bypass != NULL) *out_is_admin_bypass = true;
    if (out_err != NULL) *out_err = FEMU_SVC_OK;
    return true;
  }
  femu_slice_t audience = project.len > 0U ? project : svc->project_id;
  if (route != 3U) {
    bool ok = fs_extract_bearer_verified(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass, out_err,
                                         probe, out_signed_result);
    if (!ok && route == 2U) {
      svc->fs_err_detail = NULL;
      *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
    }
    return ok;
  }
  *out_err = FEMU_SVC_ERR_UNAUTHENTICATED;
  return auth_extract_bearer_checked(svc, auth_header, audience, now, FS_TOKEN_EXPIRY_LEEWAY_SECS, arena, out_auth,
                                     out_is_admin_bypass, NULL) ||
         fs_extract_cross_project(svc, auth_header, audience, now, arena, out_auth, out_is_admin_bypass);
}

/* The audience an HTTP request's token must name: the project of a `v1/projects/{p}/...` path, else the emulator's
 * own (Storage's buckets, Identity Toolkit and the rest are the emulator's project's). */
static femu_slice_t http_request_audience(const femu_services_t *svc, const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  // tmt:ignore[comparison-boundary,integer-threshold] a path of 13 or 14 bytes under /v1/projects/ names no endpoint, so its audience is never used
  if (req->path_raw.len > 13U && femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/v1/projects/", 13U) &&
      femu_rest_split_and_decode_path(req->path_raw, arena, &rp) == FEMU_WIRE_OK && rp.segment_count >= 3U &&
      femu_fs_project_route(rp.segment_count, femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")),
                            femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")), rp.segments[2].len)) {
    return rp.segments[2];
  }
  return svc->project_id;
}

/* The gRPC method a Firestore REST route transcodes to, as production's front end names it in the `ErrorInfo` of a
 * refused credential (reference adapter-grpc `rest/mod.rs` `transcoded_method`): a document read is
 * `GetOrListDocuments`; the action is the text after the last `:` of the raw path's last segment, read before
 * decoding. NULL for any other route. */
static const char *fs_rest_transcoded_method(const femu_http1_req_t *req) {
  femu_slice_t p = req->path_raw;
  size_t seg = p.len ? femu_svc_after_last(p.ptr, 0U, p.len, '/') : 0U;
  size_t action_at = p.len ? femu_svc_after_last(p.ptr, seg, p.len, ':') : 0U;
  femu_slice_t m = req->method;
  if (action_at == seg) {
    static const char *const kPlain[][2] = {{"GET", "GetOrListDocuments"},
                                             {"POST", "CreateDocument"},
                                             {"PATCH", "UpdateDocument"},
                                             {"DELETE", "DeleteDocument"}};
    for (size_t i = 0U; i < sizeof(kPlain) / sizeof(kPlain[0]); i++) {
      if (femu_slice_eq(m, femu_slice_from_cstr(kPlain[i][0]))) return kPlain[i][1];
    }
    return NULL;
  }
  if (!femu_slice_eq(m, femu_slice_from_cstr("POST"))) return NULL;
  femu_slice_t action = femu_slice_from_bytes(p.ptr + action_at, p.len - action_at);
  static const char *const kActions[][2] = {{"commit", "Commit"},
                                             {"batchWrite", "BatchWrite"},
                                             {"batchGet", "BatchGetDocuments"},
                                             {"beginTransaction", "BeginTransaction"},
                                             {"rollback", "Rollback"},
                                             {"runQuery", "RunQuery"},
                                             {"runAggregationQuery", "RunAggregationQuery"},
                                             {"listCollectionIds", "ListCollectionIds"},
                                             {"partitionQuery", "PartitionQuery"},
                                             {"executePipeline", "ExecutePipeline"}};
  for (size_t i = 0U; i < sizeof(kActions) / sizeof(kActions[0]); i++) {
    if (femu_slice_eq(action, femu_slice_from_cstr(kActions[i][0]))) return kActions[i][1];
  }
  return NULL;
}

static const char *fs_fault_operation(femu_slice_t rpc) {
  static const char *const reads[] = {"GetOrListDocuments", "GetDocument", "ListDocuments", "BatchGetDocuments", "RunQuery",
                                      "RunAggregationQuery", "ListCollectionIds", "PartitionQuery", "ExecutePipeline"};
  static const char *const writes[] = {"Commit", "BatchWrite", "CreateDocument", "UpdateDocument", "DeleteDocument"};
  bool read = false, write = false;
  for (size_t i = 0; i < sizeof(reads)/sizeof(*reads); i++)
    if (femu_slice_eq(rpc, femu_slice_from_cstr(reads[i]))) read = true;
  for (size_t i = 0; i < sizeof(writes)/sizeof(*writes); i++)
    if (femu_slice_eq(rpc, femu_slice_from_cstr(writes[i]))) write = true;
  switch (femu_fs_fault_category(femu_slice_eq(rpc, femu_slice_from_cstr("BeginTransaction")), read, write)) {
    case 3U: return "firestore.commit";
    case 2U: return "firestore.read";
    case 1U: return "firestore.beginTransaction";
    default: return NULL;
  }
}

static bool fs_grpc_fault(femu_services_t *svc, femu_slice_t project, const char *operation, bool webchannel, femu_i128_t *now,
                          uint32_t *status, const char **message) {
  femu_fault_t fault = femu_fault_decide(svc, project, operation, NULL, NULL);
  if (fault.delayed_commit) *now = fault.after;
  uint32_t action = femu_fs_fault_action(fault.http != 0U, fault.drop, webchannel);
  if (action == 0U) return false;
  svc->fault_drop = action == 2U;
  *status = fault.grpc;
  *message = fault.message;
  return true;
}


/* A signed token rejected for the target audience can still name an authenticated caller of another project.
 * Recheck the already signature-verified claims only to distinguish a RunQuery audience denial from a front-end denial. */
static femu_bearer_verdict_t fs_foreign_run_query_caller(femu_services_t *svc,
                                       const femu_http1_req_t *req,
                                       femu_slice_t target,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_bearer_result_t *signed_result,
                                       femu_rest_path_t *path) {
  if (!femu_fs_other_audience(femu_fs_lowercase_id(target.ptr, target.len), signed_result->decoded, signed_result->verdict)) {
    return FEMU_BEARER_MALFORMED;
  }
  const femu_json_val_t *aud = femu_json_object_get(&signed_result->claims, femu_slice_from_cstr("aud"));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING || aud->u.str_val.len == 0U ||
      femu_slice_eq(aud->u.str_val, target)) {
    return FEMU_BEARER_MALFORMED;
  }
  femu_slice_t issuer_project = aud->u.str_val;
  if (!femu_slice_eq(issuer_project, svc->project_id) && !femu_session_is_named(svc, issuer_project)) return FEMU_BEARER_MALFORMED;
  if (femu_rest_split_and_decode_path(req->path_raw, arena, path) != FEMU_WIRE_OK || path->segment_count < 6U ||
      !femu_fs_foreign_route(path->segment_count, femu_slice_eq(path->segments[5], femu_slice_from_cstr("documents")),
                             femu_slice_eq(path->custom_method, femu_slice_from_cstr("runQuery")))) {
    return FEMU_BEARER_MALFORMED;
  }

  femu_session_store_scope_t scope;
  if (!femu_session_store_enter(svc, issuer_project, arena, &scope)) return FEMU_BEARER_MALFORMED;
  femu_bearer_policy_t policy = {
      issuer_project, femu_services_i128_to_ts(now).seconds, FS_TOKEN_EXPIRY_LEEWAY_SECS, true};
  femu_bearer_verdict_t verdict = femu_bearer_check_claims(svc, &policy, arena, signed_result);
  if (verdict == FEMU_BEARER_OK && scope.restored_tokens)
    verdict = femu_bearer_check_account(svc, arena, signed_result);
  femu_session_store_leave(svc, &scope);
  return verdict;
}

/* --- Query-String & REST StructuredQuery / Commit Parsers --- */

#define FS_DECODE_EMPTY_PATH "Invalid empty property path string."
#define FS_DECODE_NEAREST_LIMIT "FindNearest.limit must be a positive integer of no more than 1000"

_Static_assert(FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4, "JSON operator tags");
_Static_assert(FEMU_AGG_COUNT == 1 && FEMU_AGG_SUM == 2 && FEMU_AGG_AVG == 3, "Aggregation tags");
_Static_assert(FEMU_DIST_UNSPECIFIED == 0 && FEMU_DIST_EUCLIDEAN == 1 && FEMU_DIST_COSINE == 2 && FEMU_DIST_DOT_PRODUCT == 3, "Distance tags");

/* Keep the wire defaults until the target decoder applies the semantic checks. */
typedef struct {
  const femu_json_val_t *path;
  int64_t op;
  bool has_value;
  femu_value_t value;
} fs_rq_simple_filter_t;

static const femu_json_val_t *fs_rest_member(const femu_json_val_t *object, const char *json, const char *proto, bool strict);
static const char *fs_rq_unary_filter(const femu_json_val_t *filter, bool strict, fs_rq_simple_filter_t *out);

typedef struct {
  const char *name;
  int64_t number;
} fs_tc_enum_value_t;

typedef struct {
  const char *type_url;
  const fs_tc_enum_value_t *values;
  size_t count;
} fs_tc_enum_t;

static const fs_tc_enum_value_t kFsFieldOperatorValues[] = {
    {"OPERATOR_UNSPECIFIED", 0}, {"LESS_THAN", 1}, {"LESS_THAN_OR_EQUAL", 2}, {"GREATER_THAN", 3},
    {"GREATER_THAN_OR_EQUAL", 4}, {"EQUAL", 5}, {"NOT_EQUAL", 6}, {"ARRAY_CONTAINS", 7},
    {"IN", 8}, {"ARRAY_CONTAINS_ANY", 9}, {"NOT_IN", 10}};
static const fs_tc_enum_t kFsFieldOperator;
static const fs_tc_enum_value_t *fs_tc_named_value(const fs_tc_enum_t *e, femu_slice_t text, bool fold);

static bool parse_json_filter(const femu_json_val_t *jf,
                              bool strict,
                              femu_arena_t *arena,
                              uint32_t depth,
                              femu_query_filter_t *out) {
  if (!femu_fs_filter_depth(jf != NULL && jf->kind == FEMU_JSON_OBJECT, depth)) return false;
  memset(out, 0, sizeof(*out));

  const femu_json_val_t *jff = femu_json_object_get(jf, femu_slice_from_cstr("fieldFilter"));
  if (jff != NULL && jff->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfield = femu_json_object_get(jff, femu_slice_from_cstr("field"));
    const femu_json_val_t *jop = femu_json_object_get(jff, femu_slice_from_cstr("op"));
    const femu_json_val_t *jval = femu_json_object_get(jff, femu_slice_from_cstr("value"));
    bool text = jop != NULL && jop->kind == FEMU_JSON_STRING;
    const fs_tc_enum_value_t *op = text ? fs_tc_named_value(&kFsFieldOperator, jop->u.str_val, strict) : NULL;
    bool integer = jop != NULL && jop->kind == FEMU_JSON_INT64;
    uint32_t numbered = femu_fs_enum_operator(integer, integer ? jop->u.int64_val : 0, FEMU_QOP_NOT_IN);
    if (numbered != 0U) op = &kFsFieldOperatorValues[numbered];
    bool unspecified = op ? op->number == 0 : jop != NULL && fs_json_enum_unspecified(jop->kind,
        text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OPERATOR_UNSPECIFIED")));
    uint32_t problem = femu_fs_filter_problem(jfield != NULL, jfield != NULL && jfield->kind == FEMU_JSON_OBJECT,
                                               jop != NULL, unspecified, text || op != NULL, jval != NULL);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
    if (problem == 2U) return false;
    if (problem == 3U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown FieldFilter operator.");
    if (problem == 4U) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
    const femu_json_val_t *jfp = femu_json_object_get(jfield, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;

    if (!op || op->number == 0) return false;
    out->fop = (femu_query_fop_t)op->number;

    if (!femu_fs_json_to_value(jval, arena, &out->value) ||
        !fs_query_map_size_valid(jfp->u.str_val, &out->value, arena)) return false;
    out->kind = FEMU_FILTER_FIELD;
    out->field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
    if (strict && femu_slice_eq(out->field_path, femu_slice_from_cstr("`__name__`")))
      out->field_path = femu_slice_from_cstr("__name__");
    return true;
  }

  const femu_json_val_t *juf = fs_rest_member(jf, "unaryFilter", "unary_filter", strict);
  if (juf != NULL) {
    fs_rq_simple_filter_t decoded;
    const char *refusal = fs_rq_unary_filter(juf, strict, &decoded);
    if (refusal) return femu_svc_request_refuse(&s_fs_decode_detail, refusal);
    femu_slice_t path = decoded.path ? decoded.path->u.str_val : femu_slice_from_cstr("");
    uint32_t decision = femu_listen_unary_operator(decoded.path != NULL, fs_field_path_is_valid(path), (uint64_t)decoded.op);
    if (decision == FEMU_FILTER_NO_OPERAND) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported UnaryFilter operand type (non-FIELD).");
    if (decision == FEMU_FILTER_NO_PATH) return femu_svc_request_refuse(&s_fs_decode_detail, fs_field_path_refusal(arena, path));
    if (decision == FEMU_FILTER_BAD_OPERATOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown UnaryFilter operator.");
    out->kind = FEMU_FILTER_UNARY;
    out->uop = (femu_query_uop_t)decoded.op;
    out->field_path = femu_svc_arena_dup(arena, path);
    return true;
  }

  const femu_json_val_t *jcf = femu_json_object_get(jf, femu_slice_from_cstr("compositeFilter"));
  if (jcf != NULL && jcf->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jop = femu_json_object_get(jcf, femu_slice_from_cstr("op"));
    const femu_json_val_t *jarr = femu_json_object_get(jcf, femu_slice_from_cstr("filters"));
    bool text = jop != NULL && jop->kind == FEMU_JSON_STRING;
    /* `CompositeFilter.Operator`: 1 AND, 2 OR. */
    bool integer = jop != NULL && jop->kind == FEMU_JSON_INT64;
    uint32_t numbered = femu_fs_enum_operator(integer, integer ? jop->u.int64_val : 0, 2U);
    bool unspecified = jop != NULL && numbered == 0U && fs_json_enum_unspecified(jop->kind,
        text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OPERATOR_UNSPECIFIED")));
    uint32_t problem = femu_fs_composite_problem(jop != NULL, unspecified, text || numbered != 0U, jarr != NULL && jarr->kind == FEMU_JSON_ARRAY);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported CompositeFilter operator.");
    if (problem != 0U) return false;
    if (numbered == 1U || (text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("AND")))) out->kind = FEMU_FILTER_AND;
    else if (numbered == 2U || (text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OR")))) out->kind = FEMU_FILTER_OR;
    else return false;
    size_t cnt = jarr->u.array_val.count;
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!parse_json_filter(&jarr->u.array_val.items[i], strict, arena, depth + 1U, &subs[i])) return false;
    }
    out->subfilters = subs;
    out->sub_count = cnt;
    return true;
  }

  if (jff == NULL && jcf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Filter type.");
  return false;
}

static bool parse_json_cursor(const femu_json_val_t *jc,
                              bool default_before,
                              femu_arena_t *arena,
                              femu_query_cursor_t *out) {
  if (jc == NULL || jc->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jvals = femu_json_object_get(jc, femu_slice_from_cstr("values"));
  const femu_json_val_t *jbef = femu_json_object_get(jc, femu_slice_from_cstr("before"));
  if (jvals != NULL && jvals->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jvals ? jvals->u.array_val.count : 0U;
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_value_t));
  if (vs == NULL) return false;
  for (size_t i = 0U; i < cnt; i++) {
    if (!femu_fs_json_to_value(&jvals->u.array_val.items[i], arena, &vs[i])) return false;
  }
  out->present = true;
  bool boolean = jbef != NULL && jbef->kind == FEMU_JSON_BOOL;
  out->before = femu_fs_cursor_before(boolean, boolean && jbef->u.bool_val, default_before);
  out->values = vs;
  out->value_count = cnt;
  return true;
}

static bool fs_rust_parse_int(femu_slice_t text, bool wide, int64_t *out);

/* A query's `offset` / `limit` as the reference reads it (`rest/json.rs` int32): a number, its
 * decimal text, or `{"value": ...}` of either. Absent and null are no value (`*present` false). */
static bool fs_json_query_count(const femu_json_val_t *v, bool *present, int64_t *out) {
  *present = false;
  *out = 0LL;
  while (v != NULL && v->kind == FEMU_JSON_OBJECT) v = femu_json_object_get(v, femu_slice_from_cstr("value"));
  uint32_t source = femu_fs_query_count_source(v != NULL, v != NULL && v->kind == FEMU_JSON_NULL,
                                               v != NULL && v->kind == FEMU_JSON_INT64, v != NULL && v->kind == FEMU_JSON_STRING);
  if (source == 0U) return true;
  *present = true;
  if (source == 1U) {
    *out = v->u.int64_val;
    return true;
  }
  return source == 2U && fs_rust_parse_int(v->u.str_val, false, out);
}

typedef struct {
  int64_t offset;
  int64_t limit;
  bool has_limit;
} fs_rest_query_counts_t;

static bool parse_json_structured_query(const femu_json_val_t *jsq,
                                        bool strict,
                                        femu_slice_t parent_rel,
                                        femu_arena_t *arena,
                                        const fs_rest_query_counts_t *strict_counts,
                                        femu_structured_query_t *out) {
  if (jsq == NULL || jsq->kind != FEMU_JSON_OBJECT) return false;
  memset(out, 0, sizeof(*out));
  out->parent_doc = parent_rel;

  const femu_json_val_t *jfrom = femu_json_object_get(jsq, femu_slice_from_cstr("from"));
  if (jfrom != NULL && !(jfrom->kind == FEMU_JSON_ARRAY && jfrom->u.array_val.count == 0U)) {
    if (jfrom->kind == FEMU_JSON_ARRAY && femu_fs_query_cardinality_error(false, jfrom->u.array_val.count))
      return femu_svc_request_refuse(&s_fs_decode_detail, "StructuredQuery.from cannot have more than one collection selector.");
    if (jfrom->kind != FEMU_JSON_ARRAY || jfrom->u.array_val.count != 1U ||
        jfrom->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
      return false;
    }
    const femu_json_val_t *jf0 = &jfrom->u.array_val.items[0];
    const femu_json_val_t *jcid = femu_json_object_get(jf0, femu_slice_from_cstr("collectionId"));
    const femu_json_val_t *jall = femu_json_object_get(jf0, femu_slice_from_cstr("allDescendants"));
    if (jcid != NULL && jcid->kind == FEMU_JSON_STRING) {
      out->collection_id = femu_svc_arena_dup(arena, jcid->u.str_val);
    }
    if (jall != NULL && jall->kind == FEMU_JSON_BOOL) {
      out->all_descendants = jall->u.bool_val;
    }
  }

  const femu_json_val_t *jwhere = femu_json_object_get(jsq, femu_slice_from_cstr("where"));
  if (jwhere != NULL) {
    femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !parse_json_filter(jwhere, strict, arena, 0U, wf)) return false;
    out->where = wf;
  }

  const femu_json_val_t *jord = femu_json_object_get(jsq, femu_slice_from_cstr("orderBy"));
  if (jord != NULL) {
    if (jord->kind != FEMU_JSON_ARRAY) return false; /* no bound on the clause count, as `rest/json.rs` */
    size_t cnt = jord->u.array_val.count;
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      const femu_json_val_t *oi = &jord->u.array_val.items[i];
      if (oi->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(oi, femu_slice_from_cstr("field"));
      const femu_json_val_t *jd = femu_json_object_get(oi, femu_slice_from_cstr("direction"));
      if (jf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
      if (jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
      ords[i].field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
      /* `DESCENDING`, or its enum number 2 (`rest/json.rs`: `Some(2) => Descending`). */
      bool numeric = jd != NULL && jd->kind == FEMU_JSON_INT64;
      bool descending = jd != NULL && jd->kind == FEMU_JSON_STRING && femu_slice_eq(jd->u.str_val, femu_slice_from_cstr("DESCENDING"));
      ords[i].descending = femu_fs_order_descending(descending, numeric, numeric ? jd->u.int64_val : 0LL);
    }
    out->order_by = ords;
    out->order_count = cnt;
  }

  const femu_json_val_t *jstart = femu_json_object_get(jsq, femu_slice_from_cstr("startAt"));
  if (jstart != NULL && !parse_json_cursor(jstart, false, arena, &out->start_at)) return false;

  const femu_json_val_t *jend = femu_json_object_get(jsq, femu_slice_from_cstr("endAt"));
  if (jend != NULL && !parse_json_cursor(jend, false, arena, &out->end_at)) return false;

  bool count_present = false;
  int64_t count = 0LL;
  if (strict_counts != NULL) {
    count = strict_counts->offset;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("offset")), &count_present, &count)) {
    return false;
  }
  uint32_t narrowed;
  if (!femu_fs_query_count_value(count, &narrowed)) return femu_svc_request_refuse(&s_fs_decode_detail, kFsNegativeOffset);
  out->offset = narrowed;

  if (strict_counts != NULL) {
    count = strict_counts->limit;
    count_present = strict_counts->has_limit;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("limit")), &count_present, &count)) {
    return false;
  }
  if (!femu_fs_query_count_value(count, &narrowed)) return femu_svc_request_refuse(&s_fs_decode_detail, kFsNegativeLimit);
  if (count_present) {
    out->has_limit = true;
    out->limit = narrowed;
  }

  const femu_json_val_t *jsel = femu_json_object_get(jsq, femu_slice_from_cstr("select"));
  if (jsel != NULL && jsel->kind == FEMU_JSON_OBJECT) {
    out->select_present = true;
    const femu_json_val_t *jfs = femu_json_object_get(jsel, femu_slice_from_cstr("fields"));
    if (jfs != NULL && jfs->kind == FEMU_JSON_ARRAY && jfs->u.array_val.count > 0U) {
      size_t cnt = jfs->u.array_val.count;
      femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
      if (fps == NULL) return false;
      for (size_t i = 0U; i < cnt; i++) {
        const femu_json_val_t *fi = &jfs->u.array_val.items[i];
        if (fi->kind != FEMU_JSON_OBJECT) return false;
        const femu_json_val_t *jfp = femu_json_object_get(fi, femu_slice_from_cstr("fieldPath"));
        if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
        fps[i] = femu_svc_arena_dup(arena, jfp->u.str_val);
      }
      out->select_mask.field_paths = fps;
      out->select_mask.count = cnt;
    }
  }

  const femu_json_val_t *jfn = femu_json_object_get(jsq, femu_slice_from_cstr("findNearest"));
  if (jfn != NULL) {
    if (jfn->kind != FEMU_JSON_OBJECT) return false;
    if (strict) {
      if (out->has_limit) return femu_svc_request_refuse(&s_fs_decode_detail, "A query limit cannot be used with FindNearest");
      if (out->offset) return femu_svc_request_refuse(&s_fs_decode_detail, "A query offset cannot be used with FindNearest");
      if (jstart || jend) return femu_svc_request_refuse(&s_fs_decode_detail, "A cursor cannot be used with FindNearest");
    }
    const femu_json_val_t *jvf = femu_json_object_get(jfn, femu_slice_from_cstr("vectorField"));
    const femu_json_val_t *jqv = femu_json_object_get(jfn, femu_slice_from_cstr("queryVector"));
    const femu_json_val_t *jdm = femu_json_object_get(jfn, femu_slice_from_cstr("distanceMeasure"));
    const femu_json_val_t *jflim = femu_json_object_get(jfn, femu_slice_from_cstr("limit"));
    /* Production's texts in the reference's order (`decode.rs` decode_find_nearest). */
    if (jvf != NULL && jvf->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvfp = jvf != NULL ? femu_json_object_get(jvf, femu_slice_from_cstr("fieldPath")) : NULL;
    if (jvfp != NULL && jvfp->kind != FEMU_JSON_STRING) return false;
    if (jvfp == NULL || jvfp->u.str_val.len == 0U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
    if (jqv == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
    femu_value_t qvec;
    if (!femu_fs_json_to_value(jqv, arena, &qvec)) return false;
    if (qvec.kind != FEMU_VAL_VECTOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Query Value must be of type vector.");
    bool numeric = jdm != NULL && jdm->kind == FEMU_JSON_INT64;
    bool text = jdm != NULL && jdm->kind == FEMU_JSON_STRING;
    int64_t number = numeric ? jdm->u.int64_val : 0LL;
    bool unspecified = text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DISTANCE_MEASURE_UNSPECIFIED"));
    uint32_t problem = femu_fs_nearest_problem(jdm != NULL, unspecified, numeric, number, jflim != NULL);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Distance Measure.");
    if (problem == 2U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);
    femu_distance_measure_t dm = (femu_distance_measure_t)femu_fs_wire_distance(
        numeric, number, text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("EUCLIDEAN")),
        text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("COSINE")),
        text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DOT_PRODUCT")));
    if (dm == FEMU_DIST_UNSPECIFIED) return false;

    int64_t fn_lim = -1LL;
    if (jflim->kind == FEMU_JSON_INT64) fn_lim = jflim->u.int64_val;
    else if (jflim->kind == FEMU_JSON_STRING) {
      if (!femu_svc_request_integer(jflim->u.str_val.ptr, jflim->u.str_val.len, &fn_lim)) return false;
    } else if (jflim->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jlv = femu_json_object_get(jflim, femu_slice_from_cstr("value"));
      if (jlv != NULL && jlv->kind == FEMU_JSON_INT64) fn_lim = jlv->u.int64_val;
      else if (jlv != NULL && jlv->kind == FEMU_JSON_STRING &&
               !femu_svc_request_integer(jlv->u.str_val.ptr, jlv->u.str_val.len, &fn_lim)) return false;
    }
    if (!femu_find_nearest_valid_limit(fn_lim)) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);

    out->find_nearest.present = true;
    out->find_nearest.vector_field = femu_svc_arena_dup(arena, jvfp->u.str_val);
    out->find_nearest.query_dims = qvec.u.vector_val.dims;
    out->find_nearest.query_dim_count = qvec.u.vector_val.count;
    out->find_nearest.measure = dm;
    out->find_nearest.limit = (uint32_t)fn_lim;

    const femu_json_val_t *jdrf = femu_json_object_get(jfn, femu_slice_from_cstr("distanceResultField"));
    if (jdrf != NULL) {
      if (jdrf->kind != FEMU_JSON_STRING) return false;
      out->find_nearest.distance_result_field = femu_svc_arena_dup(arena, jdrf->u.str_val);
    }
    const femu_json_val_t *jdth = femu_json_object_get(jfn, femu_slice_from_cstr("distanceThreshold"));
    if (jdth != NULL) {
      double dth = 0.0;
      if (jdth->kind == FEMU_JSON_DOUBLE) dth = jdth->u.double_val;
      else if (jdth->kind == FEMU_JSON_INT64) dth = (double)jdth->u.int64_val;
      else if (jdth->kind == FEMU_JSON_STRING) {
        if (!femu_parse_f64(jdth->u.str_val.ptr, jdth->u.str_val.len, &dth)) return false;
      } else if (jdth->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jdv = femu_json_object_get(jdth, femu_slice_from_cstr("value"));
        if (jdv != NULL && jdv->kind == FEMU_JSON_DOUBLE) dth = jdv->u.double_val;
        else if (jdv != NULL && jdv->kind == FEMU_JSON_INT64) dth = (double)jdv->u.int64_val;
        else return false;
      } else {
        return false;
      }
      if (!strict && !isfinite(dth)) return false;
      out->find_nearest.has_distance_threshold = true;
      out->find_nearest.distance_threshold = dth;
    }
  }
  return true;
}

static bool parse_json_structured_aggregation_query(const femu_json_val_t *jsaq,
                                                    bool strict,
                                                    femu_slice_t parent_rel,
                                                    femu_arena_t *arena,
                                                    femu_structured_query_t *out_sq,
                                                    femu_aggregation_t *out_aggs,
                                                    size_t *out_agg_cnt) {
  if (jsaq == NULL || jsaq->kind != FEMU_JSON_OBJECT) return false;
  memset(out_sq, 0, sizeof(*out_sq));
  out_sq->parent_doc = parent_rel;
  *out_agg_cnt = 0U;

  const femu_json_val_t *jsq = femu_json_object_get(jsaq, femu_slice_from_cstr("structuredQuery"));
  if (jsq != NULL) {
    if (!parse_json_structured_query(jsq, strict, parent_rel, arena, NULL, out_sq)) return false;
  }
  const femu_json_val_t *jaggs = femu_json_object_get(jsaq, femu_slice_from_cstr("aggregations"));
  bool array = jaggs != NULL && jaggs->kind == FEMU_JSON_ARRAY;
  size_t acnt = array ? jaggs->u.array_val.count : 0U;
  uint32_t problem = femu_fs_aggregate_problem(jaggs != NULL, array, acnt);
  if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Aggregations can not be empty.");
  if (problem != 0U) return false;
  for (size_t i = 0U; i < acnt; i++) {
    const femu_json_val_t *ai = &jaggs->u.array_val.items[i];
    if (ai->kind != FEMU_JSON_OBJECT) return false;
    memset(&out_aggs[i], 0, sizeof(out_aggs[i]));
    const femu_json_val_t *jal = femu_json_object_get(ai, femu_slice_from_cstr("alias"));
    if (jal != NULL) {
      if (jal->kind != FEMU_JSON_STRING) return false;
      if (strict && jal->u.str_val.len > FEMU_MAX_FIELD_NAME_BYTES)
        return femu_svc_request_refuse(&s_fs_decode_detail, "The property.name is longer than 1500 bytes.");
      if (strict && jal->u.str_val.len && femu_fs_reserved_name(jal->u.str_val.ptr, jal->u.str_val.len))
        return femu_svc_request_refuse(&s_fs_decode_detail, fs_fmt(arena, "The property.name \"%.*s\" is reserved.",
            (int)jal->u.str_val.len, (const char *)jal->u.str_val.ptr));
      out_aggs[i].alias = femu_svc_arena_dup(arena, jal->u.str_val);
    }
    const femu_json_val_t *jcnt = femu_json_object_get(ai, femu_slice_from_cstr("count"));
    const femu_json_val_t *jsum = femu_json_object_get(ai, femu_slice_from_cstr("sum"));
    const femu_json_val_t *javg = femu_json_object_get(ai, femu_slice_from_cstr("avg"));
    uint32_t operation = femu_fs_aggregate_kind(jcnt != NULL, jsum != NULL, javg != NULL);
    if (operation == 0U) return femu_svc_request_refuse(&s_fs_decode_detail, "Operator field in Aggregation is not set.");
    if (operation == FEMU_AGG_COUNT) {
      if (jcnt->kind != FEMU_JSON_OBJECT) return false;
      out_aggs[i].op = FEMU_AGG_COUNT;
      const femu_json_val_t *jup = femu_json_object_get(jcnt, femu_slice_from_cstr("upTo"));
      if (jup != NULL) {
        int64_t uv = -1LL;
        if (jup->kind == FEMU_JSON_INT64) uv = jup->u.int64_val;
        else if (jup->kind == FEMU_JSON_STRING) {
          if (!femu_svc_request_integer(jup->u.str_val.ptr, jup->u.str_val.len, &uv)) return false;
        } else if (jup->kind == FEMU_JSON_OBJECT) {
          const femu_json_val_t *jvv = femu_json_object_get(jup, femu_slice_from_cstr("value"));
          if (jvv != NULL && jvv->kind == FEMU_JSON_INT64) uv = jvv->u.int64_val;
          else if (jvv != NULL && jvv->kind == FEMU_JSON_STRING &&
                   !femu_svc_request_integer(jvv->u.str_val.ptr, jvv->u.str_val.len, &uv)) return false;
        }
        if (uv < 0LL) return femu_svc_request_refuse(&s_fs_decode_detail, kFsCountNegative);
        out_aggs[i].has_up_to = true;
        out_aggs[i].up_to = uv;
      }
    } else {
      const femu_json_val_t *jop_obj = operation == FEMU_AGG_SUM ? jsum : javg;
      if (jop_obj->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(jop_obj, femu_slice_from_cstr("field"));
      if (jf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
      if (jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING || jfp->u.str_val.len == 0U) return false;
      out_aggs[i].op = (femu_agg_op_t)operation;
      out_aggs[i].field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
    }
  }
  *out_agg_cnt = acnt;
  return true;
}

