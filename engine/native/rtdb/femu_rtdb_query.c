#include "femu_rtdb_query.h"
#include "femu_rtbdata_storage.h"

#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_key.h"

/* --- C-with-PAL verified kernels --- */

int femu_rtdb_rank_cmp(uint32_t a, uint32_t b)
  _ensures(a < b ==> return == -1)
  _ensures(a > b ==> return == 1)
  _ensures(a == b ==> return == 0)
{
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

int femu_rtdb_order_then(int primary, int secondary)
  _ensures(primary != 0 ==> return == primary)
  _ensures(primary == 0 ==> return == secondary)
{
  if (primary != 0) {
    return primary;
  }
  return secondary;
}

int femu_rtdb_bound_key_tie(uint32_t key_kind, int name_cmp)
  _ensures(key_kind == 0 ==> return == 1)
  _ensures(key_kind == 1 ==> return == -1)
  _ensures(key_kind > 1 ==> return == name_cmp)
{
  if (key_kind == 0U) {
    return 1;
  }
  if (key_kind == 1U) {
    return -1;
  }
  return name_cmp;
}

bool femu_rtdb_bound_admits(int ord, bool inclusive, bool is_start)
  _ensures(ord == 0 ==> return == inclusive)
  _ensures(ord > 0 ==> return == is_start)
  _ensures(ord < 0 ==> return == !is_start)
{
  if (ord == 0) {
    return inclusive;
  }
  if (ord > 0) {
    return is_start;
  }
  return !is_start;
}

/* An ascending-key scan can stop once its first window is full. */
static bool key_prefix_complete(bool first_by_key, size_t retained, size_t limit)
  _ensures(return == (first_by_key && retained == limit))
{
  return first_by_key && retained == limit;
}

/* Whether a bound whose value is of JSON kind `kind` (femu_rtdb_json_kind_t: null 0, boolean 1, number 2, string 3,
 * array 4, object 5) and whose key half is `key_kind` may bound a query in `order` (femu_rtdb_order_t: priority 0,
 * key 1): by key only a string without a key name, otherwise no array or object, and no boolean for the priority. */
static bool bound_kind_fits(uint32_t order, uint32_t kind, uint32_t key_kind)
  _ensures(return == (order == 1 ? (kind == 3 && key_kind != 2) : (kind != 4 && kind != 5 && !(order == 0 && kind == 1))))
{
  if (order == (uint32_t)FEMU_RTDB_ORDER_KEY) {
    return kind == (uint32_t)FEMU_RTDB_JSON_STRING && key_kind != (uint32_t)FEMU_RTDB_BOUND_KEY_NAME;
  }
  if (kind == (uint32_t)FEMU_RTDB_JSON_ARRAY || kind == (uint32_t)FEMU_RTDB_JSON_OBJECT) {
    return false;
  }
  return !(order == (uint32_t)FEMU_RTDB_ORDER_PRIORITY && kind == (uint32_t)FEMU_RTDB_JSON_BOOL);
}

void femu_rtdb_query_limit_to_first(femu_rtdb_query_t *query, uint32_t n) {
  query->limit_kind = FEMU_RTDB_LIMIT_FIRST;
  query->limit = n;
}

void femu_rtdb_query_limit_to_last(femu_rtdb_query_t *query, uint32_t n) {
  query->limit_kind = FEMU_RTDB_LIMIT_LAST;
  query->limit = n;
}

/* A named endpoint keeps its key length. An unnamed endpoint uses the caller's sentinel and borrows no bytes. */
static femu_rtdb_bound_key_t bound_key_parts(bool named, femu_rtdb_bound_key_t fallback, size_t len, _out size_t *used)
  _ensures(return == (named ? FEMU_RTDB_BOUND_KEY_NAME : fallback))
  _ensures(*used == (named ? len : 0))
{
  *used = named ? len : 0U;
  return named ? FEMU_RTDB_BOUND_KEY_NAME : fallback;
}

static femu_rtdb_index_kind_t node_index_kind(bool exists, bool children, femu_rtdb_leaf_kind_t leaf)
  _ensures(return == (!exists ? FEMU_RTDB_INDEX_ABSENT : (children ? FEMU_RTDB_INDEX_CHILDREN :
                      (leaf == FEMU_RTDB_LEAF_BOOL ? FEMU_RTDB_INDEX_BOOL :
                       (leaf == FEMU_RTDB_LEAF_NUMBER ? FEMU_RTDB_INDEX_NUMBER : FEMU_RTDB_INDEX_STRING)))))
{
  if (!exists) return FEMU_RTDB_INDEX_ABSENT;
  if (children) return FEMU_RTDB_INDEX_CHILDREN;
  if (leaf == FEMU_RTDB_LEAF_BOOL) return FEMU_RTDB_INDEX_BOOL;
  if (leaf == FEMU_RTDB_LEAF_NUMBER) return FEMU_RTDB_INDEX_NUMBER;
  return FEMU_RTDB_INDEX_STRING;
}

static femu_rtdb_index_kind_t bound_index_kind(femu_rtdb_json_kind_t kind)
  _ensures(return == (kind == FEMU_RTDB_JSON_BOOL ? FEMU_RTDB_INDEX_BOOL :
                      (kind == FEMU_RTDB_JSON_NUMBER ? FEMU_RTDB_INDEX_NUMBER :
                       (kind == FEMU_RTDB_JSON_STRING ? FEMU_RTDB_INDEX_STRING : FEMU_RTDB_INDEX_ABSENT))))
{
  if (kind == FEMU_RTDB_JSON_BOOL) return FEMU_RTDB_INDEX_BOOL;
  if (kind == FEMU_RTDB_JSON_NUMBER) return FEMU_RTDB_INDEX_NUMBER;
  if (kind == FEMU_RTDB_JSON_STRING) return FEMU_RTDB_INDEX_STRING;
  return FEMU_RTDB_INDEX_ABSENT;
}

/* The greatest candidate is dropped first for limitToFirst and the least for limitToLast. */
static bool drops_first(int drop_sign, int order)
  _ensures(return == ((drop_sign > 0 && order > 0) || (drop_sign < 0 && order < 0)))
{
  return drop_sign > 0 ? order > 0 : (drop_sign < 0 && order < 0);
}

/* A binary heap is zero-based. The predecessor is strictly closer to the root. */
static size_t heap_parent(size_t at)
  _requires(at > 0)
  _ensures(return < at && return == (at - 1) / 2)
{
  return (at - 1U) / 2U;
}

/* A missing child is represented by count. Computing either index only for internal nodes avoids overflow. */
static size_t heap_children(size_t at, size_t count, _out size_t *right)
  _ensures(return == (2 * (_specint)at + 1 < (_specint)count ? 2 * (_specint)at + 1 : (_specint)count))
  _ensures(*right == (2 * (_specint)at + 2 < (_specint)count ? 2 * (_specint)at + 2 : (_specint)count))
  _ensures(return <= *right && *right <= count && (return == count || return > at))
{
  if (at >= count / 2U) {
    *right = count;
    return count;
  }
  size_t left = at + at + 1U;
  *right = left + 1U;
  return left;
}

/* The direction of the eviction order, with zero reserved for an empty window. */
static int query_window(bool children, femu_rtdb_order_t order, femu_rtdb_limit_kind_t kind, uint32_t limit,
                        _out bool *bounded, _out bool *prefix)
  _ensures(*bounded == (kind != FEMU_RTDB_LIMIT_NONE))
  _ensures(*prefix == (order == FEMU_RTDB_ORDER_KEY && kind == FEMU_RTDB_LIMIT_FIRST))
  _ensures(return == ((!children || (kind != FEMU_RTDB_LIMIT_NONE && limit == 0)) ? 0 :
                      (kind == FEMU_RTDB_LIMIT_LAST ? -1 : 1)))
{
  *bounded = kind != FEMU_RTDB_LIMIT_NONE;
  *prefix = order == FEMU_RTDB_ORDER_KEY && kind == FEMU_RTDB_LIMIT_FIRST;
  if (!children || (*bounded && limit == 0U)) return 0;
  return kind == FEMU_RTDB_LIMIT_LAST ? -1 : 1;
}

#ifndef C2PULSE

#include "femu_rtbdata_lookup.h"

/* --- Allocations (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static _Thread_local size_t g_fail_at = 0U;
static _Thread_local size_t g_steps = 0U;
static _Thread_local size_t g_max_held = 0U;
static _Thread_local size_t g_visited = 0U;

void femu_rtdb_query_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_steps = 0U;
  g_max_held = 0U;
  g_visited = 0U;
}

size_t femu_rtdb_query_debug_steps(void) { return g_steps; }
size_t femu_rtdb_query_debug_max_held(void) { return g_max_held; }
size_t femu_rtdb_query_debug_visited(void) { return g_visited; }

static bool step_ok(void) {
  g_steps++;
  return g_fail_at == 0U || g_steps != g_fail_at;
}

static void debug_note_held(size_t count) {
  if (count > g_max_held) {
    g_max_held = count;
  }
}
#else
static bool step_ok(void) { return true; }
static void debug_note_held(size_t count) { (void)count; }
#endif

/* --- Building a query --- */

void femu_rtdb_query_init(femu_rtdb_query_t *query, femu_rtdb_order_t order, const femu_rtdb_path_t *child) {
  memset(query, 0, sizeof(*query));
  query->order = order;
  if (order == FEMU_RTDB_ORDER_CHILD && child != NULL) {
    query->child = *child;
  } else {
    femu_rtdb_path_root(&query->child);
  }
}

static void set_bound(femu_rtdb_bound_t *bound, const femu_rtdb_json_t *value, const uint8_t *key, size_t key_len,
                      femu_rtdb_bound_key_t without_key, bool inclusive) {
  bound->present = true;
  bound->value = value;
  bound->key_kind = bound_key_parts(key != NULL, without_key, key_len, &bound->key_len);
  bound->key = key;
  bound->inclusive = inclusive;
}

void femu_rtdb_query_start_at(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                              size_t key_len) {
  set_bound(&query->start, value, key, key_len, FEMU_RTDB_BOUND_KEY_MIN, true);
}

void femu_rtdb_query_start_after(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                                 size_t key_len) {
  set_bound(&query->start, value, key, key_len, FEMU_RTDB_BOUND_KEY_MAX, false);
}

void femu_rtdb_query_end_at(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                            size_t key_len) {
  set_bound(&query->end, value, key, key_len, FEMU_RTDB_BOUND_KEY_MAX, true);
}

void femu_rtdb_query_end_before(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                                size_t key_len) {
  set_bound(&query->end, value, key, key_len, FEMU_RTDB_BOUND_KEY_MIN, false);
}

void femu_rtdb_query_equal_to(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                              size_t key_len) {
  femu_rtdb_query_start_at(query, value, key, key_len);
  femu_rtdb_query_end_at(query, value, key, key_len);
}



/* Whether a bound fits the order (query.rs:181-187). */
static bool bound_fits(femu_rtdb_order_t order, const femu_rtdb_bound_t *bound) {
  femu_rtdb_json_kind_t kind = bound->value != NULL ? bound->value->kind : FEMU_RTDB_JSON_NULL;
  return bound_kind_fits((uint32_t)order, (uint32_t)kind, (uint32_t)bound->key_kind);
}

femu_rtdb_err_t femu_rtdb_query_validate(const femu_rtdb_query_t *query) {
  if ((query->start.present && !bound_fits(query->order, &query->start)) ||
      (query->end.present && !bound_fits(query->order, &query->end))) {
    return FEMU_RTDB_ERR_INVALID_QUERY;
  }
  return FEMU_RTDB_OK;
}

/* --- Index values --- */

static void index_absent(femu_rtdb_index_t *out) {
  memset(out, 0, sizeof(*out));
  out->kind = FEMU_RTDB_INDEX_ABSENT;
}

/* `IndexValue::of_node`. */
static void index_of_node(const femu_rtdb_node_info_t *info, femu_rtdb_index_t *out) {
  index_absent(out);
  out->kind = node_index_kind(info->exists, info->has_children, info->leaf.kind);
  if (out->kind == FEMU_RTDB_INDEX_BOOL) {
    out->boolean = info->leaf.boolean;
  } else if (out->kind == FEMU_RTDB_INDEX_NUMBER) {
    out->number = info->leaf.number;
  } else if (out->kind == FEMU_RTDB_INDEX_STRING) {
    out->text = info->leaf.text;
    out->text_len = info->leaf.text_len;
  }
}

/* The priority of a node as an index value. */
static void index_of_priority(const femu_rtdb_priority_t *priority, femu_rtdb_index_t *out) {
  index_absent(out);
  out->kind = rtbdata_priority_tag(priority->kind);
  if (out->kind == FEMU_RTDB_INDEX_NUMBER) {
    out->number = priority->number;
  } else if (out->kind == FEMU_RTDB_INDEX_STRING) {
    out->text = priority->text;
    out->text_len = priority->text_len;
  }
}

/* `IndexValue::of_bound`: `null` is the absent value, and so is what `validate` refuses. */
static void index_of_bound(const femu_rtdb_json_t *value, femu_rtdb_index_t *out) {
  index_absent(out);
  out->kind = bound_index_kind(value == NULL ? FEMU_RTDB_JSON_NULL : value->kind);
  if (out->kind == FEMU_RTDB_INDEX_BOOL) {
    out->boolean = value->boolean;
  } else if (out->kind == FEMU_RTDB_INDEX_NUMBER) {
    out->number = value->number;
  } else if (out->kind == FEMU_RTDB_INDEX_STRING) {
    out->text = value->text;
    out->text_len = value->text_len;
  }
}

int femu_rtdb_index_cmp(const femu_rtdb_index_t *a, const femu_rtdb_index_t *b) {
  if (a->kind != b->kind) {
    return femu_rtdb_rank_cmp((uint32_t)a->kind, (uint32_t)b->kind);
  }
  switch (a->kind) {
    case FEMU_RTDB_INDEX_BOOL: return femu_rtdb_rank_cmp(a->boolean ? 1U : 0U, b->boolean ? 1U : 0U);
    case FEMU_RTDB_INDEX_NUMBER: return femu_rtdb_number_cmp(a->number, b->number);
    case FEMU_RTDB_INDEX_STRING: return femu_rtdb_utf16_cmp(a->text, a->text_len, b->text, b->text_len);
    case FEMU_RTDB_INDEX_ABSENT:
    case FEMU_RTDB_INDEX_CHILDREN: break;
  }
  return 0;
}

/* The index value of the child at `child` (`index_value`); whether the child exists. */
static bool index_at(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *child,
                     femu_rtdb_index_t *out) {
  femu_rtdb_node_info_t info;
  bool exists = femu_rtdb_tree_get(tree, child, &info);
  index_absent(out);
  rtbdata_lookup_t source = rtbdata_lookup_source(exists, query->order);
  if (source == RTB_LOOKUP_MISSING) return false;
  if (source == RTB_LOOKUP_PRIORITY) {
    index_of_priority(&info.priority, out);
  } else if (source == RTB_LOOKUP_VALUE) {
    index_of_node(&info, out);
  } else if (source == RTB_LOOKUP_DESCENDANT) {
    femu_rtdb_path_t below;
    femu_rtdb_node_info_t found;
    /* A path past the capacity is past the path limit, where nothing is stored. */
    if (femu_rtdb_path_join(child, &query->child, &below) == FEMU_RTDB_OK &&
        femu_rtdb_tree_get(tree, &below, &found)) {
      index_of_node(&found, out);
    }
  }
  return true;
}

bool femu_rtdb_query_index(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree,
                           const femu_rtdb_path_t *parent, const uint8_t *key, size_t key_len,
                           femu_rtdb_index_t *out) {
  femu_rtdb_path_t child;
  index_absent(out);
  return femu_rtdb_path_child(parent, key, key_len, &child) == FEMU_RTDB_OK && index_at(query, tree, &child, out);
}

int femu_rtdb_query_compare_children(const femu_rtdb_query_t *query, const uint8_t *key_a, size_t key_a_len,
                                     const femu_rtdb_index_t *a, const uint8_t *key_b, size_t key_b_len,
                                     const femu_rtdb_index_t *b) {
  int by_key = femu_rtdb_name_compare(key_a, key_a_len, key_b, key_b_len);
  if (query->order == FEMU_RTDB_ORDER_KEY) {
    return by_key;
  }
  return femu_rtdb_order_then(femu_rtdb_index_cmp(a, b), by_key);
}

/* `compare_to_bound`: the order of a child against a bound. */
static int compare_to_bound(const femu_rtdb_query_t *query, const uint8_t *key, size_t key_len,
                            const femu_rtdb_index_t *index, const femu_rtdb_bound_t *bound) {
  int primary;
  if (query->order == FEMU_RTDB_ORDER_KEY && bound->value != NULL && bound->value->kind == FEMU_RTDB_JSON_STRING) {
    primary = femu_rtdb_name_compare(key, key_len, bound->value->text, bound->value->text_len);
  } else {
    femu_rtdb_index_t of_bound;
    index_of_bound(bound->value, &of_bound);
    primary = femu_rtdb_index_cmp(index, &of_bound);
  }
  int by_name = bound->key_kind == FEMU_RTDB_BOUND_KEY_NAME
                  ? femu_rtdb_name_compare(key, key_len, bound->key, bound->key_len)
                  : 0;
  return femu_rtdb_order_then(primary, femu_rtdb_bound_key_tie((uint32_t)bound->key_kind, by_name));
}

bool femu_rtdb_query_in_range(const femu_rtdb_query_t *query, const uint8_t *key, size_t key_len,
                              const femu_rtdb_index_t *index) {
  if (query->start.present &&
      !femu_rtdb_bound_admits(compare_to_bound(query, key, key_len, index, &query->start), query->start.inclusive,
                              true)) {
    return false;
  }
  return !query->end.present ||
         femu_rtdb_bound_admits(compare_to_bound(query, key, key_len, index, &query->end), query->end.inclusive,
                                false);
}

/* --- Running a query --- */

/* A child inside the range: a copy of its key and its index value (absent in key order). */
typedef struct {
  uint8_t *key;
  size_t key_len;
  femu_rtdb_index_t index;
} candidate_t;

/* The query order of two candidates; total, since keys are distinct. */
static int candidate_cmp(const candidate_t *a, const candidate_t *b) {
  return femu_rtdb_order_then(femu_rtdb_index_cmp(&a->index, &b->index),
                              femu_rtdb_name_compare(a->key, a->key_len, b->key, b->key_len));
}

static int candidate_qsort_cmp(const void *left, const void *right) {
  return candidate_cmp((const candidate_t *)left, (const candidate_t *)right);
}

/* The candidates held: all of the range without a limit; with one, a binary heap of at most `limit` whose top is the
 * candidate to drop next (the last in query order for `limitToFirst`, the first for `limitToLast`). */
typedef struct {
  candidate_t *items;
  size_t count;
  size_t cap;
  bool bounded;
  size_t limit;
  int drop_sign; /* 1: the top is the greatest; -1: the smallest */
} held_t;

static void heap_sift_up(held_t *held, size_t at) {
  while (at > 0U) {
    size_t parent = heap_parent(at);
    if (!drops_first(held->drop_sign, candidate_cmp(&held->items[at], &held->items[parent]))) {
      break;
    }
    candidate_t swap = held->items[at];
    held->items[at] = held->items[parent];
    held->items[parent] = swap;
    at = parent;
  }
}

static void heap_sift_down(held_t *held, size_t at) {
  for (;;) {
    size_t top = at;
    size_t right;
    size_t left = heap_children(at, held->count, &right);
    if (left < held->count && drops_first(held->drop_sign, candidate_cmp(&held->items[left], &held->items[top]))) {
      top = left;
    }
    if (right < held->count && drops_first(held->drop_sign, candidate_cmp(&held->items[right], &held->items[top]))) {
      top = right;
    }
    if (top == at) {
      break;
    }
    candidate_t swap = held->items[at];
    held->items[at] = held->items[top];
    held->items[top] = swap;
    at = top;
  }
}

static void held_free(held_t *held) {
  for (size_t i = 0U; i < held->count; i++) {
    free(held->items[i].key);
  }
  free(held->items);
  held->items = NULL;
  held->count = 0U;
  held->cap = 0U;
}

/* Offers a child inside the range; false when memory ran out. */
static bool held_offer(held_t *held, const uint8_t *key, size_t key_len, const femu_rtdb_index_t *index) {
  candidate_t offered;
  bool full = held->bounded && held->count == held->limit;
  offered.key = (uint8_t *)key;
  offered.key_len = key_len;
  offered.index = *index;
  if (full && !drops_first(held->drop_sign, candidate_cmp(&held->items[0], &offered))) {
    return true; /* the offered child would be the next to drop */
  }
  uint8_t *copy = step_ok() ? (uint8_t *)malloc(key_len > 0U ? key_len : 1U) : NULL;
  if (copy == NULL) {
    return false;
  }
  memcpy(copy, key, key_len);
  offered.key = copy;
  if (full) {
    free(held->items[0].key);
    held->items[0] = offered;
    heap_sift_down(held, 0U);
    return true;
  }
  if (held->count == held->cap) {
    size_t cap = rtbdata_grow_array(held->cap, 8U, SIZE_MAX / sizeof(*held->items));
    candidate_t *grown = NULL;
    if (cap != 0U && step_ok()) {
      grown = (candidate_t *)realloc(held->items, cap * sizeof(*grown));
    }
    if (grown == NULL) {
      free(copy);
      return false;
    }
    held->items = grown;
    held->cap = cap;
  }
  held->items[held->count++] = offered;
  if (held->bounded) {
    heap_sift_up(held, held->count - 1U);
  }
  debug_note_held(held->count);
  return true;
}

void femu_rtdb_query_result_destroy(femu_rtdb_query_result_t *result) {
  for (size_t i = 0U; i < result->count; i++) {
    free((void *)result->keys[i].ptr);
  }
  free(result->keys);
  result->keys = NULL;
  result->count = 0U;
}

/* Moves the keys of the candidates, sorted in query order, into `out`; false when memory ran out. */
static bool held_into_result(held_t *held, femu_rtdb_query_result_t *out) {
  if (held->count == 0U) {
    return true;
  }
  size_t bytes = rtbdata_array_bytes(held->count, sizeof(*out->keys), SIZE_MAX);
  femu_slice_t *keys = bytes != 0U && step_ok() ? (femu_slice_t *)malloc(bytes) : NULL;
  if (keys == NULL) {
    return false;
  }
  qsort(held->items, held->count, sizeof(*held->items), candidate_qsort_cmp);
  for (size_t i = 0U; i < held->count; i++) {
    keys[i] = femu_slice_from_bytes(held->items[i].key, held->items[i].key_len);
  }
  out->keys = keys;
  out->count = held->count;
  held->count = 0U; /* the keys now belong to the result */
  return true;
}

femu_rtdb_err_t femu_rtdb_query_run(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree,
                                    const femu_rtdb_path_t *path, femu_rtdb_query_result_t *out) {
  femu_rtdb_node_info_t info;
  held_t held;
  uint8_t key[FEMU_RTDB_MAX_PATH_BYTES];
  size_t key_len = 0U;
  bool first = true;
  bool ok = true;
  out->keys = NULL;
  out->count = 0U;
  bool first_by_key;
  memset(&held, 0, sizeof(held));
  bool children = femu_rtdb_tree_get(tree, path, &info) && info.has_children;
  held.drop_sign = query_window(children, query->order, query->limit_kind, query->limit, &held.bounded, &first_by_key);
  if (held.drop_sign == 0) return FEMU_RTDB_OK;
  held.limit = (size_t)query->limit;
  while (ok && femu_rtdb_tree_next_child(tree, path, first ? NULL : key, key_len, key, sizeof(key), &key_len)) {
    femu_rtdb_path_t child;
    femu_rtdb_index_t index;
    first = false;
#if defined(FEMU_TEST_ALLOC_COUNTERS)
    g_visited++;
#endif
    index_absent(&index);
    if (query->order != FEMU_RTDB_ORDER_KEY &&
        (femu_rtdb_path_child(path, key, key_len, &child) != FEMU_RTDB_OK || !index_at(query, tree, &child, &index))) {
      continue;
    }
    if (femu_rtdb_query_in_range(query, key, key_len, &index)) {
      ok = held_offer(&held, key, key_len, &index);
      /* The tree already yields ascending keys, so no later child can replace a full first window. */
      if (ok && key_prefix_complete(first_by_key, held.count, held.limit)) break;
    }
  }
  ok = ok && held_into_result(&held, out);
  held_free(&held);
  return ok ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
}

#endif
