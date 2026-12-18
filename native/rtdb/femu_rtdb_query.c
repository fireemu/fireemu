#include "femu_rtdb_query.h"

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

#ifndef C2PULSE

/* --- Allocations (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static size_t g_fail_at = 0U;
static size_t g_steps = 0U;
static size_t g_max_held = 0U;
static size_t g_visited = 0U;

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
  bound->key_kind = key != NULL ? FEMU_RTDB_BOUND_KEY_NAME : without_key;
  bound->key = key;
  bound->key_len = key != NULL ? key_len : 0U;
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
  if (!info->exists) {
    return;
  }
  if (info->has_children) {
    out->kind = FEMU_RTDB_INDEX_CHILDREN;
  } else if (info->leaf.kind == FEMU_RTDB_LEAF_BOOL) {
    out->kind = FEMU_RTDB_INDEX_BOOL;
    out->boolean = info->leaf.boolean;
  } else if (info->leaf.kind == FEMU_RTDB_LEAF_NUMBER) {
    out->kind = FEMU_RTDB_INDEX_NUMBER;
    out->number = info->leaf.number;
  } else {
    out->kind = FEMU_RTDB_INDEX_STRING;
    out->text = info->leaf.text;
    out->text_len = info->leaf.text_len;
  }
}

/* The priority of a node as an index value. */
static void index_of_priority(const femu_rtdb_priority_t *priority, femu_rtdb_index_t *out) {
  index_absent(out);
  if (priority->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    out->kind = FEMU_RTDB_INDEX_NUMBER;
    out->number = priority->number;
  } else if (priority->kind == FEMU_RTDB_PRIORITY_STRING) {
    out->kind = FEMU_RTDB_INDEX_STRING;
    out->text = priority->text;
    out->text_len = priority->text_len;
  }
}

/* `IndexValue::of_bound`: `null` is the absent value, and so is what `validate` refuses. */
static void index_of_bound(const femu_rtdb_json_t *value, femu_rtdb_index_t *out) {
  index_absent(out);
  if (value == NULL) {
    return;
  }
  if (value->kind == FEMU_RTDB_JSON_BOOL) {
    out->kind = FEMU_RTDB_INDEX_BOOL;
    out->boolean = value->boolean;
  } else if (value->kind == FEMU_RTDB_JSON_NUMBER) {
    out->kind = FEMU_RTDB_INDEX_NUMBER;
    out->number = value->number;
  } else if (value->kind == FEMU_RTDB_JSON_STRING) {
    out->kind = FEMU_RTDB_INDEX_STRING;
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
  if (!exists) {
    return false;
  }
  if (query->order == FEMU_RTDB_ORDER_PRIORITY) {
    index_of_priority(&info.priority, out);
  } else if (query->order == FEMU_RTDB_ORDER_VALUE) {
    index_of_node(&info, out);
  } else if (query->order == FEMU_RTDB_ORDER_CHILD) {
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

/* Whether `a` is dropped before `b`. */
static bool drops_first(const held_t *held, const candidate_t *a, const candidate_t *b) {
  return held->drop_sign * candidate_cmp(a, b) > 0;
}

static void heap_sift_up(held_t *held, size_t at) {
  while (at > 0U) {
    size_t parent = (at - 1U) / 2U;
    if (!drops_first(held, &held->items[at], &held->items[parent])) {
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
    size_t left = 2U * at + 1U;
    size_t right = left + 1U;
    if (left < held->count && drops_first(held, &held->items[left], &held->items[top])) {
      top = left;
    }
    if (right < held->count && drops_first(held, &held->items[right], &held->items[top])) {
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
  if (full && !drops_first(held, &held->items[0], &offered)) {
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
    size_t cap = held->cap == 0U ? 8U : held->cap * 2U;
    candidate_t *grown = NULL;
    if (cap <= SIZE_MAX / sizeof(*grown) && step_ok()) {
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
  femu_slice_t *keys = step_ok() ? (femu_slice_t *)malloc(held->count * sizeof(*keys)) : NULL;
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
  if (!femu_rtdb_tree_get(tree, path, &info) || !info.has_children ||
      (query->limit_kind != FEMU_RTDB_LIMIT_NONE && query->limit == 0U)) {
    return FEMU_RTDB_OK;
  }
  memset(&held, 0, sizeof(held));
  held.bounded = query->limit_kind != FEMU_RTDB_LIMIT_NONE;
  held.limit = (size_t)query->limit;
  held.drop_sign = query->limit_kind == FEMU_RTDB_LIMIT_LAST ? -1 : 1;
  bool first_by_key = query->order == FEMU_RTDB_ORDER_KEY && query->limit_kind == FEMU_RTDB_LIMIT_FIRST;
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
