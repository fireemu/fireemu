/* Multi-path updates over REST (RTDB-6): see femu_rtdb_update.h. Everything here allocates from the request's arena,
 * so the request's memory bound covers an update of any number of entries. */

#include "femu_rtbdata_merge.h"
#include "femu_rtbdata_merge_sort.h"
#include "femu_rtbdata_resolve.h"
#include "femu_rtbdata_update.h"
#include "femu_rtbdata_tree_values.h"
#include "femu_rtbdata_members.h"
#include "femu_rtdb_path_scan.h"
#include "femu_rtdb_sorted.h"
#include "femu_rtdb_update.h"

#include <string.h>

#include "femu_rtdb_rest.h"
#include "femu_rtdb_server_value.h"

/* --- The entries of a body (rest.rs `patch_entries`) --- */

/* The index of the member `key` of `object` (its members sorted by their bytes), or `object->count`. */
static size_t member_index(const femu_rtdb_json_t *object, femu_slice_t key) {
  size_t lo = 0U, hi = object->count;
  while (lo < hi) {
    size_t mid = femu_rtdb_bisect_mid(lo, hi);
    const femu_rtdb_member_t *member = &object->members[mid];
    int c = femu_slice_cmp(femu_slice_from_bytes(member->key, member->key_len), key);
    if (c == 0) {
      return mid;
    }
    size_t next_lo = femu_rtdb_bisect_lo(lo, hi, c);
    hi = femu_rtdb_bisect_hi(lo, hi, c);
    lo = next_lo;
  }
  return object->count;
}

femu_rtdb_patch_err_t femu_rtdb_patch_entries(const femu_rtdb_json_t *body, const femu_rtdb_json_key_at_t *order,
                                              size_t order_count, const femu_rtdb_limits_t *limits,
                                              femu_arena_t *arena, femu_rtdb_patch_entry_t **out, size_t *count) {
  *out = NULL;
  *count = 0U;
  if (body == NULL || body->kind != FEMU_RTDB_JSON_OBJECT) {
    return FEMU_RTDB_PATCH_REFUSED;
  }
  size_t slots = rtbdata_spare_slots(body->count, SIZE_MAX);
  if (slots == 0U) return FEMU_RTDB_PATCH_OOM;
  femu_rtdb_patch_entry_t *entries = (femu_rtdb_patch_entry_t *)femu_arena_calloc(arena, slots, sizeof(*entries));
  bool *taken = (bool *)femu_arena_calloc(arena, slots, sizeof(*taken));
  if (entries == NULL || taken == NULL) {
    return FEMU_RTDB_PATCH_OOM;
  }
  size_t n = 0U;
  /* The members in the order they were sent, a repeated key at its first place; then any the order missed. */
  for (size_t i = 0U; i < order_count; i++) {
    size_t at = member_index(body, femu_slice_from_bytes(order[i].key, order[i].key_len));
    if (rtbdata_update_take(taken, body->count, at)) {
      entries[n].key = femu_slice_from_bytes(body->members[at].key, body->members[at].key_len);
      entries[n++].value = body->members[at].value;
    }
  }
  for (size_t at = 0U; at < body->count; at++) {
    if (rtbdata_update_take(taken, body->count, at)) {
      entries[n].key = femu_slice_from_bytes(body->members[at].key, body->members[at].key_len);
      entries[n++].value = body->members[at].value;
    }
  }
  for (size_t i = 0U; i < n; i++) {
    femu_rtdb_path_t path;
    if (femu_rtdb_path_parse(entries[i].key.ptr, entries[i].key.len, limits, &path) != FEMU_RTDB_OK ||
        femu_rtdb_path_is_root(&path) || femu_rtdb_path_is_info(&path)) {
      return FEMU_RTDB_PATCH_REFUSED;
    }
  }
  *out = entries;
  *count = n;
  return FEMU_RTDB_PATCH_OK;
}

/* --- The order of a multi-path write (scala_map.rs `write_tree`) --- */

typedef struct {
  const femu_slice_t *const *keys;
  const size_t *depths;
  const uint64_t *rank; /* each entry's place in the Scala map of the raw texts */
  femu_arena_t *arena;
} gather_t;

/* Entries by their keys (a path before its descendants). Entries with the same keys stay in the order the sort got
 * them, which is by rank (the sort is stable and starts from the map order). */
static int entry_cmp(const gather_t *g, size_t a, size_t b) {
  size_t da = g->depths[a], db = g->depths[b];
  size_t common = femu_rtdb_sorted_common(da, db);
  for (size_t k = 0U; k < common; k++) {
    int c = femu_slice_cmp(g->keys[a][k], g->keys[b][k]);
    if (c != 0) {
      return c;
    }
  }
  return femu_rtdb_sorted_then(0, da, db);
}

typedef struct {
  size_t lo, hi; /* the range of sorted entries below one child */
  uint64_t first; /* the lowest rank in the group */
} group_t;

/* What a merge sort orders: entries by `entry_cmp` (`ctx` a gather_t), or groups by their first rank (`ctx` the
 * group_t array). A kind rather than a function pointer, so the CBMC harness sorts one order without the other. */
typedef enum { SORT_ENTRIES, SORT_GROUPS } sort_kind_t;

static bool sort_le(sort_kind_t kind, const void *ctx, size_t a, size_t b) {
  if (kind == SORT_ENTRIES) {
    return entry_cmp((const gather_t *)ctx, a, b) <= 0;
  }
  const group_t *groups = (const group_t *)ctx;
  return groups[a].first <= groups[b].first;
}

/* A stable bottom-up merge sort of `items` (`spare` holds as many) by `sort_le`. */
static void merge_sort(size_t *items, size_t *spare, size_t count, sort_kind_t kind, const void *ctx) {
  for (size_t width = 1U; width < count; width = rtbdata_merge_width(width, count)) {
    size_t lo = 0U;
    while (lo < count) {
      size_t mid;
      size_t hi = rtbdata_merge_runs(lo, width, count, &mid);
      size_t i = lo, j = mid;
      while (i < mid || j < hi) {
        bool left_first = i < mid && j < hi && sort_le(kind, ctx, items[i], items[j]);
        size_t at;
        size_t from = rtbdata_merge_step(mid, hi, left_first, &i, &j, &at);
        spare[at] = items[from];
      }
      lo = hi;
    }
    memcpy(items, spare, count * sizeof(*items));
  }
}

/* Fills `node` from the sorted entries `idx[lo..hi)`, which share their first `depth` keys. */
static bool gather(const gather_t *g, const size_t *idx, size_t lo, size_t hi, size_t depth, femu_rtdb_write_node_t *node) {
  node->leaf = FEMU_RTDB_WRITE_NO_LEAF;
  node->children = NULL;
  node->count = 0U;
  size_t i = lo;
  /* The entries ending here come first, by rank: the first is the one the map keeps. */
  if (i < hi && g->depths[idx[i]] == depth) {
    node->leaf = idx[i];
  }
  while (i < hi && g->depths[idx[i]] == depth) {
    i++;
  }
  size_t groups_count = 0U;
  for (size_t j = i; j < hi; groups_count++) {
    size_t end = j + 1U;
    while (end < hi && femu_slice_eq(g->keys[idx[end]][depth], g->keys[idx[j]][depth])) {
      end++;
    }
    j = end;
  }
  if (groups_count == 0U) {
    return true;
  }
  size_t workspace = rtbdata_merge_workspace(groups_count, SIZE_MAX / sizeof(uint64_t));
  if (workspace == 0U) return false;
  group_t *groups = (group_t *)femu_arena_calloc(g->arena, groups_count, sizeof(*groups));
  uint64_t *firsts = (uint64_t *)femu_arena_calloc(g->arena, groups_count, sizeof(*firsts));
  uint64_t *by_first = (uint64_t *)femu_arena_calloc(g->arena, workspace, sizeof(*by_first));
  femu_slice_t *names = (femu_slice_t *)femu_arena_calloc(g->arena, groups_count, sizeof(*names));
  size_t *order = (size_t *)femu_arena_calloc(g->arena, groups_count, sizeof(*order));
  node->children = (femu_rtdb_write_node_t *)femu_arena_calloc(g->arena, groups_count, sizeof(*node->children));
  if (groups == NULL || firsts == NULL || by_first == NULL || names == NULL || order == NULL || node->children == NULL) {
    return false;
  }
  size_t at = 0U;
  for (size_t j = i; j < hi; at++) {
    size_t end = j;
    uint64_t first = UINT64_MAX;
    while (end < hi && femu_slice_eq(g->keys[idx[end]][depth], g->keys[idx[j]][depth])) {
      first = g->rank[idx[end]] < first ? g->rank[idx[end]] : first;
      end++;
    }
    groups[at].lo = j;
    groups[at].hi = end;
    groups[at].first = first;
    firsts[at] = first;
    by_first[at] = (uint64_t)at;
    j = end;
  }
  /* The children in the order the gathering made them, then in the order of a map of their keys. */
  rtbdata_merge_sort_keys(by_first, by_first + groups_count, firsts, groups_count, groups_count);
  for (size_t k = 0U; k < groups_count; k++) {
    names[k] = g->keys[idx[groups[(size_t)by_first[k]].lo]][depth];
  }
  if (!femu_rtdb_scala_order(names, groups_count, order)) {
    return false;
  }
  node->count = groups_count;
  for (size_t k = 0U; k < groups_count; k++) {
    const group_t *group = &groups[(size_t)by_first[order[k]]];
    femu_rtdb_write_node_t *child = &node->children[k];
    if (!gather(g, idx, group->lo, group->hi, depth + 1U, child)) {
      return false;
    }
    child->key = g->keys[idx[group->lo]][depth];
  }
  return true;
}

bool femu_rtdb_write_tree(const femu_slice_t *raw, const femu_slice_t *const *keys, const size_t *depths, size_t count,
                          femu_arena_t *arena, femu_rtdb_write_node_t *root) {
  memset(root, 0, sizeof(*root));
  root->leaf = FEMU_RTDB_WRITE_NO_LEAF;
  if (count == 0U) {
    return true;
  }
  size_t workspace = rtbdata_merge_workspace(count, SIZE_MAX / sizeof(size_t));
  if (workspace == 0U) return false;
  uint64_t *rank = (uint64_t *)femu_arena_calloc(arena, count, sizeof(*rank));
  size_t *idx = (size_t *)femu_arena_calloc(arena, workspace, sizeof(*idx));
  if (rank == NULL || idx == NULL || !femu_rtdb_scala_order(raw, count, idx)) {
    return false;
  }
  rtbdata_merge_rank(idx, rank, count);
  gather_t g = {keys, depths, rank, arena};
  /* `idx` holds the entries in map order, so equal paths keep it through the stable sort. */
  merge_sort(idx, idx + count, count, SORT_ENTRIES, &g);
  return gather(&g, idx, 0U, count, 0U, root);
}

static size_t visit(const femu_rtdb_write_node_t *node, size_t *order, size_t cap, size_t n) {
  if (n == cap) return n;
  size_t slot;
  if (rtbdata_update_emit(cap, node->leaf, FEMU_RTDB_WRITE_NO_LEAF, &n, &slot)) order[slot] = node->leaf;
  for (size_t i = 0U; i < node->count && n < cap; i++) {
    n = visit(&node->children[i], order, cap, n);
  }
  return n;
}

size_t femu_rtdb_write_order(const femu_rtdb_write_node_t *root, size_t *order, size_t cap) {
  return visit(root, order, cap, 0U);
}

/* --- Server values resolved as JSON (server_value.rs `resolve`) --- */

/* What a value resolves against: the node at `path` (`at_path`), or a stored priority read as a leaf, whose number is
 * `number` (NULL when it is no number, or when there is nothing). */
typedef struct {
  const femu_rtdb_tree_t *tree;
  femu_rtdb_path_t *path; /* the location being walked, extended and restored */
  int64_t now_millis;
  femu_arena_t *arena;
} resolve_t;

typedef struct {
  bool at_path;
  bool has_number;
  femu_rtdb_number_t number;
} existing_t;

static const existing_t k_nothing = {false, false, {false, 0, 0.0}};

/* `stored_priority` of the node at the walked path. */
static existing_t stored_priority(const resolve_t *r, const existing_t *existing) {
  femu_rtdb_node_info_t info;
  existing_t out = k_nothing;
  bool found = existing->at_path && femu_rtdb_tree_get(r->tree, r->path, &info);
  if (tree_existing_number(found, true, found && info.priority.kind == FEMU_RTDB_PRIORITY_NUMBER, false, false) == 1U) {
    out.has_number = true;
    out.number = info.priority.number;
  }
  return out;
}

/* The number a placeholder resolves against: a stored number leaf. */
static bool existing_number(const resolve_t *r, const existing_t *existing, femu_rtdb_number_t *out) {
  femu_rtdb_node_info_t info;
  if (!existing->at_path) {
    *out = existing->number;
    return existing->has_number;
  }
  bool found = femu_rtdb_tree_get(r->tree, r->path, &info);
  if (tree_existing_number(found, false, false, found && info.has_children,
                           found && !info.has_children && info.leaf.kind == FEMU_RTDB_LEAF_NUMBER) == 2U) {
    *out = info.leaf.number;
    return true;
  }
  return false;
}

static const femu_rtdb_json_t *find(const femu_rtdb_json_t *object, const char *name) {
  size_t at = member_index(object, femu_slice_from_cstr(name));
  return at < object->count ? object->members[at].value : NULL;
}

static femu_rtdb_err_t resolve_value(const resolve_t *r, const femu_rtdb_json_t *json, const existing_t *existing,
                                     size_t nesting, const femu_rtdb_json_t **out);

/* The value at the child `key` of the walked location. */
static femu_rtdb_err_t resolve_child(const resolve_t *r, const femu_rtdb_json_t *json, const existing_t *existing,
                                     const uint8_t *key, size_t key_len, size_t nesting, const femu_rtdb_json_t **out) {
  if (!existing->at_path) {
    return resolve_value(r, json, &k_nothing, nesting, out);
  }
  uint16_t len = r->path->len, depth = r->path->depth;
  bool walked = femu_rtdb_path_child(r->path, key, key_len, r->path) == FEMU_RTDB_OK;
  femu_rtdb_err_t err = resolve_value(r, json, walked ? existing : &k_nothing, nesting, out);
  r->path->len = len;
  r->path->depth = depth;
  return err;
}

static femu_rtdb_err_t resolve_placeholder(const resolve_t *r, const femu_rtdb_json_t *json, const existing_t *existing,
                                           size_t below, const femu_rtdb_json_t **out) {
  const femu_rtdb_json_t *sv = find(json, FEMU_RTDB_SERVER_VALUE_KEY);
  for (size_t i = 0U; i < json->count; i++) {
    if (!femu_rtdb_sv_sibling_allowed(json->members[i].key, json->members[i].key_len)) {
      return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
    }
  }
  femu_rtdb_sv_spec_t spec;
  femu_rtdb_sv_t parsed;
  memset(&spec, 0, sizeof(spec));
  spec.kind = sv->kind;
  spec.text = sv->text;
  spec.text_len = sv->text_len;
  if (sv->kind == FEMU_RTDB_JSON_OBJECT) {
    const femu_rtdb_json_t *increment = find(sv, "increment");
    spec.members = sv->count;
    spec.has_increment = increment != NULL;
    if (increment != NULL) {
      spec.increment_kind = increment->kind;
      spec.increment = increment->number;
    }
  }
  if (femu_rtdb_sv_parse(&spec, &parsed) != FEMU_RTDB_OK) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  femu_rtdb_number_t current;
  bool has_current = existing_number(r, existing, &current);
  femu_rtdb_json_t *value = (femu_rtdb_json_t *)femu_arena_calloc(r->arena, 1U, sizeof(*value));
  if (value == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  value->kind = FEMU_RTDB_JSON_NUMBER;
  value->number = femu_rtdb_sv_resolve(&parsed, has_current ? &current : NULL, r->now_millis);
  const femu_rtdb_json_t *priority = find(json, FEMU_RTDB_PRIORITY_KEY);
  if (priority == NULL) {
    *out = value;
    return FEMU_RTDB_OK;
  }
  /* `{".value": <resolved>, ".priority": <resolved against the stored priority>}`, its members in key order. */
  existing_t base = stored_priority(r, existing);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_calloc(r->arena, 2U, sizeof(*members));
  femu_rtdb_json_t *object = (femu_rtdb_json_t *)femu_arena_calloc(r->arena, 1U, sizeof(*object));
  if (members == NULL || object == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  femu_rtdb_err_t err = resolve_value(r, priority, &base, below, &members[0].value);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  members[0].key = (const uint8_t *)FEMU_RTDB_PRIORITY_KEY;
  members[0].key_len = strlen(FEMU_RTDB_PRIORITY_KEY);
  members[1].key = (const uint8_t *)FEMU_RTDB_VALUE_KEY;
  members[1].key_len = strlen(FEMU_RTDB_VALUE_KEY);
  members[1].value = value;
  object->kind = FEMU_RTDB_JSON_OBJECT;
  object->members = members;
  object->count = 2U;
  *out = object;
  return FEMU_RTDB_OK;
}

static femu_rtdb_err_t resolve_value(const resolve_t *r, const femu_rtdb_json_t *json, const existing_t *existing,
                                     size_t nesting, const femu_rtdb_json_t **out) {
  *out = json;
  size_t below;
  femu_rtdb_json_kind_t kind = nesting <= FEMU_RTDB_JSON_MAX_NESTING ? json->kind : FEMU_RTDB_JSON_NULL;
  rtbdata_resolve_kind_t action = rtbdata_resolve_kind(kind, nesting, FEMU_RTDB_JSON_MAX_NESTING, &below);
  if (action == RTB_RESOLVE_TOO_DEEP) return FEMU_RTDB_ERR_INVALID_DATA;
  if (action == RTB_RESOLVE_ARRAY) {
    const femu_rtdb_json_t **items = NULL;
    for (size_t i = 0U; i < json->count; i++) {
      uint8_t index[20] = {0};
      size_t len = tree_index_key((uint64_t)i, index);
      const femu_rtdb_json_t *item = NULL;
      femu_rtdb_err_t err = resolve_child(r, json->items[i], existing, index, len, below, &item);
      if (err != FEMU_RTDB_OK) {
        return err;
      }
      size_t bytes;
      rtbdata_copy_action_t change = rtbdata_resolve_copy(items != NULL, item != json->items[i], json->count,
                                                          sizeof(*items), SIZE_MAX, &bytes);
      if (change == RTB_COPY_TOO_LARGE) return FEMU_RTDB_ERR_OOM;
      if (change == RTB_COPY_SOURCE) {
        /* The first changed item: copy the array. */
        items = (const femu_rtdb_json_t **)femu_arena_calloc(r->arena, json->count, sizeof(*items));
        if (items == NULL) {
          return FEMU_RTDB_ERR_OOM;
        }
        memcpy((void *)items, json->items, bytes);
      }
      if (change != RTB_BORROW_SOURCE) {
        items[i] = item;
      }
    }
    if (items != NULL) {
      femu_rtdb_json_t *copy = (femu_rtdb_json_t *)femu_arena_calloc(r->arena, 1U, sizeof(*copy));
      if (copy == NULL) {
        return FEMU_RTDB_ERR_OOM;
      }
      *copy = *json;
      copy->items = items;
      *out = copy;
    }
    return FEMU_RTDB_OK;
  }
  if (action == RTB_RESOLVE_SCALAR) {
    return FEMU_RTDB_OK;
  }
  if (find(json, FEMU_RTDB_SERVER_VALUE_KEY) != NULL) {
    return resolve_placeholder(r, json, existing, below, out);
  }
  femu_rtdb_member_t *members = NULL;
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_member_t *member = &json->members[i];
    rtbdata_member_t name = rtbdata_member_name(member->key, member->key_len);
    const femu_rtdb_json_t *value = NULL;
    femu_rtdb_err_t err;
    if (name == RTB_MEMBER_VALUE) {
      /* `.value` stands for the location itself, `.priority` for its stored priority. */
      err = resolve_value(r, member->value, existing, below, &value);
    } else if (name == RTB_MEMBER_PRIORITY) {
      existing_t base = stored_priority(r, existing);
      err = resolve_value(r, member->value, &base, below, &value);
    } else {
      err = resolve_child(r, member->value, existing, member->key, member->key_len, below, &value);
    }
    if (err != FEMU_RTDB_OK) {
      return err;
    }
    size_t bytes;
    rtbdata_copy_action_t change = rtbdata_resolve_copy(members != NULL, value != member->value, json->count,
                                                        sizeof(*members), SIZE_MAX, &bytes);
    if (change == RTB_COPY_TOO_LARGE) return FEMU_RTDB_ERR_OOM;
    if (change == RTB_COPY_SOURCE) {
      members = (femu_rtdb_member_t *)femu_arena_calloc(r->arena, json->count, sizeof(*members));
      if (members == NULL) {
        return FEMU_RTDB_ERR_OOM;
      }
      memcpy(members, json->members, bytes);
    }
    if (change != RTB_BORROW_SOURCE) {
      members[i].value = value;
    }
  }
  if (members != NULL) {
    femu_rtdb_json_t *copy = (femu_rtdb_json_t *)femu_arena_calloc(r->arena, 1U, sizeof(*copy));
    if (copy == NULL) {
      return FEMU_RTDB_ERR_OOM;
    }
    *copy = *json;
    copy->members = members;
    *out = copy;
  }
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_json_resolve(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *at,
                                       const femu_rtdb_json_t *value, int64_t now_millis, femu_arena_t *arena,
                                       const femu_rtdb_json_t **out) {
  femu_rtdb_path_t walked = *at;
  resolve_t r = {tree, &walked, now_millis, arena};
  existing_t existing = {true, false, {false, 0, 0.0}};
  if (femu_rtdb_path_is_priority(at)) {
    /* The stored priority of the parent, read as a leaf. */
    (void)femu_rtdb_path_parent(at, &walked);
    existing = stored_priority(&r, &existing);
  }
  return resolve_value(&r, value, &existing, 0U, out);
}

/* --- The echo of a PATCH (rest.rs `patch_echo`) --- */

size_t femu_rtdb_keys_after(const uint8_t *text, size_t len, size_t skip, femu_slice_t *out, size_t cap) {
  if (len == 0U || cap == 0U) return 0U;
  size_t start = 0U, written = 0U;
  for (size_t key = 0U;; key++) {
    size_t end = femu_rtdb_path_segment_end(text, len, start);
    size_t at;
    if (rtbdata_update_segment(key, skip, cap, &written, &at)) {
      out[at] = femu_slice_from_bytes(text + start, end - start);
    }
    if (end == len || written == cap) break;
    start = end + 1U;
  }
  return written;
}

static bool echo_node(const femu_rtdb_write_node_t *node, const femu_rtdb_json_t *const *values, femu_arena_t *arena,
                      femu_rtdb_json_ordered_t *out) {
  memset(out, 0, sizeof(*out));
  rtbdata_echo_kind_t shape = rtbdata_echo_kind(node->leaf, FEMU_RTDB_WRITE_NO_LEAF, node->count,
                                                SIZE_MAX / sizeof(femu_rtdb_json_ordered_member_t),
                                                SIZE_MAX / sizeof(femu_rtdb_json_ordered_t));
  if (shape == RTB_ECHO_VALUE) {
    out->value = values[node->leaf];
    return true;
  }
  if (shape == RTB_ECHO_EMPTY) return true;
  if (shape == RTB_ECHO_TOO_LARGE) return false;
  femu_rtdb_json_ordered_member_t *members =
    (femu_rtdb_json_ordered_member_t *)femu_arena_calloc(arena, node->count, sizeof(*members));
  femu_rtdb_json_ordered_t *children = (femu_rtdb_json_ordered_t *)femu_arena_calloc(arena, node->count, sizeof(*children));
  if (members == NULL || children == NULL) {
    return false;
  }
  for (size_t i = 0U; i < node->count; i++) {
    if (!echo_node(&node->children[i], values, arena, &children[i])) {
      return false;
    }
    members[i].key = node->children[i].key.ptr;
    members[i].key_len = node->children[i].key.len;
    members[i].value = &children[i];
  }
  out->members = members;
  out->count = node->count;
  return true;
}

static const femu_rtdb_json_t k_null = {.kind = FEMU_RTDB_JSON_NULL};

bool femu_rtdb_patch_echo(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *base, const femu_rtdb_patch_entry_t *entries,
                          const femu_rtdb_path_t *const *paths, size_t count, int64_t now_millis, femu_arena_t *arena,
                          femu_rtdb_json_ordered_t *out) {
  size_t slots = rtbdata_spare_slots(count, SIZE_MAX);
  if (slots == 0U) return false;
  const femu_rtdb_json_t **values = (const femu_rtdb_json_t **)femu_arena_calloc(arena, slots, sizeof(*values));
  femu_slice_t *raw = (femu_slice_t *)femu_arena_calloc(arena, slots, sizeof(*raw));
  const femu_slice_t **keys = (const femu_slice_t **)femu_arena_calloc(arena, slots, sizeof(*keys));
  size_t *depths = (size_t *)femu_arena_calloc(arena, slots, sizeof(*depths));
  if (values == NULL || raw == NULL || keys == NULL || depths == NULL) {
    return false;
  }
  size_t skip = femu_rtdb_path_depth(base);
  for (size_t i = 0U; i < count; i++) {
    femu_rtdb_err_t err = femu_rtdb_json_resolve(tree, paths[i], entries[i].value, now_millis, arena, &values[i]);
    if (err == FEMU_RTDB_ERR_OOM) {
      return false;
    }
    if (err != FEMU_RTDB_OK) {
      values[i] = &k_null;
    }
    raw[i] = entries[i].key;
    /* The entry's keys below the base: the joined path's keys after the base's. */
    const femu_rtdb_path_t *path = paths[i];
    size_t below;
    size_t key_slots = rtbdata_update_below(path->depth, skip, SIZE_MAX, &below);
    if (key_slots == 0U) return false;
    femu_slice_t *list = (femu_slice_t *)femu_arena_calloc(arena, key_slots, sizeof(*list));
    if (list == NULL) {
      return false;
    }
    depths[i] = femu_rtdb_keys_after(path->text, path->len, skip, list, below);
    keys[i] = list;
  }
  femu_rtdb_write_node_t root;
  return femu_rtdb_write_tree(raw, keys, depths, count, arena, &root) && echo_node(&root, values, arena, out);
}
