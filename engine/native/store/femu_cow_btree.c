#include "femu_cow_btree.h"
#include "femu_ref.h"
#ifndef C2PULSE
#include "femu_btree_prefix.h"
#include "femu_btree_search.h"
#include "femu_btree_slots.h"
#endif

#include <stdlib.h>
#include <string.h>

bool femu_btree_is_valid_snap_name(_array const uint8_t *name, size_t len)
{
  if (len == 0U || len > FEMU_BTREE_MAX_SNAP_NAME_LEN) {
    return false;
  }
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && name._length == len)
    _invariant(_forall(size_t k, k < i ==> FEMU_BTREE_SNAP_NAME_BYTE(name[k])))
    _decreases(len - i)
  {
    uint8_t c = name[i];
    bool ok = (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) ||
              (c >= 48U && c <= 57U) || c == 46U || c == 95U || c == 45U;
    if (!ok) {
      return false;
    }
    i = i + 1U;
  }
  return true;
}

uint32_t femu_btree_prefix_lower_bound(_array const uint64_t *prefixes,
                                       uint32_t count,
                                       uint64_t target)
  _requires(prefixes._length == count)
  _ensures(return <= count)
  _ensures(return > 0U ==> prefixes[return - 1U] < target)
  _ensures(return < count ==> prefixes[return] >= target)
{
  uint32_t lo = 0U;
  uint32_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count)
    _invariant(lo > 0U ==> prefixes[lo - 1U] < target)
    _invariant(hi < count ==> prefixes[hi] >= target)
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    if (prefixes[mid] < target) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/* Copy the `c` prefixes of `src` into `dst` with `pfx` inserted at `idx` (a node gaining a key). */
static void btree_prefixes_insert(_array uint64_t *dst, _array const uint64_t *src, uint32_t c, uint32_t idx,
                                  uint64_t pfx)
  _requires(idx <= c && c < dst._length && c <= src._length)
  _ensures(_forall(size_t k, k < idx ==> dst[k] == src[k]))
  _ensures(dst[idx] == pfx)
  _ensures(_forall(size_t k, (k > idx && k <= c) ==> dst[k] == src[k - 1]))
  _ensures(_forall(size_t k, (k > c && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  uint32_t i = 0U;
  while (i < idx)
    _invariant(i <= idx && idx <= c && c < dst._length && c <= src._length)
    _invariant(_forall(size_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(size_t k, (k >= i && k < dst._length) ==> dst[k] == _old(dst[k])))
  {
    dst[i] = src[i];
    i = i + 1U;
  }
  dst[idx] = pfx;
  uint32_t j = idx;
  while (j < c)
    _invariant(idx <= j && j <= c && c < dst._length && c <= src._length)
    _invariant(_forall(size_t k, k < idx ==> dst[k] == src[k]))
    _invariant(dst[idx] == pfx)
    _invariant(_forall(size_t k, (k > idx && k <= j) ==> dst[k] == src[k - 1]))
    _invariant(_forall(size_t k, (k > j && k < dst._length) ==> dst[k] == _old(dst[k])))
  {
    dst[j + 1U] = src[j];
    j = j + 1U;
  }
}

/* Where a full node that gained one item (FEMU_BTREE_MAX_KEYS + 1 of them) splits: the left node keeps the first
 * `return` items; a leaf's right node keeps the rest, an internal node's right node all but the separator that
 * moves up. Both halves hold at least FEMU_BTREE_MIN_KEYS items and fit in a node. */
static uint32_t btree_split_mid(uint32_t total)
  _requires(total == FEMU_BTREE_MAX_KEYS + 1U)
  _ensures(return == total / 2U)
  _ensures(return >= FEMU_BTREE_MIN_KEYS && return <= FEMU_BTREE_MAX_KEYS)
  _ensures(total - return - 1U >= FEMU_BTREE_MIN_KEYS && total - return <= FEMU_BTREE_MAX_KEYS)
{
  return total / 2U;
}

/* How an underfull child `ci` of a parent with `pcount` keys is repaired: 0 borrow from the left sibling, 1 borrow
 * from the right sibling, 2 merge. `left`/`right` are the sibling key counts (any value when the sibling is absent). */
static uint8_t btree_rebalance_plan(uint32_t ci, uint32_t pcount, uint32_t left, uint32_t right)
  _ensures(return <= 2)
  _ensures((return == 0) == (ci > 0 && left > FEMU_BTREE_MIN_KEYS))
  _ensures((return == 1) == (!(ci > 0 && left > FEMU_BTREE_MIN_KEYS) && ci < pcount && right > FEMU_BTREE_MIN_KEYS))
{
  if (ci > 0U && left > FEMU_BTREE_MIN_KEYS) return 0U;
  if (ci < pcount && right > FEMU_BTREE_MIN_KEYS) return 1U;
  return 2U;
}

/* The separator a merge uses: the child merges with its left sibling, or the first child with its right one. */
static uint32_t btree_merge_separator(uint32_t ci)
  _ensures(ci > 0 ==> return + 1 == ci)
  _ensures(ci == 0 ==> return == 0)
{
  if (ci > 0U) return ci - 1U;
  return 0U;
}

/* A node with fewer than FEMU_BTREE_MIN_KEYS keys must be rebalanced. */
static bool btree_underfull(uint32_t count)
  _ensures(return == (count < FEMU_BTREE_MIN_KEYS))
{
  return count < FEMU_BTREE_MIN_KEYS;
}

/* Where item `j` of a node that lost item `idx` comes from in the old node. */
static uint32_t btree_removed_source(uint32_t j, uint32_t idx)
  _requires(j < 4294967295)
  _ensures(j < idx ==> return == j)
  _ensures(j >= idx ==> return == j + 1)
{
  if (j < idx) return j;
  return j + 1U;
}

/* The number of child pointers of a node with `count` keys. */
static uint32_t btree_child_slots(bool leaf, uint32_t count)
  _requires(count < 4294967295)
  _ensures(leaf ==> return == 0)
  _ensures(!leaf ==> return == count + 1)
{
  if (leaf) return 0U;
  return count + 1U;
}

/* Whether a cursor frame at `idx` of a node with `count` keys can move one step within the node: forward to the next
 * key of a leaf or the next child of an internal node, backward to the previous key or child. */
static bool btree_frame_step(bool forward, bool leaf, uint32_t idx, uint32_t count)
  _ensures(return == (forward ? (leaf ? idx + 1 < count : idx < count) : idx > 0))
{
  if (!forward) return idx > 0U;
  if (leaf) return idx < count && count - idx > 1U;
  return idx < count;
}

/* The first unused snapshot slot, or `n` when all are used. */
static size_t btree_first_free(_array const bool *used, size_t n)
  _requires(used._length == n)
  _ensures(return <= n)
  _ensures(return < n ==> !used[return])
  _ensures(_forall(size_t k, k < return ==> used[k]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(used._length == n && i <= n)
    _invariant(_forall(size_t k, k < i ==> used[k]))
    _decreases(n - i)
  {
    if (!used[i]) return i;
    i = i + 1U;
  }
  return n;
}

#ifndef C2PULSE

_Static_assert(FEMU_BTREE_MAX_KEYS >= 2U && (FEMU_BTREE_MAX_KEYS % 2U) == 0U &&
                   FEMU_BTREE_MAX_KEYS <= 64U,
               "FEMU_BTREE_MAX_KEYS must be an even integer in [2..64]");
_Static_assert(FEMU_BTREE_MAX_HEIGHT >= 1U && FEMU_BTREE_MAX_HEIGHT <= 31U,
               "FEMU_BTREE_MAX_HEIGHT must be in [1..31]");
_Static_assert(FEMU_BTREE_MAX_SNAPSHOTS >= 1U, "FEMU_BTREE_MAX_SNAPSHOTS must be >= 1");
_Static_assert(FEMU_BTREE_MAX_SNAP_NAME_LEN >= 1U && FEMU_BTREE_MAX_SNAP_NAME_LEN <= 64U,
               "FEMU_BTREE_MAX_SNAP_NAME_LEN must be in [1..64]");

struct femu_btree_kv {
  femu_ref_t refs;
  uint32_t key_len;
  uint32_t val_len;
  uint64_t key_prefix_be;
  femu_btree_attachment_t *attachment;
  uint8_t *bytes; /* Pointer (not FAM) so CBMC 6.11 object flattening handles variable sizes cleanly */
};

struct femu_btree_node {
  femu_ref_t refs;
  uint16_t count;
  uint8_t is_leaf;
  uint8_t height;
  /* Every key of the node starts with the same `prefix_len` bytes, which the order of the entries need not look at:
   * `prefixes[i]` holds the eight bytes of `keys[i]` that follow them, and `prefix_tail` the last eight of the shared
   * bytes when there are that many. The shared prefix is the longest one when a node is built; removing a key keeps it. */
  uint32_t prefix_len;
  uint64_t prefix_tail;
  uint64_t prefixes[FEMU_BTREE_MAX_KEYS];
  femu_btree_kv_t *keys[FEMU_BTREE_MAX_KEYS];
  femu_btree_node_t *children[FEMU_BTREE_MAX_KEYS + 1U];
  /* Cached subtree weights: slot 0 = default byte sum (weight == NULL), slot 1 = Storage quota.
   * Encoded via femu_weight_encode (0 = uncached; UINT64_MAX is never cached). Immutable once shared. */
  femu_atomic_weight_t weight_cache[2];
};

static inline femu_slice_t kv_key_slice(const femu_btree_kv_t *kv) {
  return femu_slice_from_bytes(kv->bytes, (size_t)kv->key_len);
}

static inline femu_slice_t kv_val_slice(const femu_btree_kv_t *kv) {
  return femu_slice_from_bytes(
      kv->bytes == NULL ? NULL : (kv->bytes + kv->key_len), (size_t)kv->val_len);
}

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
static _Atomic size_t g_femu_btree_live_nodes = 0U;
static _Atomic size_t g_femu_btree_live_kvs = 0U;
size_t femu_btree_debug_live_nodes(void) { return atomic_load_explicit(&g_femu_btree_live_nodes, memory_order_relaxed); }
size_t femu_btree_debug_live_kvs(void) { return atomic_load_explicit(&g_femu_btree_live_kvs, memory_order_relaxed); }
#endif

static femu_btree_kv_t *kv_alloc(femu_slice_t key, femu_slice_t val, femu_btree_attachment_t *attachment) {
  if (key.len > (size_t)UINT32_MAX || val.len > (size_t)UINT32_MAX) {
    return NULL;
  }
  if (key.len > SIZE_MAX - val.len) {
    return NULL;
  }
  size_t total = key.len + val.len;
  femu_btree_kv_t *kv = (femu_btree_kv_t *)malloc(sizeof(femu_btree_kv_t));
  if (kv == NULL) {
    return NULL;
  }
  uint8_t *buf = NULL;
  if (total > 0U) {
    buf = (uint8_t *)malloc(total);
    if (buf == NULL) {
      free(kv);
      return NULL;
    }
    if (key.len > 0U) {
      memcpy(buf, key.ptr, key.len);
    }
    if (val.len > 0U) {
      memcpy(buf + key.len, val.ptr, val.len);
    }
  }
  femu_ref_init(&kv->refs, 1U);
  kv->key_len = (uint32_t)key.len;
  kv->val_len = (uint32_t)val.len;
  kv->key_prefix_be =
      key.len == 0U ? 0ULL : femu_btree_key_prefix_be64(key.ptr, key.len);
  kv->bytes = buf;
  kv->attachment = attachment;
  if (attachment != NULL) attachment->retain(attachment);
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
  atomic_fetch_add_explicit(&g_femu_btree_live_kvs, 1U, memory_order_relaxed);
#endif
  return kv;
}

static inline femu_btree_kv_t *kv_retain_mode(femu_btree_kv_t *kv, bool shared) {
  if (kv != NULL) {
    femu_ref_retain_mode(&kv->refs, shared);
  }
  return kv;
}

static inline femu_btree_kv_t *kv_retain(femu_btree_kv_t *kv) {
  return kv_retain_mode(kv, g_femu_mt_shared);
}

/* A routing separator may outlive the leaf value whose key it copied. Keep only the
 * key when that value owns external data. */
static femu_btree_kv_t *kv_separator(femu_btree_kv_t *kv) {
  if (kv->attachment == NULL) return kv_retain(kv);
  return kv_alloc(kv_key_slice(kv), (femu_slice_t){0}, NULL);
}

static inline void kv_release_mode(femu_btree_kv_t *kv, bool shared) {
  if (kv == NULL) {
    return;
  }
  if (!femu_ref_release_mode(&kv->refs, shared)) {
    return;
  }
  if (kv->attachment != NULL) kv->attachment->release(kv->attachment);
  free(kv->bytes);
  free(kv);
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
  atomic_fetch_sub_explicit(&g_femu_btree_live_kvs, 1U, memory_order_relaxed);
#endif
}

static void kv_release(femu_btree_kv_t *kv) {
  kv_release_mode(kv, g_femu_mt_shared);
}

static femu_btree_node_t *node_alloc(bool is_leaf, uint8_t height) {
  femu_btree_node_t *n = (femu_btree_node_t *)malloc(sizeof(femu_btree_node_t));
  if (n == NULL) {
    return NULL;
  }
  memset(n, 0, sizeof(*n));
  femu_ref_init(&n->refs, 1U);
  n->count = 0U;
  n->is_leaf = is_leaf ? 1U : 0U;
  n->height = height;
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
  atomic_fetch_add_explicit(&g_femu_btree_live_nodes, 1U, memory_order_relaxed);
#endif
  return n;
}

static inline femu_btree_node_t *node_retain_mode(femu_btree_node_t *n, bool shared) {
  if (n != NULL) {
    femu_ref_retain_mode(&n->refs, shared);
  }
  return n;
}

static inline femu_btree_node_t *node_retain(femu_btree_node_t *n) {
  return node_retain_mode(n, g_femu_mt_shared);
}

typedef struct {
  femu_btree_node_t *node;
  uint32_t next_child;
} release_frame_t;

static void node_release(femu_btree_node_t *root_n) {
  if (root_n == NULL) {
    return;
  }
  bool shared = g_femu_mt_shared;
  if (!femu_ref_release_mode(&root_n->refs, shared)) {
    return;
  }
  /* O(FEMU_BTREE_MAX_HEIGHT) post-order cursor stack (<= 512 B even if MAX_KEYS == 4096) */
  release_frame_t stack[FEMU_BTREE_MAX_HEIGHT + 1U];
  uint32_t sp = 0U;
  stack[sp].node = root_n;
  stack[sp].next_child = 0U;
  sp += 1U;

  while (sp > 0U) {
    release_frame_t *top = &stack[sp - 1U];
    femu_btree_node_t *n = top->node;
    uint32_t c = (uint32_t)n->count;
    if (!n->is_leaf && top->next_child <= c) {
      femu_btree_node_t *ch = n->children[top->next_child];
      top->next_child += 1U;
      if (ch != NULL) {
        if (femu_ref_release_mode(&ch->refs, shared)) {
          stack[sp].node = ch;
          stack[sp].next_child = 0U;
          sp += 1U;
        }
      }
      continue;
    }
    for (uint32_t i = 0U; i < c; i++) {
      kv_release_mode(n->keys[i], shared);
    }
    free(n);
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
    atomic_fetch_sub_explicit(&g_femu_btree_live_nodes, 1U, memory_order_relaxed);
#endif
    sp -= 1U;
  }
}

/* Measure the shared prefix of `n` again from its keys, which are in order: the first and the last share what all do. */
static void node_measure_prefix(femu_btree_node_t *n) {
  uint32_t c = (uint32_t)n->count;
  if (c == 0U) {
    n->prefix_len = 0U;
    return;
  }
  const femu_btree_kv_t *first = n->keys[0U];
  const femu_btree_kv_t *last = n->keys[c - 1U];
  size_t shared = first->key_len == 0U || last->key_len == 0U
                      ? 0U
                      : femu_btree_common_prefix_len(first->bytes, first->key_len, last->bytes, last->key_len);
  n->prefix_len = (uint32_t)shared;
  if (shared >= 8U) {
    n->prefix_tail = femu_btree_key_word(first->bytes, first->key_len, shared - 8U);
  }
  for (uint32_t i = 0U; i < c; i++) {
    const femu_btree_kv_t *kv = n->keys[i];
    n->prefixes[i] = shared == 0U ? kv->key_prefix_be : femu_btree_key_word(kv->bytes, kv->key_len, shared);
  }
}

static inline femu_btree_node_t *node_clone_shallow_impl(const femu_btree_node_t *src, bool shared) {
  femu_btree_node_t *dst = node_alloc(src->is_leaf != 0U, src->height);
  if (dst == NULL) {
    return NULL;
  }
  uint32_t c = (uint32_t)src->count;
  dst->count = src->count;
  dst->prefix_len = src->prefix_len;
  dst->prefix_tail = src->prefix_tail;
  femu_btree_prefixes_copy(dst->prefixes, src->prefixes, c);
  for (uint32_t i = 0U; i < c; i++) {
    dst->keys[i] = kv_retain_mode(src->keys[i], shared);
  }
  uint32_t slots = btree_child_slots(src->is_leaf != 0U, c);
  for (uint32_t i = 0U; i < slots; i++) {
    dst->children[i] = node_retain_mode(src->children[i], shared);
  }
  return dst;
}

static femu_btree_node_t *node_clone_shallow(const femu_btree_node_t *src) {
  if (g_femu_mt_shared) {
    return node_clone_shallow_impl(src, true);
  }
  return node_clone_shallow_impl(src, false);
}

typedef struct {
  uint32_t slot;   /* First key at or after the target */
  uint32_t child;  /* First key after the target: the child of an internal node that covers it */
  uint32_t shared; /* Leading bytes the target shares with every key here, at most `prefix_len` */
  bool exact;      /* `slot` holds the target */
} node_hit_t;

/* Find `target` in `n`. `known` is how many leading bytes the target is known to share with every key under `n`, and
 * is updated for the child the target belongs to (0 at the root is always right). */
static node_hit_t node_search(const femu_btree_node_t *n, femu_slice_t target, uint32_t *known) {
  uint32_t count = (uint32_t)n->count;
  uint32_t shared = n->prefix_len;
  node_hit_t hit = {.slot = 0U, .child = 0U, .shared = shared, .exact = false};
  if (shared > *known && !femu_btree_tail_matches(target.ptr, target.len, *known, shared, n->prefix_tail)) {
    const femu_btree_kv_t *first = n->keys[0U];
    size_t at = *known;
    if (target.len >= shared && memcmp(target.ptr + at, first->bytes + at, shared - at) == 0) {
      at = shared;
    } else if (target.len > at) {
      at += femu_btree_common_prefix_len(target.ptr + at, target.len - at, first->bytes + at, shared - at);
    }
    if (at < shared) {
      /* The target leaves the shared bytes, so it lies before or after the whole node. */
      hit.shared = (uint32_t)at;
      hit.slot = femu_btree_target_before(target.ptr, target.len, first->bytes, first->key_len, at) ? 0U : count;
      hit.child = hit.slot;
      return hit;
    }
  }
  uint64_t pfx = target.len == 0U ? 0ULL : femu_btree_key_word(target.ptr, target.len, shared);
  uint32_t hi = 0U;
  uint32_t lo = femu_btree_prefix_span(n->prefixes, count, pfx, &hi);
  while (lo < hi) {
    const femu_btree_kv_t *kv = n->keys[lo + ((hi - lo) >> 1U)];
    int cmp = shared == 0U ? femu_slice_cmp(kv_key_slice(kv), target)
                           : femu_slice_cmp(femu_slice_from_bytes(kv->bytes + shared, kv->key_len - shared),
                                            femu_slice_from_bytes(target.ptr + shared, target.len - shared));
    uint32_t next_lo = 0U;
    uint32_t next_hi = 0U;
    hit.exact = femu_btree_leaf_bsearch_step(lo, hi, (int32_t)cmp, &next_lo, &next_hi);
    lo = next_lo;
    hi = next_hi;
  }
  hit.slot = lo;
  hit.child = femu_btree_bound_slot(lo, hit.exact, true);
  *known = femu_btree_child_known(*known, shared, hit.child, count);
  return hit;
}

static uint64_t node_weight(femu_btree_node_t *n, uint64_t (*weight)(femu_slice_t key, femu_slice_t val), uint8_t slot) {
  uint64_t cached = 0U;
  if (slot < 2U && femu_weight_cache_load(&n->weight_cache[slot], &cached)) return cached;
  uint64_t sum = 0U;
  uint32_t c = (uint32_t)n->count;
  if (n->is_leaf) {
    for (uint32_t i = 0U; i < c; i++) {
      const femu_btree_kv_t *kv = n->keys[i];
      uint64_t bytes = weight ? weight(kv_key_slice(kv), kv_val_slice(kv))
                              : femu_btree_sat_add(kv->key_len, kv->val_len);
      sum = femu_btree_sat_add(sum, bytes);
    }
  } else {
    for (uint32_t i = 0U; i <= c; i++) sum = femu_btree_sat_add(sum, node_weight(n->children[i], weight, slot));
  }
  if (slot < 2U) femu_weight_cache_store(&n->weight_cache[slot], sum);
  return sum;
}

uint64_t femu_btree_weight_sum_slot(const femu_cow_btree_t *tree,
                                    uint64_t (*weight)(femu_slice_t key, femu_slice_t val),
                                    uint8_t slot) {
  /* The cache lives in the nodes as single-word idempotent atomics (UINT64_MAX left uncached). */
  return tree->root == NULL ? 0U : node_weight(tree->root, weight, slot);
}

uint64_t femu_btree_weight_sum(const femu_cow_btree_t *tree, uint64_t (*weight)(femu_slice_t key, femu_slice_t val)) {
  uint8_t slot = weight == NULL ? 0U : 2U;
  return femu_btree_weight_sum_slot(tree, weight, slot);
}

void femu_btree_init(femu_cow_btree_t *tree) {
  if (tree == NULL) {
    return;
  }
  memset(tree, 0, sizeof(*tree));
}

void femu_btree_destroy(femu_cow_btree_t *tree) {
  if (tree == NULL) {
    return;
  }
  node_release(tree->root);
  node_release(tree->baseline_root);
  for (uint32_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (tree->snapshots[i].valid) {
      node_release(tree->snapshots[i].root);
    }
  }
  memset(tree, 0, sizeof(*tree));
}

bool femu_btree_get_attached(const femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t *out_val,
                              femu_btree_attachment_t **out_attachment) {
  if (tree == NULL || tree->root == NULL || !femu_btree_slice_ok(key.ptr != NULL, key.len)) {
    return false;
  }
  const femu_btree_node_t *cur = tree->root;
  uint32_t known = 0U;
  while (!cur->is_leaf) {
    cur = cur->children[node_search(cur, key, &known).child];
  }
  node_hit_t hit = node_search(cur, key, &known);
  if (!hit.exact) {
    return false;
  }
  if (out_val != NULL) {
    *out_val = kv_val_slice(cur->keys[hit.slot]);
  }
  if (out_attachment != NULL) *out_attachment = cur->keys[hit.slot]->attachment;
  return true;
}

bool femu_btree_get(const femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t *out_val) {
  return femu_btree_get_attached(tree, key, out_val, NULL);
}

typedef struct {
  femu_btree_node_t *left;  /* New replacement node (`refcount == 1`) */
  femu_btree_node_t *right; /* Non-NULL iff node split (`refcount == 1`) */
  femu_btree_kv_t *sep;     /* Non-NULL iff `right != NULL` (`refcount` owned by split result) */
} cow_insert_res_t;

static femu_store_err_t upsert_cow_rec(const femu_btree_node_t *cur,
                                       femu_btree_kv_t *new_kv,
                                       femu_slice_t key,
                                       uint32_t known,
                                       bool *out_inserted_new,
                                       cow_insert_res_t *out) {
  memset(out, 0, sizeof(*out));
  node_hit_t hit = node_search(cur, key, &known);
  if (cur->is_leaf) {
    uint32_t idx = hit.slot;
    uint32_t c = (uint32_t)cur->count;
    if (hit.exact) {
      femu_btree_node_t *leaf = node_clone_shallow(cur);
      if (leaf == NULL) {
        return FEMU_STORE_ERR_OOM;
      }
      kv_release(leaf->keys[idx]);
      leaf->keys[idx] = kv_retain(new_kv);
      *out_inserted_new = false;
      out->left = leaf;
      return FEMU_STORE_OK;
    }

    *out_inserted_new = true;
    if (c < FEMU_BTREE_MAX_KEYS) {
      femu_btree_node_t *leaf = node_alloc(true, 1U);
      if (leaf == NULL) {
        return FEMU_STORE_ERR_OOM;
      }
      leaf->count = (uint16_t)(c + 1U);
      for (uint32_t i = 0U; i < idx; i++) {
        leaf->keys[i] = kv_retain(cur->keys[i]);
      }
      leaf->keys[idx] = kv_retain(new_kv);
      for (uint32_t i = idx; i < c; i++) {
        leaf->keys[i + 1U] = kv_retain(cur->keys[i]);
      }
      if (hit.shared == cur->prefix_len) {
        leaf->prefix_len = cur->prefix_len;
        leaf->prefix_tail = cur->prefix_tail;
        btree_prefixes_insert(leaf->prefixes, cur->prefixes, c, idx,
                              key.len == 0U ? 0ULL : femu_btree_key_word(key.ptr, key.len, hit.shared));
      } else {
        node_measure_prefix(leaf);
      }
      out->left = leaf;
      return FEMU_STORE_OK;
    }

    /* Split full leaf (`MAX_KEYS + 1` items) into `left` (`mid`) and `right` (`total - mid`) */
    femu_btree_kv_t *tmp_keys[FEMU_BTREE_MAX_KEYS + 1U];
    for (uint32_t i = 0U; i < idx; i++) {
      tmp_keys[i] = cur->keys[i];
    }
    tmp_keys[idx] = new_kv;
    for (uint32_t i = idx; i < c; i++) {
      tmp_keys[i + 1U] = cur->keys[i];
    }

    uint32_t total = c + 1U;
    uint32_t mid = btree_split_mid(total);
    femu_btree_node_t *left = node_alloc(true, 1U);
    femu_btree_node_t *right = node_alloc(true, 1U);
    if (left == NULL || right == NULL) {
      node_release(left);
      node_release(right);
      return FEMU_STORE_ERR_OOM;
    }
    left->count = (uint16_t)mid;
    right->count = (uint16_t)femu_btree_split_right_count(true, total, mid);
    for (uint32_t i = 0U; i < mid; i++) {
      left->keys[i] = kv_retain(tmp_keys[i]);
    }
    for (uint32_t i = mid; i < total; i++) {
      right->keys[i - mid] = kv_retain(tmp_keys[i]);
    }
    node_measure_prefix(left);
    node_measure_prefix(right);
    femu_btree_kv_t *separator = kv_separator(right->keys[0U]);
    if (separator == NULL) {
      node_release(left);
      node_release(right);
      return FEMU_STORE_ERR_OOM;
    }
    out->left = left;
    out->right = right;
    out->sep = separator;
    return FEMU_STORE_OK;
  }

  /* Internal node */
  uint32_t ci = hit.child;
  cow_insert_res_t sub;
  femu_store_err_t err =
      upsert_cow_rec(cur->children[ci], new_kv, key, known, out_inserted_new, &sub);
  if (err != FEMU_STORE_OK) {
    return err;
  }

  uint32_t c = (uint32_t)cur->count;
  if (sub.right == NULL) {
    femu_btree_node_t *inode = node_clone_shallow(cur);
    if (inode == NULL) {
      node_release(sub.left);
      return FEMU_STORE_ERR_OOM;
    }
    node_release(inode->children[ci]);
    inode->children[ci] = sub.left;
    out->left = inode;
    return FEMU_STORE_OK;
  }

  /* Child split: insert `(sub.sep, sub.right)` at separator slot `ci` */
  if (c < FEMU_BTREE_MAX_KEYS) {
    femu_btree_node_t *inode = node_alloc(false, cur->height);
    if (inode == NULL) {
      node_release(sub.left);
      node_release(sub.right);
      kv_release(sub.sep);
      return FEMU_STORE_ERR_OOM;
    }
    inode->count = (uint16_t)(c + 1U);
    for (uint32_t i = 0U; i < ci; i++) {
      inode->keys[i] = kv_retain(cur->keys[i]);
      inode->children[i] = node_retain(cur->children[i]);
    }
    inode->children[ci] = sub.left;
    inode->keys[ci] = sub.sep;
    inode->children[ci + 1U] = sub.right;
    for (uint32_t i = ci; i < c; i++) {
      inode->keys[i + 1U] = kv_retain(cur->keys[i]);
      inode->children[i + 2U] = node_retain(cur->children[i + 1U]);
    }
    const femu_btree_kv_t *sep = sub.sep;
    const femu_btree_kv_t *first = cur->keys[0U];
    if (femu_btree_common_prefix_len(sep->bytes, sep->key_len, first->bytes, cur->prefix_len) == cur->prefix_len) {
      inode->prefix_len = cur->prefix_len;
      inode->prefix_tail = cur->prefix_tail;
      btree_prefixes_insert(inode->prefixes, cur->prefixes, c, ci,
                            femu_btree_key_word(sep->bytes, sep->key_len, cur->prefix_len));
    } else {
      node_measure_prefix(inode);
    }
    out->left = inode;
    return FEMU_STORE_OK;
  }

  /* Split full internal node (`MAX_KEYS + 1` separators, `MAX_KEYS + 2` children) */
  femu_btree_kv_t *tmp_keys[FEMU_BTREE_MAX_KEYS + 1U];
  femu_btree_node_t *tmp_ch[FEMU_BTREE_MAX_KEYS + 2U];

  for (uint32_t i = 0U; i < ci; i++) {
    tmp_keys[i] = cur->keys[i];
    tmp_ch[i] = cur->children[i];
  }
  tmp_ch[ci] = sub.left;
  tmp_keys[ci] = sub.sep;
  tmp_ch[ci + 1U] = sub.right;
  for (uint32_t i = ci; i < c; i++) {
    tmp_keys[i + 1U] = cur->keys[i];
    tmp_ch[i + 2U] = cur->children[i + 1U];
  }

  uint32_t total = c + 1U;
  uint32_t mid = btree_split_mid(total);
  femu_btree_node_t *left = node_alloc(false, cur->height);
  femu_btree_node_t *right = node_alloc(false, cur->height);
  if (left == NULL || right == NULL) {
    node_release(left);
    node_release(right);
    node_release(sub.left);
    node_release(sub.right);
    kv_release(sub.sep);
    return FEMU_STORE_ERR_OOM;
  }

  left->count = (uint16_t)mid;
  for (uint32_t i = 0U; i < mid; i++) {
    left->keys[i] = kv_retain(tmp_keys[i]);
    left->children[i] = node_retain(tmp_ch[i]);
  }
  left->children[mid] = node_retain(tmp_ch[mid]);

  uint32_t rcount = femu_btree_split_right_count(false, total, mid);
  right->count = (uint16_t)rcount;
  for (uint32_t i = 0U; i < rcount; i++) {
    right->keys[i] = kv_retain(tmp_keys[mid + 1U + i]);
    right->children[i] = node_retain(tmp_ch[mid + 1U + i]);
  }
  right->children[rcount] = node_retain(tmp_ch[total]);
  node_measure_prefix(left);
  node_measure_prefix(right);

  femu_btree_kv_t *up_sep = kv_retain(tmp_keys[mid]);
  /* Release our temporary ownership of `sub.left`, `sub.right`, and `sub.sep` */
  node_release(sub.left);
  node_release(sub.right);
  kv_release(sub.sep);

  out->left = left;
  out->right = right;
  out->sep = up_sep;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_upsert_attached(femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t val,
                                            femu_btree_attachment_t *attachment, bool *out_changed) {
  if (out_changed != NULL) {
    *out_changed = false;
  }
  if (tree == NULL || !femu_btree_slice_ok(key.ptr != NULL, key.len) || !femu_btree_slice_ok(val.ptr != NULL, val.len)) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }

  if (tree->root == NULL) {
    femu_btree_kv_t *kv = kv_alloc(key, val, attachment);
    if (kv == NULL) {
      return FEMU_STORE_ERR_OOM;
    }
    femu_btree_node_t *root = node_alloc(true, 1U);
    if (root == NULL) {
      kv_release(kv);
      return FEMU_STORE_ERR_OOM;
    }
    root->count = 1U;
    root->keys[0U] = kv;
    node_measure_prefix(root);
    tree->root = root;
    tree->entry_count = 1U;
    tree->commit_version += 1ULL;
    if (out_changed != NULL) {
      *out_changed = true;
    }
    return FEMU_STORE_OK;
  }

  /* Fast check: descend top-down confirming exclusive ownership (`refs == 1` with acquire ordering
     when shared) on each parent before checking its child. Short-circuits on the first shared node. */
  bool shared = g_femu_mt_shared;
  bool all_unique = true;
  femu_btree_node_t *cur = tree->root;
  femu_btree_node_t *path[FEMU_BTREE_MAX_HEIGHT + 1U];
  uint32_t path_len = 0U;
  uint32_t known = 0U;
  while (!cur->is_leaf) {
    all_unique = all_unique && femu_ref_unique_mode(&cur->refs, shared);
    if (path_len < FEMU_BTREE_MAX_HEIGHT) {
      path[path_len++] = cur;
    } else {
      all_unique = false; /* deeper than a valid tree: take the copy-on-write path, which needs no list */
    }
    cur = cur->children[node_search(cur, key, &known).child];
  }
  path[path_len++] = cur;
  all_unique = all_unique && femu_ref_unique_mode(&cur->refs, shared);

  node_hit_t hit = node_search(cur, key, &known);
  uint32_t leaf_idx = hit.slot;
  bool exact = hit.exact;
  if (exact && cur->keys[leaf_idx]->attachment == attachment &&
      femu_slice_eq(kv_val_slice(cur->keys[leaf_idx]), val)) {
    return FEMU_STORE_OK;
  }

  femu_btree_kv_t *new_kv = kv_alloc(key, val, attachment);
  if (new_kv == NULL) {
    return FEMU_STORE_ERR_OOM;
  }

  if (all_unique && (exact || cur->count < FEMU_BTREE_MAX_KEYS)) {
    for (uint32_t i = 0U; i < path_len; i++) {
      femu_weight_cache_clear(&path[i]->weight_cache[0]);
      femu_weight_cache_clear(&path[i]->weight_cache[1]);
    }
  }

  if (all_unique && exact) {
    kv_release(cur->keys[leaf_idx]);
    cur->keys[leaf_idx] = new_kv;
    tree->commit_version += 1ULL;
    if (out_changed != NULL) {
      *out_changed = true;
    }
    return FEMU_STORE_OK;
  }

  if (all_unique && !exact && cur->count < FEMU_BTREE_MAX_KEYS) {
    uint32_t c = (uint32_t)cur->count;
    for (uint32_t i = c; i > leaf_idx; i--) {
      cur->keys[i] = cur->keys[i - 1U];
    }
    cur->keys[leaf_idx] = new_kv;
    cur->count = (uint16_t)(c + 1U);
    if (hit.shared == cur->prefix_len) {
      femu_btree_prefixes_open(cur->prefixes, c, leaf_idx,
                               key.len == 0U ? 0ULL : femu_btree_key_word(key.ptr, key.len, hit.shared));
    } else {
      node_measure_prefix(cur);
    }
    tree->entry_count += 1U;
    tree->commit_version += 1ULL;
    if (out_changed != NULL) {
      *out_changed = true;
    }
    return FEMU_STORE_OK;
  }

  /* Shared path or node split: pure OOM-atomic bottom-up CoW path copy */
  bool inserted_new = false;
  cow_insert_res_t res;
  femu_store_err_t err = upsert_cow_rec(tree->root, new_kv, key, 0U, &inserted_new, &res);
  kv_release(new_kv);
  if (err != FEMU_STORE_OK) {
    return err;
  }

  femu_btree_node_t *new_root = res.left;
  if (res.right != NULL) {
    if (res.left->height >= FEMU_BTREE_MAX_HEIGHT) {
      node_release(res.left);
      node_release(res.right);
      kv_release(res.sep);
      return FEMU_STORE_ERR_OOM;
    }
    femu_btree_node_t *top = node_alloc(false, (uint8_t)(res.left->height + 1U));
    if (top == NULL) {
      node_release(res.left);
      node_release(res.right);
      kv_release(res.sep);
      return FEMU_STORE_ERR_OOM;
    }
    top->count = 1U;
    top->keys[0U] = res.sep;
    node_measure_prefix(top);
    top->children[0U] = res.left;
    top->children[1U] = res.right;
    new_root = top;
  }

  node_release(tree->root);
  tree->root = new_root;
  if (inserted_new) {
    tree->entry_count += 1U;
  }
  tree->commit_version += 1ULL;
  if (out_changed != NULL) {
    *out_changed = true;
  }
  return FEMU_STORE_OK;
}

/* Rebalance child `ci` of freshly cloned `parent` (`parent->refcount == 1`, `parent->children[ci]->refcount == 1`)
   when `parent->children[ci]->count < FEMU_BTREE_MIN_KEYS`. */
femu_store_err_t femu_btree_upsert(femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t val, bool *out_changed) {
  return femu_btree_upsert_attached(tree, key, val, NULL, out_changed);
}

static femu_store_err_t rebalance_underfull_child(femu_btree_node_t *parent, uint32_t ci) {
  femu_btree_node_t *child = parent->children[ci];
  uint32_t pcount = (uint32_t)parent->count;

  uint32_t left_count = ci > 0U ? (uint32_t)parent->children[ci - 1U]->count : 0U;
  uint32_t right_count = ci < pcount ? (uint32_t)parent->children[ci + 1U]->count : 0U;
  uint8_t plan = btree_rebalance_plan(ci, pcount, left_count, right_count);

  /* 1. Try borrowing from left sibling `ci - 1` */
  if (plan == 0U) {
    femu_btree_node_t *left = node_clone_shallow(parent->children[ci - 1U]);
    if (left == NULL) {
      return FEMU_STORE_ERR_OOM;
    }
    uint32_t lc = (uint32_t)left->count;
    uint32_t cc = (uint32_t)child->count;
    if (child->is_leaf) {
      femu_btree_kv_t *separator = kv_separator(left->keys[lc - 1U]);
      if (separator == NULL) {
        node_release(left);
        return FEMU_STORE_ERR_OOM;
      }
      for (uint32_t i = cc; i > 0U; i--) {
        child->keys[i] = child->keys[i - 1U];
      }
      child->keys[0U] = left->keys[lc - 1U];
      left->keys[lc - 1U] = NULL;
      left->count = (uint16_t)(lc - 1U);
      child->count = (uint16_t)(cc + 1U);

      kv_release(parent->keys[ci - 1U]);
      parent->keys[ci - 1U] = separator;
    } else {
      for (uint32_t i = cc; i > 0U; i--) {
        child->keys[i] = child->keys[i - 1U];
        child->children[i + 1U] = child->children[i];
      }
      child->children[1U] = child->children[0U];
      child->children[0U] = left->children[lc];
      left->children[lc] = NULL;

      child->keys[0U] = parent->keys[ci - 1U];
      parent->keys[ci - 1U] = left->keys[lc - 1U];
      left->keys[lc - 1U] = NULL;

      left->count = (uint16_t)(lc - 1U);
      child->count = (uint16_t)(cc + 1U);
    }
    node_release(parent->children[ci - 1U]);
    parent->children[ci - 1U] = left;
    node_measure_prefix(child);
    node_measure_prefix(parent);
    return FEMU_STORE_OK;
  }

  /* 2. Try borrowing from right sibling `ci + 1` */
  if (plan == 1U) {
    femu_btree_node_t *right = node_clone_shallow(parent->children[ci + 1U]);
    if (right == NULL) {
      return FEMU_STORE_ERR_OOM;
    }
    uint32_t rc = (uint32_t)right->count;
    uint32_t cc = (uint32_t)child->count;
    if (child->is_leaf) {
      femu_btree_kv_t *separator = kv_separator(right->keys[1U]);
      if (separator == NULL) {
        node_release(right);
        return FEMU_STORE_ERR_OOM;
      }
      child->keys[cc] = right->keys[0U];
      for (uint32_t i = 0U; i + 1U < rc; i++) {
        right->keys[i] = right->keys[i + 1U];
      }
      right->keys[rc - 1U] = NULL;
      right->count = (uint16_t)(rc - 1U);
      child->count = (uint16_t)(cc + 1U);

      kv_release(parent->keys[ci]);
      parent->keys[ci] = separator;
    } else {
      child->keys[cc] = parent->keys[ci];
      child->children[cc + 1U] = right->children[0U];

      parent->keys[ci] = right->keys[0U];

      for (uint32_t i = 0U; i + 1U < rc; i++) {
        right->keys[i] = right->keys[i + 1U];
        right->children[i] = right->children[i + 1U];
      }
      right->children[rc - 1U] = right->children[rc];
      right->keys[rc - 1U] = NULL;
      right->children[rc] = NULL;

      right->count = (uint16_t)(rc - 1U);
      child->count = (uint16_t)(cc + 1U);
    }
    node_release(parent->children[ci + 1U]);
    parent->children[ci + 1U] = right;
    femu_btree_prefixes_close(right->prefixes, rc, 0U);
    node_measure_prefix(child);
    node_measure_prefix(parent);
    return FEMU_STORE_OK;
  }

  /* 3. Merge adjacent siblings at separator `m = (ci > 0) ? (ci - 1) : 0` */
  uint32_t m = btree_merge_separator(ci);
  const femu_btree_node_t *lsrc = parent->children[m];
  const femu_btree_node_t *rsrc = parent->children[m + 1U];
  femu_btree_node_t *merged = node_alloc(lsrc->is_leaf != 0U, lsrc->height);
  if (merged == NULL) {
    return FEMU_STORE_ERR_OOM;
  }

  uint32_t lc = (uint32_t)lsrc->count;
  uint32_t rc = (uint32_t)rsrc->count;
  merged->count = (uint16_t)femu_btree_merged_count(lsrc->is_leaf != 0U, lc, rc);
  if (lsrc->is_leaf) {
    for (uint32_t i = 0U; i < lc; i++) {
      merged->keys[i] = kv_retain(lsrc->keys[i]);
    }
    for (uint32_t i = 0U; i < rc; i++) {
      merged->keys[lc + i] = kv_retain(rsrc->keys[i]);
    }
    kv_release(parent->keys[m]);
  } else {
    for (uint32_t i = 0U; i < lc; i++) {
      merged->keys[i] = kv_retain(lsrc->keys[i]);
      merged->children[i] = node_retain(lsrc->children[i]);
    }
    merged->children[lc] = node_retain(lsrc->children[lc]);
    merged->keys[lc] = parent->keys[m]; /* Transfer ownership directly */
    for (uint32_t i = 0U; i < rc; i++) {
      merged->keys[lc + 1U + i] = kv_retain(rsrc->keys[i]);
      merged->children[lc + 1U + i] = node_retain(rsrc->children[i]);
    }
    merged->children[lc + 1U + rc] = node_retain(rsrc->children[rc]);
  }

  node_measure_prefix(merged);

  node_release(parent->children[m]);
  node_release(parent->children[m + 1U]);
  parent->children[m] = merged;
  for (uint32_t i = m; i + 1U < pcount; i++) {
    parent->keys[i] = parent->keys[i + 1U];
    parent->children[i + 1U] = parent->children[i + 2U];
  }
  femu_btree_prefixes_close(parent->prefixes, pcount, m);
  parent->keys[pcount - 1U] = NULL;
  parent->children[pcount] = NULL;
  parent->count = (uint16_t)(pcount - 1U);
  return FEMU_STORE_OK;
}

static femu_store_err_t remove_cow_rec(const femu_btree_node_t *cur,
                                       femu_slice_t key,
                                       uint32_t known,
                                       bool *out_found,
                                       femu_btree_node_t **out_node) {
  *out_node = NULL;
  node_hit_t hit = node_search(cur, key, &known);
  if (cur->is_leaf) {
    uint32_t idx = hit.slot;
    if (!hit.exact) {
      *out_found = false;
      return FEMU_STORE_OK;
    }
    *out_found = true;
    uint32_t c = (uint32_t)cur->count;
    femu_btree_node_t *leaf = node_alloc(true, 1U);
    if (leaf == NULL) {
      return FEMU_STORE_ERR_OOM;
    }
    leaf->count = (uint16_t)(c - 1U);
    leaf->prefix_len = cur->prefix_len;
    leaf->prefix_tail = cur->prefix_tail;
    femu_btree_prefixes_remove(leaf->prefixes, cur->prefixes, c, idx);
    for (uint32_t j = 0U; j + 1U < c; j++) {
      leaf->keys[j] = kv_retain(cur->keys[btree_removed_source(j, idx)]);
    }
    *out_node = leaf;
    return FEMU_STORE_OK;
  }

  uint32_t ci = hit.child;
  femu_btree_node_t *new_child = NULL;
  femu_store_err_t err = remove_cow_rec(cur->children[ci], key, known, out_found, &new_child);
  if (err != FEMU_STORE_OK || !*out_found) {
    return err;
  }

  femu_btree_node_t *inode = node_clone_shallow(cur);
  if (inode == NULL) {
    node_release(new_child);
    return FEMU_STORE_ERR_OOM;
  }
  node_release(inode->children[ci]);
  inode->children[ci] = new_child;

  if (btree_underfull((uint32_t)new_child->count)) {
    err = rebalance_underfull_child(inode, ci);
    if (err != FEMU_STORE_OK) {
      node_release(inode);
      return err;
    }
  }
  *out_node = inode;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_remove(femu_cow_btree_t *tree,
                                   femu_slice_t key,
                                   bool *out_removed) {
  if (out_removed != NULL) {
    *out_removed = false;
  }
  if (tree == NULL || !femu_btree_slice_ok(key.ptr != NULL, key.len)) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }
  if (tree->root == NULL) {
    return FEMU_STORE_OK;
  }

  bool found = false;
  femu_btree_node_t *new_root = NULL;
  femu_store_err_t err = remove_cow_rec(tree->root, key, 0U, &found, &new_root);
  if (err != FEMU_STORE_OK || !found) {
    return err;
  }

  if (new_root->is_leaf && new_root->count == 0U) {
    node_release(new_root);
    new_root = NULL;
  } else if (!new_root->is_leaf && new_root->count == 0U) {
    femu_btree_node_t *promoted = node_retain(new_root->children[0U]);
    node_release(new_root);
    new_root = promoted;
  }

  node_release(tree->root);
  tree->root = new_root;
  tree->entry_count -= 1U;
  tree->commit_version += 1ULL;
  if (out_removed != NULL) {
    *out_removed = true;
  }
  return FEMU_STORE_OK;
}

/* --- O(1) Session Snapshot Control Plane --- */

static int32_t find_snapshot_slot(const femu_cow_btree_t *tree, femu_slice_t name) {
  for (uint32_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (tree->snapshots[i].valid &&
        (size_t)tree->snapshots[i].name_len == name.len &&
        memcmp(tree->snapshots[i].name, name.ptr, name.len) == 0) {
      return (int32_t)i;
    }
  }
  return -1;
}

static femu_store_err_t checkpoint_slot(const femu_cow_btree_t *tree, femu_slice_t name, size_t *slot) {
  if (tree == NULL || name.ptr == NULL) return FEMU_STORE_ERR_INVALID_INPUT;
  if (!femu_btree_is_valid_snap_name(name.ptr, name.len)) return FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME;
  int32_t existing = find_snapshot_slot(tree, name);
  if (existing >= 0) {
    *slot = (size_t)existing;
    return FEMU_STORE_OK;
  }
  bool used[FEMU_BTREE_MAX_SNAPSHOTS];
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) used[i] = tree->snapshots[i].valid;
  size_t free_slot = btree_first_free(used, FEMU_BTREE_MAX_SNAPSHOTS);
  if (free_slot == FEMU_BTREE_MAX_SNAPSHOTS) return FEMU_STORE_ERR_SNAPSHOT_LIMIT;
  *slot = free_slot;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_check_checkpoint(const femu_cow_btree_t *tree, femu_slice_t name) {
  size_t slot;
  return checkpoint_slot(tree, name, &slot);
}

femu_store_err_t femu_btree_checkpoint(femu_cow_btree_t *tree, femu_slice_t name) {
  return femu_btree_checkpoint_view(tree, name, tree);
}

femu_store_err_t femu_btree_checkpoint_view(femu_cow_btree_t *tree, femu_slice_t name, const femu_cow_btree_t *view) {
  if (view == NULL) return FEMU_STORE_ERR_INVALID_INPUT;
  size_t slot;
  femu_store_err_t error = checkpoint_slot(tree, name, &slot);
  if (error != FEMU_STORE_OK) return error;
  femu_btree_snapshot_t *snapshot = &tree->snapshots[slot];
  if (snapshot->valid) {
    node_release(snapshot->root);
  } else {
    snapshot->valid = true;
    snapshot->name_len = (uint8_t)name.len;
    memcpy(snapshot->name, name.ptr, name.len);
  }
  snapshot->root = node_retain(view->root);
  snapshot->entry_count = view->entry_count;
  snapshot->commit_version = view->commit_version;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_restore(femu_cow_btree_t *tree, femu_slice_t name) {
  if (tree == NULL || name.ptr == NULL) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }
  if (!femu_btree_is_valid_snap_name(name.ptr, name.len)) {
    return FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME;
  }
  int32_t idx = find_snapshot_slot(tree, name);
  if (idx < 0) {
    return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  }
  const femu_btree_snapshot_t *snap = &tree->snapshots[(uint32_t)idx];
  femu_btree_node_t *target = node_retain(snap->root);
  node_release(tree->root);
  tree->root = target;
  tree->entry_count = snap->entry_count;
  tree->commit_version = snap->commit_version;
  tree->epoch += 1ULL;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_delete_checkpoint(femu_cow_btree_t *tree, femu_slice_t name) {
  if (tree == NULL || name.ptr == NULL) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }
  if (!femu_btree_is_valid_snap_name(name.ptr, name.len)) {
    return FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME;
  }
  int32_t idx = find_snapshot_slot(tree, name);
  if (idx < 0) {
    return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  }
  femu_btree_snapshot_t *snap = &tree->snapshots[(uint32_t)idx];
  node_release(snap->root);
  memset(snap, 0, sizeof(*snap));
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_rebaseline(femu_cow_btree_t *tree) {
  if (tree == NULL) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }
  femu_btree_node_t *new_base = node_retain(tree->root);
  node_release(tree->baseline_root);
  tree->baseline_root = new_base;
  tree->baseline_entry_count = tree->entry_count;
  tree->baseline_version = tree->commit_version;
  return FEMU_STORE_OK;
}

femu_store_err_t femu_btree_reset_state(femu_cow_btree_t *tree) {
  if (tree == NULL) {
    return FEMU_STORE_ERR_INVALID_INPUT;
  }
  femu_btree_node_t *target = node_retain(tree->baseline_root);
  node_release(tree->root);
  tree->root = target;
  tree->entry_count = tree->baseline_entry_count;
  tree->commit_version = tree->baseline_version;
  tree->epoch += 1ULL;
  return FEMU_STORE_OK;
}

/* --- Zero-Allocation Stack-Based Bidirectional Range Scanner --- */

typedef struct {
  const femu_btree_node_t *node;
  uint32_t idx;
} btree_frame_t;

/* Push the path from `cur` down to a leaf: towards `from`, or along the low or high edge without one. Returns the leaf
 * slot of the first entry not before `from` (`count` when there is none), and whether it holds `from`. */
static node_hit_t scan_descend(btree_frame_t stack[32], uint32_t *io_depth, const femu_btree_node_t *cur,
                               const femu_slice_t *from, bool forward) {
  uint32_t known = 0U;
  for (;;) {
    node_hit_t hit = {.slot = femu_btree_edge_slot(forward, (uint32_t)cur->count), .exact = false};
    hit.child = hit.slot;
    if (from != NULL) {
      hit = node_search(cur, *from, &known);
    }
    btree_frame_t *frame = &stack[*io_depth];
    *io_depth += 1U;
    frame->node = cur;
    frame->idx = hit.child;
    if (cur->is_leaf) {
      return hit;
    }
    cur = cur->children[hit.child];
  }
}

/* Leave the leaf on top of `stack` for the next one in scan order. */
static bool scan_next_leaf(btree_frame_t stack[32], uint32_t *io_depth, bool forward) {
  while (*io_depth > 1U) {
    *io_depth -= 1U;
    btree_frame_t *top = &stack[*io_depth - 1U];
    if (btree_frame_step(forward, false, top->idx, (uint32_t)top->node->count)) {
      top->idx = femu_btree_next_child(forward, top->idx, (uint32_t)top->node->count);
      (void)scan_descend(stack, io_depth, top->node->children[top->idx], NULL, forward);
      return true;
    }
  }
  return false;
}

size_t femu_btree_range_scan(const femu_cow_btree_t *tree,
                             femu_range_bound_t start_bound,
                             femu_range_bound_t end_bound,
                             bool descending,
                             size_t offset,
                             size_t limit,
                             femu_btree_visit_fn visitor,
                             void *user_ctx) {
  if (tree == NULL || tree->root == NULL) {
    return 0U;
  }
  bool start_bounded = start_bound.kind != FEMU_BOUND_UNBOUNDED;
  bool end_bounded = end_bound.kind != FEMU_BOUND_UNBOUNDED;
  bool start_excluded = start_bound.kind == FEMU_BOUND_EXCLUDED;
  bool end_excluded = end_bound.kind == FEMU_BOUND_EXCLUDED;
  if ((start_bounded && !femu_btree_slice_ok(start_bound.key.ptr != NULL, start_bound.key.len)) ||
      (end_bounded && !femu_btree_slice_ok(end_bound.key.ptr != NULL, end_bound.key.len))) {
    return 0U;
  }
  int32_t order = start_bounded && end_bounded ? femu_slice_cmp(start_bound.key, end_bound.key) : 0;
  if (femu_btree_range_empty(start_bounded, start_excluded, end_bounded, end_excluded, order)) {
    return 0U;
  }

  /* The scan enters at one bound and stops at the other. Each leaf is cut once at the far bound, by the same search
   * as a lookup, instead of comparing every key with it. */
  bool forward = !descending;
  const femu_slice_t *near_bound = forward ? (start_bounded ? &start_bound.key : NULL) : (end_bounded ? &end_bound.key : NULL);
  const femu_slice_t *far_bound = forward ? (end_bounded ? &end_bound.key : NULL) : (start_bounded ? &start_bound.key : NULL);
  btree_frame_t stack[32];
  uint32_t depth = 0U;
  node_hit_t entry = scan_descend(stack, &depth, tree->root, near_bound, forward);
  uint32_t entry_slot = femu_btree_bound_slot(entry.slot, entry.exact, forward ? start_excluded : !end_excluded);

  size_t to_skip = offset;
  size_t visited = 0U;
  bool first_leaf = true;
  do {
    const femu_btree_node_t *leaf = stack[depth - 1U].node;
    uint32_t count = (uint32_t)leaf->count;
    uint32_t lo = forward && first_leaf ? entry_slot : 0U;
    uint32_t hi = !forward && first_leaf ? entry_slot : count;
    first_leaf = false;
    bool last_leaf = false;
    if (far_bound != NULL) {
      uint32_t known = 0U;
      node_hit_t cut = node_search(leaf, *far_bound, &known);
      uint32_t cut_slot = femu_btree_bound_slot(cut.slot, cut.exact, forward ? !end_excluded : start_excluded);
      last_leaf = forward ? cut_slot < count : cut_slot > 0U;
      if (forward) {
        hi = cut_slot;
      } else {
        lo = cut_slot;
      }
    }
    uint32_t available = lo < hi ? hi - lo : 0U;
    uint32_t skipped = femu_btree_scan_take(available, true, (uint64_t)to_skip);
    to_skip -= skipped;
    uint32_t wanted = femu_btree_scan_take(available - skipped, limit > 0U, (uint64_t)(limit - (limit > 0U ? visited : 0U)));
    for (uint32_t i = 0U; i < wanted; i++) {
      const femu_btree_kv_t *kv = leaf->keys[femu_btree_scan_slot(lo, hi, forward, skipped + i)];
      visited += 1U;
      if (visitor != NULL && !visitor(kv_key_slice(kv), kv_val_slice(kv), user_ctx)) {
        return visited;
      }
    }
    if (last_leaf || (limit > 0U && visited >= limit)) {
      break;
    }
  } while (scan_next_leaf(stack, &depth, forward));
  return visited;
}

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
static bool check_node_invariants_rec(const femu_btree_node_t *n,
                                      bool is_root,
                                      bool has_lo,
                                      femu_slice_t lo_inc,
                                      bool has_hi,
                                      femu_slice_t hi_exc,
                                      size_t *io_entries) {
  if (n == NULL || femu_ref_load_relaxed(&n->refs) == 0U || n->count > FEMU_BTREE_MAX_KEYS) {
    return false;
  }
  if (!is_root && n->count < FEMU_BTREE_MIN_KEYS) {
    return false;
  }
  if (is_root && n->count == 0U) {
    return false;
  }
  uint32_t c = (uint32_t)n->count;
  for (uint32_t i = 0U; i < c; i++) {
    if (n->keys[i] == NULL || femu_ref_load_relaxed(&n->keys[i]->refs) == 0U) {
      return false;
    }
    femu_slice_t k = kv_key_slice(n->keys[i]);
    uint32_t shared = n->prefix_len;
    if (k.len < shared || (shared > 0U && memcmp(k.ptr, n->keys[0U]->bytes, shared) != 0)) {
      return false;
    }
    if (n->keys[i]->key_prefix_be != (k.len == 0U ? 0ULL : femu_btree_key_prefix_be64(k.ptr, k.len)) ||
        n->prefixes[i] != (k.len == 0U ? 0ULL : femu_btree_key_prefix_at_be64(k.ptr, k.len, shared))) {
      return false;
    }
    if (shared >= 8U && n->prefix_tail != femu_btree_key_prefix_at_be64(k.ptr, k.len, shared - 8U)) {
      return false;
    }
    if (i > 0U && n->keys[i - 1U]->key_len > 0U &&
        femu_btree_key_order(n->keys[i - 1U]->bytes, n->keys[i - 1U]->key_len, k.ptr, k.len, shared) >= 0) {
      return false;
    }
    if (i > 0U && k.len == 0U) {
      return false;
    }
    if (has_lo && femu_slice_cmp(k, lo_inc) < 0) {
      return false;
    }
    if (has_hi && femu_slice_cmp(k, hi_exc) >= 0) {
      return false;
    }
  }
  if (n->is_leaf) {
    if (n->height != 1U) {
      return false;
    }
    *io_entries += (size_t)c;
    return true;
  }
  if (n->height < 2U || n->height > FEMU_BTREE_MAX_HEIGHT) {
    return false;
  }
  for (uint32_t i = 0U; i <= c; i++) {
    const femu_btree_node_t *ch = n->children[i];
    if (ch == NULL || ch->height + 1U != n->height) {
      return false;
    }
    bool ch_has_lo = i > 0U ? true : has_lo;
    femu_slice_t ch_lo = i > 0U ? kv_key_slice(n->keys[i - 1U]) : lo_inc;
    bool ch_has_hi = i < c ? true : has_hi;
    femu_slice_t ch_hi = i < c ? kv_key_slice(n->keys[i]) : hi_exc;
    if (!check_node_invariants_rec(ch, false, ch_has_lo, ch_lo, ch_has_hi, ch_hi, io_entries)) {
      return false;
    }
  }
  return true;
}

bool femu_btree_debug_check_invariants(const femu_cow_btree_t *tree) {
  if (tree == NULL) {
    return false;
  }
  if (tree->root == NULL) {
    return tree->entry_count == 0U;
  }
  size_t counted = 0U;
  femu_slice_t dummy = femu_slice_from_bytes(NULL, 0U);
  if (!check_node_invariants_rec(tree->root, true, false, dummy, false, dummy, &counted)) {
    return false;
  }
  return counted == tree->entry_count;
}
#endif

void femu_btree_fork_view(const femu_cow_btree_t *src, femu_cow_btree_t *out_fork) {
  if (out_fork == NULL) return;
  memset(out_fork, 0, sizeof(*out_fork));
  if (src == NULL) return;
  out_fork->root = node_retain(src->root);
  out_fork->entry_count = src->entry_count;
  out_fork->commit_version = src->commit_version;
}

void femu_btree_adopt_fork(femu_cow_btree_t *dst, femu_cow_btree_t *fork_src) {
  if (dst == NULL || fork_src == NULL) return;
  femu_btree_node_t *new_root = fork_src->root;
  size_t new_count = fork_src->entry_count;
  fork_src->root = NULL;
  fork_src->entry_count = 0U;
  femu_btree_destroy(fork_src);
  node_release(dst->root);
  dst->root = new_root;
  dst->entry_count = new_count;
  dst->commit_version += 1ULL;
}

#endif /* !C2PULSE */
