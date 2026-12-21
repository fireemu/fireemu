#ifndef FEMU_COW_BTREE_H
#define FEMU_COW_BTREE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "pal.h"

#ifndef FEMU_BTREE_MAX_KEYS
#define FEMU_BTREE_MAX_KEYS 16U
#endif

#define FEMU_BTREE_MIN_KEYS (FEMU_BTREE_MAX_KEYS / 2U)

#ifndef FEMU_BTREE_MAX_HEIGHT
#define FEMU_BTREE_MAX_HEIGHT 30U
#endif

#ifndef FEMU_BTREE_MAX_SNAPSHOTS
#define FEMU_BTREE_MAX_SNAPSHOTS 16U /* Matches Fireemu MAX_SNAPSHOTS_PER_SESSION */
#endif

#ifndef FEMU_BTREE_MAX_SNAP_NAME_LEN
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 64U /* Matches Fireemu snapshot name cap */
#endif

typedef enum {
  FEMU_STORE_OK = 0,
  FEMU_STORE_ERR_OOM,
  FEMU_STORE_ERR_INVALID_INPUT,
  FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME,
  FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND,
  FEMU_STORE_ERR_SNAPSHOT_LIMIT
} femu_store_err_t;

typedef enum {
  FEMU_BOUND_UNBOUNDED = 0,
  FEMU_BOUND_INCLUDED,
  FEMU_BOUND_EXCLUDED
} femu_range_bound_kind_t;

typedef struct {
  femu_range_bound_kind_t kind;
  femu_slice_t key;
} femu_range_bound_t;

typedef bool (*femu_btree_visit_fn)(femu_slice_t key, femu_slice_t val, void *user_ctx);

typedef struct femu_btree_kv femu_btree_kv_t;
typedef struct femu_btree_node femu_btree_node_t;

typedef struct {
  bool valid;
  uint8_t name_len;
  char name[FEMU_BTREE_MAX_SNAP_NAME_LEN];
  femu_btree_node_t *root;
  size_t entry_count;
  uint64_t commit_version;
} femu_btree_snapshot_t;

typedef struct {
  femu_btree_node_t *root;
  size_t entry_count;
  uint64_t commit_version;
  uint64_t epoch;
  femu_btree_node_t *baseline_root;
  size_t baseline_entry_count;
  uint64_t baseline_version;
  femu_btree_snapshot_t snapshots[FEMU_BTREE_MAX_SNAPSHOTS];
} femu_cow_btree_t;

/* --- C-with-PAL verified prefix, binary-search, & snapshot-name kernels --- */

/* Pack up to 8 leading bytes of `key` into a big-endian `uint64_t` (zero-padded on the right).
 * Proved order-sound (`p1 < p2 ==> lex_cmp(k1, k2) < 0`) in Z3 & `FemuBTreeSpec.fst`. */
static inline uint64_t femu_btree_key_prefix_be64(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures(len == 0 ==> return == 0ULL)
{
  uint64_t acc = 0ULL;
  uint32_t take = len < 8U ? (uint32_t)len : 8U;
  uint32_t i = 0U;
  while (i < take)
    _invariant(i <= take && take <= 8U && (size_t)take <= len)
    _invariant(take == 0U ==> acc == 0ULL)
  {
    uint32_t shift = (7U - i) * 8U;
    acc = acc | ((uint64_t)key[i] << shift);
    i = i + 1U;
  }
  return acc;
}

/* Validate Fireemu `TestWorld` user snapshot names (`control.rs:2913-2925`):
 * `1..=64` ASCII `[A-Za-z0-9._-]`, and `"__fireemu_baseline__"` is reserved for internal baseline. */
bool femu_btree_is_valid_snap_name(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return ==> (len >= 1 && len <= 64));

/* Binary-search lower bound on a sorted array of `uint64_t` key prefixes:
 * returns the smallest index `lo` in `[0..count]` where `prefixes[lo] >= target`. */
uint32_t femu_btree_prefix_lower_bound(_array const uint64_t *prefixes, uint32_t count, uint64_t target)
  _requires(prefixes._length == count)
  _ensures(return <= count)
  _ensures(return > 0U ==> prefixes[return - 1U] < target)
  _ensures(return < count ==> prefixes[return] >= target);

/* `a + b`, or UINT64_MAX when the sum does not fit. */
static inline uint64_t femu_btree_sat_add(uint64_t a, uint64_t b)
  _ensures((_specint)a + (_specint)b <= 18446744073709551615 ==> (_specint)return == (_specint)a + (_specint)b)
  _ensures((_specint)a + (_specint)b > 18446744073709551615 ==> return == 18446744073709551615)
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* --- Public CoW Persistent B+Tree Lifecycle, Point Ops, O(1) Snapshots & Range Scans --- */

/* Optional ownership associated with a value. The tree retains it once per physical
 * value; snapshots and forks share that value through the existing CoW refcount. */
typedef struct femu_btree_attachment {
  void (*retain)(struct femu_btree_attachment *attachment);
  void (*release)(struct femu_btree_attachment *attachment);
  uint64_t retained_bytes;
} femu_btree_attachment_t;

/* The returned attachment is borrowed until the value's last owning tree is mutated or dropped. */
bool femu_btree_get_attached(const femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t *out_val,
                              femu_btree_attachment_t **out_attachment);
femu_store_err_t femu_btree_upsert_attached(femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t val,
                                            femu_btree_attachment_t *attachment, bool *out_changed);


/* The weight of one entry, for femu_btree_weight_sum. It must depend on the key and value bytes only. */
typedef uint64_t (*femu_btree_weight_fn)(femu_slice_t key, femu_slice_t val);

/* The weights of every entry of `tree`, summed (saturating at UINT64_MAX). Each node keeps the sum of its subtree
 * for the last `weight` asked, and a write rebuilds only the nodes on its path (a copy-on-write write makes new nodes;
 * an in-place write forgets the sums on its path), so after the first call a sum costs O(MAX_KEYS * height) per
 * write since the last one. Snapshots and forks share the nodes, and their sums with them. */
/* NULL counts key and value bytes, excluding attachments. */
uint64_t femu_btree_weight_sum(const femu_cow_btree_t *tree, femu_btree_weight_fn weight);

void femu_btree_init(femu_cow_btree_t *tree);
void femu_btree_destroy(femu_cow_btree_t *tree);

/* Point lookup. If found, `*out_val` borrows bytes inside the live tree and remains valid until
 * the next mutating call (`upsert`, `remove`, `restore`, `reset_state`) or `femu_btree_destroy`. */
bool femu_btree_get(const femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t *out_val);

femu_store_err_t femu_btree_upsert(femu_cow_btree_t *tree,
                                   femu_slice_t key,
                                   femu_slice_t val,
                                   bool *out_changed);

femu_store_err_t femu_btree_remove(femu_cow_btree_t *tree,
                                   femu_slice_t key,
                                   bool *out_removed);

/* Copy-on-Write session snapshot operations (`TestWorld` control plane):
 * - With fixed compile-time `FEMU_BTREE_MAX_SNAPSHOTS` (S), `FEMU_BTREE_MAX_SNAP_NAME_LEN` (L),
 *   and `FEMU_BTREE_MAX_KEYS` (K, even in `2..64`), `checkpoint` onto an unused slot is
 *   worst-case O(1) (`O(S * L)` in configured S and L).
 * - Named `checkpoint` overwrite, `restore`, and `delete_checkpoint` take `O(S * L)` slot lookup
 *   plus O(1) root swap and `O(U * K)` synchronous reclamation of the U nodes whose reference
 *   count drops to zero; `rebaseline` and `reset_state` skip slot lookup (`O(1) + O(U * K)`).
 * - Valid snapshot names are 1..`FEMU_BTREE_MAX_SNAP_NAME_LEN` bytes matching `[A-Za-z0-9._-]`. */
femu_store_err_t femu_btree_checkpoint(femu_cow_btree_t *tree, femu_slice_t name);
/* Save a staged view in the destination's checkpoint table without replacing its live root.
 * The checkpoint owns a reference independent of the caller's view. */
femu_store_err_t femu_btree_checkpoint_view(femu_cow_btree_t *tree, femu_slice_t name, const femu_cow_btree_t *view);
/* Checks the same name and slot limit as checkpoint without replacing any saved root. */
femu_store_err_t femu_btree_check_checkpoint(const femu_cow_btree_t *tree, femu_slice_t name);
femu_store_err_t femu_btree_restore(femu_cow_btree_t *tree, femu_slice_t name);
femu_store_err_t femu_btree_delete_checkpoint(femu_cow_btree_t *tree, femu_slice_t name);
femu_store_err_t femu_btree_rebaseline(femu_cow_btree_t *tree);
femu_store_err_t femu_btree_reset_state(femu_cow_btree_t *tree);

/* O(1) Copy-on-Write staging fork & OOM-free atomic adoption for multi-write commits (`getAfter`):
 * `femu_btree_fork_view` retains `src->root` (`refcount + 1`) without touching user snapshot slots;
 * `femu_btree_adopt_fork` publishes `fork_src`'s root into `dst` (preserving `dst->snapshots` &
 * `dst->baseline_root`) and destroys `fork_src`. */
void femu_btree_fork_view(const femu_cow_btree_t *src, femu_cow_btree_t *out_fork);
void femu_btree_adopt_fork(femu_cow_btree_t *dst, femu_cow_btree_t *fork_src);

/* Bidirectional range scan with Unbounded / Included / Excluded start & end cursors.
 * `visitor` borrows key/value slices from `tree` and MUST NOT mutate or destroy `tree` during
 * the scan. Returns number of entries visited before completion or visitor early stop (`false`). */
size_t femu_btree_range_scan(const femu_cow_btree_t *tree,
                             femu_range_bound_t start_bound,
                             femu_range_bound_t end_bound,
                             bool descending,
                             size_t offset,
                             size_t limit, /* 0 = no limit */
                             femu_btree_visit_fn visitor,
                             void *user_ctx);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
size_t femu_btree_debug_live_nodes(void);
size_t femu_btree_debug_live_kvs(void);
bool femu_btree_debug_check_invariants(const femu_cow_btree_t *tree);
#endif

#endif
