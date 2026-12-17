#ifndef FEMU_RTDB_TREE_H
#define FEMU_RTDB_TREE_H

/* The tree of one database namespace (fireemu-core-database/src/tree.rs, node.rs).
 *
 * Storage. The tree is a set of records in a copy-on-write B+tree (femu_cow_btree), keyed by the encoded path of a
 * node. A leaf has a record holding its value and priority. A node with children has a record only when it carries a
 * priority; otherwise it exists because records lie below it. So removing the last record below a node removes the
 * node, and the write path removes the priority record of every ancestor left without descendants.
 *
 * Key order. An encoded path is a root byte followed by one segment per key. Segments compare by `memcmp` as keys
 * compare by `femu_rtdb_name_compare` (integer keys first, in numeric order; the rest in UTF-16 order), every
 * segment ends in a byte lower than any other, and so a range scan visits a node, then its children in key order,
 * each followed by its own descendants.
 *
 * Atomicity. A write is prepared on an O(1) fork of the store and adopted only when every step succeeded; a refused
 * entry or an allocation failure leaves the tree as it was. Snapshots (TestWorld checkpoints, the before-state of a
 * write) are O(1) for the same reason.
 *
 * Paths. The reference stores at any built path; here a path whose keys are not valid keys is refused
 * (FEMU_RTDB_ERR_INVALID_KEY) on a write and holds nothing on a read. Parsed paths are always valid. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_cow_btree.h"
#include "femu_rtdb_error.h"
#include "femu_rtdb_limits.h"
#include "femu_rtdb_node.h"
#include "femu_rtdb_path.h"
#include "pal.h"

/* The length of an integer segment's key (its bytes 5 and 6), and a lead byte of a text segment as stored back to
 * the key byte (femu_rtdb_tree.c). */
#define FEMU_RTDB_TREE_INT_LEN(seg) ((seg)[5] * 256 + (seg)[6])
#define FEMU_RTDB_TREE_LEAD_DECODED(b) (((b) < 238 || (b) > 244) ? (b) : ((b) <= 242 ? (b) + 2 : (b) - 5))

/* The longest encoded path of a stored node: the root byte, the key bytes (at most the path limit) and at most eight
 * bytes of framing for each of at most 385 keys. */
#define FEMU_RTDB_TREE_KEY_CAP 3856U

typedef struct {
  femu_cow_btree_t store;
  femu_rtdb_limits_t limits;
} femu_rtdb_tree_t;

/* What the server knows when it resolves placeholders (`ServerValueContext`). */
typedef struct {
  int64_t now_millis;
} femu_rtdb_sv_context_t;

/* One entry of a multipath update: a path relative to the base and the value that replaces that location. */
typedef struct {
  const uint8_t *path;
  size_t path_len;
  const femu_rtdb_json_t *value;
} femu_rtdb_update_entry_t;

/* --- C-with-PAL kernels of the key encoding --- */

/* The lead byte of a UTF-8 sequence as the encoding stores it, so that bytes order as UTF-16 code units do: the
 * supplementary planes (F0..F4) move below U+E000..U+FFFF (EE, EF). Every other byte is kept. */
uint8_t femu_rtdb_tree_lead_encode(uint8_t b)
  _ensures(b < 238 ==> return == b)
  _ensures(b >= 240 && b <= 244 ==> return == b - 2)
  _ensures(b == 238 ==> return == 243)
  _ensures(b == 239 ==> return == 244)
  _ensures(b > 244 ==> return == b);

/* The inverse of femu_rtdb_tree_lead_encode. */
uint8_t femu_rtdb_tree_lead_decode(uint8_t b)
  _ensures(b < 238 ==> return == b)
  _ensures(b >= 238 && b <= 242 ==> return == b + 2)
  _ensures(b == 243 ==> return == 238)
  _ensures(b == 244 ==> return == 239)
  _ensures(b > 244 ==> return == b);

/* A 32-bit integer key as an unsigned number of the same order. */
uint32_t femu_rtdb_tree_int_bias(int32_t value)
  _ensures((int64_t)return == (int64_t)value + 2147483648);

/* An upper bound of the encoded length of a path of `depth` keys holding `key_bytes` bytes. */
uint64_t femu_rtdb_tree_key_bound(uint64_t key_bytes, uint64_t depth)
  _requires(key_bytes <= 4294967296 && depth <= 4294967296)
  _ensures(return == 1 + key_bytes + 8 * depth);

/* The encoding of one key as a segment, in `out` (at least `len + 8` bytes): the length written. The key is a valid
 * key (femu_rtdb_validate_key). */
size_t femu_rtdb_tree_encode_key(const uint8_t *key, size_t len, uint8_t *out);

/* The key of the segment at the start of `seg`, in `out` (at least `seg_len` bytes): `*key_len` and the length of
 * the segment, or 0 when `seg` does not start with a whole segment. */
size_t femu_rtdb_tree_decode_key(_array const uint8_t *seg, size_t seg_len, _array uint8_t *out, size_t *key_len)
  _requires(seg._length == seg_len && out._length >= seg_len)
  _ensures(out._length == _old(out._length))
  _ensures(seg_len < 3 ==> return == 0)
  _ensures((seg_len >= 3 && seg[0] != 1 && seg[0] != 2) ==> return == 0)
  _ensures((seg_len >= 3 && seg[0] == 1) ==>
           return == ((seg_len >= 9 && FEMU_RTDB_TREE_INT_LEN(seg) >= 1 && FEMU_RTDB_TREE_INT_LEN(seg) <= seg_len - 8 &&
                       seg[7 + FEMU_RTDB_TREE_INT_LEN(seg)] == 0) ? 8 + FEMU_RTDB_TREE_INT_LEN(seg) : 0))
  _ensures((seg_len >= 3 && seg[0] == 1 && return != 0) ==>
           (*key_len == FEMU_RTDB_TREE_INT_LEN(seg) && _forall(size_t j, j < *key_len ==> out[j] == seg[7 + j])))
  _ensures((seg_len >= 3 && seg[0] == 2) ==>
           ((return == 0) == (seg[1] == 0 || _forall(size_t j, (1 <= j && j < seg_len) ==> seg[j] != 0))))
  _ensures((seg_len >= 3 && seg[0] == 2 && return != 0) ==>
           (return >= 3 && return <= seg_len && seg[return - 1] == 0 && *key_len == return - 2 &&
            _forall(size_t j, j < *key_len ==> (seg[1 + j] != 0 && out[j] == FEMU_RTDB_TREE_LEAD_DECODED(seg[1 + j])))))
  _ensures(return != 0 ==> _forall(size_t j, (j >= *key_len && j < out._length) ==> out[j] == _old(out[j])))
  _ensures(_forall(size_t j, (j + 1 >= seg_len && j < out._length) ==> out[j] == _old(out[j])));

/* --- Lifecycle --- */

/* An empty tree checking writes against `limits` (NULL: the production limits). False when the limits do not fit
 * (femu_rtdb_limits_valid). */
bool femu_rtdb_tree_init(femu_rtdb_tree_t *tree, const femu_rtdb_limits_t *limits);
void femu_rtdb_tree_destroy(femu_rtdb_tree_t *tree);

static inline const femu_rtdb_limits_t *femu_rtdb_tree_limits(const femu_rtdb_tree_t *tree) { return &tree->limits; }

/* Whether the tree holds nothing. */
bool femu_rtdb_tree_is_empty(const femu_rtdb_tree_t *tree)
  _ensures(return == (tree->store.entry_count == 0));

/* --- Reads --- */

/* The node at `path` (`Tree::get`); `out->exists` is returned. Borrowed bytes are valid until the next write. */
bool femu_rtdb_tree_get(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_rtdb_node_info_t *out);

/* The key of the child of `path` that follows `after` in the key order (the first child when `after` is NULL), in
 * `key` (`cap` bytes; a key is at most the path limit long). False when there is none. */
bool femu_rtdb_tree_next_child(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, const uint8_t *after,
                               size_t after_len, uint8_t *key, size_t cap, size_t *key_len);

/* The number of children of the node at `path`. */
size_t femu_rtdb_tree_child_count(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path);

/* `Tree::get_json`: the value at `path` as JSON allocated in `arena` (`null` when absent). A path ending in
 * `.priority` reads the priority of its parent. The members of an object are in byte order of their keys.
 * FEMU_RTDB_ERR_OOM when the arena is exhausted. */
femu_rtdb_err_t femu_rtdb_tree_get_json(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                        femu_rtdb_format_t format, femu_arena_t *arena,
                                        const femu_rtdb_json_t **out);

/* `Node::shallow` of the node at `path`: a leaf as itself, every child as `true`; `null` when absent. */
femu_rtdb_err_t femu_rtdb_tree_shallow(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                       femu_arena_t *arena, const femu_rtdb_json_t **out);

/* `Node::retained_bytes` of the node at `path` (0 when absent): the reference's saturating logical charge, each node
 * at FEMU_RTDB_NODE_CHARGE_BYTES, each child key at FEMU_RTDB_KEY_CHARGE_BYTES plus its bytes, plus the bytes of
 * string values and string priorities. */
uint64_t femu_rtdb_tree_retained_bytes(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path);

/* `Node::depth` of the node at `path`: the number of key levels below it (0 for a leaf and when absent). */
size_t femu_rtdb_tree_depth_below(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path);

/* --- Writes --- */

/* `Tree::set`: replaces the value at `path` with `value` (`null` deletes). A path ending in `.priority` sets the
 * priority of an existing parent. Server values are resolved against the tree as it is. A value equal to what is
 * stored leaves the stored form in place (1.0 written over 1 leaves 1).
 *
 * `written`, when not NULL, is an initialized empty tree that receives at its root the node as written, server
 * values resolved (what a write answers); it stays empty for a deletion and for a `.priority` path.
 *
 * Errors, in the reference's order: READ_ONLY_PATH (`.info`), INVALID_PATH (`.priority` before the last key),
 * INVALID_KEY (a built path with an invalid key; not in the reference), PRIORITY_ON_ABSENT_NODE,
 * INVALID_SERVER_VALUE, INVALID_PRIORITY, PATH_TOO_LONG, PATH_TOO_DEEP, STRING_TOO_LONG, INVALID_KEY, INVALID_DATA;
 * FEMU_RTDB_ERR_OOM when memory ran out. On any error the tree is unchanged. A path longer than the path limit (a
 * built one) holds nothing: a `null` written there is accepted and changes nothing, any other value is
 * PATH_TOO_LONG. */
femu_rtdb_err_t femu_rtdb_tree_set(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                   const femu_rtdb_json_t *value, femu_rtdb_sv_context_t context,
                                   femu_rtdb_tree_t *written);

/* `Tree::set` at the child `key` of `path`, for a child path that may exceed the capacity of femu_rtdb_path_t (a
 * push below a long path): the answer the reference gives for the path it builds without a check. */
femu_rtdb_err_t femu_rtdb_tree_set_child(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, const uint8_t *key,
                                         size_t key_len, const femu_rtdb_json_t *value,
                                         femu_rtdb_sv_context_t context, femu_rtdb_tree_t *written);

/* `Tree::update`: a multipath update at `base`. Every entry is parsed, the paths are checked to be disjoint, every
 * entry is checked and its server values resolved against the tree before the update, and only then are the values
 * applied, followed by the priorities. The first refused entry decides the error, and nothing is written. */
femu_rtdb_err_t femu_rtdb_tree_update(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *base,
                                      const femu_rtdb_update_entry_t *entries, size_t count,
                                      femu_rtdb_sv_context_t context);

/* femu_rtdb_tree_update for entries whose paths are already joined to the base and parsed (`paths[i]` holds
 * `values[i]`): the paths are checked to be disjoint, every entry is checked and resolved against the tree before the
 * update, the values are applied and then the priorities. Nothing is written on any error. The caller owns the
 * memory of the paths, so a request's memory bound covers them. */
femu_rtdb_err_t femu_rtdb_tree_update_parsed(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *const *paths,
                                             const femu_rtdb_json_t *const *values, size_t count,
                                             femu_rtdb_sv_context_t context);

/* `Tree::replace_root` with the root of `root` (an import): a value equal to what is stored leaves the stored form in
 * place. `root` is left untouched. */
femu_rtdb_err_t femu_rtdb_tree_replace_root(femu_rtdb_tree_t *tree, const femu_rtdb_tree_t *root);

/* `Node::from_json`: builds in `out` (an initialized empty tree) at its root the node `json` describes for the
 * location `at`, without resolving server values (a `.sv` member is INVALID_SERVER_VALUE). `out` stays empty when the
 * value describes nothing. */
femu_rtdb_err_t femu_rtdb_node_from_json(const femu_rtdb_json_t *json, const femu_rtdb_path_t *at,
                                         const femu_rtdb_limits_t *limits, femu_rtdb_tree_t *out);

/* `Node::within_path_limit`: whether a write of `json` at a location of `depth` keys and `bytes` bytes stays within
 * the path limit, read before server values are resolved (a push is refused before the rules). */
bool femu_rtdb_json_within_path_limit(const femu_rtdb_json_t *json, size_t depth, size_t bytes,
                                      const femu_rtdb_limits_t *limits);

/* `has_server_value`: whether `json` holds a `.sv` member anywhere. */
bool femu_rtdb_json_has_server_value(const femu_rtdb_json_t *json);

/* Sorts `members` by the bytes of their keys and keeps the last of each repeated key, as inserting them into the
 * reference's map does; the new count. */
size_t femu_rtdb_json_sort_members(femu_rtdb_member_t *members, size_t count);

/* --- Snapshots --- */

/* The before-state of a write (`save_scope`, `ScopeSnapshot::view`): `saved` becomes an O(1) copy of `tree` that
 * every read of this header accepts and that later writes to `tree` do not change. Release it with
 * femu_rtdb_tree_destroy, or hand it to femu_rtdb_tree_restore_scope. The reference saves one scope and restores it
 * after writes confined to it; this saves and restores the whole tree, which is the same under that condition. */
void femu_rtdb_tree_save_scope(const femu_rtdb_tree_t *tree, femu_rtdb_tree_t *saved);

/* `restore_scope`: `tree` holds again what `saved` holds; `saved` is consumed. It cannot fail. The checkpoints of
 * `tree` are kept. */
void femu_rtdb_tree_restore_scope(femu_rtdb_tree_t *tree, femu_rtdb_tree_t *saved);

/* TestWorld snapshots of the tree, as the other stores take them (femu_cow_btree.h): a named checkpoint, the restore
 * of one, the baseline a reset returns to. */
femu_store_err_t femu_rtdb_tree_checkpoint(femu_rtdb_tree_t *tree, femu_slice_t name);
femu_store_err_t femu_rtdb_tree_restore(femu_rtdb_tree_t *tree, femu_slice_t name);
femu_store_err_t femu_rtdb_tree_delete_checkpoint(femu_rtdb_tree_t *tree, femu_slice_t name);
femu_store_err_t femu_rtdb_tree_rebaseline(femu_rtdb_tree_t *tree);
femu_store_err_t femu_rtdb_tree_reset_state(femu_rtdb_tree_t *tree);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hook: the `n`th allocating step of the tree's writes from now on fails as if memory ran out (1 is the next
 * one); 0 disarms it. The number of steps taken since the hook was last set is femu_rtdb_tree_debug_steps. */
void femu_rtdb_tree_debug_fail_at(size_t n);
size_t femu_rtdb_tree_debug_steps(void);
#endif

#endif
