#ifndef FEMU_RTDB_UPDATE_H
#define FEMU_RTDB_UPDATE_H

/* Multi-path updates over REST (`PATCH`, RTDB-6): the entries of a body (rest.rs `patch_entries`), the order in which
 * the official emulator hands out the entries of one write (scala_map.rs `write_tree`, `write_order`), and the echo a
 * PATCH answers (rest.rs `patch_echo`): each entry's value with its server values resolved against the tree before the
 * update (server_value.rs `resolve`), gathered by path. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_tree.h"
#include "femu_slice.h"

/* One entry of a PATCH body: the member's key as it was sent and its value. */
typedef struct {
  femu_slice_t key;
  const femu_rtdb_json_t *value;
} femu_rtdb_patch_entry_t;

typedef enum {
  FEMU_RTDB_PATCH_OK = 0,
  /* The body is no object, or a key is no path, names the root or lies below `.info`: the PATCH text. */
  FEMU_RTDB_PATCH_REFUSED,
  /* Memory ran out. */
  FEMU_RTDB_PATCH_OOM,
} femu_rtdb_patch_err_t;

/* `patch_entries`: the members of `body` (an object, NULL when the body was refused as data) in the order they were
 * sent, a repeated key at its first place with its last value. `order` lists the outermost keys as sent (repeats
 * included). Each key must parse as a path under `limits` that is neither the root nor below `.info`. */
femu_rtdb_patch_err_t femu_rtdb_patch_entries(const femu_rtdb_json_t *body, const femu_rtdb_json_key_at_t *order,
                                              size_t order_count, const femu_rtdb_limits_t *limits,
                                              femu_arena_t *arena, femu_rtdb_patch_entry_t **out, size_t *count);

/* No entry ends at a node. */
#define FEMU_RTDB_WRITE_NO_LEAF SIZE_MAX

/* A node of the tree one multi-path write is gathered into: its key below the parent, the entry ending at it, and its
 * children in the order of a Scala map. */
typedef struct femu_rtdb_write_node femu_rtdb_write_node_t;
struct femu_rtdb_write_node {
  femu_slice_t key;
  size_t leaf;
  femu_rtdb_write_node_t *children;
  size_t count;
};

/* `write_tree`: entry `i` was sent as `raw[i]` (distinct texts) and names the keys `keys[i][0..depths[i])` below the
 * base. The entries are gathered in the order of a Scala map of the raw texts; each node keeps the first entry ending
 * at it, and its children are listed in the order of a Scala map of their keys in order of first appearance. False
 * when memory ran out. */
bool femu_rtdb_write_tree(const femu_slice_t *raw, const femu_slice_t *const *keys, const size_t *depths, size_t count,
                          femu_arena_t *arena, femu_rtdb_write_node_t *root);

/* `write_order`: the entries of `root` depth first, a node's own entry before its children's; the number written. */
size_t femu_rtdb_write_order(const femu_rtdb_write_node_t *root, size_t *order, size_t cap);

/* `resolve`: `value` with its server values resolved as a write of it at `at` would resolve them against `tree`
 * (for a `.priority` path, against the stored priority of the parent). FEMU_RTDB_ERR_INVALID_SERVER_VALUE for a
 * placeholder the reference refuses, FEMU_RTDB_ERR_OOM when memory ran out. */
femu_rtdb_err_t femu_rtdb_json_resolve(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *at,
                                       const femu_rtdb_json_t *value, int64_t now_millis, femu_arena_t *arena,
                                       const femu_rtdb_json_t **out);

/* The keys of the path text `text` (keys joined by `/`; empty: none) after its first `skip`, at most `cap` of them,
 * into `out`, each a slice of `text` without `/`; the number written. */
size_t femu_rtdb_keys_after(const uint8_t *text, size_t len, size_t skip, femu_slice_t *out, size_t cap);

/* `patch_echo`: the answer to a PATCH at `base` whose entries name the parsed paths `paths` (base joined with each
 * key): each entry's value resolved against `tree` (a value the reference cannot resolve echoes as null), gathered by
 * path in write order. False when memory ran out. */
bool femu_rtdb_patch_echo(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *base, const femu_rtdb_patch_entry_t *entries,
                          const femu_rtdb_path_t *const *paths, size_t count, int64_t now_millis, femu_arena_t *arena,
                          femu_rtdb_json_ordered_t *out);

#endif
