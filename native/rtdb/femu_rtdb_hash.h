#ifndef FEMU_RTDB_HASH_H
#define FEMU_RTDB_HASH_H

/* Node hashes: the `ETag`s of the REST API and the compare-and-set hashes of transactions and listens
 * (fireemu-core-database/src/hash.rs).
 *
 * The hash is the one the SDKs compute (`LeafNode.hash` and `ChildrenNode.hash` of `@firebase/database`) and the
 * official emulator answers as the `ETag`: the base64 SHA-1 of a text. For a leaf the text is the priority, if any
 * (`priority:<priority>:`), then `boolean:true`, `number:<bits>` or `string:<text>`. For a node with children it is
 * the priority, then `:<key>:<hash>` for every child in priority order (priority, then key), whatever order selected
 * them. A number enters as the 16 lowercase hex digits of the bits of its double value, so `1` and `1.0` hash alike
 * and `0` and `-0.0` do not; a string enters as its bytes.
 *
 * SHA-1 is used here only because the SDKs and the official emulator define the hash with it: the hash detects a
 * changed value, and nothing relies on its collision resistance.
 *
 * Every function reads the tree as it is and leaves it unchanged. The only error is FEMU_RTDB_ERR_OOM. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "femu_rtdb_error.h"
#include "femu_rtdb_node.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_tree.h"
#include "pal.h"

/* The length of a hash (the base64 of 20 bytes) and the size of a buffer that holds a hash or an `ETag` with its
 * terminator. */
#define FEMU_RTDB_HASH_LEN 28U
#define FEMU_RTDB_HASH_CAP 29U

/* The `ETag` of an absent value. */
#define FEMU_RTDB_NULL_ETAG "null_etag"

/* --- C-with-PAL kernels --- */

/* The lowercase hex digit of a nibble. */
uint8_t femu_rtdb_hash_hex_char(uint8_t nibble)
  _requires(nibble < 16)
  _ensures(nibble < 10 ==> return == 48 + nibble)
  _ensures(nibble >= 10 ==> return == 87 + nibble);

/* The character of a sextet in the standard base64 alphabet (RFC 4648 section 4). */
uint8_t femu_rtdb_hash_b64_char(uint8_t sextet)
  _requires(sextet < 64)
  _ensures(sextet < 26 ==> return == 65 + sextet)
  _ensures(sextet >= 26 && sextet < 52 ==> return == 71 + sextet)
  _ensures(sextet >= 52 && sextet < 62 ==> return == sextet - 4)
  _ensures(sextet == 62 ==> return == 43)
  _ensures(sextet == 63 ==> return == 47);

/* --- Hash API --- */

/* `node_hash`: the hash of the node at `path`, NUL-terminated; the empty string when the location holds nothing. */
femu_rtdb_err_t femu_rtdb_node_hash(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                    char out[FEMU_RTDB_HASH_CAP]);

/* `etag`: the hash of the node at `path`, or FEMU_RTDB_NULL_ETAG when the location holds nothing. */
femu_rtdb_err_t femu_rtdb_etag(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                               char out[FEMU_RTDB_HASH_CAP]);

/* The hash of a leaf with a priority (FEMU_RTDB_PRIORITY_NONE or NULL: without one). */
femu_rtdb_err_t femu_rtdb_leaf_hash(const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *priority,
                                    char out[FEMU_RTDB_HASH_CAP]);

/* The hash of a priority read as a leaf without a priority (`Priority::as_leaf`), which is what a read of
 * `<location>/.priority` hashes; the empty string for no priority. */
femu_rtdb_err_t femu_rtdb_priority_hash(const femu_rtdb_priority_t *priority, char out[FEMU_RTDB_HASH_CAP]);

/* The `ETag` of a read of `path`: for `<location>/.priority` the hash of the priority of the location as a leaf, for
 * any other path femu_rtdb_etag; FEMU_RTDB_NULL_ETAG when there is nothing (adapter-database rest.rs `tag_at`). */
femu_rtdb_err_t femu_rtdb_etag_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                  char out[FEMU_RTDB_HASH_CAP]);

/* `children_hash_without_priority`: the hash of the children `keys` of the node at `parent` as a parent without a
 * priority (the window of a query). The keys may come in any order and are distinct; a key that names no child is
 * left out. The empty string when nothing is selected. */
femu_rtdb_err_t femu_rtdb_children_hash(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *parent,
                                        const femu_slice_t *keys, size_t count, char out[FEMU_RTDB_HASH_CAP]);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hook: the `n`th allocation of the hashes from now on fails (1 is the next one); 0 disarms it. */
void femu_rtdb_hash_debug_fail_at(size_t n);
size_t femu_rtdb_hash_debug_steps(void);
#endif

#endif
