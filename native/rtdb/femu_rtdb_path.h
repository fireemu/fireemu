#ifndef FEMU_RTDB_PATH_H
#define FEMU_RTDB_PATH_H

/* Paths of the Realtime Database: sequences of keys from the root (fireemu-core-database/src/path.rs).
 *
 * A path string is split at `/`; empty segments are dropped, so `/a//b/` names `a/b` and both the empty string and
 * `/` name the root. Every segment is a valid key, with two exceptions: `.info` may be the first segment and
 * `.priority` the last one. Keys are checked in order before the length, so the first bad key decides the error.
 *
 * A path holds its keys joined by `/` (no leading slash), which is also its byte length as the limits count it.
 * Parsed paths are at most the path limit (768 bytes); built ones (a child, a join) may be longer, up to
 * FEMU_RTDB_PATH_CAP_BYTES, as the reference builds them without a check. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_error.h"
#include "femu_rtdb_limits.h"

/* A parsed path joined with a parsed relative path (or with one more key of a parsed path). */
#define FEMU_RTDB_PATH_CAP_BYTES (2U * FEMU_RTDB_MAX_PATH_BYTES + 1U)

#define FEMU_RTDB_PRIORITY_KEY ".priority"
#define FEMU_RTDB_INFO_KEY ".info"

typedef struct {
  uint16_t len;   /* bytes of `text` in use */
  uint16_t depth; /* number of keys */
  uint8_t text[FEMU_RTDB_PATH_CAP_BYTES];
} femu_rtdb_path_t;

/* --- C-with-PAL kernel --- */

/* A byte of a path text as it orders: the separator `/` as 0, below every byte a key may hold. */
#define FEMU_RTDB_PATH_UNIT(b) ((b) == 47 ? 0 : (b))

/* The byte length of a path whose `depth` keys hold `key_bytes` bytes: the keys plus the separators between them. */
uint64_t femu_rtdb_path_joined_bytes(uint64_t key_bytes, uint64_t depth)
  _requires(key_bytes <= 4294967296 && depth <= 4294967296)
  _ensures(depth == 0 ==> return == key_bytes)
  _ensures(depth > 0 ==> return == key_bytes + depth - 1);

/* The byte offset of a strict descendant's suffix after the joined prefix and its slash. */
uint32_t femu_rtdb_path_suffix_offset(uint16_t prefix_bytes)
  _ensures(prefix_bytes == 0 ==> return == 0)
  _ensures(prefix_bytes > 0 ==> return == prefix_bytes + 1);

/* --- Path API --- */

void femu_rtdb_path_root(femu_rtdb_path_t *out)
  _ensures(out->len == 0 && out->depth == 0);

/* `Path::parse`: FEMU_RTDB_OK, FEMU_RTDB_ERR_INVALID_PATH (`.info` or `.priority` out of place),
 * FEMU_RTDB_ERR_INVALID_KEY, or FEMU_RTDB_ERR_PATH_TOO_LONG. A path limit above FEMU_RTDB_MAX_PATH_BYTES is read as
 * FEMU_RTDB_MAX_PATH_BYTES. `*out` is written only on success. */
femu_rtdb_err_t femu_rtdb_path_parse(const uint8_t *text, size_t len, const femu_rtdb_limits_t *limits,
                                     femu_rtdb_path_t *out);

/* The path a multipath update entry names: `relative` is parsed, joined to `base`, and the joined path is parsed
 * again so the `.info` and `.priority` placement and the length apply to the whole path (tree.rs:113-121). */
femu_rtdb_err_t femu_rtdb_path_join_parse(const femu_rtdb_path_t *base, const uint8_t *relative, size_t relative_len,
                                          const femu_rtdb_limits_t *limits, femu_rtdb_path_t *out);

static inline size_t femu_rtdb_path_byte_len(const femu_rtdb_path_t *path)
  _ensures(return == path->len)
{
  return path->len;
}

static inline size_t femu_rtdb_path_depth(const femu_rtdb_path_t *path)
  _ensures(return == path->depth)
{
  return path->depth;
}

static inline bool femu_rtdb_path_is_root(const femu_rtdb_path_t *path)
  _ensures(return == (path->depth == 0))
{
  return path->depth == 0U;
}

/* The key at `index` (0 is the first below the root); false past the last. */
bool femu_rtdb_path_key(const femu_rtdb_path_t *path, size_t index, const uint8_t **key, size_t *key_len);

/* The last key; false for the root. */
bool femu_rtdb_path_last(const femu_rtdb_path_t *path, const uint8_t **key, size_t *key_len);

/* The parent; false for the root (and `*out` untouched). */
bool femu_rtdb_path_parent(const femu_rtdb_path_t *path, femu_rtdb_path_t *out);

/* This path extended by `key`, without validation (`Path::child`); FEMU_RTDB_ERR_PATH_TOO_LONG past
 * FEMU_RTDB_PATH_CAP_BYTES, or for an empty key or one holding `/`, which no path can hold. `out` may be `path`. */
femu_rtdb_err_t femu_rtdb_path_child(const femu_rtdb_path_t *path, const uint8_t *key, size_t key_len,
                                     femu_rtdb_path_t *out);

/* This path extended by every key of `relative` (`Path::join`); FEMU_RTDB_ERR_PATH_TOO_LONG past the capacity. */
femu_rtdb_err_t femu_rtdb_path_join(const femu_rtdb_path_t *path, const femu_rtdb_path_t *relative,
                                    femu_rtdb_path_t *out);

/* Whether `ancestor` equals `path` or is one of its ancestors (`Path::contains`): its text is a prefix of the other
 * that ends at a key boundary (the root, the whole text, or a `/`). */
bool femu_rtdb_path_contains(const femu_rtdb_path_t *ancestor, const femu_rtdb_path_t *path)
  _requires(ancestor->len <= 1537 && path->len <= 1537)
  _ensures(return == (ancestor->len <= path->len &&
                      _forall(size_t j, j < ancestor->len ==> ancestor->text[j] == path->text[j]) &&
                      (ancestor->len == 0 || ancestor->len == path->len || path->text[ancestor->len] == 47)));

/* The bytes of `.priority` and `.info` at `at` of a path text, for the contracts below. */
#define FEMU_RTDB_PATH_PRIORITY_AT(t, at) \
  (t[at] == 46 && t[at + 1] == 112 && t[at + 2] == 114 && t[at + 3] == 105 && t[at + 4] == 111 && \
   t[at + 5] == 114 && t[at + 6] == 105 && t[at + 7] == 116 && t[at + 8] == 121)
#define FEMU_RTDB_PATH_INFO_AT(t, at) \
  (t[at] == 46 && t[at + 1] == 105 && t[at + 2] == 110 && t[at + 3] == 102 && t[at + 4] == 111)

/* Whether the last key is `.priority`: a path of at least one key whose text ends in `.priority` after the start or
 * after a `/`. */
bool femu_rtdb_path_is_priority(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return == (path->depth != 0 && path->len >= 9 &&
                      (path->len == 9 || path->text[path->len - 10] == 47) &&
                      FEMU_RTDB_PATH_PRIORITY_AT(path->text, path->len - 9)));

/* Whether the first key is `.info`: after the leading slashes (none in a parsed path) the text holds `.info`,
 * followed by the end or a `/`. */
bool femu_rtdb_path_is_info(const femu_rtdb_path_t *path)
  _requires(path->len <= 1537)
  _ensures(return == _exists(size_t s, s + 5 <= path->len && _forall(size_t j, j < s ==> path->text[j] == 47) &&
                                       FEMU_RTDB_PATH_INFO_AT(path->text, s) &&
                                       (s + 5 == path->len || path->text[s + 5] == 47)));

/* Whether two paths name the same location. */
bool femu_rtdb_path_equal(const femu_rtdb_path_t *a, const femu_rtdb_path_t *b);

/* The order of paths as sequences of keys, each key by its bytes (the reference derives `Ord` on `Vec<String>`):
 * -1, 0 or 1. A path sorts before its descendants. */
int femu_rtdb_path_cmp(const femu_rtdb_path_t *a, const femu_rtdb_path_t *b)
  _requires(a->len <= 1537 && b->len <= 1537)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures(return == 0 ==> (a->len == b->len &&
                            _forall(size_t j, j < a->len ==> FEMU_RTDB_PATH_UNIT(a->text[j]) == FEMU_RTDB_PATH_UNIT(b->text[j]))))
  _ensures(return == -1 ==> _exists(size_t k, k <= a->len && k <= b->len &&
                                    _forall(size_t j, j < k ==> FEMU_RTDB_PATH_UNIT(a->text[j]) == FEMU_RTDB_PATH_UNIT(b->text[j])) &&
                                    ((k < a->len && k < b->len && FEMU_RTDB_PATH_UNIT(a->text[k]) < FEMU_RTDB_PATH_UNIT(b->text[k])) ||
                                     (k == a->len && k < b->len))))
  _ensures(return == 1 ==> _exists(size_t k, k <= a->len && k <= b->len &&
                                   _forall(size_t j, j < k ==> FEMU_RTDB_PATH_UNIT(a->text[j]) == FEMU_RTDB_PATH_UNIT(b->text[j])) &&
                                   ((k < a->len && k < b->len && FEMU_RTDB_PATH_UNIT(a->text[k]) > FEMU_RTDB_PATH_UNIT(b->text[k])) ||
                                    (k == b->len && k < a->len))));

/* The display form, `/` for the root and `/a/b` otherwise, NUL-terminated; the length (without the NUL), or 0 when
 * `cap` is too small. */
size_t femu_rtdb_path_format(const femu_rtdb_path_t *path, _array char *buf, size_t cap)
  _requires(path->len <= 1537 && buf._length == cap)
  _ensures(cap < path->len + 2 ==> return == 0)
  _ensures(cap >= path->len + 2 ==> (return == path->len + 1 && buf[0] == 47 && buf[path->len + 1] == 0))
  _ensures(cap >= path->len + 2 ==> _forall(size_t k, k < path->len ==> buf[k + 1] == (char)path->text[k]))
  _ensures(_forall(size_t k, (k < cap && (cap < path->len + 2 || k > path->len + 1)) ==> buf[k] == _old(buf[k])));

/* `check_disjoint` (tree.rs:212): FEMU_RTDB_ERR_OVERLAPPING_UPDATE when a path equals another or is its ancestor.
 * `paths` is sorted in place by femu_rtdb_path_cmp. */
femu_rtdb_err_t femu_rtdb_paths_check_disjoint(const femu_rtdb_path_t **paths, size_t count);

#endif
