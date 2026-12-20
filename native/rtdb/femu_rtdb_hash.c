#include "femu_rtdb_hash.h"

#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"
#include "femu_rtdb_key.h"
#include "femu_rtdb_put_scan.h"
#include "femu_rtdb_query.h"

/* --- C-with-PAL verified kernels --- */

uint8_t femu_rtdb_hash_hex_char(uint8_t nibble)
  _requires(nibble < 16)
  _ensures(nibble < 10 ==> return == 48 + nibble)
  _ensures(nibble >= 10 ==> return == 87 + nibble)
{
  if (nibble < 10U) {
    return (uint8_t)(48U + nibble);
  }
  return (uint8_t)(87U + nibble);
}

uint8_t femu_rtdb_hash_b64_char(uint8_t sextet)
  _requires(sextet < 64)
  _ensures(sextet < 26 ==> return == 65 + sextet)
  _ensures(sextet >= 26 && sextet < 52 ==> return == 71 + sextet)
  _ensures(sextet >= 52 && sextet < 62 ==> return == sextet - 4)
  _ensures(sextet == 62 ==> return == 43)
  _ensures(sextet == 63 ==> return == 47)
{
  if (sextet < 26U) {
    return (uint8_t)(65U + sextet);
  }
  if (sextet < 52U) {
    return (uint8_t)(71U + sextet);
  }
  if (sextet < 62U) {
    return (uint8_t)(sextet - 4U);
  }
  if (sextet == 62U) {
    return 43U;
  }
  return 47U;
}

/* The base64 letter of the sextet `x` (femu_rtdb_hash_b64_char), for the contracts below. */
#define FEMU_RTDB_B64C(x) (x < 26 ? 65 + x : (x < 52 ? 71 + x : (x < 62 ? x - 4 : (x == 62 ? 43 : 47))))
/* The four letters at `out[at..]` encode the three bytes at `digest[i..]`. */
#define FEMU_RTDB_B64_QUAD(out, at, digest, i)                                                                    \
  ((_specint)out[at] == FEMU_RTDB_B64C(digest[i] / 4) &&                                                         \
   (_specint)out[at + 1] == FEMU_RTDB_B64C(digest[i] % 4 * 16 + digest[i + 1] / 16) &&                            \
   (_specint)out[at + 2] == FEMU_RTDB_B64C(digest[i + 1] % 16 * 4 + digest[i + 2] / 64) &&                        \
   (_specint)out[at + 3] == FEMU_RTDB_B64C(digest[i + 2] % 64))

/* Base64 of the three bytes at `digest[i]` into the four letters at `out[at]`; nothing else of `out` changes. */
static void b64_quad(_array const uint8_t *digest, size_t i, _array uint8_t *out, size_t at)
  _requires(i + 3 <= digest._length && at + 4 <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(FEMU_RTDB_B64_QUAD(out, at, digest, i))
  _ensures(_forall(_specint k, (k >= 0 && k < out._length && (k < at || k >= at + 4)) ==> out[k] == _old(out[k])))
{
  uint8_t d0 = digest[i];
  uint8_t d1 = digest[i + 1U];
  uint8_t d2 = digest[i + 2U];
  out[at] = femu_rtdb_hash_b64_char((uint8_t)(d0 / 4U));
  out[at + 1U] = femu_rtdb_hash_b64_char((uint8_t)(d0 % 4U * 16U + d1 / 16U));
  out[at + 2U] = femu_rtdb_hash_b64_char((uint8_t)(d1 % 16U * 4U + d2 / 64U));
  out[at + 3U] = femu_rtdb_hash_b64_char((uint8_t)(d2 % 64U));
}

/* Standard base64 with padding of the 20 bytes of a digest: 27 letters, one `=` and the terminating NUL. */
static void digest_base64(_array const uint8_t *digest, _array uint8_t *out)
  _requires(digest._length == 20 && out._length == 29)
  _ensures(out._length == 29)
  _ensures(_forall(size_t g, g < 6 ==> FEMU_RTDB_B64_QUAD(out, 4 * g, digest, 3 * g)))
  _ensures((_specint)out[24] == FEMU_RTDB_B64C(digest[18] / 4))
  _ensures((_specint)out[25] == FEMU_RTDB_B64C(digest[18] % 4 * 16 + digest[19] / 16))
  _ensures((_specint)out[26] == FEMU_RTDB_B64C(digest[19] % 16 * 4))
  _ensures(out[27] == 61 && out[28] == 0)
{
  size_t i = 0U;
  size_t at = 0U;
  for (size_t g = 0U; g < 6U; g++)
    _invariant(g <= 6 && i == 3 * g && at == 4 * g && digest._length == 20 && out._length == 29)
    _invariant(_forall(size_t h, h < g ==> FEMU_RTDB_B64_QUAD(out, 4 * h, digest, 3 * h)))
  {
    b64_quad(digest, i, out, at);
    i = i + 3U;
    at = at + 4U;
  }
  /* The last two bytes: two letters, the low four bits of the second padded with zeros, and one `=`. */
  uint8_t d0 = digest[18];
  uint8_t d1 = digest[19];
  out[24] = femu_rtdb_hash_b64_char((uint8_t)(d0 / 4U));
  out[25] = femu_rtdb_hash_b64_char((uint8_t)(d0 % 4U * 16U + d1 / 16U));
  out[26] = femu_rtdb_hash_b64_char((uint8_t)(d1 % 16U * 4U));
  out[27] = '=';
  out[28] = 0U;
}

/* `null_etag` (FEMU_RTDB_NULL_ETAG) and its NUL at the start of `out`; the rest stays. */
static void put_null_etag(_array char *out)
  _requires(out._length == 29)
  _ensures(out._length == 29)
  _ensures(out[0] == 110 && out[1] == 117 && out[2] == 108 && out[3] == 108 && out[4] == 95)
  _ensures(out[5] == 101 && out[6] == 116 && out[7] == 97 && out[8] == 103 && out[9] == 0)
  _ensures(_forall(_specint k, (k >= 10 && k < 29) ==> out[k] == _old(out[k])))
{
  femu_rtdb_put_char(out, 0, 'n');
  femu_rtdb_put_char(out, 1, 'u');
  femu_rtdb_put_char(out, 2, 'l');
  femu_rtdb_put_char(out, 3, 'l');
  femu_rtdb_put_char(out, 4, '_');
  femu_rtdb_put_char(out, 5, 'e');
  femu_rtdb_put_char(out, 6, 't');
  femu_rtdb_put_char(out, 7, 'a');
  femu_rtdb_put_char(out, 8, 'g');
  femu_rtdb_put_char(out, 9, '\0');
}

/* An empty hash as the `ETag` of nothing: `null_etag`; any other hash, and the error, stay as they are. */
static femu_rtdb_err_t as_etag(femu_rtdb_err_t err, _array char *out)
  _requires(out._length == 29)
  _ensures(return == err && out._length == 29)
  _ensures((err == 0 && _old(out[0]) == 0) ==>
           (out[0] == 110 && out[1] == 117 && out[2] == 108 && out[3] == 108 && out[4] == 95 && out[5] == 101 &&
            out[6] == 116 && out[7] == 97 && out[8] == 103 && out[9] == 0))
  _ensures((err != 0 || _old(out[0]) != 0) ==> _forall(_specint k, (k >= 0 && k < 29) ==> out[k] == _old(out[k])))
  _ensures(_forall(_specint k, (k >= 10 && k < 29) ==> out[k] == _old(out[k])))
{
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  if (out[0] != '\0') {
    return err;
  }
  put_null_etag(out);
  return err;
}

#ifndef C2PULSE

_Static_assert(sizeof(FEMU_RTDB_NULL_ETAG) == 10U, "as_etag writes the ten bytes of FEMU_RTDB_NULL_ETAG");

_Static_assert(FEMU_SHA1_DIGEST_BYTES == 20U && FEMU_RTDB_HASH_CAP == 29U, "digest_base64 writes 29 bytes of 20");

/* --- Allocations (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static size_t g_fail_at = 0U;
static size_t g_steps = 0U;

void femu_rtdb_hash_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_steps = 0U;
}

size_t femu_rtdb_hash_debug_steps(void) { return g_steps; }

static bool step_ok(void) {
  g_steps++;
  return g_fail_at == 0U || g_steps != g_fail_at;
}
#else
static bool step_ok(void) { return true; }
#endif

/* --- The text that is hashed --- */

/* Short texts (every leaf but a long string, a parent of a few children) stay in `small`. */
#define TEXT_SMALL_BYTES 256U

typedef struct {
  uint8_t *bytes;
  size_t len;
  size_t cap;
  bool failed;
  uint8_t small[TEXT_SMALL_BYTES];
} text_t;

static void text_init(text_t *text) {
  text->bytes = text->small;
  text->len = 0U;
  text->cap = TEXT_SMALL_BYTES;
  text->failed = false;
}

static void text_free(text_t *text) {
  if (text->bytes != text->small) {
    free(text->bytes);
  }
  text->bytes = text->small;
}

static void text_put(text_t *text, const uint8_t *bytes, size_t len) {
  if (text->failed) {
    return;
  }
  if (len > text->cap - text->len) {
    size_t cap = text->cap;
    while (len > cap - text->len) {
      if (cap > SIZE_MAX / 2U) {
        text->failed = true;
        return;
      }
      cap *= 2U;
    }
    uint8_t *grown = step_ok() ? (uint8_t *)malloc(cap) : NULL;
    if (grown == NULL) {
      text->failed = true;
      return;
    }
    memcpy(grown, text->bytes, text->len);
    text_free(text);
    text->bytes = grown;
    text->cap = cap;
  }
  if (len > 0U) {
    memcpy(text->bytes + text->len, bytes, len);
  }
  text->len += len;
}

static void text_puts(text_t *text, const char *literal) { text_put(text, (const uint8_t *)literal, strlen(literal)); }

/* `number:` and the big-endian bits of the double value in lowercase hex (hash.rs:100-104). */
static void text_put_number(text_t *text, femu_rtdb_number_t number) {
  uint8_t hex[16];
  uint64_t bits = 0U;
  double value = femu_rtdb_number_as_f64(number);
  memcpy(&bits, &value, sizeof(bits));
  for (unsigned i = 0U; i < 16U; i++) {
    hex[i] = femu_rtdb_hash_hex_char((uint8_t)((bits >> (60U - 4U * i)) & 15U));
  }
  text_puts(text, "number:");
  text_put(text, hex, sizeof(hex));
}

/* `priority:<priority>:`, or nothing without a priority. */
static void text_put_priority(text_t *text, const femu_rtdb_priority_t *priority) {
  if (priority == NULL || priority->kind == FEMU_RTDB_PRIORITY_NONE) {
    return;
  }
  text_puts(text, "priority:");
  if (priority->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    text_put_number(text, priority->number);
  } else {
    text_puts(text, "string:");
    text_put(text, priority->text, priority->text_len);
  }
  text_puts(text, ":");
}

static void text_put_leaf(text_t *text, const femu_rtdb_leaf_t *leaf) {
  if (leaf->kind == FEMU_RTDB_LEAF_BOOL) {
    text_puts(text, leaf->boolean ? "boolean:true" : "boolean:false");
  } else if (leaf->kind == FEMU_RTDB_LEAF_NUMBER) {
    text_put_number(text, leaf->number);
  } else {
    text_puts(text, "string:");
    text_put(text, leaf->text, leaf->text_len);
  }
}

/* The hash of the finished text in `out`; the text is released. */
static femu_rtdb_err_t text_finish(text_t *text, char out[FEMU_RTDB_HASH_CAP]) {
  uint8_t digest[FEMU_SHA1_DIGEST_BYTES];
  bool failed = text->failed;
  if (!failed) {
    femu_sha1(femu_slice_from_bytes(text->bytes, text->len), digest);
    digest_base64(digest, (uint8_t *)out);
  } else {
    out[0] = '\0';
  }
  text_free(text);
  return failed ? FEMU_RTDB_ERR_OOM : FEMU_RTDB_OK;
}

/* --- Children in priority order --- */

typedef struct {
  uint8_t *key;
  size_t key_len;
  femu_rtdb_index_t priority; /* the priority as an index value; text borrowed from the tree */
  char hash[FEMU_RTDB_HASH_CAP];
} hashed_child_t;

typedef struct {
  hashed_child_t *items;
  size_t count;
  size_t cap;
} hashed_children_t;

static void children_free(hashed_children_t *children) {
  for (size_t i = 0U; i < children->count; i++) {
    free(children->items[i].key);
  }
  free(children->items);
  children->items = NULL;
  children->count = 0U;
  children->cap = 0U;
}

/* A new last entry holding a copy of `key`, or NULL when memory ran out. */
static hashed_child_t *children_add(hashed_children_t *children, const uint8_t *key, size_t key_len) {
  if (children->count == children->cap) {
    size_t cap = children->cap == 0U ? 8U : children->cap * 2U;
    hashed_child_t *grown = NULL;
    if (cap <= SIZE_MAX / sizeof(*grown) && step_ok()) {
      grown = (hashed_child_t *)realloc(children->items, cap * sizeof(*grown));
    }
    if (grown == NULL) {
      return NULL;
    }
    children->items = grown;
    children->cap = cap;
  }
  uint8_t *copy = step_ok() ? (uint8_t *)malloc(key_len > 0U ? key_len : 1U) : NULL;
  if (copy == NULL) {
    return NULL;
  }
  memcpy(copy, key, key_len);
  hashed_child_t *item = &children->items[children->count++];
  item->key = copy;
  item->key_len = key_len;
  return item;
}

static void priority_index(const femu_rtdb_priority_t *priority, femu_rtdb_index_t *out) {
  memset(out, 0, sizeof(*out));
  if (priority->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    out->kind = FEMU_RTDB_INDEX_NUMBER;
    out->number = priority->number;
  } else if (priority->kind == FEMU_RTDB_PRIORITY_STRING) {
    out->kind = FEMU_RTDB_INDEX_STRING;
    out->text = priority->text;
    out->text_len = priority->text_len;
  }
}

/* The priority order: by priority, then by key (query.rs `compare_children` of the default order). */
static int by_priority(const void *left, const void *right) {
  const hashed_child_t *a = (const hashed_child_t *)left;
  const hashed_child_t *b = (const hashed_child_t *)right;
  int by_value = femu_rtdb_index_cmp(&a->priority, &b->priority);
  return by_value != 0 ? by_value : femu_rtdb_name_compare(a->key, a->key_len, b->key, b->key_len);
}

/* The hash of a parent with `priority` holding `children` (hash.rs `hash_children`). */
static femu_rtdb_err_t hash_parent(hashed_children_t *children, const femu_rtdb_priority_t *priority,
                                   char out[FEMU_RTDB_HASH_CAP]) {
  text_t text;
  text_init(&text);
  qsort(children->items, children->count, sizeof(*children->items), by_priority);
  text_put_priority(&text, priority);
  for (size_t i = 0U; i < children->count; i++) {
    const hashed_child_t *child = &children->items[i];
    text_puts(&text, ":");
    text_put(&text, child->key, child->key_len);
    text_puts(&text, ":");
    text_put(&text, (const uint8_t *)child->hash, strlen(child->hash));
  }
  return text_finish(&text, out);
}

/* One walk: the tree, the path of the node being hashed (extended in place for its children and restored) and the
 * buffer the next key is read into, shared by every level so that a level of the recursion stays small. */
typedef struct {
  const femu_rtdb_tree_t *tree;
  femu_rtdb_path_t path;
  uint8_t key[FEMU_RTDB_MAX_PATH_BYTES];
} walk_t;

/* The hash of the node `info` describes at the path of the walk. */
static femu_rtdb_err_t hash_at(walk_t *walk, const femu_rtdb_node_info_t *info, char out[FEMU_RTDB_HASH_CAP]);

/* Adds the child `key` of the path of the walk with its priority and hash; a key that names no child is left out. */
static femu_rtdb_err_t add_child(walk_t *walk, const uint8_t *key, size_t key_len, hashed_children_t *children) {
  femu_rtdb_node_info_t info;
  uint16_t parent_len = walk->path.len;
  uint16_t parent_depth = walk->path.depth;
  if (femu_rtdb_path_child(&walk->path, key, key_len, &walk->path) != FEMU_RTDB_OK) {
    return FEMU_RTDB_OK;
  }
  femu_rtdb_err_t err = FEMU_RTDB_OK;
  if (femu_rtdb_tree_get(walk->tree, &walk->path, &info)) {
    hashed_child_t *item = children_add(children, key, key_len);
    if (item == NULL) {
      err = FEMU_RTDB_ERR_OOM;
    } else {
      priority_index(&info.priority, &item->priority);
      err = hash_at(walk, &info, item->hash);
    }
  }
  walk->path.len = parent_len;
  walk->path.depth = parent_depth;
  return err;
}

static femu_rtdb_err_t hash_at(walk_t *walk, const femu_rtdb_node_info_t *info, char out[FEMU_RTDB_HASH_CAP]) {
  out[0] = '\0';
  if (!info->has_children) {
    return femu_rtdb_leaf_hash(&info->leaf, &info->priority, out);
  }
  hashed_children_t children = {NULL, 0U, 0U};
  femu_rtdb_err_t err = FEMU_RTDB_OK;
  size_t key_len = 0U;
  for (;;) {
    /* The key before the next one is the last one added: the shared buffer was reused below it. */
    const hashed_child_t *last = children.count > 0U ? &children.items[children.count - 1U] : NULL;
    if (!femu_rtdb_tree_next_child(walk->tree, &walk->path, last != NULL ? last->key : NULL,
                                   last != NULL ? last->key_len : 0U, walk->key, sizeof(walk->key), &key_len)) {
      break;
    }
    err = add_child(walk, walk->key, key_len, &children);
    if (err != FEMU_RTDB_OK) {
      break;
    }
  }
  if (err == FEMU_RTDB_OK) {
    err = hash_parent(&children, &info->priority, out);
  }
  children_free(&children);
  return err;
}

/* --- Hash API --- */

femu_rtdb_err_t femu_rtdb_leaf_hash(const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *priority,
                                    char out[FEMU_RTDB_HASH_CAP]) {
  text_t text;
  text_init(&text);
  text_put_priority(&text, priority);
  text_put_leaf(&text, leaf);
  return text_finish(&text, out);
}

femu_rtdb_err_t femu_rtdb_priority_hash(const femu_rtdb_priority_t *priority, char out[FEMU_RTDB_HASH_CAP]) {
  femu_rtdb_leaf_t leaf;
  out[0] = '\0';
  if (priority == NULL || priority->kind == FEMU_RTDB_PRIORITY_NONE) {
    return FEMU_RTDB_OK;
  }
  memset(&leaf, 0, sizeof(leaf));
  if (priority->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    leaf.kind = FEMU_RTDB_LEAF_NUMBER;
    leaf.number = priority->number;
  } else {
    leaf.kind = FEMU_RTDB_LEAF_STRING;
    leaf.text = priority->text;
    leaf.text_len = priority->text_len;
  }
  return femu_rtdb_leaf_hash(&leaf, NULL, out);
}

femu_rtdb_err_t femu_rtdb_node_hash(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                    char out[FEMU_RTDB_HASH_CAP]) {
  femu_rtdb_node_info_t info;
  walk_t walk;
  out[0] = '\0';
  if (!femu_rtdb_tree_get(tree, path, &info)) {
    return FEMU_RTDB_OK;
  }
  walk.tree = tree;
  walk.path = *path;
  return hash_at(&walk, &info, out);
}

femu_rtdb_err_t femu_rtdb_etag(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                               char out[FEMU_RTDB_HASH_CAP]) {
  return as_etag(femu_rtdb_node_hash(tree, path, out), out);
}

femu_rtdb_err_t femu_rtdb_etag_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                  char out[FEMU_RTDB_HASH_CAP]) {
  femu_rtdb_path_t parent;
  femu_rtdb_node_info_t info;
  if (!femu_rtdb_path_is_priority(path) || !femu_rtdb_path_parent(path, &parent)) {
    return femu_rtdb_etag(tree, path, out);
  }
  out[0] = '\0';
  if (!femu_rtdb_tree_get(tree, &parent, &info)) {
    return as_etag(FEMU_RTDB_OK, out);
  }
  return as_etag(femu_rtdb_priority_hash(&info.priority, out), out);
}

femu_rtdb_err_t femu_rtdb_children_hash(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *parent,
                                        const femu_slice_t *keys, size_t count, char out[FEMU_RTDB_HASH_CAP]) {
  hashed_children_t children = {NULL, 0U, 0U};
  walk_t walk;
  femu_rtdb_err_t err = FEMU_RTDB_OK;
  out[0] = '\0';
  walk.tree = tree;
  walk.path = *parent;
  for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
    err = add_child(&walk, keys[i].ptr, keys[i].len, &children);
  }
  if (err == FEMU_RTDB_OK && children.count > 0U) {
    err = hash_parent(&children, NULL, out);
  }
  children_free(&children);
  return err;
}

#endif
