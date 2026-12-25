/* The onDisconnect operations a connection has queued (on_disconnect.rs), as a tree of path segments: a node holds a
 * rendered value, or children in the order they were first written. femu_rtdb_ws.inc includes this file.
 *
 * Running time: a message touches only the nodes on its paths. A node finds a child through a hash index once it has
 * a few (the keys come from the client, so the hash is keyed with random bytes drawn once per process), and a message
 * is made atomic by a journal of what it changed, undone when it fails, instead of a copy of every queued operation.
 * A linear lookup or a copy per message made a connection's onDisconnect work quadratic in what it had queued. */

#include <pthread.h>
#include <time.h>

#include "femu_rtdb_ws_hash.h"
#include "femu_rtdb_ws_index.h"

struct ws_pending {
  struct ws_pending *next;     /* the next sibling, in the order first written */
  struct ws_pending *prev;     /* the previous sibling */
  struct ws_pending *children; /* the first child */
  struct ws_pending *last;     /* the last child */
  size_t child_count;
  /* Open addressing over the children once there are FEMU_RTDB_WS_INDEX_FROM of them: NULL is free, ws_tombstone
   * removed. */
  struct ws_pending **slots;
  size_t slot_cap;  /* 0 without an index */
  size_t slot_used; /* children and tombstones */
  uint8_t *key;
  size_t key_len;
  ws_text_t data;
  bool has_value;
  bool hashed;
};

/* The children of a node, as the node holds them (saved and restored whole by the journal). */
typedef struct {
  ws_pending_t *children, *last;
  size_t child_count;
  ws_pending_t **slots;
  size_t slot_cap, slot_used;
} ws_kids_t;

static ws_pending_t ws_tombstone;

/* --- Keyed hashing (SipHash-1-3) --- */

static uint64_t ws_hash_key[2];
static pthread_once_t ws_hash_once = PTHREAD_ONCE_INIT;

static void ws_hash_seed(void) {
  uint8_t bytes[16];
  if (!femu_crypto_random_bytes(bytes, sizeof bytes)) {
    /* No random bytes: still a different key per process and run, only easier to guess. */
    uint64_t mix = (uint64_t)(uintptr_t)&mix ^ ((uint64_t)time(NULL) << 20) ^ (uint64_t)clock() * 0x9E3779B97F4A7C15ULL;
    memcpy(bytes, &mix, 8U);
    mix = mix * 0xBF58476D1CE4E5B9ULL + 0x94D049BB133111EBULL;
    memcpy(bytes + 8, &mix, 8U);
  }
  memcpy(&ws_hash_key[0], bytes, 8U);
  memcpy(&ws_hash_key[1], bytes + 8, 8U);
}

/* SipHash-1-3 of `key` under the process's random key; the steps are the proved kernels of femu_rtdb_ws_hash.h. */
static uint64_t ws_key_hash(const uint8_t *key, size_t len) {
  pthread_once(&ws_hash_once, ws_hash_seed);
  uint64_t v[4] = {ws_hash_key[0] ^ 0x736F6D6570736575ULL, ws_hash_key[1] ^ 0x646F72616E646F6DULL,
                   ws_hash_key[0] ^ 0x6C7967656E657261ULL, ws_hash_key[1] ^ 0x7465646279746573ULL};
  size_t whole = len - len % 8U;
  for (size_t at = 0U; at < whole; at += 8U) femu_rtdb_sip_absorb(v, femu_rtdb_sip_le64(key, at));
  uint8_t tail[8] = {0};
  if (len > whole) memcpy(tail, key + whole, len - whole);
  femu_rtdb_sip_absorb(v, femu_rtdb_sip_last(femu_rtdb_sip_le64(tail, 0U), (uint64_t)len));
  v[2] ^= 0xFFU;
  for (int k = 0; k < 3; k++) femu_rtdb_sip_round(v);
  return v[0] ^ v[1] ^ v[2] ^ v[3];
}

/* --- The index of a node's children --- */

static bool ws_key_is(const ws_pending_t *child, const uint8_t *key, size_t len) {
  /* Keys of other lengths differ at once (most children, in the scan of a node without an index). */
  return child->key_len == len && femu_rtdb_sorted_then(len == 0U ? 0 : memcmp(child->key, key, len), len, len) == 0;
}

static size_t ws_index_home(const uint8_t *key, size_t len, size_t cap) {
  return (size_t)femu_rtdb_ws_index_home(ws_key_hash(key, len), (uint64_t)cap);
}

static unsigned ws_slot_state(const ws_pending_t *slot) {
  return slot == NULL ? FEMU_RTDB_WS_SLOT_FREE : slot == &ws_tombstone ? FEMU_RTDB_WS_SLOT_REMOVED : FEMU_RTDB_WS_SLOT_CHILD;
}

/* Probing ends: the index is at most half full (femu_rtdb_ws_index_room), so a free slot follows every home. */
static void ws_index_place(ws_pending_t **slots, size_t cap, ws_pending_t *child) {
  size_t at = ws_index_home(child->key, child->key_len, cap);
  while (femu_rtdb_ws_probe_step(ws_slot_state(slots[at]), false) != FEMU_RTDB_WS_PROBE_MISS)
    at = femu_rtdb_ws_index_next(at, cap);
  slots[at] = child;
}

/* Builds the index anew with room for twice the children (tombstones dropped); false when memory ran out. */
static bool ws_index_rebuild(ws_pending_t *node) {
  uint64_t wanted = femu_rtdb_ws_index_capacity(node->child_count);
  if (wanted > SIZE_MAX / sizeof(ws_pending_t *)) return false;
  size_t cap = (size_t)wanted;
  ws_pending_t **slots = calloc(cap, sizeof(*slots));
  if (!slots) return false;
  for (ws_pending_t *c = node->children; c; c = c->next) ws_index_place(slots, cap, c);
  free(node->slots);
  node->slots = slots;
  node->slot_cap = cap;
  node->slot_used = node->child_count;
  return true;
}

/* The child of `node` named `key`, NULL when there is none. */
static ws_pending_t *ws_pending_find(const ws_pending_t *node, const uint8_t *key, size_t len) {
  if (!node->slots) {
    for (ws_pending_t *c = node->children; c; c = c->next)
      if (ws_key_is(c, key, len)) return c;
    return NULL;
  }
  for (size_t at = ws_index_home(key, len, node->slot_cap);; at = femu_rtdb_ws_index_next(at, node->slot_cap)) {
    ws_pending_t *c = node->slots[at];
    unsigned state = ws_slot_state(c);
    int step = femu_rtdb_ws_probe_step(state, state == FEMU_RTDB_WS_SLOT_CHILD && ws_key_is(c, key, len));
    if (step == FEMU_RTDB_WS_PROBE_MISS) return NULL;
    if (step == FEMU_RTDB_WS_PROBE_HIT) return c;
  }
}

/* Makes room in the index for one more child (before the child is linked, so that it cannot fail after). */
static bool ws_index_reserve(ws_pending_t *node) {
  if (femu_rtdb_ws_index_room(node->child_count, node->slots != NULL, node->slot_used, node->slot_cap)) return true;
  return ws_index_rebuild(node);
}

static void ws_index_add(ws_pending_t *node, ws_pending_t *child) {
  if (!node->slots) return;
  ws_index_place(node->slots, node->slot_cap, child);
  node->slot_used++;
}

static void ws_index_remove(ws_pending_t *node, const ws_pending_t *child) {
  if (!node->slots) return;
  size_t at = ws_index_home(child->key, child->key_len, node->slot_cap);
  while (femu_rtdb_ws_probe_step(ws_slot_state(node->slots[at]), node->slots[at] == child) != FEMU_RTDB_WS_PROBE_HIT)
    at = femu_rtdb_ws_index_next(at, node->slot_cap);
  node->slots[at] = &ws_tombstone;
}

/* --- Nodes --- */

static void ws_pending_free(ws_pending_t *p);

static ws_kids_t ws_kids_take(ws_pending_t *node) {
  ws_kids_t kids = {node->children, node->last, node->child_count, node->slots, node->slot_cap, node->slot_used};
  node->children = node->last = NULL;
  node->child_count = 0U;
  node->slots = NULL;
  node->slot_cap = node->slot_used = 0U;
  return kids;
}

static void ws_kids_put(ws_pending_t *node, ws_kids_t kids) {
  node->children = kids.children;
  node->last = kids.last;
  node->child_count = kids.child_count;
  node->slots = kids.slots;
  node->slot_cap = kids.slot_cap;
  node->slot_used = kids.slot_used;
}

static void ws_kids_free(ws_kids_t kids) {
  ws_pending_t *c = kids.children;
  while (c) {
    ws_pending_t *next = c->next;
    ws_pending_free(c);
    c = next;
  }
  free(kids.slots);
}

/* Frees one node and everything below it (not its siblings). */
static void ws_pending_free(ws_pending_t *p) {
  if (!p) return;
  ws_kids_free(ws_kids_take(p));
  free(p->key);
  femu_rtdb_text_free(&p->data);
  free(p);
}

/* --- The journal of one message --- */

typedef enum {
  WS_UNDO_APPEND,  /* a child was linked last below `node` */
  WS_UNDO_REPLACE, /* `node`'s value and children were replaced; the old ones are kept here until the commit */
  WS_UNDO_UNLINK,  /* `child` was unlinked from `node` (its own links still name its old neighbours) */
} ws_undo_kind_t;

typedef struct {
  ws_undo_kind_t kind;
  ws_pending_t *node;
  ws_pending_t *child;
  bool hashed;
  bool has_value;
  ws_text_t data;
  ws_kids_t kids;
} ws_undo_t;

typedef struct {
  ws_undo_t *entries;
  size_t count, cap;
} ws_journal_t;

/* Room for one more entry, taken before the change it records. */
static bool ws_journal_reserve(ws_journal_t *journal) {
  if (femu_rtdb_ws_journal_room(journal->count, journal->cap)) return true;
  if (journal->cap > SIZE_MAX / 2U / sizeof(ws_undo_t)) return false;
  size_t cap = (size_t)femu_rtdb_ws_journal_grow((uint64_t)journal->cap);
  ws_undo_t *entries = realloc(journal->entries, cap * sizeof(*entries));
  if (!entries) return false;
  journal->entries = entries;
  journal->cap = cap;
  return true;
}

static void ws_journal_note(ws_journal_t *journal, ws_undo_t entry) {
  journal->entries[journal->count++] = entry;
}

/* Links `child` last below `node`, whose index has room (ws_index_reserve). */
static void ws_link_last(ws_pending_t *node, ws_pending_t *child) {
  child->prev = node->last;
  child->next = NULL;
  if (node->last) node->last->next = child;
  else node->children = child;
  node->last = child;
  node->child_count++;
  ws_index_add(node, child);
}

static void ws_unlink(ws_pending_t *node, ws_pending_t *child) {
  if (child->prev) child->prev->next = child->next;
  else node->children = child->next;
  if (child->next) child->next->prev = child->prev;
  else node->last = child->prev;
  node->child_count--;
  ws_index_remove(node, child);
}

/* Puts `child` back where ws_unlink took it from (its neighbours are in place again, the journal being undone last
 * change first). Undoing cannot fail: when the index has no room and none can be had, it is dropped and lookups below
 * `node` scan its children. */
static void ws_relink(ws_pending_t *node, ws_pending_t *child) {
  if (child->prev) child->prev->next = child;
  else node->children = child;
  if (child->next) child->next->prev = child;
  else node->last = child;
  node->child_count++;
  if (!node->slots) return;
  if (femu_rtdb_ws_index_room(FEMU_RTDB_WS_INDEX_FROM, true, node->slot_used, node->slot_cap)) {
    ws_index_add(node, child);
  } else if (!ws_index_rebuild(node)) { /* a rebuilt index holds `child` already */
    free(node->slots);
    node->slots = NULL;
    node->slot_cap = node->slot_used = 0U;
  }
}

/* Undoes every change of the message, the last first. */
static void ws_journal_undo(ws_journal_t *journal) {
  while (journal->count > 0U) {
    ws_undo_t *e = &journal->entries[--journal->count];
    switch (e->kind) {
      case WS_UNDO_APPEND: {
        ws_pending_t *child = e->node->last;
        ws_unlink(e->node, child);
        e->node->hashed = e->hashed;
        ws_pending_free(child);
        break;
      }
      case WS_UNDO_REPLACE:
        ws_kids_free(ws_kids_take(e->node));
        femu_rtdb_text_free(&e->node->data);
        e->node->data = e->data;
        e->node->has_value = e->has_value;
        e->node->hashed = e->hashed;
        ws_kids_put(e->node, e->kids);
        break;
      case WS_UNDO_UNLINK:
        ws_relink(e->node, e->child);
        e->node->hashed = e->hashed;
        break;
    }
  }
  free(journal->entries);
  *journal = (ws_journal_t){0};
}

/* Keeps every change of the message and frees what they replaced. */
static void ws_journal_commit(ws_journal_t *journal) {
  for (size_t i = 0U; i < journal->count; i++) {
    ws_undo_t *e = &journal->entries[i];
    if (e->kind == WS_UNDO_REPLACE) {
      femu_rtdb_text_free(&e->data);
      ws_kids_free(e->kids);
    } else if (e->kind == WS_UNDO_UNLINK) {
      e->child->next = e->child->prev = NULL;
      ws_pending_free(e->child);
    }
  }
  free(journal->entries);
  *journal = (ws_journal_t){0};
}

/* --- Changes, each recorded before it is made --- */

static ws_pending_t *ws_pending_child_or_add(ws_pending_t *parent, const uint8_t *key, size_t len,
                                             ws_journal_t *journal) {
  ws_pending_t *found = ws_pending_find(parent, key, len);
  if (found) return found;
  if (!ws_journal_reserve(journal) || !ws_index_reserve(parent)) return NULL;
  ws_pending_t *child = calloc(1U, sizeof(*child));
  if (!child) return NULL;
  if (len) {
    child->key = malloc(len);
    if (!child->key) {
      free(child);
      return NULL;
    }
    memcpy(child->key, key, len);
    child->key_len = len;
  }
  ws_journal_note(journal, (ws_undo_t){.kind = WS_UNDO_APPEND, .node = parent, .hashed = parent->hashed});
  ws_link_last(parent, child);
  if (femu_rtdb_ws_hashed_after_add(parent->child_count)) parent->hashed = true;
  return child;
}

/* Replaces `node`'s value and children by `data` (moved in; NULL bytes for none) and `has_value`. */
static bool ws_pending_replace(ws_pending_t *node, ws_text_t data, bool has_value, ws_journal_t *journal) {
  if (!ws_journal_reserve(journal)) return false;
  ws_journal_note(journal, (ws_undo_t){.kind = WS_UNDO_REPLACE,
                                       .node = node,
                                       .hashed = node->hashed,
                                       .has_value = node->has_value,
                                       .data = node->data,
                                       .kids = ws_kids_take(node)});
  node->data = data;
  node->has_value = has_value;
  node->hashed = false;
  return true;
}

static bool ws_pending_set_value(ws_pending_t *node, const ws_json_t *value, ws_journal_t *journal) {
  ws_text_t rendered = {0};
  if (!ws_render(&rendered, value) || !ws_pending_replace(node, rendered, true, journal)) {
    femu_rtdb_text_free(&rendered);
    return false;
  }
  return true;
}

static bool ws_pending_remove_child(ws_pending_t *node, ws_pending_t *child, ws_journal_t *journal) {
  if (!ws_journal_reserve(journal)) return false;
  ws_journal_note(journal, (ws_undo_t){.kind = WS_UNDO_UNLINK, .node = node, .child = child, .hashed = node->hashed});
  ws_unlink(node, child);
  if (!node->children) node->hashed = false;
  return true;
}

static bool ws_pending_place(ws_pending_t *node, femu_arena_t *arena, const ws_path_t *path, size_t depth,
                             const ws_json_t *value, ws_journal_t *journal) {
  uint32_t step = femu_rtdb_ws_place_step(depth, path->depth, node->has_value);
  if (step == 0U) return ws_pending_set_value(node, value, journal);
  if (step == 1U) {
    femu_rtdb_json_read_t read;
    if (femu_rtdb_json_read(node->data.bytes, node->data.len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) return false;
    const ws_json_t *edited = ws_edit(arena, read.json, path, depth, value);
    return edited != NULL && ws_pending_set_value(node, edited, journal);
  }
  const uint8_t *key;
  size_t len;
  if (!femu_rtdb_path_key(path, depth, &key, &len)) return false;
  ws_pending_t *child = ws_pending_child_or_add(node, key, len, journal);
  return child != NULL && ws_pending_place(child, arena, path, depth + 1U, value, journal);
}

static bool ws_pending_forget(ws_pending_t *node, femu_arena_t *arena, const ws_path_t *path, size_t depth,
                              bool *empty_out, ws_journal_t *journal) {
  uint32_t step = femu_rtdb_ws_place_step(depth, path->depth, node->has_value);
  if (step == 0U) {
    if (!ws_pending_replace(node, (ws_text_t){0}, false, journal)) return false;
    *empty_out = true;
    return true;
  }
  const uint8_t *key;
  size_t len;
  if (!femu_rtdb_path_key(path, depth, &key, &len)) return false;
  if (step == 1U) {
    femu_rtdb_json_read_t read;
    if (femu_rtdb_json_read(node->data.bytes, node->data.len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) return false;
    const ws_json_t *value = read.json;
    bool is_object = value->kind == FEMU_RTDB_JSON_OBJECT;
    bool dot_value = is_object && ws_get(value, ".value") != NULL;
    if (femu_rtdb_ws_forget_untouched(is_object, dot_value, is_object && !dot_value && ws_child(value, key, len) != NULL)) {
      *empty_out = false;
      return true;
    }
    femu_rtdb_member_t *ordered = value->count ? malloc(value->count * sizeof(*ordered)) : NULL;
    if (value->count && !ordered) return false;
    if (value->count) {
      memcpy(ordered, value->members, value->count * sizeof(*ordered));
      qsort(ordered, value->count, sizeof(*ordered), ws_member_name_cmp);
    }
    bool ok = ws_pending_replace(node, (ws_text_t){0}, false, journal);
    for (size_t i = 0U; ok && i < value->count; i++) {
      femu_rtdb_member_t m = ordered[i];
      bool at_key = m.key_len == len && (len == 0U || memcmp(m.key, key, len) == 0);
      if (!femu_rtdb_ws_forget_spreads(m.value->kind == FEMU_RTDB_JSON_NULL, at_key,
                                       at_key && ws_vanishes(m.value, path, depth + 1U))) {
        continue;
      }
      ws_pending_t *child = ws_pending_child_or_add(node, m.key, m.key_len, journal);
      ok = child != NULL && ws_pending_set_value(child, m.value, journal);
    }
    free(ordered);
    if (!ok) return false;
    return ws_pending_forget(node, arena, path, depth, empty_out, journal);
  }
  ws_pending_t *child = ws_pending_find(node, key, len);
  if (child) {
    bool child_empty = false;
    if (!ws_pending_forget(child, arena, path, depth + 1U, &child_empty, journal)) return false;
    if (child_empty && !ws_pending_remove_child(node, child, journal)) return false;
  }
  *empty_out = !node->has_value && node->children == NULL;
  return true;
}
