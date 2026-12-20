#include "femu_pb_binary.h"

/* Keep fixed-width floats as bits (including negative zero and NaN payloads). Zigzag is bijective, so its encoded bits also identify a map key. */
uint64_t femu_pb_scalar(uint8_t type, uint64_t bits)
  _ensures(type == 8 ==> return <= 1)
  _ensures(type == 8 && bits == 0 ==> return == 0)
  _ensures(type == 8 && bits != 0 ==> return == 1)
  _ensures(type != 8 && type != 5 && type != 14 && type != 13 && type != 17 ==> return == bits)
{
  if (type == 8U) return bits == 0ULL ? 0ULL : 1ULL;
  uint64_t low = bits & 4294967295ULL;
  if (type == 13U || type == 17U) return low;
  if (type == 5U || type == 14U) return low >= 2147483648ULL ? low | 18446744069414584320ULL : low;
  return bits;
}

/* The bytes a number takes on the wire: 8 for fixed64 (wire 1), 4 for fixed32 (wire 5), else its varint length. */
static inline uint32_t pb_number_width(uint64_t n, uint8_t wire)
  _ensures(return == (wire == 1 ? 8 : (wire == 5 ? 4 : (n < 128 ? 1 : (n < 16384 ? 2 : (n < 2097152 ? 3 :
                      (n < 268435456 ? 4 : (n < 34359738368 ? 5 : (n < 4398046511104 ? 6 : (n < 562949953421312 ? 7 :
                      (n < 72057594037927936 ? 8 : (n < 9223372036854775808 ? 9 : 10))))))))))))
{
  if (wire == 1U) return 8U;
  if (wire == 5U) return 4U;
  if (n < 128ULL) return 1U;
  if (n < 16384ULL) return 2U;
  if (n < 2097152ULL) return 3U;
  if (n < 268435456ULL) return 4U;
  if (n < 34359738368ULL) return 5U;
  if (n < 4398046511104ULL) return 6U;
  if (n < 562949953421312ULL) return 7U;
  if (n < 72057594037927936ULL) return 8U;
  if (n < 9223372036854775808ULL) return 9U;
  return 10U;
}

/* Whether `need` more bytes fit after `pos` in a buffer of `capacity`. */
static inline bool pb_room(uint32_t pos, uint32_t capacity, uint64_t need)
  _requires(pos <= capacity)
  _ensures(return == (need <= capacity - pos))
{
  return need <= (uint64_t)(capacity - pos);
}

/* How a node is written: 0 raw bytes (no field), 1 nothing (an absent singular scalar), 2 a length prefix written
 * after the body (a message or a packed run), 3 a length-delimited byte span (wire 2), 4 a scalar. */
static inline uint8_t pb_emit_kind(bool has_field, bool child, bool repeated, bool group, bool bits, bool len,
                                   bool packed, uint8_t wire)
  _ensures(return == (!has_field ? 0 : (!(child || repeated || group || bits || len) ? 1 :
                      ((child || packed) ? 2 : (wire == 2 ? 3 : 4)))))
{
  if (!has_field) return 0U;
  if (!(child || repeated || group || bits || len)) return 1U;
  if (child || packed) return 2U;
  if (wire == 2U) return 3U;
  return 4U;
}

/* A field key: the tag times 8 plus the wire type (2 for a packed run). */
static inline uint64_t pb_key(uint32_t tag, bool packed, uint8_t wire)
  _ensures(return == tag * 8 + (packed ? 2 : wire))
{
  return (uint64_t)tag * 8U + (packed ? 2U : (uint64_t)wire);
}

/* Whether an open-addressed hash table should grow before inserting another element. */
static inline bool pb_should_grow(uint32_t count, uint32_t cap)
  _ensures(return == (count >= cap / 2))
{
  return count >= cap / 2U;
}

/* Next probe index in a hash table with max index `mask` (`cap - 1`). */
static inline uint32_t pb_probe_next(uint32_t slot, uint32_t mask)
  _requires(slot <= mask)
  _ensures(return <= mask)
  _ensures(slot < mask ==> return == slot + 1)
  _ensures(slot == mask ==> return == 0)
{
  return slot < mask ? slot + 1U : 0U;
}

/* Whether `a + b` fits within `cap` without overflowing `uint64_t`. */
static inline bool pb_add_capped(uint64_t a, uint64_t b, uint32_t cap)
  _ensures(return == (b <= cap && a <= cap - b))
{
  return b <= (uint64_t)cap && a <= (uint64_t)cap - b;
}

#ifndef C2PULSE
#include "femu_pb_groups.h"

/* Wire 255 reads a tagged field. Packed elements supply the implicit wire type. Byte spans borrow the input. */
int femu_pb_read_atom(uint8_t *data, uint32_t size, uint32_t pos, uint8_t packed_wire, femu_pb_atom *out) {
  if (pos >= size) return 0;
  *out = (femu_pb_atom){.wire = packed_wire, .start = pos};
  if (packed_wire == 255U) {
    if (femu_pb_tag(data, size, pos, size, &out->tag, &out->wire, &pos)) return 0;
    if (out->wire == 3U) {
      out->end = pos;
      return 1;
    }
  } else if (packed_wire != 0U && packed_wire != 1U && packed_wire != 5U) return 0;
  out->start = pos;
  if (out->wire == 0U)
    return !FemuPbWire_pb_read_varint64(data, size, pos, size, &out->bits, &out->end);
  if (out->wire == 2U)
    return !FemuPbWire_pb_read_len_delim(data, size, pos, size, &out->start, &out->end);
  uint32_t width = out->wire == 1U ? 8U : 4U;
  if (width > size - pos) return 0;
  for (uint32_t i = 0; i < width; ++i) out->bits |= (uint64_t)data[pos + i] << (8U * i);
  out->end = pos + width;
  return 1;
}

#include <stdlib.h>
#include <string.h>
#include "femu_slice.h"

typedef struct node {
  const femu_pb_member *field;
  struct node *next, *children;
  struct node *merge_next, *merge_tail;
  uint64_t bits;
  uint8_t *bytes;
  uint32_t len;
  uint32_t body_len;
  uint8_t dead;
} node;

typedef struct {
  const femu_pb_member *schema;
  node *pool;
  uint32_t used, limit;
} tree;

typedef struct {
  const femu_pb_member *field;
  node *head, *tail;
} pb_bucket;

typedef struct {
  pb_bucket *buckets;
  uint32_t *bucket_ht;
  uint32_t bucket_count, bucket_cap, bucket_ht_cap;
  node **map_ht;
  uint32_t map_count, map_cap;
  node **group_active;
  node *unknown_head, *unknown_tail;
} pb_merge_state;

static bool same_key(const node *a, const node *b) {
  /* Key tag 1 sorts first. An absent key has the scalar or string default. */
  static const node zero = {0};
  if (!a || !a->field || a->field->tag != 1) a = &zero;
  if (!b || !b->field || b->field->tag != 1) b = &zero;
  return a->bits == b->bits && a->len == b->len && (!a->len || !memcmp(a->bytes, b->bytes, a->len));
}

#define PB_FNV_U64(h, v) do { uint64_t _pv = (v); for (unsigned _pi = 0; _pi < 8U; ++_pi) { (h) ^= (_pv >> (_pi * 8U)) & 255ULL; (h) *= 1099511628211ULL; } } while (0)
#define PB_LIST_APPEND(h, t, n) do { (n)->next = NULL; if (t) (t)->next = (n); else (h) = (n); (t) = (n); } while (0)

static int pb_bucket_cmp(const void *pa, const void *pb) {
  uint32_t ta = ((const pb_bucket *)pa)->field->tag;
  uint32_t tb = ((const pb_bucket *)pb)->field->tag;
  return (ta > tb) - (ta < tb);
}

static pb_bucket *pb_get_bucket(pb_merge_state *s, const femu_pb_member *f) {
  if (s->bucket_ht_cap == 0U) {
    s->bucket_ht_cap = 16U;
    s->bucket_cap = 8U;
    s->buckets = malloc((size_t)s->bucket_cap * sizeof(pb_bucket));
    s->bucket_ht = calloc(s->bucket_ht_cap, sizeof(uint32_t));
    if (!s->buckets || !s->bucket_ht) return NULL;
  }
  uint64_t h = 14695981039346656037ULL;
  PB_FNV_U64(h, (uint64_t)f->tag);
  uint32_t mask = s->bucket_ht_cap - 1U;
  uint32_t slot = (uint32_t)(h & (uint64_t)mask);
  while (s->bucket_ht[slot] != 0U) {
    pb_bucket *b = &s->buckets[s->bucket_ht[slot] - 1U];
    if (b->field == f) return b;
    slot = pb_probe_next(slot, mask);
  }
  if (pb_should_grow(s->bucket_count + 1U, s->bucket_ht_cap)) {
    uint32_t new_ht_cap = s->bucket_ht_cap * 2U;
    uint32_t *new_ht = calloc(new_ht_cap, sizeof(uint32_t));
    if (!new_ht) return NULL;
    uint32_t new_mask = new_ht_cap - 1U;
    for (uint32_t i = 0; i < s->bucket_count; ++i) {
      uint64_t ih = 14695981039346656037ULL;
      PB_FNV_U64(ih, (uint64_t)s->buckets[i].field->tag);
      uint32_t ns = (uint32_t)(ih & (uint64_t)new_mask);
      while (new_ht[ns] != 0U) ns = pb_probe_next(ns, new_mask);
      new_ht[ns] = i + 1U;
    }
    free(s->bucket_ht);
    s->bucket_ht = new_ht;
    s->bucket_ht_cap = new_ht_cap;
    mask = new_mask;
    slot = (uint32_t)(h & (uint64_t)mask);
    while (s->bucket_ht[slot] != 0U) slot = pb_probe_next(slot, mask);
  }
  if (s->bucket_count >= s->bucket_cap) {
    uint32_t new_cap = s->bucket_cap * 2U;
    pb_bucket *new_buckets = realloc(s->buckets, (size_t)new_cap * sizeof(pb_bucket));
    if (!new_buckets) return NULL;
    s->buckets = new_buckets;
    s->bucket_cap = new_cap;
  }
  uint32_t idx = s->bucket_count++;
  s->buckets[idx] = (pb_bucket){.field = f, .head = NULL, .tail = NULL};
  s->bucket_ht[slot] = idx + 1U;
  return &s->buckets[idx];
}

static bool pb_map_replace(pb_merge_state *s, node *item) {
  static const node zero = {0};
  if (s->map_cap == 0U) {
    s->map_cap = 16U;
    s->map_ht = calloc(s->map_cap, sizeof(node *));
    if (!s->map_ht) return false;
  }
  if (pb_should_grow(s->map_count + 1U, s->map_cap)) {
    uint32_t new_cap = s->map_cap * 2U;
    node **new_ht = calloc(new_cap, sizeof(node *));
    if (!new_ht) return false;
    uint32_t new_mask = new_cap - 1U;
    for (uint32_t i = 0; i < s->map_cap; ++i) {
      node *e = s->map_ht[i];
      if (!e || e->dead) continue;
      const node *k = (e->children && e->children->field && e->children->field->tag == 1U) ? e->children : &zero;
      uint64_t eh = 14695981039346656037ULL;
      PB_FNV_U64(eh, (uint64_t)e->field->tag);
      PB_FNV_U64(eh, k->bits);
      PB_FNV_U64(eh, (uint64_t)k->len);
      for (uint32_t j = 0; j < k->len; ++j) eh = (eh ^ (uint64_t)k->bytes[j]) * 1099511628211ULL;
      uint32_t ns = (uint32_t)(eh & (uint64_t)new_mask);
      while (new_ht[ns] != NULL) ns = pb_probe_next(ns, new_mask);
      new_ht[ns] = e;
    }
    free(s->map_ht);
    s->map_ht = new_ht;
    s->map_cap = new_cap;
  }
  const node *k = (item->children && item->children->field && item->children->field->tag == 1U) ? item->children : &zero;
  uint64_t h = 14695981039346656037ULL;
  PB_FNV_U64(h, (uint64_t)item->field->tag);
  PB_FNV_U64(h, k->bits);
  PB_FNV_U64(h, (uint64_t)k->len);
  for (uint32_t j = 0; j < k->len; ++j) h = (h ^ (uint64_t)k->bytes[j]) * 1099511628211ULL;
  uint32_t mask = s->map_cap - 1U;
  uint32_t slot = (uint32_t)(h & (uint64_t)mask);
  while (s->map_ht[slot] != NULL) {
    node *old = s->map_ht[slot];
    if (old->field == item->field && same_key(old->children, item->children)) {
      old->dead = 1U;
      s->map_ht[slot] = item;
      return true;
    }
    slot = pb_probe_next(slot, mask);
  }
  s->map_ht[slot] = item;
  s->map_count++;
  return true;
}

/* Known fields are sorted by tag, preserving repeated order. Unknown fields follow in arrival order. */
static int merge(tree *t, node **head, uint32_t root, const node *chunks, unsigned depth) {
  if (depth > 100U) return -1;
  pb_merge_state s = {0};
  int err = 0;

  for (const node *chunk = chunks; chunk; chunk = chunk->merge_next) {
    uint8_t *data = chunk->bytes;
    uint32_t size = chunk->len;
    uint32_t pos = 0;
    while (pos < size) {
      femu_pb_atom a;
      uint32_t start = pos;
      if (!femu_pb_read_atom(data, size, pos, 255, &a)) {
        err = -1;
        goto done;
      }
      pos = a.end;
      const femu_pb_member *f = &t->schema[root];
      while (f->tag && f->tag != a.tag) ++f;
      bool packed = f->tag && f->repeated && f->wire != 2 && a.wire == 2;
      if (!f->tag || (!packed && f->wire != a.wire)) f = NULL;
      uint32_t cursor = a.start;
      if (packed && cursor == pos) continue;
      pb_bucket *b = NULL;
      if (f) {
        b = pb_get_bucket(&s, f);
        if (!b) {
          err = -2;
          goto done;
        }
      }
      bool first = true;
      do {
        if (packed) {
          if (!femu_pb_read_atom(data, pos, cursor, f->wire, &a)) {
            err = -1;
            goto done;
          }
          cursor = a.end;
        }
        if (t->used >= t->limit) {
          err = -2;
          goto done;
        }
        node *item = &t->pool[t->used++];
        item->field = f;
        if (!f) {
          item->bytes = data + start;
          item->len = pos - start;
          PB_LIST_APPEND(s.unknown_head, s.unknown_tail, item);
          first = false;
          continue;
        }
        if (f->wire != 2) {
          item->bits = femu_pb_scalar(f->kind, a.bits);
        } else if (!f->child) {
          item->bytes = data + a.start;
          item->len = pos - a.start;
          if (f->kind == 9 && !femu_utf8_validate(item->bytes, item->len)) {
            err = -1;
            goto done;
          }
        }
        if (f->map) {
          node sub = {.bytes = data + a.start, .len = pos - a.start};
          err = merge(t, &item->children, f->child, &sub, depth + 1U);
          if (err) goto done;
          if (first && f->group) {
            if (!s.group_active) {
              s.group_active = calloc(256U, sizeof(node *));
              if (!s.group_active) {
                err = -2;
                goto done;
              }
            }
            if (s.group_active[f->group]) s.group_active[f->group]->dead = 1U;
            s.group_active[f->group] = item;
          }
          if (!pb_map_replace(&s, item)) {
            err = -2;
            goto done;
          }
          PB_LIST_APPEND(b->head, b->tail, item);
          first = false;
          continue;
        }
        /* A packed run has one field descriptor and cannot replace an earlier member. */
        if (first) {
          node *old = NULL;
          if (f->group) {
            if (!s.group_active) {
              s.group_active = calloc(256U, sizeof(node *));
              if (!s.group_active) {
                err = -2;
                goto done;
              }
            }
            old = s.group_active[f->group];
          } else if (!f->repeated) {
            old = b->tail;
          }
          if (f->child && !f->repeated) {
            item->bytes = data + a.start;
            item->len = pos - a.start;
            item->merge_next = NULL;
            item->merge_tail = item;
            if (old && old->field == f) {
              old->merge_tail->merge_next = item;
              old->merge_tail = item;
              first = false;
              continue;
            }
            if (old) {
              if (old->field->child && !old->field->map && !old->field->repeated) {
                node *discard = NULL;
                err = merge(t, &discard, old->field->child, old, depth + 1U);
                if (err) goto done;
              }
              old->dead = 1U;
            }
            if (f->group) s.group_active[f->group] = item;
          } else {
            if (old) {
              if (old->field != f && old->field->child && !old->field->map && !old->field->repeated) {
                node *discard = NULL;
                err = merge(t, &discard, old->field->child, old, depth + 1U);
                if (err) goto done;
              }
              old->dead = 1U;
            }
            if (f->group) s.group_active[f->group] = item;
            if (f->child) {
              node sub = {.bytes = data + a.start, .len = pos - a.start};
              err = merge(t, &item->children, f->child, &sub, depth + 1U);
              if (err) goto done;
            }
          }
        }
        PB_LIST_APPEND(b->head, b->tail, item);
        first = false;
      } while (packed && cursor < pos);
    }
  }

  if (s.bucket_count > 1U) qsort(s.buckets, s.bucket_count, sizeof(pb_bucket), pb_bucket_cmp);
  node *out_head = NULL;
  node **tail = &out_head;
  for (uint32_t i = 0; i < s.bucket_count; ++i) {
    for (node *n = s.buckets[i].head; n; n = n->next) {
      if (n->dead) continue;
      if (n->field->child && !n->field->map && !n->field->repeated) {
        err = merge(t, &n->children, n->field->child, n, depth + 1U);
        if (err) goto done;
        n->len = 0U;
      }
      *tail = n;
      tail = &n->next;
    }
  }
  *tail = s.unknown_head;
  *head = out_head;

done:
  free(s.buckets);
  free(s.bucket_ht);
  free(s.map_ht);
  free(s.group_active);
  return err;
}

typedef struct {
  uint8_t *out;
  uint32_t pos, capacity;
} writer;

static bool put_number(writer *w, uint64_t n, uint8_t wire) {
  uint32_t width = pb_number_width(n, wire);
  if (!pb_room(w->pos, w->capacity, width)) return false;
  if (wire == 1U || wire == 5U) {
    for (uint32_t i = 0; i < width; ++i) w->out[w->pos++] = (uint8_t)(n >> (8U * i));
  } else {
    for (uint32_t i = 0; i < width; ++i, n >>= 7U) w->out[w->pos++] = (uint8_t)((n & 127U) | (n >= 128U ? 128U : 0U));
  }
  return true;
}

static bool measure(node *item, uint32_t capacity, uint64_t *out_len) {
  uint64_t total = 0;
  while (item) {
    const femu_pb_member *f = item->field;
    uint8_t kind = f ? pb_emit_kind(true, f->child != 0U, f->repeated, f->group != 0U, item->bits != 0U, item->len != 0U,
                                    f->packed, f->wire)
                     : 0U;
    if (kind == 0U) {
      if (!pb_add_capped(total, item->len, capacity)) return false;
      total += item->len;
    } else if (kind != 1U) {
      uint64_t key_w = pb_number_width(pb_key(f->tag, f->packed, f->wire), 0);
      if (!pb_add_capped(total, key_w, capacity)) return false;
      total += key_w;
      if (kind == 2U) {
        node *first = item;
        uint64_t inner = 0;
        if (f->child) {
          if (!measure(item->children, capacity, &inner)) return false;
        } else {
          for (;;) {
            uint64_t w = pb_number_width(item->bits, f->wire);
            if (!pb_add_capped(inner, w, capacity)) return false;
            inner += w;
            if (!item->next || item->next->field != f) break;
            item = item->next;
          }
        }
        first->body_len = (uint32_t)inner;
        uint64_t prefix_w = pb_number_width(inner, 0);
        if (!pb_add_capped(total, prefix_w, capacity)) return false;
        total += prefix_w;
        if (!pb_add_capped(total, inner, capacity)) return false;
        total += inner;
      } else if (kind == 3U) {
        uint64_t prefix_w = pb_number_width(item->len, 0);
        if (!pb_add_capped(total, prefix_w, capacity)) return false;
        total += prefix_w;
        if (!pb_add_capped(total, item->len, capacity)) return false;
        total += item->len;
      } else {
        uint64_t val_w = pb_number_width(item->bits, f->wire);
        if (!pb_add_capped(total, val_w, capacity)) return false;
        total += val_w;
      }
    }
    item = item->next;
  }
  *out_len = total;
  return true;
}

static bool emit(writer *w, const node *item) {
  while (item) {
    const femu_pb_member *f = item->field;
    uint8_t kind = f ? pb_emit_kind(true, f->child != 0U, f->repeated, f->group != 0U, item->bits != 0U, item->len != 0U,
                                    f->packed, f->wire)
                     : 0U;
    if (kind == 0U) {
      if (!pb_room(w->pos, w->capacity, item->len)) return false;
      memcpy(w->out + w->pos, item->bytes, item->len);
      w->pos += item->len;
    } else if (kind != 1U) {
      if (!put_number(w, pb_key(f->tag, f->packed, f->wire), 0)) return false;
      if (kind == 2U) {
        if (!put_number(w, item->body_len, 0)) return false;
        if (f->child) {
          if (!emit(w, item->children)) return false;
        } else {
          for (;;) {
            if (!put_number(w, item->bits, f->wire)) return false;
            if (!item->next || item->next->field != f) break;
            item = item->next;
          }
        }
      } else if (kind == 3U) {
        if (!put_number(w, item->len, 0) || !pb_room(w->pos, w->capacity, item->len)) return false;
        memcpy(w->out + w->pos, item->bytes, item->len);
        w->pos += item->len;
      } else if (!put_number(w, item->bits, f->wire)) return false;
    }
    item = item->next;
  }
  return true;
}

int femu_pb_transcode(const femu_pb_member *schema, uint32_t root, uint8_t *data, uint32_t size,
                      uint8_t *out, uint32_t capacity) {
  if (!size) return 0;
  if (capacity > INT32_MAX) return -2;
  /* Every node consumes at least one input byte, including packed elements. */
  uint32_t limit = size < 65536U ? size : 65536U;
  tree t = {schema, calloc(limit, sizeof(node)), 0, limit};
  if (!t.pool) return -2;
  node *head = NULL;
  node root_chunk = {.bytes = data, .len = size};
  int result = merge(&t, &head, root, &root_chunk, 0);
  if (!result) {
    uint64_t total = 0;
    writer w = {out, 0, capacity};
    if (!measure(head, capacity, &total) || !emit(&w, head)) result = -2;
    else result = (int)w.pos;
  }
  free(t.pool);
  return result;
}
#endif
