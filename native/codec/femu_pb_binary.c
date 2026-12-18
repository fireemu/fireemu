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
  uint64_t bits;
  uint8_t *bytes;
  uint32_t len;
} node;

typedef struct {
  const femu_pb_member *schema;
  node *pool;
  uint32_t used, limit;
} tree;

static bool same_key(const node *a, const node *b) {
  /* Key tag 1 sorts first. An absent key has the scalar or string default. */
  static const node zero = {0};
  if (!a || !a->field || a->field->tag != 1) a = &zero;
  if (!b || !b->field || b->field->tag != 1) b = &zero;
  return a->bits == b->bits && a->len == b->len && (!a->len || !memcmp(a->bytes, b->bytes, a->len));
}

/* Known fields are sorted by tag, preserving repeated order. Unknown fields follow in arrival order. */
static int merge(tree *t, node **head, uint32_t root, uint8_t *data, uint32_t size, unsigned depth) {
  if (depth > 100U) return -1;
  uint32_t pos = 0;
  while (pos < size) {
    femu_pb_atom a;
    uint32_t start = pos;
    if (!femu_pb_read_atom(data, size, pos, 255, &a)) return -1;
    pos = a.end;
    const femu_pb_member *f = &t->schema[root];
    while (f->tag && f->tag != a.tag) ++f;
    bool packed = f->tag && f->repeated && f->wire != 2 && a.wire == 2;
    if (!f->tag || (!packed && f->wire != a.wire)) f = NULL;
    uint32_t cursor = a.start;
    if (packed && cursor == pos) continue;
    node **tail = NULL;
    do {
      if (packed) {
        if (!femu_pb_read_atom(data, pos, cursor, f->wire, &a)) return -1;
        cursor = a.end;
      }
      if (t->used >= t->limit) return -2;
      node *item = &t->pool[t->used++];
      item->field = f;
      if (!f) {
        item->bytes = data + start;
        item->len = pos - start;
      } else if (f->wire != 2) {
        item->bits = femu_pb_scalar(f->kind, a.bits);
      } else if (!f->child) {
        item->bytes = data + a.start;
        item->len = pos - a.start;
        if (f->kind == 9 && !femu_utf8_validate(item->bytes, item->len)) return -1;
      }
      if (f && f->map) {
        int err = merge(t, &item->children, f->child, data + a.start, pos - a.start, depth + 1);
        if (err) return err;
      }
      /* A packed run has one field descriptor and cannot replace an earlier member. */
      if (tail) {
        item->next = *tail;
        *tail = item;
        tail = &item->next;
        continue;
      }
      node **slot = head;
      while (*slot) {
        node *old = *slot;
        const femu_pb_member *g = old->field;
        if (f && g && ((f->group && f->group == g->group) ||
                       (f == g && (!f->repeated || (f->map && same_key(old->children, item->children)))))) {
          if (f == g && !f->map) item->children = old->children;
          *slot = old->next;
          break;
        }
        slot = &old->next;
      }
      if (f && f->child && !f->map) {
        int err = merge(t, &item->children, f->child, data + a.start, pos - a.start, depth + 1);
        if (err) return err;
      }
      if (f) {
        slot = head;
        while (*slot && (*slot)->field && (*slot)->field->tag <= f->tag) slot = &(*slot)->next;
      }
      item->next = *slot;
      *slot = item;
      if (packed) tail = &item->next;
    } while (packed && cursor < pos);
  }
  return 0;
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
        uint32_t start = w->pos;
        if (f->child) {
          if (!emit(w, item->children)) return false;
        } else {
          for (;;) {
            if (!put_number(w, item->bits, f->wire)) return false;
            if (!item->next || item->next->field != f) break;
            item = item->next;
          }
        }
        uint32_t length = w->pos - start;
        uint8_t prefix[5];
        writer tmp = {prefix, 0, sizeof prefix};
        if (!put_number(&tmp, length, 0) || !pb_room(w->pos, w->capacity, tmp.pos)) return false;
        memmove(w->out + start + tmp.pos, w->out + start, length);
        memcpy(w->out + start, prefix, tmp.pos);
        w->pos += tmp.pos;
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
  int result = merge(&t, &head, root, data, size, 0);
  writer w = {out, 0, capacity};
  if (!result) result = emit(&w, head) ? (int)w.pos : -2;
  free(t.pool);
  return result;
}
#endif
