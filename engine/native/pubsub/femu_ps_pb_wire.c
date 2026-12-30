#include "femu_ps_pb_wire.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

uint8_t femu_ps_pb_key_split(uint64_t key, _out uint32_t *tag, _out uint8_t *wire)
  _ensures(return <= 3)
  _ensures(return == 1 ==> key > 4294967295ULL)
  _ensures(key > 4294967295ULL ==> return == 1)
  _ensures(return == 0 ==> (*tag >= 1 && *tag <= 536870911 && *wire <= 5))
  _ensures((return == 2) == (key <= 4294967295ULL && key % 8 > 5))
  _ensures((return == 3) == (key <= 4294967295ULL && key % 8 <= 5 && key / 8 == 0))
  _ensures(return == 0 ==> (*tag == key / 8 && *wire == key % 8))
{
  *tag = 0U;
  *wire = 0U;
  if (key > 4294967295ULL) {
    return 1U;
  }
  uint64_t wt = key % 8ULL;
  if (wt > 5ULL) {
    return 2U;
  }
  uint64_t number = key / 8ULL;
  if (number < 1ULL) {
    return 3U;
  }
  /* Unreachable (a 32-bit key shifted by three is below 2^29); it gives the prover the bound without bit-vector
     reasoning, and verify_ps_pb.c shows with CBMC that no key takes this branch. */
  if (number > 536870911ULL) {
    return 3U;
  }
  *tag = (uint32_t)number;
  *wire = (uint8_t)wt;
  return 0U;
}

uint32_t femu_ps_pb_varint_len(uint64_t value)
  _ensures(return >= 1 && return <= 10)
  _ensures((_specint)value < FEMU_PS_PB_P128(return) && (return == 1 || (_specint)value >= FEMU_PS_PB_P128(return - 1)))
{
  uint32_t n = 1U;
  uint64_t rest = value / 128U;
  while (rest != 0ULL && n < 10U)
    _invariant(n >= 1 && n <= 10)
    _invariant((_specint)rest == (_specint)value / FEMU_PS_PB_P128(n))
    _invariant(n == 1 || (_specint)value >= FEMU_PS_PB_P128(n - 1))
    _decreases(10 - n)
  {
    rest = rest / 128U;
    n = n + 1U;
  }
  return n;
}

/* The bytes of a field's key (its number and a wire type) as a varint. */
static uint64_t key_len(uint32_t number)
  _ensures(return == (number < 16 ? 1 : (number < 2048 ? 2 : (number < 262144 ? 3 : (number < 33554432 ? 4 : 5)))))
{
  /* The varint of `number << 3`: a new byte at each seven bits, the first holding four bits of the number. */
  if (number < 16U) return 1U;
  if (number < 2048U) return 2U;
  if (number < 262144U) return 3U;
  if (number < 33554432U) return 4U;
  return 5U;
}

uint32_t femu_ps_pb_varint_put(uint64_t value, _array uint8_t *out)
  _requires(out._length == 10)
  _ensures(out._length == 10)
  _ensures(return >= 1 && return <= 10)
{
  uint32_t n = 0U;
  uint64_t rest = value;
  while (rest >= 128ULL && n < 9U)
    _invariant(n <= 9 && out._length == 10)
  {
    out[n] = (uint8_t)((rest & 127ULL) | 128ULL);
    rest = rest >> 7U;
    n = n + 1U;
  }
  out[n] = (uint8_t)(rest & 255ULL);
  return n + 1U;
}

bool femu_ps_pb_len_fits(uint64_t len, uint32_t pos, uint32_t size)
  _requires(pos <= size)
  _ensures(return == (len <= (uint64_t)(size - pos)))
{
  uint32_t remaining = size - pos;
  return len <= (uint64_t)remaining;
}

int64_t femu_ps_pb_int32_from_varint(uint64_t value)
  _ensures(return >= -2147483648LL && return <= 2147483647LL)
  _ensures((_specint)return == ((_specint)value % 4294967296 >= 2147483648 ? (_specint)value % 4294967296 - 4294967296
                                                                              : (_specint)value % 4294967296))
{
  uint64_t low = value % 4294967296ULL; /* the low 32 bits, written as a remainder so the prover needs no bit-vector reasoning */
  if (low >= 2147483648ULL) {
    return (int64_t)low - 4294967296LL;
  }
  return (int64_t)low;
}

static uint64_t rust_byte_capacity(uint32_t capacity, uint32_t length)
  _ensures(length <= capacity ==> return == capacity)
  _ensures(length > capacity ==> return >= 8 && return >= length && return >= 2ULL * capacity)
  _ensures(length > capacity ==> (return == 8 || return == length || return == 2ULL * capacity))
{
  if (length <= capacity) return capacity;
  uint64_t grown = 2ULL * capacity;
  if (grown < 8ULL) grown = 8ULL;
  if (grown < length) grown = length;
  return grown;
}

enum { WT_VARINT = 0, WT_64 = 1, WT_LEN = 2, WT_SGROUP = 3, WT_EGROUP = 4, WT_32 = 5 };

static bool kind_is_varint(uint8_t kind)
  _ensures(return == (kind <= 3))
{
  return kind == FEMU_PS_PB_KIND_INT32 || kind == FEMU_PS_PB_KIND_INT64 || kind == FEMU_PS_PB_KIND_BOOL ||
         kind == FEMU_PS_PB_KIND_ENUM;
}

static uint8_t kind_wire(uint8_t kind)
  _ensures(return == (kind == 4 ? 1 : (kind <= 3 ? 0 : 2)))
{
  if (kind == FEMU_PS_PB_KIND_DOUBLE) return WT_64;
  return kind_is_varint(kind) ? WT_VARINT : WT_LEN;
}

static bool card_is_list(uint8_t card)
  _ensures(return == (card == 2 || card == 3))
{
  return card == FEMU_PS_PB_CARD_REPEATED || card == FEMU_PS_PB_CARD_MAP;
}

static bool kind_is_bytes(uint8_t kind)
  _ensures(return == (kind == 5 || kind == 6))
{
  return kind == FEMU_PS_PB_KIND_STRING || kind == FEMU_PS_PB_KIND_BYTES;
}

static bool kind_is_number(uint8_t kind)
  _ensures(return == (kind <= 4))
{
  return kind_is_varint(kind) || kind == FEMU_PS_PB_KIND_DOUBLE;
}

static bool kind_is_message(uint8_t kind)
  _ensures(return == (kind == 7))
{
  return kind == FEMU_PS_PB_KIND_MESSAGE;
}

static inline bool pb_field_end(uint64_t len, uint32_t pos, uint32_t size, _out uint32_t *end)
  _requires(pos <= size)
  _ensures(return == ((_specint)pos + (_specint)len <= (_specint)size))
  _ensures((_specint)*end == (return ? (_specint)pos + (_specint)len : (_specint)pos))
{
  *end = pos;
  if (!femu_ps_pb_len_fits(len, pos, size)) return false;
  *end = pos + (uint32_t)len;
  return true;
}

/* The eight bytes at `at`, read little-endian (a `double`'s IEEE-754 bits on the wire). */
#define FEMU_PS_PB_LE8(b, at) ((_specint)b[at] + 256 * ((_specint)b[at + 1] + 256 * ((_specint)b[at + 2] + 256 * \
  ((_specint)b[at + 3] + 256 * ((_specint)b[at + 4] + 256 * ((_specint)b[at + 5] + 256 * ((_specint)b[at + 6] + \
  256 * (_specint)b[at + 7])))))))
static uint64_t pb_le64(_array const uint8_t *b, size_t at)
  _requires(at < b._length && b._length - at >= 8)
  _ensures((_specint)return == FEMU_PS_PB_LE8(b, at))
{
  uint64_t v = (uint64_t)b[at + 7U];
  v = v * 256U + b[at + 6U];
  v = v * 256U + b[at + 5U];
  v = v * 256U + b[at + 4U];
  v = v * 256U + b[at + 3U];
  v = v * 256U + b[at + 2U];
  v = v * 256U + b[at + 1U];
  v = v * 256U + b[at];
  return v;
}

/* Writes `bits` as eight little-endian bytes. */
static void pb_le64_put(uint64_t bits, _array uint8_t *out)
  _requires(out._length == 8)
  _ensures(out._length == 8)
  _ensures(out[0] == bits % 256 && out[1] == (bits / 256) % 256 && out[2] == (bits / 65536) % 256 &&
           out[3] == (bits / 16777216) % 256 && out[4] == (bits / 4294967296) % 256 &&
           out[5] == (bits / 1099511627776) % 256 && out[6] == (bits / 281474976710656) % 256 &&
           out[7] == bits / 72057594037927936)
{
  out[0] = (uint8_t)(bits % 256U);
  out[1] = (uint8_t)((bits / 256U) % 256U);
  out[2] = (uint8_t)((bits / 65536U) % 256U);
  out[3] = (uint8_t)((bits / 16777216U) % 256U);
  out[4] = (uint8_t)((bits / 4294967296ULL) % 256U);
  out[5] = (uint8_t)((bits / 1099511627776ULL) % 256U);
  out[6] = (uint8_t)((bits / 281474976710656ULL) % 256U);
  out[7] = (uint8_t)(bits / 72057594037927936ULL);
}

/* The value a varint gives a field of a varint kind (prost: `as i64`, `!= 0`, `as i32`). */
static int64_t pb_varint_scalar(uint8_t kind, uint64_t raw)
  _ensures(kind == 1 ==> return == (int64_t)raw)
  _ensures(kind == 2 ==> return == (raw != 0 ? 1 : 0))
  _ensures((kind != 1 && kind != 2) ==>
           (_specint)return == ((_specint)raw % 4294967296 >= 2147483648 ? (_specint)raw % 4294967296 - 4294967296
                                                                          : (_specint)raw % 4294967296))
{
  if (kind == 1U) return (int64_t)raw;
  if (kind == 2U) return raw != 0U ? 1 : 0;
  return femu_ps_pb_int32_from_varint(raw);
}

/* Whether a singular scalar equals the proto3 default, so prost leaves it out: an empty string or bytes, a double of
 * +0.0 or -0.0 (every bit but the sign clear), any other number 0. */
static bool pb_scalar_is_default(uint8_t kind, int64_t i64, size_t len)
  _ensures(return == ((kind == 5 || kind == 6) ? len == 0
                      : (kind == 4 ? (_specint)(uint64_t)i64 % 9223372036854775808 == 0 : i64 == 0)))
{
  if (kind == 5U || kind == 6U) return len == 0U;
  if (kind == 4U) return (uint64_t)i64 % 9223372036854775808ULL == 0U;
  return i64 == 0;
}

/* The room of a list slot holding `count` of `cap`: 0 when there is room, 1 when it must grow to `*next` (4, then
 * doubling), 2 when doubling would pass 32 bits. */
static uint8_t pb_slot_room(uint32_t count, uint32_t cap, _out uint32_t *next)
  _ensures(return <= 2)
  _ensures((return == 0) == (count < cap))
  _ensures((return == 2) == (count >= cap && cap > 2147483647))
  _ensures(return == 0 ==> *next == cap)
  _ensures(return == 1 ==> (_specint)*next == (cap == 0 ? 4 : 2 * (_specint)cap))
  _ensures(return == 2 ==> *next == cap)
{
  *next = cap;
  if (count < cap) return 0U;
  if (cap > 2147483647U) return 2U;
  *next = cap == 0U ? 4U : cap * 2U;
  return 1U;
}

/* The payload bytes a skipped field of a fixed-width wire type has: 4 for 32-bit, 8 for 64-bit, else 0. */
static uint64_t pb_fixed_len(uint8_t wire)
  _ensures(return == (wire == 5 ? 4 : (wire == 1 ? 8 : 0)))
{
  if (wire == 5U) return 4U;
  if (wire == 1U) return 8U;
  return 0U;
}

/* The key of a field: its number and wire type as one varint value. */
static uint64_t pb_key_value(uint32_t number, uint8_t wire)
  _requires(wire <= 7)
  _ensures((_specint)return == (_specint)number * 8 + (_specint)wire)
{
  return (uint64_t)number * 8U + wire;
}

/* The decoder capacity a string slot has to spare past its value. */
static uint32_t pb_spare(uint32_t cap, size_t len)
  _ensures((_specint)return == ((_specint)cap > (_specint)len ? (_specint)cap - (_specint)len : 0))
{
  if ((size_t)cap <= len) return 0U;
  return cap - (uint32_t)len;
}

/* The order of two byte strings from memcmp's result `c` over their common length: `c` when the common part differs,
 * else the shorter string first. The byte loop that proved the whole order was 17% slower on map encoding, so memcmp
 * finds the first difference and this decides the rest. */
static int pb_order(int c, size_t an, size_t bn)
  _ensures(return == (c != 0 ? c : (an < bn ? -1 : (an > bn ? 1 : 0))))
{
  if (c != 0) return c;
  if (an < bn) return -1;
  return an > bn ? 1 : 0;
}

/* The length memcmp compares: the shorter of the two. */
static size_t pb_common_len(size_t an, size_t bn)
  _ensures(return == (an < bn ? an : bn))
{
  return an < bn ? an : bn;
}

/* Whether a field is written and is not the default: a singular scalar unless it holds its default, an optional or oneof
 * member when set, a list or map when it has elements. */
static bool pb_field_present(uint8_t card, bool scalar_default, bool set, uint32_t count)
  _ensures(return == (card == 0 ? !scalar_default : ((card == 1 || card == 4) ? set : count != 0)))
{
  if (card == FEMU_PS_PB_CARD_SINGULAR) return !scalar_default;
  if (card == FEMU_PS_PB_CARD_OPTIONAL || card == FEMU_PS_PB_CARD_ONEOF) return set;
  return count != 0U;
}

/* Where a decoder stands in a length-delimited body ending at `end`: 0 inside it, 1 exactly at its end, 2 past it. */
static uint8_t pb_body_state(uint32_t pos, uint32_t end)
  _ensures(return == (pos < end ? 0 : (pos == end ? 1 : 2)))
{
  if (pos < end) return 0U;
  return pos == end ? 1U : 2U;
}

/* A whole input the decoder can index with 32-bit positions (one below the largest leaves room for the end). */
static bool pb_input_fits(uint64_t len)
  _ensures(return == (len <= 4294967294))
{
  return len <= 4294967294U;
}

/* Which nested messages of a field normalization visits: 0 none (not a message field), 1 the map values, 2 the list
 * items, 3 the single value when set. */
static uint8_t pb_nested_walk(uint8_t card, uint8_t kind, bool set)
  _ensures(return == (kind != 7 ? 0 : (card == 3 ? 1 : (card == 2 ? 2 : (set ? 3 : 0)))))
{
  if (kind != FEMU_PS_PB_KIND_MESSAGE) return 0U;
  if (card == FEMU_PS_PB_CARD_MAP) return 1U;
  if (card == FEMU_PS_PB_CARD_REPEATED) return 2U;
  return set ? 3U : 0U;
}

/* A sorted map entry is the last of its key (the one kept, as prost keeps the last): the final entry, or the next
 * entry's key differs (`cmp`). */
static bool pb_last_of_key(bool at_end, int cmp)
  _ensures(return == (at_end || cmp != 0))
{
  return at_end || cmp != 0;
}

/* How a field is encoded: 0 one keyed value (singular, optional, oneof), 1 a packed list, 2 a keyed value per item,
 * 3 a keyed entry per map element. */
static uint8_t pb_put_mode(uint8_t card, uint8_t packed)
  _ensures(return == ((card == 0 || card == 1 || card == 4) ? 0 : (card == 2 ? (packed != 0 ? 1 : 2) : 3)))
{
  if (card == FEMU_PS_PB_CARD_SINGULAR || card == FEMU_PS_PB_CARD_OPTIONAL || card == FEMU_PS_PB_CARD_ONEOF) return 0U;
  if (card == FEMU_PS_PB_CARD_REPEATED) return packed != 0U ? 1U : 2U;
  return 3U;
}

#ifndef C2PULSE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuPbWire.h"
#include "generated/femu_ps_pb_schema.h"


/* `{:?}` of prost's `WireType`. */
static const char *const kWireNames[6] = {"Varint", "SixtyFourBit", "LengthDelimited", "StartGroup", "EndGroup",
                                          "ThirtyTwoBit"};

typedef struct {
  const uint8_t *buf;
  uint32_t size;
  uint32_t pos;
  femu_arena_t *arena;
  femu_ps_pb_error_t *err;
} dec_t;

static bool dec_fail(dec_t *d, const char *description) {
  d->err->status = FEMU_PS_PB_ERR_DECODE;
  snprintf(d->err->description, sizeof(d->err->description), "%s", description);
  return false;
}

static bool dec_oom(dec_t *d) {
  d->err->status = FEMU_PS_PB_ERR_RESOURCE;
  d->err->description[0] = '\0';
  d->err->stack_len = 0U;
  return false;
}

static void dec_push(dec_t *d, const char *message, const char *field) {
  femu_ps_pb_error_t *err = d->err;
  if (err->status != FEMU_PS_PB_ERR_DECODE || err->stack_len >= FEMU_PS_PB_MAX_ERROR_STACK) return;
  err->stack[err->stack_len].message = message;
  err->stack[err->stack_len].field = field;
  err->stack_len++;
}

static bool dec_varint(dec_t *d, uint64_t *out) {
  uint32_t next = d->pos;
  if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)d->buf, d->size, d->pos, d->size, out, &next) != 0U) {
    return dec_fail(d, "invalid varint");
  }
  d->pos = next;
  return true;
}

static bool dec_key(dec_t *d, uint32_t *tag, uint8_t *wire) {
  uint64_t key = 0U;
  if (!dec_varint(d, &key)) return false;
  switch (femu_ps_pb_key_split(key, tag, wire)) {
    case 0U:
      return true;
    case 1U:
      d->err->status = FEMU_PS_PB_ERR_DECODE;
      snprintf(d->err->description, sizeof(d->err->description), "invalid key value: %llu", (unsigned long long)key);
      return false;
    case 2U:
      d->err->status = FEMU_PS_PB_ERR_DECODE;
      snprintf(d->err->description, sizeof(d->err->description), "invalid wire type value: %u", (unsigned)(key & 7U));
      return false;
    default:
      return dec_fail(d, "invalid tag value: 0");
  }
}

static bool dec_check_wire(dec_t *d, uint8_t expected, uint8_t actual) {
  if (expected == actual) return true;
  d->err->status = FEMU_PS_PB_ERR_DECODE;
  snprintf(d->err->description, sizeof(d->err->description), "invalid wire type: %s (expected %s)", kWireNames[actual],
           kWireNames[expected]);
  return false;
}

static bool dec_limit(dec_t *d, uint32_t budget) {
  return budget != 0U || dec_fail(d, "recursion limit reached");
}

/* Reads a length prefix and checks the bytes are there; `*end` is the offset just past them. */
static bool dec_length(dec_t *d, uint32_t *end) {
  uint64_t len = 0U;
  if (!dec_varint(d, &len)) return false;
  uint32_t next;
  if (!pb_field_end(len, d->pos, d->size, &next)) return dec_fail(d, "buffer underflow");
  *end = next;
  return true;
}

/* prost `skip_field`. */
static bool dec_skip(dec_t *d, uint8_t wire, uint32_t tag, uint32_t budget) {
  if (!dec_limit(d, budget)) return false;
  uint64_t len = 0U;
  switch (wire) {
    case WT_VARINT:
      if (!dec_varint(d, &len)) return false;
      len = 0U;
      break;
    case WT_32:
    case WT_64:
      len = pb_fixed_len(wire);
      break;
    case WT_LEN:
      if (!dec_varint(d, &len)) return false;
      break;
    case WT_SGROUP:
      for (;;) {
        uint32_t inner_tag = 0U;
        uint8_t inner_wire = 0U;
        if (!dec_key(d, &inner_tag, &inner_wire)) return false;
        if (inner_wire == WT_EGROUP) {
          if (inner_tag != tag) return dec_fail(d, "unexpected end group tag");
          break;
        }
        if (!dec_skip(d, inner_wire, inner_tag, budget - 1U)) return false;
      }
      break;
    default:
      return dec_fail(d, "unexpected end group tag");
  }
  uint32_t next;
  if (!pb_field_end(len, d->pos, d->size, &next)) return dec_fail(d, "buffer underflow");
  d->pos = next;
  return true;
}

static femu_ps_pb_msg_t *msg_new(femu_arena_t *arena, const femu_ps_pb_desc_t *desc) {
  femu_ps_pb_msg_t *msg = femu_arena_calloc(arena, 1U, sizeof(*msg));
  if (msg == NULL) return NULL;
  msg->desc = desc;
  if (desc->field_count > 0U) {
    msg->slots = femu_arena_calloc(arena, desc->field_count, sizeof(femu_ps_pb_slot_t));
    if (msg->slots == NULL) return NULL;
  }
  return msg;
}

/* Makes room for one more element of `elem_size` bytes; returns the (possibly moved) storage or NULL. */
static void *slot_grow(femu_arena_t *arena, femu_ps_pb_slot_t *slot, void *items, size_t elem_size) {
  uint32_t cap = slot->cap;
  uint8_t room = pb_slot_room(slot->count, slot->cap, &cap);
  if (room == 0U) return items;
  if (room == 2U) return NULL;
  void *grown = femu_arena_calloc(arena, cap, elem_size);
  if (grown == NULL) return NULL;
  if (slot->count > 0U) memcpy(grown, items, (size_t)slot->count * elem_size);
  slot->cap = cap;
  return grown;
}

static bool slot_push(femu_arena_t *arena, femu_ps_pb_slot_t *slot, femu_ps_pb_value_t value) {
  femu_ps_pb_value_t *items = slot_grow(arena, slot, slot->u.items, sizeof(*items));
  if (items == NULL) return false;
  slot->u.items = items;
  items[slot->count++] = value;
  return true;
}

static bool slot_push_entry(femu_arena_t *arena, femu_ps_pb_slot_t *slot, femu_slice_t key,
                            femu_ps_pb_value_t value, uint32_t key_slack, uint32_t value_slack) {
  femu_ps_pb_entry_t *entries = slot_grow(arena, slot, slot->u.entries, sizeof(*entries));
  if (entries == NULL) return false;
  slot->u.entries = entries;
  entries[slot->count].key = key;
  entries[slot->count].value = value;
  entries[slot->count].seq = slot->count;
  entries[slot->count].key_slack = key_slack;
  entries[slot->count].value_slack = value_slack;
  slot->count++;
  slot->unsorted = true;
  return true;
}

static bool dec_message_body(dec_t *d, femu_ps_pb_msg_t *msg, uint32_t budget);

/* prost `bytes::merge_one_copy` / `string::merge`. */
static bool dec_bytes(dec_t *d, uint8_t wire, bool utf8, femu_slice_t *out) {
  if (!dec_check_wire(d, WT_LEN, wire)) return false;
  uint32_t end = 0U;
  if (!dec_length(d, &end)) return false;
  *out = femu_slice_from_bytes(d->buf + d->pos, (size_t)(end - d->pos));
  d->pos = end;
  if (utf8 && !femu_utf8_validate(out->ptr, out->len)) {
    return dec_fail(d, "invalid string value: data is not UTF-8 encoded");
  }
  return true;
}

/* prost `message::merge`: merges a length-delimited message into `msg`. `budget` is the caller's. */
static bool dec_message(dec_t *d, uint8_t wire, femu_ps_pb_msg_t *msg, uint32_t budget) {
  if (!dec_check_wire(d, WT_LEN, wire)) return false;
  if (!dec_limit(d, budget)) return false;
  uint32_t end = 0U;
  if (!dec_length(d, &end)) return false;
  while (pb_body_state(d->pos, end) == 0U) {
    if (!dec_message_body(d, msg, budget - 1U)) return false;
  }
  return pb_body_state(d->pos, end) == 1U || dec_fail(d, "delimited length exceeded");
}

/* A varint, double, string or bytes value. */
static bool dec_scalar(dec_t *d, uint8_t kind, uint8_t wire, femu_ps_pb_value_t *out) {
  uint64_t raw = 0U;
  switch (kind) {
    case FEMU_PS_PB_KIND_DOUBLE:
      if (!dec_check_wire(d, WT_64, wire)) return false;
      if (!femu_ps_pb_len_fits(8U, d->pos, d->size)) return dec_fail(d, "buffer underflow");
      raw = pb_le64(d->buf, d->pos);
      d->pos += 8U;
      out->i64 = (int64_t)raw;
      return true;
    case FEMU_PS_PB_KIND_STRING:
      return dec_bytes(d, wire, true, &out->bytes);
    case FEMU_PS_PB_KIND_BYTES:
      return dec_bytes(d, wire, false, &out->bytes);
    default:
      if (!dec_check_wire(d, WT_VARINT, wire)) return false;
      if (!dec_varint(d, &raw)) return false;
      out->i64 = pb_varint_scalar(kind, raw);
      return true;
  }
}

/* prost `hash_map::merge` / `btree_map::merge`: one map entry. The field's own wire type is not checked. */
static bool dec_map_entry(dec_t *d, const femu_ps_pb_field_t *field, femu_ps_pb_slot_t *slot, uint32_t budget) {
  femu_slice_t key = femu_slice_from_bytes(d->buf, 0U);
  uint32_t key_cap = 0U;
  uint32_t value_cap = 0U;
  femu_ps_pb_value_t value;
  memset(&value, 0, sizeof(value));
  if (field->kind == FEMU_PS_PB_KIND_MESSAGE) {
    value.msg = msg_new(d->arena, field->sub);
    if (value.msg == NULL) return dec_oom(d);
  } else {
    value.bytes = femu_slice_from_bytes(d->buf, 0U);
  }
  if (!dec_limit(d, budget)) return false;
  uint32_t end = 0U;
  if (!dec_length(d, &end)) return false;
  while (d->pos < end) {
    uint32_t tag = 0U;
    uint8_t wire = 0U;
    if (!dec_key(d, &tag, &wire)) return false;
    if (tag == 1U) {
      if (!dec_bytes(d, wire, true, &key)) return false;
      key_cap = (uint32_t)rust_byte_capacity(key_cap, (uint32_t)key.len);
    } else if (tag == 2U) {
      if (field->kind == FEMU_PS_PB_KIND_MESSAGE) {
        if (!dec_message(d, wire, value.msg, budget - 1U)) return false;
      } else if (!dec_bytes(d, wire, field->kind == FEMU_PS_PB_KIND_STRING, &value.bytes)) {
        return false;
      } else {
        value_cap = (uint32_t)rust_byte_capacity(value_cap, (uint32_t)value.bytes.len);
      }
    } else if (!dec_skip(d, wire, tag, budget - 1U)) {
      return false;
    }
  }
  if (d->pos != end) return dec_fail(d, "delimited length exceeded");
  uint32_t value_slack = field->kind == FEMU_PS_PB_KIND_MESSAGE ? 0U : value_cap - (uint32_t)value.bytes.len;
  return slot_push_entry(d->arena, slot, key, value, key_cap - (uint32_t)key.len, value_slack) || dec_oom(d);
}

static bool dec_repeated(dec_t *d, const femu_ps_pb_field_t *field, femu_ps_pb_slot_t *slot, uint8_t wire,
                         uint32_t budget) {
  femu_ps_pb_value_t value;
  memset(&value, 0, sizeof(value));
  if (field->kind == FEMU_PS_PB_KIND_MESSAGE) {
    if (!dec_check_wire(d, WT_LEN, wire)) return false;
    value.msg = msg_new(d->arena, field->sub);
    if (value.msg == NULL) return dec_oom(d);
    if (!dec_message(d, wire, value.msg, budget)) return false;
    return slot_push(d->arena, slot, value) || dec_oom(d);
  }
  if (kind_is_varint(field->kind) && wire == WT_LEN) {
    /* Packed: prost `merge_repeated_numeric` through `merge_loop`. */
    uint32_t end = 0U;
    if (!dec_length(d, &end)) return false;
    while (d->pos < end) {
      if (!dec_scalar(d, field->kind, WT_VARINT, &value)) return false;
      if (!slot_push(d->arena, slot, value)) return dec_oom(d);
    }
    return d->pos == end || dec_fail(d, "delimited length exceeded");
  }
  if (!dec_scalar(d, field->kind, wire, &value)) return false;
  return slot_push(d->arena, slot, value) || dec_oom(d);
}

static void oneof_select(femu_ps_pb_msg_t *msg, uint32_t index) {
  const femu_ps_pb_desc_t *desc = msg->desc;
  uint8_t group = desc->fields[index].oneof;
  for (uint32_t i = 0U; i < desc->field_count; i++) {
    if (i != index && desc->fields[i].oneof == group) memset(&msg->slots[i], 0, sizeof(msg->slots[i]));
  }
  msg->slots[index].set = true;
}

static bool dec_field(dec_t *d, femu_ps_pb_msg_t *msg, uint32_t index, uint8_t wire, uint32_t budget) {
  const femu_ps_pb_field_t *field = &msg->desc->fields[index];
  femu_ps_pb_slot_t *slot = &msg->slots[index];
  if (field->card == FEMU_PS_PB_CARD_MAP) return dec_map_entry(d, field, slot, budget);
  if (field->card == FEMU_PS_PB_CARD_REPEATED) return dec_repeated(d, field, slot, wire, budget);
  if (field->kind == FEMU_PS_PB_KIND_MESSAGE) {
    /* An optional message merges into the value it has; so does the active member of a oneof. */
    femu_ps_pb_msg_t *target = slot->set ? slot->u.one.msg : NULL;
    if (target == NULL) {
      target = msg_new(d->arena, field->sub);
      if (target == NULL) return dec_oom(d);
    }
    if (!dec_message(d, wire, target, budget)) return false;
    slot->u.one.msg = target;
  } else if (!dec_scalar(d, field->kind, wire, &slot->u.one)) {
    return false;
  }
  if (field->kind == FEMU_PS_PB_KIND_STRING || field->kind == FEMU_PS_PB_KIND_BYTES) {
    slot->cap = (uint32_t)rust_byte_capacity(slot->cap, (uint32_t)slot->u.one.bytes.len);
  }
  if (field->card == FEMU_PS_PB_CARD_ONEOF) {
    /* Keep last-member semantics while recording conflicting PushConfig wire fields. */
    if (msg->desc == FEMU_PS_PB_DESC_PUSH_CONFIG &&
        (index == FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER || index == FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER)) {
      uint32_t other = index == FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER ? FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER
                                                                     : FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER;
      slot->oneof_conflict |= msg->slots[other].set;
    }
    oneof_select(msg, index);
  } else {
    slot->set = true;
  }
  return true;
}

/* One key and its field (the closure of prost's `merge_loop`, generated `merge_field`). */
/* The field numbered `tag`, or `field_count` when the message has none. */
static uint32_t field_at_tag(const femu_ps_pb_desc_t *desc, uint32_t tag) {
  for (uint32_t i = 0U; i < desc->field_count; i++) {
    if (desc->fields[i].number == tag) return i;
  }
  return desc->field_count;
}

static bool dec_message_body(dec_t *d, femu_ps_pb_msg_t *msg, uint32_t budget) {
  uint32_t tag = 0U;
  uint8_t wire = 0U;
  if (!dec_key(d, &tag, &wire)) return false;
  const femu_ps_pb_desc_t *desc = msg->desc;
  uint32_t i = field_at_tag(desc, tag);
  if (i == desc->field_count) return dec_skip(d, wire, tag, budget);
  if (dec_field(d, msg, i, wire, budget)) return true;
  dec_push(d, desc->rust_name, desc->fields[i].rust_name);
  return false;
}

femu_ps_pb_msg_t *femu_ps_pb_decode(femu_arena_t *arena, const femu_ps_pb_desc_t *desc, const uint8_t *data,
                                    size_t len, femu_ps_pb_error_t *err) {
  err->status = FEMU_PS_PB_OK;
  err->description[0] = '\0';
  err->stack_len = 0U;
  dec_t d = {data, 0U, 0U, arena, err};
  if (!pb_input_fits(len)) {
    dec_oom(&d);
    return NULL;
  }
  d.size = (uint32_t)len;
  femu_ps_pb_msg_t *msg = msg_new(arena, desc);
  if (msg == NULL) {
    dec_oom(&d);
    return NULL;
  }
  while (pb_body_state(d.pos, d.size) == 0U) {
    if (!dec_message_body(&d, msg, FEMU_PS_PB_RECURSION_LIMIT)) return NULL;
  }
  femu_ps_pb_normalize(msg);
  return msg;
}

void femu_ps_pb_error_format(const femu_ps_pb_error_t *err, femu_ps_buf_t *out) {
  if (err->status == FEMU_PS_PB_ERR_RESOURCE) {
    femu_ps_buf_str(out, "protobuf message exceeds the decoder's memory bound");
    return;
  }
  femu_ps_buf_str(out, "failed to decode Protobuf message: ");
  for (uint32_t i = 0U; i < err->stack_len; i++) {
    femu_ps_buf_str(out, err->stack[i].message);
    femu_ps_buf_str(out, ".");
    femu_ps_buf_str(out, err->stack[i].field);
    femu_ps_buf_str(out, ": ");
  }
  femu_ps_buf_str(out, err->description);
}

/* --- Normalization --- */

static int slice_cmp(femu_slice_t a, femu_slice_t b) {
  size_t n = pb_common_len(a.len, b.len);
  return pb_order(n > 0U ? memcmp(a.ptr, b.ptr, n) : 0, a.len, b.len);
}

static int entry_cmp(const void *pa, const void *pb) {
  const femu_ps_pb_entry_t *a = pa;
  const femu_ps_pb_entry_t *b = pb;
  int c = slice_cmp(a->key, b->key);
  if (c != 0) return c;
  return a->seq < b->seq ? -1 : (a->seq > b->seq ? 1 : 0);
}

static void map_normalize(femu_ps_pb_slot_t *slot) {
  if (!slot->unsorted) return;
  slot->unsorted = false;
  if (slot->count < 2U) return;
  qsort(slot->u.entries, slot->count, sizeof(slot->u.entries[0]), entry_cmp);
  uint32_t kept = 0U;
  uint32_t first_of_key = 0U;
  for (uint32_t i = 0U; i < slot->count; i++) {
    bool at_end = i + 1U == slot->count;
    bool last_of_key = pb_last_of_key(at_end, at_end ? 0 : slice_cmp(slot->u.entries[i].key, slot->u.entries[i + 1U].key));
    if (last_of_key) {
      /* Like HashMap::insert, keep the first allocation of an equal key and the last value. */
      slot->u.entries[i].key_slack = slot->u.entries[first_of_key].key_slack;
      slot->u.entries[kept++] = slot->u.entries[i];
      first_of_key = i + 1U;
    }
  }
  slot->count = kept;
  for (uint32_t i = 0U; i < kept; i++) slot->u.entries[i].seq = i;
}

void femu_ps_pb_normalize(femu_ps_pb_msg_t *msg) {
  const femu_ps_pb_desc_t *desc = msg->desc;
  for (uint32_t i = 0U; i < desc->field_count; i++) {
    const femu_ps_pb_field_t *field = &desc->fields[i];
    femu_ps_pb_slot_t *slot = &msg->slots[i];
    if (field->card == FEMU_PS_PB_CARD_MAP) map_normalize(slot);
    switch (pb_nested_walk(field->card, field->kind, slot->set)) {
      case 1U:
        for (uint32_t k = 0U; k < slot->count; k++) femu_ps_pb_normalize(slot->u.entries[k].value.msg);
        break;
      case 2U:
        for (uint32_t k = 0U; k < slot->count; k++) femu_ps_pb_normalize(slot->u.items[k].msg);
        break;
      case 3U:
        femu_ps_pb_normalize(slot->u.one.msg);
        break;
      default:
        break;
    }
  }
}

/* --- Encoding --- */

/* Whether prost leaves a singular scalar out (it equals the proto3 default). */
static bool scalar_is_default(uint8_t kind, const femu_ps_pb_value_t *value) {
  bool bytes = kind_is_bytes(kind);
  return pb_scalar_is_default(kind, bytes ? 0 : value->i64, bytes ? value->bytes.len : 0U);
}

bool femu_ps_pb_is_default(const femu_ps_pb_msg_t *msg) {
  const femu_ps_pb_desc_t *desc = msg->desc;
  for (uint32_t i = 0U; i < desc->field_count; i++) {
    const femu_ps_pb_field_t *field = &desc->fields[i];
    const femu_ps_pb_slot_t *slot = &msg->slots[i];
    /* prost compares with `==`, under which -0.0 equals the default 0.0. */
    bool scalar_default = field->card == FEMU_PS_PB_CARD_SINGULAR && scalar_is_default(field->kind, &slot->u.one);
    if (pb_field_present(field->card, scalar_default, slot->set, slot->count)) return false;
  }
  return true;
}

/* Length of a value without its key: the payload of a scalar, or the length prefix plus body. */
static uint64_t value_len(uint8_t kind, const femu_ps_pb_value_t *value) {
  switch (kind) {
    case FEMU_PS_PB_KIND_DOUBLE:
      return 8U;
    case FEMU_PS_PB_KIND_STRING:
    case FEMU_PS_PB_KIND_BYTES:
      return femu_ps_pb_varint_len(value->bytes.len) + value->bytes.len;
    case FEMU_PS_PB_KIND_MESSAGE: {
      uint64_t body = femu_ps_pb_encoded_len(value->msg);
      return femu_ps_pb_varint_len(body) + body;
    }
    default:
      return femu_ps_pb_varint_len((uint64_t)value->i64);
  }
}

static bool map_value_is_default(uint8_t kind, const femu_ps_pb_value_t *value) {
  return kind == FEMU_PS_PB_KIND_MESSAGE ? femu_ps_pb_is_default(value->msg) : value->bytes.len == 0U;
}

static uint64_t entry_len(const femu_ps_pb_field_t *field, const femu_ps_pb_entry_t *entry) {
  uint64_t n = 0U;
  if (entry->key.len != 0U) n += 1U + femu_ps_pb_varint_len(entry->key.len) + entry->key.len;
  if (!map_value_is_default(field->kind, &entry->value)) n += 1U + value_len(field->kind, &entry->value);
  return n;
}

static uint64_t packed_len(const femu_ps_pb_slot_t *slot) {
  uint64_t n = 0U;
  for (uint32_t k = 0U; k < slot->count; k++) n += femu_ps_pb_varint_len((uint64_t)slot->u.items[k].i64);
  return n;
}

static uint64_t field_len(const femu_ps_pb_field_t *field, const femu_ps_pb_slot_t *slot) {
  uint64_t key = key_len(field->number);
  uint64_t n = 0U;
  switch (field->card) {
    case FEMU_PS_PB_CARD_SINGULAR:
      return scalar_is_default(field->kind, &slot->u.one) ? 0U : key + value_len(field->kind, &slot->u.one);
    case FEMU_PS_PB_CARD_OPTIONAL:
    case FEMU_PS_PB_CARD_ONEOF:
      return slot->set ? key + value_len(field->kind, &slot->u.one) : 0U;
    case FEMU_PS_PB_CARD_REPEATED:
      if (field->packed != 0U) {
        if (slot->count == 0U) return 0U;
        n = packed_len(slot);
        return key + femu_ps_pb_varint_len(n) + n;
      }
      for (uint32_t k = 0U; k < slot->count; k++) n += key + value_len(field->kind, &slot->u.items[k]);
      return n;
    default:
      for (uint32_t k = 0U; k < slot->count; k++) {
        uint64_t body = entry_len(field, &slot->u.entries[k]);
        n += key + femu_ps_pb_varint_len(body) + body;
      }
      return n;
  }
}

uint64_t femu_ps_pb_encoded_len(const femu_ps_pb_msg_t *msg) {
  uint64_t n = 0U;
  for (uint32_t i = 0U; i < msg->desc->field_count; i++) n += field_len(&msg->desc->fields[i], &msg->slots[i]);
  return n;
}

static void put_varint(femu_ps_buf_t *out, uint64_t value) {
  uint8_t bytes[10];
  uint32_t n = femu_ps_pb_varint_put(value, bytes);
  femu_ps_buf_bytes(out, bytes, n);
}

static void put_key(femu_ps_buf_t *out, uint32_t number, uint8_t wire) {
  put_varint(out, pb_key_value(number, wire));
}

static void put_message(femu_ps_buf_t *out, const femu_ps_pb_msg_t *msg);

static void put_value(femu_ps_buf_t *out, uint8_t kind, const femu_ps_pb_value_t *value) {
  switch (kind) {
    case FEMU_PS_PB_KIND_DOUBLE: {
      uint8_t bytes[8];
      pb_le64_put((uint64_t)value->i64, bytes);
      femu_ps_buf_bytes(out, bytes, 8U);
      break;
    }
    case FEMU_PS_PB_KIND_STRING:
    case FEMU_PS_PB_KIND_BYTES:
      put_varint(out, value->bytes.len);
      femu_ps_buf_bytes(out, value->bytes.ptr, value->bytes.len);
      break;
    case FEMU_PS_PB_KIND_MESSAGE:
      put_varint(out, femu_ps_pb_encoded_len(value->msg));
      put_message(out, value->msg);
      break;
    default:
      put_varint(out, (uint64_t)value->i64);
      break;
  }
}

static void put_keyed(femu_ps_buf_t *out, uint32_t number, uint8_t kind, const femu_ps_pb_value_t *value) {
  put_key(out, number, kind_wire(kind));
  put_value(out, kind, value);
}

static void put_packed(femu_ps_buf_t *out, const femu_ps_pb_field_t *field, const femu_ps_pb_slot_t *slot) {
  if (slot->count == 0U) return;
  put_key(out, field->number, WT_LEN);
  put_varint(out, packed_len(slot));
  for (uint32_t k = 0U; k < slot->count; k++) put_varint(out, (uint64_t)slot->u.items[k].i64);
}

static void put_map_entries(femu_ps_buf_t *out, const femu_ps_pb_field_t *field, const femu_ps_pb_slot_t *slot) {
  for (uint32_t k = 0U; k < slot->count; k++) {
    const femu_ps_pb_entry_t *entry = &slot->u.entries[k];
    put_key(out, field->number, WT_LEN);
    put_varint(out, entry_len(field, entry));
    if (entry->key.len != 0U) {
      femu_ps_pb_value_t key;
      key.bytes = entry->key;
      put_keyed(out, 1U, FEMU_PS_PB_KIND_STRING, &key);
    }
    if (!map_value_is_default(field->kind, &entry->value)) put_keyed(out, 2U, field->kind, &entry->value);
  }
}

static void put_field(femu_ps_buf_t *out, const femu_ps_pb_field_t *field, const femu_ps_pb_slot_t *slot) {
  switch (pb_put_mode(field->card, field->packed)) {
    case 0U: {
      bool scalar_default = field->card == FEMU_PS_PB_CARD_SINGULAR && scalar_is_default(field->kind, &slot->u.one);
      if (pb_field_present(field->card, scalar_default, slot->set, 0U)) {
        put_keyed(out, field->number, field->kind, &slot->u.one);
      }
      break;
    }
    case 1U:
      put_packed(out, field, slot);
      break;
    case 2U:
      for (uint32_t k = 0U; k < slot->count; k++) put_keyed(out, field->number, field->kind, &slot->u.items[k]);
      break;
    default:
      put_map_entries(out, field, slot);
      break;
  }
}

static void put_message(femu_ps_buf_t *out, const femu_ps_pb_msg_t *msg) {
  const femu_ps_pb_desc_t *desc = msg->desc;
  for (uint32_t i = 0U; i < desc->field_count; i++) {
    uint32_t index = desc->encode_order[i];
    put_field(out, &desc->fields[index], &msg->slots[index]);
  }
}

bool femu_ps_pb_encode(femu_ps_pb_msg_t *msg, femu_ps_buf_t *out) {
  femu_ps_pb_normalize(msg);
  put_message(out, msg);
  return !out->failed;
}

/* --- Reading --- */

static const femu_ps_pb_field_t *field_of(const femu_ps_pb_msg_t *msg, uint32_t index) {
  if (msg == NULL || index >= msg->desc->field_count) return NULL;
  return &msg->desc->fields[index];
}

/* The slot of a non-list field of the wanted family, or NULL. */
static femu_ps_pb_slot_t *single_slot(const femu_ps_pb_msg_t *msg, uint32_t index, bool (*family)(uint8_t)) {
  const femu_ps_pb_field_t *field = field_of(msg, index);
  if (field == NULL || card_is_list(field->card) || !family(field->kind)) return NULL;
  return &msg->slots[index];
}

static femu_ps_pb_slot_t *list_slot(const femu_ps_pb_msg_t *msg, uint32_t index, uint8_t card,
                                    bool (*family)(uint8_t)) {
  const femu_ps_pb_field_t *field = field_of(msg, index);
  if (field == NULL || field->card != card || !family(field->kind)) return NULL;
  return &msg->slots[index];
}

bool femu_ps_pb_has(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_field_t *f = field_of(msg, field);
  return f != NULL && !card_is_list(f->card) && msg->slots[field].set;
}

int64_t femu_ps_pb_i64(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_number);
  return slot != NULL ? slot->u.one.i64 : 0;
}

bool femu_ps_pb_bool(const femu_ps_pb_msg_t *msg, uint32_t field) {
  return femu_ps_pb_i64(msg, field) != 0;
}

uint32_t femu_ps_pb_scalar_slack(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_bytes);
  return slot != NULL ? pb_spare(slot->cap, slot->u.one.bytes.len) : 0U;
}

femu_slice_t femu_ps_pb_str(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_bytes);
  return slot != NULL ? slot->u.one.bytes : femu_slice_from_bytes(NULL, 0U);
}

femu_ps_pb_msg_t *femu_ps_pb_sub(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_message);
  return slot != NULL && slot->set ? slot->u.one.msg : NULL;
}

uint32_t femu_ps_pb_count(const femu_ps_pb_msg_t *msg, uint32_t field) {
  const femu_ps_pb_field_t *f = field_of(msg, field);
  return f != NULL && card_is_list(f->card) ? msg->slots[field].count : 0U;
}

int64_t femu_ps_pb_item_i64(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index) {
  const femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_number);
  return slot != NULL && index < slot->count ? slot->u.items[index].i64 : 0;
}

femu_slice_t femu_ps_pb_item_str(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index) {
  const femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_bytes);
  return slot != NULL && index < slot->count ? slot->u.items[index].bytes : femu_slice_from_bytes(NULL, 0U);
}

femu_ps_pb_msg_t *femu_ps_pb_item_sub(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index) {
  const femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_message);
  return slot != NULL && index < slot->count ? slot->u.items[index].msg : NULL;
}

const femu_ps_pb_entry_t *femu_ps_pb_entry(const femu_ps_pb_msg_t *msg, uint32_t field, uint32_t index) {
  const femu_ps_pb_field_t *f = field_of(msg, field);
  if (f == NULL || f->card != FEMU_PS_PB_CARD_MAP || index >= msg->slots[field].count) return NULL;
  return &msg->slots[field].u.entries[index];
}

const femu_ps_pb_entry_t *femu_ps_pb_map_get(const femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t key) {
  const femu_ps_pb_field_t *f = field_of(msg, field);
  if (f == NULL || f->card != FEMU_PS_PB_CARD_MAP) return NULL;
  const femu_ps_pb_slot_t *slot = &msg->slots[field];
  for (uint32_t i = slot->count; i > 0U; i--) {
    if (slice_cmp(slot->u.entries[i - 1U].key, key) == 0) return &slot->u.entries[i - 1U];
  }
  return NULL;
}

/* --- Building --- */

femu_ps_pb_msg_t *femu_ps_pb_new(femu_arena_t *arena, const femu_ps_pb_desc_t *desc) {
  return msg_new(arena, desc);
}

static void mark_set(femu_ps_pb_msg_t *msg, uint32_t index) {
  if (msg->desc->fields[index].card == FEMU_PS_PB_CARD_ONEOF) {
    oneof_select(msg, index);
  } else {
    msg->slots[index].set = true;
  }
}

bool femu_ps_pb_set_i64(femu_ps_pb_msg_t *msg, uint32_t field, int64_t value) {
  femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_number);
  if (slot == NULL) return false;
  slot->u.one.i64 = value;
  mark_set(msg, field);
  return true;
}

bool femu_ps_pb_set_str(femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t value) {
  femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_bytes);
  if (slot == NULL) return false;
  slot->u.one.bytes = value;
  mark_set(msg, field);
  return true;
}

femu_ps_pb_msg_t *femu_ps_pb_mut_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field) {
  femu_ps_pb_slot_t *slot = single_slot(msg, field, kind_is_message);
  if (slot == NULL) return NULL;
  if (slot->set) return slot->u.one.msg;
  femu_ps_pb_msg_t *sub = msg_new(arena, msg->desc->fields[field].sub);
  if (sub == NULL) return NULL;
  slot->u.one.msg = sub;
  mark_set(msg, field);
  return sub;
}

void femu_ps_pb_clear(femu_ps_pb_msg_t *msg, uint32_t field) {
  if (field_of(msg, field) == NULL) return;
  memset(&msg->slots[field], 0, sizeof(msg->slots[field]));
}

bool femu_ps_pb_add_i64(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, int64_t value) {
  femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_number);
  femu_ps_pb_value_t v;
  memset(&v, 0, sizeof(v));
  v.i64 = value;
  return slot != NULL && slot_push(arena, slot, v);
}

bool femu_ps_pb_add_str(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t value) {
  femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_bytes);
  femu_ps_pb_value_t v;
  memset(&v, 0, sizeof(v));
  v.bytes = value;
  return slot != NULL && slot_push(arena, slot, v);
}

femu_ps_pb_msg_t *femu_ps_pb_add_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field) {
  femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_REPEATED, kind_is_message);
  if (slot == NULL) return NULL;
  femu_ps_pb_value_t v;
  memset(&v, 0, sizeof(v));
  v.msg = msg_new(arena, msg->desc->fields[field].sub);
  if (v.msg == NULL || !slot_push(arena, slot, v)) return NULL;
  return v.msg;
}

bool femu_ps_pb_map_put_str(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, femu_slice_t key,
                            femu_slice_t value) {
  femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_MAP, kind_is_bytes);
  femu_ps_pb_value_t v;
  memset(&v, 0, sizeof(v));
  v.bytes = value;
  return slot != NULL && slot_push_entry(arena, slot, key, v, 0U, 0U);
}

femu_ps_pb_msg_t *femu_ps_pb_map_put_sub(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field,
                                         femu_slice_t key) {
  femu_ps_pb_slot_t *slot = list_slot(msg, field, FEMU_PS_PB_CARD_MAP, kind_is_message);
  if (slot == NULL) return NULL;
  femu_ps_pb_value_t v;
  memset(&v, 0, sizeof(v));
  v.msg = msg_new(arena, msg->desc->fields[field].sub);
  if (v.msg == NULL || !slot_push_entry(arena, slot, key, v, 0U, 0U)) return NULL;
  return v.msg;
}

const femu_ps_pb_desc_t *femu_ps_pb_desc_by_name(femu_slice_t name) {
  for (uint32_t i = 0U; i < (uint32_t)FEMU_PS_PB_T_COUNT; i++) {
    const char *full = femu_ps_pb_descs[i].full_name;
    if (strlen(full) == name.len && memcmp(full, name.ptr, name.len) == 0) return &femu_ps_pb_descs[i];
  }
  return NULL;
}

#endif /* !C2PULSE */
