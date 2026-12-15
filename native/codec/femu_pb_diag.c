#include "femu_pb_diag.h"

bool femu_pb_wire_matches(uint8_t actual, uint8_t expected, bool map, bool packed)
  _ensures(return == (map || actual == expected || (packed && actual == 2)))
{
  return map || actual == expected || (packed && actual == 2);
}

#ifndef C2PULSE
#include <stdio.h>
#include "FemuPbWire.h"
#include "femu_ps_pb_wire.h"

typedef struct {
  const femu_pb_field *fields;
  const uint8_t *data;
  uint32_t pos, size;
  femu_pb_diag *error;
} reader;

static bool read_number(reader *r, uint64_t *value) {
  uint32_t next = r->pos;
  if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)r->data, r->size, r->pos, r->size, value, &next)) {
    r->error->offset = r->pos;
    return false;
  }
  r->pos = next;
  return true;
}

static femu_pb_cause scan(reader *, unsigned, uint32_t, uint32_t, unsigned);

static femu_pb_cause consume(reader *r, const femu_pb_field *f, uint32_t tag, uint8_t wire, unsigned budget) {
  if (f && !femu_pb_wire_matches(wire, f->wire, f->map, f->packed)) {
    r->error->actual = wire;
    r->error->expected = f->wire;
    return PB_MISMATCH;
  }
  if ((!f || f->nested) && !budget) return PB_DEPTH;
  if (f && f->map) wire = 2;
  uint64_t n = 0;
  if (wire == 0) return read_number(r, &n) ? PB_OK : PB_VARINT;
  if (wire == 3) return scan(r, 0, r->size, tag, budget - 1);
  if (wire == 4) return PB_END_GROUP;
  if (wire == 2) {
    if (!read_number(r, &n)) return PB_VARINT;
  } else {
    n = wire == 1 ? 8 : 4;
  }
  if (!femu_ps_pb_len_fits(n, r->pos, r->size)) return PB_SHORT;
  uint32_t end = r->pos + (uint32_t)n;
  if (f && f->nested) return scan(r, f->nested, end, 0, budget - 1);
  if (f && f->string && !femu_utf8_validate(r->data + r->pos, (size_t)n)) {
    r->error->offset = r->pos;
    return PB_UTF8;
  }
  if (f && f->packed && wire == 2) {
    while (r->pos < end) {
      femu_pb_cause cause = consume(r, NULL, tag, f->wire, 1);
      if (cause != PB_OK) return cause;
    }
    if (r->pos != end) return PB_LENGTH;
  }
  r->pos = end;
  return PB_OK;
}

/* Like prost's merge_loop, individual reads see the whole buffer. Check the local delimiter after merging. */
static femu_pb_cause scan(reader *r, unsigned root, uint32_t end, uint32_t group, unsigned budget) {
  while (r->pos < end || group) {
    r->error->offset = r->pos;
    uint64_t key = 0;
    if (!read_number(r, &key)) return PB_VARINT;
    uint32_t tag;
    uint8_t wire;
    switch (femu_ps_pb_key_split(key, &tag, &wire)) {
      case 1: r->error->key = key; return PB_KEY;
      case 2: r->error->actual = (uint8_t)(key & 7); return PB_WIRE;
      case 3: return PB_TAG;
    }
    if (group && wire == 4) return tag == group ? PB_OK : PB_END_GROUP;
    const femu_pb_field *f = r->fields + root;
    while (f->tag && f->tag != tag) ++f;
    femu_pb_cause cause = consume(r, f->tag ? f : NULL, tag, wire, budget);
    if (cause != PB_OK) {
      if (f->tag && f->label[0]) r->error->stack[r->error->count++] = f->label;
      return cause;
    }
  }
  r->error->offset = r->pos;
  return r->pos == end ? PB_OK : PB_LENGTH;
}

femu_pb_cause femu_pb_diagnose(const femu_pb_field *fields, unsigned root, const uint8_t *data,
                               uint64_t size, femu_pb_diag *diag) {
  *diag = (femu_pb_diag){0};
  if (size > UINT32_MAX) return diag->cause = PB_RESOURCE;
  reader r = {fields, data, 0, (uint32_t)size, diag};
  return diag->cause = scan(&r, root, r.size, 0, 100);
}

bool femu_pb_description(const femu_pb_diag *d, char *out, size_t cap) {
  static const char *const names[] = {"Varint", "SixtyFourBit", "LengthDelimited", "StartGroup", "EndGroup", "ThirtyTwoBit"};
  static const char *const reasons[] = {
    "", "protobuf message exceeds the decoder's memory bound", "invalid varint", "", "", "invalid tag value: 0",
    "", "recursion limit reached", "buffer underflow", "unexpected end group tag", "delimited length exceeded",
    "invalid string value: data is not UTF-8 encoded"
  };
  int n;
  switch (d->cause) {
    case PB_KEY: n = snprintf(out, cap, "invalid key value: %llu", (unsigned long long)d->key); break;
    case PB_WIRE: n = snprintf(out, cap, "invalid wire type value: %u", (unsigned)d->actual); break;
    case PB_MISMATCH:
      n = snprintf(out, cap, "invalid wire type: %s (expected %s)", names[d->actual], names[d->expected]);
      break;
    default: n = snprintf(out, cap, "%s", reasons[d->cause]);
  }
  return n >= 0 && (size_t)n < cap;
}

bool femu_pb_render(const femu_pb_diag *d, char *out, size_t cap) {
  if (d->cause == PB_OK || d->cause == PB_RESOURCE) return femu_pb_description(d, out, cap);
  int n = snprintf(out, cap, "failed to decode Protobuf message: ");
  if (n < 0 || (size_t)n >= cap) return false;
  size_t used = (size_t)n;
  for (unsigned i = 0; i < d->count; ++i) {
    n = snprintf(out + used, cap - used, "%s: ", d->stack[i]);
    if (n < 0 || (size_t)n >= cap - used) return false;
    used += (size_t)n;
  }
  return femu_pb_description(d, out + used, cap - used);
}
#endif
