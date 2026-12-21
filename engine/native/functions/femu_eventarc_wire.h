#ifndef FEMU_EVENTARC_WIRE_H
#define FEMU_EVENTARC_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* `a + b`, or UINT64_MAX when it would wrap. */
static inline uint64_t femu_ea_sat_add(uint64_t a, uint64_t b)
  _ensures(return == ((_specint)a + (_specint)b > 18446744073709551615 ? 18446744073709551615 : (_specint)a + (_specint)b))
{
  return b > 18446744073709551615ULL - a ? 18446744073709551615ULL : a + b;
}

_include_pulse(EaWire,
  let rec vlen (v: nat) : Tot nat (decreases v) = if v < 128 then 1 else 1 + vlen (v / 128)
  let sat (v: int) : int = if v > 18446744073709551615 then 18446744073709551615 else v
  let field (p: nat) : nat = sat (1 + vlen p + p)
  let entry (k v: nat) : nat = field (sat (field k + field v))
  let message (text id source spec kind: nat) : nat =
    let a = sat (field text + entry 5 id) in
    let b = sat (a + entry 9 source) in
    let c = sat (b + entry 14 spec) in
    sat (c + entry 7 kind)
)

/* Bytes of the protobuf varint of `value`. */
static inline uint64_t femu_ea_varint_len(uint64_t value)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == EaWire.vlen (UInt64.v $(value))))
  _ensures(return >= 1 && return <= 10)
{
  uint64_t len = 1U;
  uint64_t v = value;
  while (v >= 128U)
    _invariant(len >= 1 && len <= 10)
    _invariant((_Bool)_inline_pulse(UInt64.v $(len) + EaWire.vlen (UInt64.v $(v)) == 1 + EaWire.vlen (UInt64.v $(value))))
    _invariant(len == 1 ==> v == value)
    _invariant(len == 2 ==> v == value / 128)
    _invariant(len == 3 ==> v == value / 16384)
    _invariant(len == 4 ==> v == value / 2097152)
    _invariant(len == 5 ==> v == value / 268435456)
    _invariant(len == 6 ==> v == value / 34359738368)
    _invariant(len == 7 ==> v == value / 4398046511104)
    _invariant(len == 8 ==> v == value / 562949953421312)
    _invariant(len == 9 ==> v == value / 72057594037927936)
    _invariant(len == 10 ==> v == value / 9223372036854775808)
    _decreases(v)
  {
    v = v / 128U;
    len = len + 1U;
  }
  return len;
}

/* Bytes of a length-delimited field (key, length varint, payload), UINT64_MAX when that would wrap. */
static inline uint64_t femu_ea_field_len(uint64_t payload)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == EaWire.field (UInt64.v $(payload))))
{
  uint64_t v = femu_ea_varint_len(payload);
  return femu_ea_sat_add(payload, 1U + v);
}

/* A protobuf map entry is a length-delimited field containing two length-delimited fields. */
static inline uint64_t femu_ea_entry_size(uint64_t key, uint64_t value)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) == EaWire.entry (UInt64.v $(key)) (UInt64.v $(value))))
{
  uint64_t payload = femu_ea_sat_add(femu_ea_field_len(key), femu_ea_field_len(value));
  return femu_ea_field_len(payload);
}

/* The base Pub/Sub message consists of nonempty text data and the four required CloudEvent attributes. The caller adds optional attributes separately. */
static inline bool femu_ea_mapped_message(uint64_t text, uint64_t id, uint64_t source, uint64_t spec, uint64_t type,
                                          _out uint64_t *size)
  _ensures(return == (text > 0 && id > 0 && source > 0 && spec > 0 && type > 0))
  _ensures(!return ==> *size == 0)
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*size) == EaWire.message (UInt64.v $(text)) (UInt64.v $(id)) (UInt64.v $(source)) (UInt64.v $(spec)) (UInt64.v $(type))))
{
  *size = 0U;
  if (!text || !id || !source || !spec || !type) return false;
  uint64_t msg = femu_ea_field_len(text);
  msg = femu_ea_sat_add(msg, femu_ea_entry_size(sizeof("ce-id") - 1U, id));
  msg = femu_ea_sat_add(msg, femu_ea_entry_size(sizeof("ce-source") - 1U, source));
  msg = femu_ea_sat_add(msg, femu_ea_entry_size(sizeof("ce-specversion") - 1U, spec));
  *size = femu_ea_sat_add(msg, femu_ea_entry_size(sizeof("ce-type") - 1U, type));
  return true;
}

#endif
