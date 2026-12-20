#ifndef FEMU_FS_MANAGED_WIRE_H
#define FEMU_FS_MANAGED_WIRE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_buffer_plan */

/* The two protobuf writers start at different capacities. Zero means an overflow for a nonempty append.
 * A final increment too large to double uses exactly the required size. */
static inline size_t femu_fs_buffer_target(size_t cap, size_t used, size_t add, size_t initial, size_t most)
  _requires(used <= cap && cap <= most && initial > 0 && initial <= most)
  _ensures(add <= cap - used ==> return == cap)
  _ensures((_specint)add + (_specint)used > (_specint)most ==> return == 0)
  _ensures((_specint)add + (_specint)used <= (_specint)most ==>
           ((_specint)used + (_specint)add <= (_specint)return && cap <= return && return <= most))
  _ensures((add > cap - used && return != 0) ==>
           ((cap == 0 && return == initial) || (_specint)return < 2 * ((_specint)used + (_specint)add)))
{
  if (add <= cap - used) return cap;
  if (add > most - used) return 0U;
  size_t need = used + add;
  size_t next = cap == 0U ? initial : cap;
  while (next < need)
    _invariant(cap <= next && next > 0 && next <= most && need > cap && need <= most)
    _invariant((_specint)need == (_specint)used + (_specint)add)
    _invariant((cap == 0 && next == initial) || (_specint)next < 2 * (_specint)need)
    _decreases(most - next)
  {
    if (next > most - next) return need;
    next = next + next;
  }
  return next;
}

/* Capacity for a full array of fixed-size records. Never request a partial last record. */
static inline size_t femu_fs_record_capacity(size_t cap, size_t initial, size_t most)
  _requires(initial > 0)
  _ensures((_specint)return == (cap == 0 ? (initial <= most ? (_specint)initial : 0)
                                         : (2 * (_specint)cap <= (_specint)most ? 2 * (_specint)cap : 0)))
  _ensures(return == 0 || (cap < return && return <= most))
{
  if (cap == 0U) return initial <= most ? initial : 0U;
  if (cap > most || cap > most - cap) return 0U;
  return cap + cap;
}

/* PAL group: femu_fs_proto_key */

/* The wire type occupies the low three bits of a protobuf key. */
static inline uint64_t femu_fs_proto_key(uint32_t field, uint32_t wire)
  _requires(wire <= 7)
  _ensures((_specint)return == 8 * (_specint)field + (_specint)wire)
{
  return (uint64_t)field * 8U + (uint64_t)wire;
}

/* Groups are legal in EntityProto. Zero field numbers, reserved wire types and oversized keys are invalid. */
static inline bool femu_fs_proto_split(uint64_t key, _out uint32_t *field, _out uint32_t *wire)
  _ensures(return == (key >= 8 && key <= 4294967295 && key % 8 <= 5))
  _ensures(return ==> ((_specint)*field == (_specint)key / 8 && (_specint)*wire == (_specint)key % 8))
  _ensures(!return ==> (*field == 0 && *wire == 0))
{
  *field = 0U;
  *wire = 0U;
  if (key < 8U || key > 4294967295ULL || key % 8U > 5U) return false;
  *field = (uint32_t)(key / 8U);
  *wire = (uint32_t)(key % 8U);
  return true;
}

/* A single read needs at most ten bytes, even for an input larger than UINT32_MAX. */
static inline uint32_t femu_fs_proto_window(size_t pos, size_t len)
  _ensures((_specint)return == (pos >= len ? 0 : len - pos < 10 ? (_specint)len - (_specint)pos : 10))
{
  if (pos >= len) return 0U;
  return len - pos < 10U ? (uint32_t)(len - pos) : 10U;
}

/* The end of a length-delimited field, or zero for truncation. A length varint was already consumed. */
static inline size_t femu_fs_proto_payload(size_t pos, size_t len, uint64_t n)
  _requires(pos > 0 && pos <= len)
  _ensures((_specint)return == ((_specint)n <= (_specint)len - (_specint)pos ? (_specint)pos + (_specint)n : 0))
  _ensures(return == 0 || (pos <= return && return <= len))
{
  if (n > (uint64_t)(len - pos)) return 0U;
  return pos + (size_t)n;
}

/* Unknown fields need a varint (1), bytes (2), a group (3) or a fixed width (4 or 8).
 * Reject unexpected end groups, truncation and excessive recursion before advancing the reader. */
static inline uint32_t femu_fs_proto_skip(uint32_t wire, uint32_t depth, size_t left)
  _ensures(return == (depth > 64 ? 0 : wire == 0 ? 1 : wire == 2 ? 2 : wire == 3 ? 3 :
                      (wire == 1 && left >= 8) ? 8 : (wire == 5 && left >= 4) ? 4 : 0))
{
  if (depth > 64U) return 0U;
  if (wire == 0U) return 1U;
  if (wire == 2U || wire == 3U) return wire;
  if (wire == 1U && left >= 8U) return 8U;
  return wire == 5U && left >= 4U ? 4U : 0U;
}

/* PAL group: femu_fs_managed_bytes */

#define FEMU_FS_LITTLE_WORD(s, i) ((_specint)s[i] + (_specint)s[i + 1] * 256 + (_specint)s[i + 2] * 65536 + (_specint)s[i + 3] * 16777216)

/* Access the IEEE-754 representation as an integer. The caller handles the memcpy to or from double. */
static inline uint64_t femu_fs_managed_get64(_array const uint8_t *s)
  _requires(s._length >= 8)
  _ensures((_specint)return == FEMU_FS_LITTLE_WORD(s, 0) + 4294967296 * FEMU_FS_LITTLE_WORD(s, 4))
{
  uint64_t lo = (uint64_t)s[0] + (uint64_t)s[1] * 256U + (uint64_t)s[2] * 65536U + (uint64_t)s[3] * 16777216U;
  uint64_t hi = (uint64_t)s[4] + (uint64_t)s[5] * 256U + (uint64_t)s[6] * 65536U + (uint64_t)s[7] * 16777216U;
  return hi * 4294967296ULL + lo;
}

static inline void femu_fs_managed_put64(_array uint8_t *s, uint64_t v)
  _requires(s._length == 8)
  _ensures(s._length == 8)
  _ensures((_specint)s[0] == (_specint)v % 256 && (_specint)s[1] == (_specint)v / 256 % 256)
  _ensures((_specint)s[2] == (_specint)v / 65536 % 256 && (_specint)s[3] == (_specint)v / 16777216 % 256)
  _ensures((_specint)s[4] == (_specint)v / 4294967296 % 256 && (_specint)s[5] == (_specint)v / 1099511627776 % 256)
  _ensures((_specint)s[6] == (_specint)v / 281474976710656 % 256 && (_specint)s[7] == (_specint)v / 72057594037927936)
{
  s[0] = (uint8_t)(v % 256U);
  s[1] = (uint8_t)(v / 256U % 256U);
  s[2] = (uint8_t)(v / 65536U % 256U);
  s[3] = (uint8_t)(v / 16777216U % 256U);
  s[4] = (uint8_t)(v / 4294967296ULL % 256U);
  s[5] = (uint8_t)(v / 1099511627776ULL % 256U);
  s[6] = (uint8_t)(v / 281474976710656ULL % 256U);
  s[7] = (uint8_t)(v / 72057594037927936ULL);
}

/* A physical LevelDB record stores the masked CRC, the fragment size and the fragment type. */
static inline void femu_fs_journal_header(_array uint8_t *s, uint32_t crc, uint16_t len, uint8_t kind)
  _requires(s._length == 7)
  _ensures(s._length == 7 && s[6] == kind)
  _ensures((_specint)s[0] == (_specint)crc % 256 && (_specint)s[1] == (_specint)crc / 256 % 256)
  _ensures((_specint)s[2] == (_specint)crc / 65536 % 256 && (_specint)s[3] == (_specint)crc / 16777216)
  _ensures((_specint)s[4] == (_specint)len % 256 && (_specint)s[5] == (_specint)len / 256)
{
  s[0] = (uint8_t)(crc % 256U);
  s[1] = (uint8_t)(crc / 256U % 256U);
  s[2] = (uint8_t)(crc / 65536U % 256U);
  s[3] = (uint8_t)(crc / 16777216U);
  s[4] = (uint8_t)(len % 256U);
  s[5] = (uint8_t)(len / 256U);
  s[6] = kind;
}

static inline uint32_t femu_fs_journal_unpack(_array const uint8_t *s, _out uint16_t *len, _out uint8_t *kind)
  _requires(s._length >= 7)
  _ensures((_specint)return == FEMU_FS_LITTLE_WORD(s, 0))
  _ensures((_specint)*len == (_specint)s[4] + 256 * (_specint)s[5] && *kind == s[6])
{
  *len = (uint16_t)((uint32_t)s[4] + 256U * (uint32_t)s[5]);
  *kind = s[6];
  return (uint32_t)s[0] + 256U * (uint32_t)s[1] + 65536U * (uint32_t)s[2] + 16777216U * (uint32_t)s[3];
}

#endif
