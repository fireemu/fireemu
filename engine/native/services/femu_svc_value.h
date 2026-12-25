#ifndef FEMU_SVC_VALUE_H
#define FEMU_SVC_VALUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Legacy JSON has no explicit timestamp, byte string, reference or vector. An unsigned integer uses a double. */
static inline uint32_t femu_svc_plain_kind(uint32_t kind)
  _ensures(return == (kind <= 3 ? kind : kind == 4 ? 5 : kind == 5 ? 9 : kind == 6 ? 11 : kind == 7 ? 3 : 12))
{
  if (kind <= 3U) return kind;
  if (kind == 4U) return 5U;
  if (kind == 5U) return 9U;
  if (kind == 6U) return 11U;
  return kind == 7U ? 3U : 12U;
}

/* The integer diagnostic distinguishes a fractional number from every other wrong JSON type. */
static inline uint32_t femu_svc_integer_input(uint32_t kind)
  _ensures(return == (kind == 2 ? 1 : kind == 4 ? 2 : kind == 3 ? 3 : 0))
{
  if (kind == 2U) return 1U;
  if (kind == 4U) return 2U;
  return kind == 3U ? 3U : 0U;
}

/* Each value array must fit. A map also allocates a parallel entry array. Zero denotes an empty collection. */
static inline uint32_t femu_svc_collection_plan(size_t count, bool map, size_t max_values, size_t max_entries)
  _ensures(return == (count == 0 ? 0 : count > max_values || (map && count > max_entries) ? 2 : 1))
  _ensures(return == 1 ==> count <= max_values && (!map || count <= max_entries))
{
  if (count == 0U) return 0U;
  if (count > max_values || (map && count > max_entries)) return 2U;
  return 1U;
}

/* At depth twenty the next value may still be a scalar. Only an object can carry the Value oneof. */
static inline bool femu_svc_typed_value(bool present, uint32_t kind, uint32_t depth)
  _ensures(return == (present && kind == 6 && depth <= 20))
{
  return present && kind == 6U && depth <= 20U;
}

/* Only a two-member map can encode a vector. At the limit try that interpretation before rejecting a map. */
static inline uint32_t femu_svc_map_payload(uint32_t depth, bool present, uint32_t kind, size_t fields)
  _ensures(return == (!present || kind == 0 ? (depth < 20 ? 1 : 0) : kind != 6 ? 0 : fields == 2 ? 3 :
                      depth < 20 ? 2 : 0))
{
  if (!present || kind == 0U) return depth < 20U ? 1U : 0U;
  if (kind != 6U) return 0U;
  if (fields == 2U) return 3U;
  return depth < 20U ? 2U : 0U;
}

/* The exact vector marker, including both pairs of underscores. */
static inline bool femu_svc_vector_marker(_array const uint8_t *s, size_t length)
  _requires(length <= s._length)
  _ensures(return == (length == 10 && s[0] == 95 && s[1] == 95 && s[2] == 118 && s[3] == 101 && s[4] == 99 &&
                      s[5] == 116 && s[6] == 111 && s[7] == 114 && s[8] == 95 && s[9] == 95))
{
  return length == 10U && s[0] == 95U && s[1] == 95U && s[2] == 118U && s[3] == 101U && s[4] == 99U &&
         s[5] == 116U && s[6] == 111U && s[7] == 114U && s[8] == 95U && s[9] == 95U;
}

/* A tagged pipeline literal relaxes only the reserved-name error for "__type__". */
static inline uint32_t femu_svc_literal_key(uint32_t reason, bool tagged, _array const uint8_t *s, size_t length)
  _requires(length <= s._length)
  _ensures(return == (reason == 4 && tagged && length == 8 && s[0] == 95 && s[1] == 95 && s[2] == 116 &&
                      s[3] == 121 && s[4] == 112 && s[5] == 101 && s[6] == 95 && s[7] == 95 ? 0 : reason))
{
  if (reason != 4U || !tagged || length != 8U) return reason;
  if (s[0] == 95U && s[1] == 95U && s[2] == 116U && s[3] == 121U &&
      s[4] == 112U && s[5] == 101U && s[6] == 95U && s[7] == 95U) return 0U;
  return reason;
}

/* Finite numbers use the shortest decimal. Special values use ProtoJSON strings. */
static inline uint32_t femu_svc_double_form(bool nan, bool infinite, bool negative)
  _ensures(return == (nan ? 1 : infinite ? (negative ? 2 : 3) : 0))
{
  if (nan) return 1U;
  if (!infinite) return 0U;
  return negative ? 2U : 3U;
}

/* JSON leaves out positive zero but preserves negative zero. */
static inline uint32_t femu_svc_coordinate_form(bool zero, bool negative, bool first)
  _ensures(return == (zero && !negative ? 0 : first ? 1 : 2))
{
  if (zero && !negative) return 0U;
  return first ? 1U : 2U;
}

#endif
