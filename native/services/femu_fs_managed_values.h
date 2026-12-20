#ifndef FEMU_FS_MANAGED_VALUES_H
#define FEMU_FS_MANAGED_VALUES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_managed_schema */

/* A schema records each scalar code once, in encounter order. A full list is left intact. */
static inline size_t me_prop_add_code(_array uint8_t *codes, size_t count, uint8_t code)
  _requires(codes._length == 16 && count <= 16)
  _ensures(codes._length == 16 && count <= return && return <= 16)
  _ensures((_specint)return <= (_specint)count + 1)
  _ensures((return > count) == (count < 16 && _forall(size_t j, j < count ==> _old(codes[j]) != code)))
  _ensures(_forall(size_t j, j < 16 ==> codes[j] == ((j == count && return > count) ? code : _old(codes[j]))))
{
  if (count == 16U) return count;
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count < 16 && codes._length == 16)
    _invariant(_forall(size_t j, j < 16 ==> codes[j] == _old(codes[j])))
    _invariant(_forall(size_t j, j < i ==> codes[j] != code))
    _decreases(count - i)
  {
    if (codes[i] == code) return count;
    i++;
  }
  codes[count] = code;
  return count + 1U;
}

/* Firestore value kind to scalar schema code. Arrays, vectors and maps require separate traversal. */
static inline uint8_t femu_fs_schema_code(uint32_t kind)
  _ensures(return == (kind == 0 ? 3 : kind == 1 ? 2 : kind == 2 ? 1 : kind == 3 ? 0 : kind == 4 ? 4 :
                      kind == 5 ? 3 : kind == 6 ? 14 : kind == 7 ? 18 : kind == 8 ? 17 : 255))
{
  if (kind <= 3U) return (uint8_t)(3U - kind);
  if (kind == 4U) return 4U;
  if (kind == 5U) return 3U;
  if (kind == 6U) return 14U;
  if (kind == 7U) return 18U;
  return kind == 8U ? 17U : 255U;
}

/* An array signals multiplicity. A vector is stored as an embedded EntityProto. */
static inline uint32_t femu_fs_property_meaning(uint32_t kind)
  _ensures(return == (kind == 4 ? 7 : kind == 6 ? 14 : kind == 8 ? 9 :
                      kind == 9 ? 24 : (kind == 10 || kind == 11) ? 19 : 0))
{
  if (kind == 4U) return 7U;
  if (kind == 6U) return 14U;
  if (kind == 8U) return 9U;
  if (kind == 9U) return 24U;
  return kind == 10U || kind == 11U ? 19U : 0U;
}

/* The schema walk ignores non-maps and maps beyond the nesting limit. */
static inline bool femu_fs_schema_walk(uint32_t kind, uint32_t depth)
  _ensures(return == (kind == 11 && depth <= 64))
{
  return kind == 11U && depth <= 64U;
}

/* Decide whether a property or schema subtree may still append bytes. */
static inline bool femu_fs_entity_writable(uint32_t depth, bool oom)
  _ensures(return == (depth <= 64 && !oom))
{
  return depth <= 64U && !oom;
}

/* PAL group: femu_fs_managed_entity */

/* The discriminator for a field of the outer Property message, or zero for an unknown pair. */
static inline uint32_t femu_fs_property_field(uint32_t field, uint32_t wire)
  _ensures(return == (((wire == 0 && (field == 1 || field == 4)) || (wire == 2 && (field == 3 || field == 5))) ? field : 0))
{
  if (wire == 0U && (field == 1U || field == 4U)) return field;
  return wire == 2U && (field == 3U || field == 5U) ? field : 0U;
}

/* The nested PropertyValue message also has fixed-width doubles and point/reference groups. */
static inline uint32_t femu_fs_property_value(uint32_t field, uint32_t wire)
  _ensures(return == (((wire == 0 && (field == 1 || field == 2)) || (wire == 2 && field == 3) ||
                       (wire == 1 && field == 4) || (wire == 3 && (field == 5 || field == 12))) ? field : 0))
{
  if (wire == 0U && (field == 1U || field == 2U)) return field;
  if (wire == 2U && field == 3U) return field;
  if (wire == 1U && field == 4U) return field;
  return wire == 3U && (field == 5U || field == 12U) ? field : 0U;
}

/* Each embedded entity is read through a length-delimited property. */
static inline uint32_t femu_fs_embedded_kind(uint64_t meaning, uint32_t depth)
  _ensures(return == (meaning == 14 ? 6 : meaning == 19 ? (depth >= 60 ? 0 : 11) : 5))
{
  if (meaning == 14U) return 6U;
  if (meaning != 19U) return 5U;
  return depth >= 60U ? 0U : 11U;
}

/* A complete reference has an app identifier and at least one path component. */
static inline bool femu_fs_reference_complete(bool failed, bool closed, size_t app_bytes, size_t path_bytes)
  _ensures(return == (!failed && closed && app_bytes > 0 && path_bytes > 0))
{
  return !failed && closed && app_bytes > 0U && path_bytes > 0U;
}

/* Schema projections and the legacy sentinel put the vector array at different indices.
 * Return count when the sorted map is an ordinary map. */
static inline size_t femu_fs_vector_slot(size_t count, bool managed, bool legacy)
  _ensures(return == ((count == 1 && managed) ? 0 : (count == 2 && legacy) ? 1 : count))
  _ensures(return <= count)
{
  if (count == 1U && managed) return 0U;
  if (count == 2U && legacy) return 1U;
  return count;
}

/* Only integer and double dimensions participate in vector normalization. */
static inline bool femu_fs_vector_numeric(uint32_t kind)
  _ensures(return == (kind == 2 || kind == 3))
{
  return kind == 2U || kind == 3U;
}

/* PAL group: femu_fs_managed_time */

/* EntityProto represents instants as microseconds. Convert in unsigned arithmetic to avoid signed overflow. */
static inline uint64_t femu_fs_entity_micros(uint64_t seconds, uint32_t nanos)
  _ensures((_specint)return == ((_specint)seconds * 1000000 + (_specint)nanos / 1000) % 18446744073709551616)
{
  return seconds * 1000000ULL + (uint64_t)(nanos / 1000U);
}

/* Floor rather than truncate negative instants so nanoseconds stay normalized, even at INT64_MIN. */
static inline int64_t femu_fs_entity_seconds(int64_t micros, _out uint32_t *nanos)
  _ensures(*nanos < 1000000000 && *nanos % 1000 == 0)
  _ensures((_specint)return * 1000000 + (_specint)*nanos / 1000 == (_specint)micros)
{
  if (micros >= 0) {
    uint64_t magnitude = (uint64_t)micros;
    *nanos = (uint32_t)(magnitude % 1000000U) * 1000U;
    return (int64_t)(magnitude / 1000000U);
  }
  uint64_t before = (uint64_t)(-(micros + 1));
  *nanos = (999999U - (uint32_t)(before % 1000000U)) * 1000U;
  return -(int64_t)(before / 1000000U) - 1;
}

#endif
