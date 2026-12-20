#ifndef FEMU_SVC_PB_H
#define FEMU_SVC_PB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Low three bits are the protobuf wire type. The cast must precede the multiplication. */
static inline uint64_t femu_svc_wire_tag(uint32_t field, uint32_t type)
  _requires(type < 8)
  _ensures((_specint)return == (_specint)field * 8 + type)
  _ensures(return % 8 == type && return / 8 == field)
{
  return (uint64_t)field * 8U + type;
}

/* The key and value each have a one-byte tag and a varint length. Zero is reserved for overflow. */
static inline uint64_t femu_svc_entry_size(uint64_t key, uint64_t value, uint64_t key_width,
                                           uint64_t value_width, uint64_t maximum)
  _requires(1 <= key_width && key_width <= 10 && 1 <= value_width && value_width <= 10)
  _ensures((_specint)return == ((_specint)key + value + key_width + value_width + 2 > maximum ||
           (_specint)key + value + key_width + value_width + 2 >= 18446744073709551615 ?
           0 : (_specint)key + value + key_width + value_width + 2))
  _ensures(return <= maximum)
{
  uint64_t overhead = 2U + key_width + value_width;
  if (key > maximum || value > maximum - key) return 0U;
  uint64_t data = key + value;
  if (overhead > maximum - data || data == UINT64_MAX - overhead) return 0U;
  return data + overhead;
}

/* JSON visits entries in display order. Protobuf visits them backwards before reversing the complete container. */
static inline size_t femu_svc_child_index(size_t count, size_t next, bool wire)
  _ensures(return == (next >= count ? count : wire ? count - 1 - next : next))
  _ensures(next < count ==> return < count)
  _ensures((next < count && wire) ==> (_specint)return + next + 1 == count)
{
  if (next >= count) return count;
  return wire ? count - 1U - next : next;
}

static inline uint32_t femu_svc_container_tag(bool map, bool member)
  _ensures(return == (member ? (map ? 2 : 1) : map ? 6 : 9))
{
  if (member) return map ? 2U : 1U;
  return map ? 6U : 9U;
}

/* Timestamp payloads omit both default fields. The enclosing document also omits a completely empty timestamp. */
static inline uint32_t femu_svc_timestamp_mask(int64_t seconds, uint32_t nanos)
  _ensures(return == (seconds == 0 ? (nanos == 0 ? 0 : 2) : (nanos == 0 ? 1 : 3)))
  _ensures((return == 0) == (seconds == 0 && nanos == 0))
{
  return (seconds == 0 ? 0U : 1U) + (nanos == 0U ? 0U : 2U);
}

/* Both signs of zero are omitted on the canonical protobuf path. */
static inline uint32_t femu_svc_geopoint_mask(bool canonical, bool latitude_zero, bool longitude_zero)
  _ensures(return == (!canonical ? 3 : latitude_zero ? (longitude_zero ? 0 : 2) : longitude_zero ? 1 : 3))
{
  if (!canonical) return 3U;
  return (latitude_zero ? 0U : 1U) + (longitude_zero ? 0U : 2U);
}

enum {
  FEMU_SVC_RAW_EMPTY, FEMU_SVC_RAW_BOOL, FEMU_SVC_RAW_INT, FEMU_SVC_RAW_NULL, FEMU_SVC_RAW_DOUBLE,
  FEMU_SVC_RAW_SLICE, FEMU_SVC_RAW_POINT, FEMU_SVC_RAW_TIME, FEMU_SVC_RAW_MAP, FEMU_SVC_RAW_ARRAY,
  FEMU_SVC_RAW_MESSAGE, FEMU_SVC_RAW_UNKNOWN
};

/* Raw Value has extra reference and pipeline cases. A missing oneof is legal for a wire round trip. */
static inline uint32_t femu_svc_raw_value_mode(uint32_t field)
  _ensures(return == (field == 0 ? 0 : field == 1 ? 1 : field == 2 ? 2 : field == 11 ? 3 :
                      field == 3 ? 4 : field == 5 || field == 17 || field == 18 || field == 19 || field == 22 ? 5 :
                      field == 8 ? 6 : field == 10 ? 7 : field == 6 ? 8 : field == 9 ? 9 :
                      field == 20 || field == 21 ? 10 : 11))
{
  if (field == 0U) return FEMU_SVC_RAW_EMPTY;
  if (field == 1U) return FEMU_SVC_RAW_BOOL;
  if (field == 2U) return FEMU_SVC_RAW_INT;
  if (field == 11U) return FEMU_SVC_RAW_NULL;
  if (field == 3U) return FEMU_SVC_RAW_DOUBLE;
  if (field == 5U || (field >= 17U && field <= 19U) || field == 22U) return FEMU_SVC_RAW_SLICE;
  if (field == 8U) return FEMU_SVC_RAW_POINT;
  if (field == 10U) return FEMU_SVC_RAW_TIME;
  if (field == 6U) return FEMU_SVC_RAW_MAP;
  if (field == 9U) return FEMU_SVC_RAW_ARRAY;
  if (field == 20U || field == 21U) return FEMU_SVC_RAW_MESSAGE;
  return FEMU_SVC_RAW_UNKNOWN;
}

/* A typed Value consumes two extra levels for the vector sentinel. Unknown kinds and excess depth have no field. */
static inline uint32_t femu_svc_value_field(uint32_t kind, uint32_t depth)
  _ensures(return == (depth > 22 ? 0 : kind == 0 ? 11 : kind <= 3 ? kind : kind == 4 ? 10 :
                      kind == 5 ? 17 : kind == 6 ? 18 : kind == 7 ? 5 : kind == 8 ? 8 :
                      kind == 9 ? 9 : kind == 10 || kind == 11 ? 6 : 0))
{
  if (depth > 22U) return 0U;
  if (kind == 0U) return 11U;
  if (kind <= 3U) return kind;
  if (kind == 4U) return 10U;
  if (kind == 5U) return 17U;
  if (kind == 6U) return 18U;
  if (kind == 7U) return 5U;
  if (kind == 8U || kind == 9U) return kind;
  if (kind == 10U || kind == 11U) return 6U;
  return 0U;
}

/* Both passes must agree on which length-delimited fields are counted as entries. */
static inline uint32_t femu_svc_doc_member(uint32_t number, uint32_t type, uint32_t entry, bool read_name)
  _ensures(return == (type != 2 ? 0 : read_name && number == 1 ? 1 : number == entry ? 2 : 0))
{
  if (type != 2U) return 0U;
  if (read_name && number == 1U) return 1U;
  return number == entry ? 2U : 0U;
}

/* MapEntry has only two recognized members. A wrong wire type must go through the unknown-field skipper. */
static inline uint32_t femu_svc_map_member(uint32_t number, uint32_t type)
  _ensures(return == (type == 2 && (number == 1 || number == 2) ? number : 0))
{
  if (type != 2U || number > 2U) return 0U;
  return number;
}

/* Last-key-wins replacement never grows a full table. Return the capacity on an invalid append. */
static inline size_t femu_svc_entry_slot(size_t match, size_t used, size_t capacity, _out size_t *after)
  _requires(used <= capacity)
  _ensures(return == (match < used ? match : used))
  _ensures(*after == (match < used || used == capacity ? used : used + 1))
  _ensures(*after <= capacity && (return < capacity ==> return < *after))
{
  *after = used;
  if (match < used) return match;
  if (used < capacity) *after = used + 1U;
  return used;
}

/* Only a complete fixed header may be interpreted as an FPB document. */
static inline uint32_t femu_svc_document_format(_array const uint8_t *raw, size_t len)
  _requires(len <= raw._length)
  _ensures(return == (len < 28 || raw[0] != 70 || raw[1] != 80 || raw[2] != 66 ? 0 :
                      raw[3] == 50 ? 2 : raw[3] == 49 ? 1 : 0))
  _ensures(return != 0 ==> len >= 28)
{
  if (len < 28U || raw[0] != 70U || raw[1] != 80U || raw[2] != 66U) return 0U;
  if (raw[3] == 50U) return 2U;
  return raw[3] == 49U ? 1U : 0U;
}

/* Legacy plain JSON is a document envelope only if both the name and the update time are strings. */
static inline uint32_t femu_svc_document_shape(uint32_t name, uint32_t update, uint32_t fields, size_t count)
  _ensures(return == (name != 4 || update != 4 ? 0 : fields == 6 && count > 0 ? 2 : 1))
{
  if (name != 4U || update != 4U) return 0U;
  return fields == 6U && count > 0U ? 2U : 1U;
}

#endif
