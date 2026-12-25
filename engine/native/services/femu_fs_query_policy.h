#ifndef FEMU_FS_QUERY_POLICY_H
#define FEMU_FS_QUERY_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A numeric enum is unspecified on this route, as is the explicit *_UNSPECIFIED name. */
static inline bool fs_json_enum_unspecified(uint32_t kind, bool unspecified)
  _ensures(return == (kind == 2 || (kind == 4 && unspecified)))
{
  return kind == 2U || (kind == 4U && unspecified);
}

/* The value a filter operator's enum number names, when it is one of 1 to `last`; 0 for any other value or kind, which
 * the caller reports as an unknown operator. */
static inline uint32_t femu_fs_enum_operator(bool integer, int64_t number, uint32_t last)
  _requires(last <= 1024)
  _ensures((_specint)return == ((integer && number >= 1 && number <= (_specint)last) ? (_specint)number : 0))
{
  if (!integer || number < 1) return 0U;
  if (number > (int64_t)last) return 0U;
  return (uint32_t)number;
}

static inline bool femu_fs_filter_depth(bool object, uint32_t depth)
  _ensures(return == (object && depth <= 16))
  _ensures(return ==> depth + 1 <= 17)
{
  return object && depth <= 16U;
}

/* Field filter errors in wire order. 1 denotes an empty path, 2 a malformed object, 3 an unknown operator and 4 an unset value. */
static inline uint32_t femu_fs_filter_problem(bool field, bool object, bool op, bool unspecified, bool text, bool value)
  _ensures(return == (!field ? 1 : !object ? 2 : !op || unspecified ? 3 : !text ? 2 : !value ? 4 : 0))
{
  if (!field) return 1U;
  if (!object) return 2U;
  if (!op || unspecified) return 3U;
  if (!text) return 2U;
  return value ? 0U : 4U;
}

/* A missing or unspecified operator gets its own error before the filters array is inspected. */
static inline uint32_t femu_fs_composite_problem(bool op, bool unspecified, bool text, bool filters)
  _ensures(return == (!op || unspecified ? 1 : !text || !filters ? 2 : 0))
{
  if (!op || unspecified) return 1U;
  return text && filters ? 0U : 2U;
}

static inline bool femu_fs_cursor_before(bool boolean, bool value, bool fallback)
  _ensures(return == (boolean ? value : fallback))
{
  if (boolean) return value;
  return fallback;
}

/* Offset and limit after unwrapping objects. Zero selects the absent value, one an integer, two decimal text and three rejection. */
static inline uint32_t femu_fs_query_count_source(bool present, bool null_value, bool integer, bool text)
  _ensures(return == (!present || null_value ? 0 : integer ? 1 : text ? 2 : 3))
{
  if (!present || null_value) return 0U;
  if (integer) return 1U;
  return text ? 2U : 3U;
}

/* The reference refuses negatives before narrowing an accepted count to the low 32 bits. */
static inline bool femu_fs_query_count_value(int64_t count, _out uint32_t *value)
  _ensures(return == (count >= 0))
  _ensures(!return ==> *value == 0)
  _ensures(return ==> (_specint)*value == (_specint)count % 4294967296)
{
  *value = 0U;
  if (count < 0LL) return false;
  *value = (uint32_t)((uint64_t)count % 4294967296ULL);
  return true;
}

static inline bool femu_fs_order_descending(bool named, bool numeric, int64_t number)
  _ensures(return == (named || (numeric && number == 2)))
{
  return named || (numeric && number == 2LL);
}

/* A present but unrecognised measure is checked after the required limit, unlike a missing or zero measure. */
static inline uint32_t femu_fs_nearest_problem(bool present, bool unspecified, bool numeric, int64_t number, bool limit)
  _ensures(return == (!present || unspecified || (numeric && number == 0) ? 1 : !limit ? 2 : 0))
{
  if (!present || unspecified || (numeric && number == 0LL)) return 1U;
  return limit ? 0U : 2U;
}

static inline uint32_t femu_fs_wire_distance(bool numeric, int64_t number, bool euclidean, bool cosine, bool dot)
  _ensures((_specint)return == (numeric ? (number >= 1 && number <= 3 ? (_specint)number : 0) :
                                  euclidean ? 1 : cosine ? 2 : dot ? 3 : 0))
  _ensures(return <= 3)
{
  if (numeric) {
    if (number < 1LL || number > 3LL) return 0U;
    return (uint32_t)number;
  }
  if (euclidean) return 1U;
  if (cosine) return 2U;
  return dot ? 3U : 0U;
}

/* The bounded output holds five operators. An omitted or empty array has a distinct error. */
static inline uint32_t femu_fs_aggregate_problem(bool present, bool array, size_t count)
  _ensures(return == (!present || (array && count == 0) ? 1 : !array || count > 5 ? 2 : 0))
  _ensures(return == 0 ==> (count > 0 && count <= 5))
{
  if (!present || (array && count == 0U)) return 1U;
  if (!array || count > 5U) return 2U;
  return 0U;
}

/* Select exactly one aggregation operation. */
static inline uint32_t femu_fs_aggregate_kind(bool count, bool sum, bool avg)
  _ensures(return == (count && !sum && !avg ? 1 : !count && sum && !avg ? 2 : !count && !sum && avg ? 3 : 0))
{
  if (count) return sum || avg ? 0U : 1U;
  if (sum) return avg ? 0U : 2U;
  return avg ? 3U : 0U;
}

#endif
