#ifndef FEMU_FS_QUERY_INPUT_H
#define FEMU_FS_QUERY_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_listen_filter.h"

/* The first eight tags match femu_json_kind_t. Absence is distinct from an explicit null in several query fields. */
#define FEMU_FS_Q_NULL 0U
#define FEMU_FS_Q_BOOL 1U
#define FEMU_FS_Q_INT 2U
#define FEMU_FS_Q_DOUBLE 3U
#define FEMU_FS_Q_STRING 4U
#define FEMU_FS_Q_ARRAY 5U
#define FEMU_FS_Q_OBJECT 6U
#define FEMU_FS_Q_UINT 7U
#define FEMU_FS_Q_MISSING 8U

/* Schema names are uppercase ASCII. The request parser requires an exact match, while the JSON transcoder also accepts ASCII lowercase. */
#define FEMU_FS_Q_MATCH(a,b,fold) (((fold) && (a) >= 97 && (a) <= 122) ? (a) == (b) + 32 : (a) == (b))
static inline bool femu_fs_qinput_name(_array const uint8_t *input, size_t n, _array const uint8_t *name, size_t m, bool fold)
  _requires(n <= input._length && m <= name._length)
  _ensures(return == (n == m && _forall(size_t j, j < n ==> FEMU_FS_Q_MATCH(input[j], name[j], fold))))
{
  if (n != m) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == m && n <= input._length && m <= name._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_Q_MATCH(input[j], name[j], fold)))
    _decreases(n - i)
  {
    if (fold) {
      if (femu_rest_enum_upper(input[i]) != name[i]) {
        _assert(_exists(size_t j = i, j < n && !FEMU_FS_Q_MATCH(input[j], name[j], fold)));
        return false;
      }
    } else if (input[i] != name[i]) {
      _assert(_exists(size_t j = i, j < n && !FEMU_FS_Q_MATCH(input[j], name[j], fold)));
      return false;
    }
    i++;
  }
  return true;
}
#undef FEMU_FS_Q_MATCH

static inline bool femu_fs_query_optional(uint32_t kind, uint32_t expected, bool allow_null)
  _ensures(return == (kind == 8 || kind == expected || (allow_null && kind == 0)))
{
  if (kind == FEMU_FS_Q_MISSING || kind == expected) return true;
  return allow_null && kind == FEMU_FS_Q_NULL;
}

/* A missing field is optional. A present field requires an explicitly supplied string path. */
static inline bool femu_fs_query_path(bool field, uint32_t path)
  _ensures(return == (!field || path == 4))
{
  return !field || path == FEMU_FS_Q_STRING;
}

/* The decimal parser accepts one extra unit of magnitude for a negative integer. */
static inline void femu_fs_query_limits(bool wide, _out uint64_t *negative, _out uint64_t *positive)
  _ensures(*negative == (wide ? 9223372036854775808 : 2147483648))
  _ensures(*positive == (wide ? 9223372036854775807 : 2147483647))
  _ensures((_specint)*negative == (_specint)*positive + 1)
{
  uint64_t limit = wide ? 9223372036854775808ULL : 2147483648ULL;
  *negative = limit;
  *positive = limit - 1U;
}

#define FEMU_FS_Q_ACCEPT 0U
#define FEMU_FS_Q_REJECT 1U
#define FEMU_FS_Q_PARSE 2U

/* Wrapped integer fields accept no value, a decimal string, or a number in their signed range. */
static inline uint32_t femu_fs_query_integer(uint32_t kind, int64_t value, bool wide)
  _ensures((return == 0) == (kind == 0 || kind == 8 || (kind == 2 && (wide || (value >= -2147483648 && value <= 2147483647)))))
  _ensures((return == 2) == (kind == 4))
  _ensures(return <= 2)
{
  if (kind == FEMU_FS_Q_MISSING || kind == FEMU_FS_Q_NULL) return FEMU_FS_Q_ACCEPT;
  if (kind == FEMU_FS_Q_STRING) return FEMU_FS_Q_PARSE;
  if (kind != FEMU_FS_Q_INT) return FEMU_FS_Q_REJECT;
  if (!wide && (value < -2147483648LL || value > 2147483647LL)) return FEMU_FS_Q_REJECT;
  return FEMU_FS_Q_ACCEPT;
}

#define FEMU_FS_Q_OOM 1U
#define FEMU_FS_Q_JSON 2U
#define FEMU_FS_Q_DETAIL 3U
#define FEMU_FS_Q_VALUE 4U

/* The error probe may itself run out of memory. Only a successfully decoded, in-range value bypasses this priority order. */
static inline uint32_t femu_fs_query_value_error(bool oom, bool parse_error, bool detail)
  _ensures(return == (oom ? 1 : parse_error ? 2 : detail ? 3 : 4))
{
  if (oom) return FEMU_FS_Q_OOM;
  if (parse_error) return FEMU_FS_Q_JSON;
  return detail ? FEMU_FS_Q_DETAIL : FEMU_FS_Q_VALUE;
}

#define FEMU_FS_Q_NO_ITEMS 0U
#define FEMU_FS_Q_BAD_OUTER 1U
#define FEMU_FS_Q_BAD_INNER 2U
#define FEMU_FS_Q_ITEMS 3U

/* Apply the parent diagnostic before the nested array diagnostic. Explicit null is invalid for a composite filter but accepted for a cursor or projection. */
static inline uint32_t femu_fs_query_items(uint32_t outer, bool nullable, uint32_t nested)
  _ensures(return == (outer == 8 || (nullable && outer == 0) ? 0 : outer != 6 ? 1 :
                       nested == 8 || nested == 0 ? 0 : nested != 5 ? 2 : 3))
{
  if (outer == FEMU_FS_Q_MISSING || (nullable && outer == FEMU_FS_Q_NULL)) return FEMU_FS_Q_NO_ITEMS;
  if (outer != FEMU_FS_Q_OBJECT) return FEMU_FS_Q_BAD_OUTER;
  if (nested == FEMU_FS_Q_MISSING || nested == FEMU_FS_Q_NULL) return FEMU_FS_Q_NO_ITEMS;
  return nested == FEMU_FS_Q_ARRAY ? FEMU_FS_Q_ITEMS : FEMU_FS_Q_BAD_INNER;
}

#define FEMU_FS_Q_ENUM_ABSENT 0U
#define FEMU_FS_Q_ENUM_NAME 1U
#define FEMU_FS_Q_ENUM_NUMBER 2U
#define FEMU_FS_Q_ENUM_UNKNOWN 3U
#define FEMU_FS_Q_ENUM_TYPE 4U

/* A field operator reports an unknown operator for a double or an out-of-range integer. Other operators use a type error for both. */
static inline uint32_t femu_fs_query_enum(uint32_t kind, int64_t value, bool field)
  _ensures(return == (kind == 8 ? 0 : kind == 4 ? 1 : kind == 2 && value >= -2147483648 && value <= 2147483647 ? 2 :
                      field && (kind == 2 || kind == 3) ? 3 : 4))
{
  if (kind == FEMU_FS_Q_MISSING) return FEMU_FS_Q_ENUM_ABSENT;
  if (kind == FEMU_FS_Q_STRING) return FEMU_FS_Q_ENUM_NAME;
  if (kind == FEMU_FS_Q_INT && value >= -2147483648LL && value <= 2147483647LL) return FEMU_FS_Q_ENUM_NUMBER;
  if (field && (kind == FEMU_FS_Q_INT || kind == FEMU_FS_Q_DOUBLE)) return FEMU_FS_Q_ENUM_UNKNOWN;
  return FEMU_FS_Q_ENUM_TYPE;
}

/* Interpret string operators case insensitively only for strict unary filters. */
static inline bool femu_fs_query_fold_unary(bool strict, uint32_t kind)
  _ensures(return == (strict && kind == 4))
{
  return strict && kind == FEMU_FS_Q_STRING;
}

/* An invalid but correctly typed direction is echoed in a quoted or numeric diagnostic. */
static inline uint32_t femu_fs_query_direction(uint32_t kind, int64_t number, bool known)
  _ensures(return == (kind == 0 || kind == 8 ? 0 : kind == 4 ? (known ? 0 : 2) :
                      kind == 2 ? (number >= 0 && number <= 2 ? 0 : 2) : 1))
{
  if (kind == FEMU_FS_Q_MISSING || kind == FEMU_FS_Q_NULL) return FEMU_FS_Q_ACCEPT;
  if (kind == FEMU_FS_Q_STRING) return known ? FEMU_FS_Q_ACCEPT : FEMU_FS_Q_PARSE;
  if (kind != FEMU_FS_Q_INT) return FEMU_FS_Q_REJECT;
  return number >= 0 && number <= 2 ? FEMU_FS_Q_ACCEPT : FEMU_FS_Q_PARSE;
}

#define FEMU_FS_Q_VECTOR_VALUE 1U
#define FEMU_FS_Q_VECTOR_EMPTY 2U
#define FEMU_FS_Q_VECTOR_SCAN 3U

/* The vector decoder has already failed. Missing values and an empty array have the same, more specific refusal. */
static inline uint32_t femu_fs_qinput_vector(uint32_t payload, uint32_t values, size_t count)
  _ensures(return == (payload != 6 ? 1 : values == 8 ? 2 : values != 5 ? 1 : count == 0 ? 2 : 3))
{
  if (payload != FEMU_FS_Q_OBJECT) return FEMU_FS_Q_VECTOR_VALUE;
  if (values == FEMU_FS_Q_MISSING) return FEMU_FS_Q_VECTOR_EMPTY;
  if (values != FEMU_FS_Q_ARRAY) return FEMU_FS_Q_VECTOR_VALUE;
  return count == 0U ? FEMU_FS_Q_VECTOR_EMPTY : FEMU_FS_Q_VECTOR_SCAN;
}

/* The distance threshold accepts an integer, a double or a successfully parsed string. */
static inline bool femu_fs_qinput_threshold(uint32_t kind, bool parsed)
  _ensures(return == (kind == 8 || kind == 2 || kind == 3 || (kind == 4 && parsed)))
{
  if (kind == FEMU_FS_Q_STRING) return parsed;
  return kind == FEMU_FS_Q_MISSING || kind == FEMU_FS_Q_INT || kind == FEMU_FS_Q_DOUBLE;
}

#define FEMU_FS_Q_BAD_SELECTOR 1U
#define FEMU_FS_Q_BAD_COLLECTION 2U
#define FEMU_FS_Q_BAD_DESCENDANTS 3U

/* The field names and even their order of inspection are visible in the error text. */
static inline uint32_t femu_fs_query_collection(uint32_t item, uint32_t id, uint32_t descendants)
  _ensures(return == (item != 6 ? 1 : (id != 0 && id != 8 && id != 4) ? 2 :
                       (descendants != 0 && descendants != 8 && descendants != 1) ? 3 : 0))
{
  if (item != FEMU_FS_Q_OBJECT) return FEMU_FS_Q_BAD_SELECTOR;
  if (!femu_fs_query_optional(id, FEMU_FS_Q_STRING, true)) return FEMU_FS_Q_BAD_COLLECTION;
  if (!femu_fs_query_optional(descendants, FEMU_FS_Q_BOOL, true)) return FEMU_FS_Q_BAD_DESCENDANTS;
  return FEMU_FS_Q_ACCEPT;
}

#define FEMU_FS_Q_COMPOSITE 1U
#define FEMU_FS_Q_FIELD 2U
#define FEMU_FS_Q_UNARY 3U

/* The permissive parser takes the first filter variant in schema order, even when its value is null. */
static inline uint32_t femu_fs_query_filter(bool composite, bool field, bool unary)
  _ensures(return == (composite ? 1 : field ? 2 : unary ? 3 : 0))
{
  if (composite) return FEMU_FS_Q_COMPOSITE;
  if (field) return FEMU_FS_Q_FIELD;
  return unary ? FEMU_FS_Q_UNARY : 0U;
}

#define FEMU_FS_Q_COUNT 1U
#define FEMU_FS_Q_SUM 2U
#define FEMU_FS_Q_AVG 3U

/* Count takes priority over both field aggregations. Sum takes priority over average. */
static inline uint32_t femu_fs_query_aggregate(bool count, bool sum, bool avg)
  _ensures(return == (count ? 1 : sum ? 2 : avg ? 3 : 0))
{
  if (count) return FEMU_FS_Q_COUNT;
  if (sum) return FEMU_FS_Q_SUM;
  return avg ? FEMU_FS_Q_AVG : 0U;
}

#define FEMU_FS_Q_BAD_BODY 1U
#define FEMU_FS_Q_NO_QUERY 2U
#define FEMU_FS_Q_NO_AGGREGATION 3U
#define FEMU_FS_Q_QUERY 4U
#define FEMU_FS_Q_AGGREGATION 5U

/* Reject an unknown key before reporting that the structured query is missing. */
static inline uint32_t femu_fs_query_body(uint32_t kind, bool keys, bool query, bool aggregate)
  _ensures(return == (kind != 6 || !keys ? 1 : query ? (aggregate ? 5 : 4) : (aggregate ? 3 : 2)))
{
  if (kind != FEMU_FS_Q_OBJECT || !keys) return FEMU_FS_Q_BAD_BODY;
  if (!query) return aggregate ? FEMU_FS_Q_NO_AGGREGATION : FEMU_FS_Q_NO_QUERY;
  return aggregate ? FEMU_FS_Q_AGGREGATION : FEMU_FS_Q_QUERY;
}

#endif
