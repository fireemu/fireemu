#ifndef FEMU_FS_QUERY_EXPLAIN_H
#define FEMU_FS_QUERY_EXPLAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: explain_wire */

/* Reserve UINT64_MAX for a failed clock read or an unrepresentable nanosecond count. A valid interval may start at zero. */
static inline uint64_t femu_fs_query_clock(bool ok, uint64_t seconds, uint64_t nanos)
  _ensures(!ok || nanos >= 1000000000 || (_specint)seconds * 1000000000 + (_specint)nanos >= 18446744073709551615
           ==> return == 18446744073709551615)
  _ensures(ok && nanos < 1000000000 && (_specint)seconds * 1000000000 + (_specint)nanos < 18446744073709551615
           ==> (_specint)return == (_specint)seconds * 1000000000 + (_specint)nanos)
{
  if (!ok || nanos >= 1000000000ULL || seconds > 18446744073ULL) return UINT64_MAX;
  uint64_t base = seconds * 1000000000ULL;
  if (nanos > UINT64_MAX - base) return UINT64_MAX;
  return base + nanos;
}

/* Only ordered pairs of successful clock readings yield a duration. */
static inline uint64_t femu_fs_query_elapsed(uint64_t start, uint64_t end)
  _ensures(return == (end == 18446744073709551615 || end < start ? 0 : end - start))
  _ensures(return <= end)
{
  if (end == UINT64_MAX || end < start) return 0U;
  return end - start;
}

/* JSON and protobuf present the same seconds and fractional nanoseconds. */
static inline uint64_t femu_fs_query_duration(uint64_t elapsed, _out uint64_t *nanos)
  _ensures(return == elapsed / 1000000000ULL && *nanos == elapsed % 1000000000ULL)
  _ensures(*nanos < 1000000000ULL)
{
  *nanos = elapsed % 1000000000ULL;
  return elapsed / 1000000000ULL;
}

/* A successful snprintf result excludes the terminator. Negative errors and truncation must never become a byte count. */
static inline bool femu_fs_query_formatted(int32_t result, size_t capacity)
  _ensures(return == (result >= 0 && (_specint)result < (_specint)capacity))
{
  return result >= 0 && (uint32_t)result < capacity;
}

/* A tag must advance within the packet. Only the first field with varint wire type determines analysis. */
static inline uint32_t femu_fs_query_option_tag(uint32_t previous, uint32_t next, uint32_t limit, uint32_t field, uint8_t wire)
  _ensures(return == (next <= previous || next > limit ? 0 : field == 1 && wire == 0 ? 1 : 2))
{
  if (next <= previous || next > limit) return 0U;
  return field == 1U && wire == 0U ? 1U : 2U;
}

/* The REST envelope can contain a result with read time and a transaction preceding the metrics. */
static inline uint32_t femu_fs_query_reply_layout(uint32_t mode, size_t transaction)
  _ensures(return == ((mode == 2 ? 2 : 0) + (transaction > 0 ? 1 : 0)))
  _ensures(return <= 3)
{
  uint32_t fields = transaction == 0U ? 0U : 1U;
  if (mode == 2U) fields += 2U;
  return fields;
}

/* Proof group: aggregate_values */

/* Ignore non-numbers (0), add an integer exactly (1) or as a double (2), convert the integer sum before the first double (3), or continue a floating sum (4). */
static inline uint32_t femu_fs_query_sum_step(uint32_t kind, bool promoted)
  _ensures(return == (kind == 2 ? (promoted ? 2 : 1) : kind == 3 ? (promoted ? 4 : 3) : 0))
{
  if (kind == 2U) return promoted ? 2U : 1U;
  if (kind == 3U) return promoted ? 4U : 3U;
  return 0U;
}

/* COUNT is integral. An empty Enterprise SUM is null. Otherwise SUM uses an integer only while the exact result fits. An empty AVG is null. */
static inline uint32_t femu_fs_query_aggregate_result(uint32_t op, bool promoted, bool fits, uint64_t numeric,
                                                        bool enterprise, uint64_t matched)
  _ensures(return == (op == 1 ? 2 : op == 2 ? (enterprise && matched == 0 ? 0 : !promoted && fits ? 2 : 3) : numeric == 0 ? 0 : 3))
{
  if (op == 1U) return 2U;
  if (op == 2U && enterprise && matched == 0U) return 0U;
  if (op == 2U) return !promoted && fits ? 2U : 3U;
  return numeric == 0U ? 0U : 3U;
}

#endif
