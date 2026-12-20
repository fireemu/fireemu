#ifndef FEMU_FS_RPC_QUERY_H
#define FEMU_FS_RPC_QUERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Zero means to skip the payload. A cursor contains repeated Value messages and a varint before flag. */
static inline uint32_t femu_fs_rpc_cursor_field(uint32_t field, uint32_t wire)
  _ensures(return == (field == 1 && wire == 2 ? 1 : field == 2 && wire == 0 ? 2 : 0))
{
  if (wire == 2U && field == 1U) return 1U;
  if (wire == 0U && field == 2U) return 2U;
  return 0U;
}

/* The filter alternatives are composite, field and unary, all embedded messages. */
static inline uint32_t femu_fs_rpc_filter_field(uint32_t field, uint32_t wire)
  _ensures(return == (wire == 2 && field >= 1 && field <= 3 ? field : 0))
{
  if (wire != 2U || field > 3U) return 0U;
  return field;
}

/* Composite and unary filters have a varint operator and a message. Field filters instead put the operator second, between the path and value. */
static inline uint32_t femu_fs_rpc_filter_member(uint32_t field, uint32_t wire, bool comparison)
  _ensures(comparison ==> return == (field == 1 && wire == 2 ? 1 : field == 2 && wire == 0 ? 2 : field == 3 && wire == 2 ? 3 : 0))
  _ensures(!comparison ==> return == (field == 1 && wire == 0 ? 1 : field == 2 && wire == 2 ? 2 : 0))
{
  if (field == 1U && wire == (comparison ? 2U : 0U)) return 1U;
  if (field == 2U && wire == (comparison ? 0U : 2U)) return 2U;
  if (comparison && field == 3U && wire == 2U) return 3U;
  return 0U;
}

/* The same filter arm cannot be repeated. Only the absence of any recognized arm sets an unknown-type diagnostic. */
static inline uint32_t femu_fs_rpc_filter_issue(size_t seen)
  _ensures(return == (seen == 1 ? 0 : seen == 0 ? 1 : 2))
{
  if (seen == 0U) return 1U;
  return seen == 1U ? 0U : 2U;
}

/* StructuredQuery.offset is a varint. All other supported query clauses use length-delimited encoding. */
static inline uint32_t femu_fs_rpc_query_field(uint32_t field, uint32_t wire)
  _ensures(return == (field >= 1 && field <= 9 && wire == (field == 6 ? 0 : 2) ? field : 0))
{
  if (field > 9U) return 0U;
  if (field == 6U) return wire == 0U ? 6U : 0U;
  return wire == 2U ? field : 0U;
}

/* A CollectionSelector contains a collection ID and an all-descendants flag. */
static inline uint32_t femu_fs_rpc_selector_field(uint32_t field, uint32_t wire)
  _ensures(return == (field == 2 && wire == 2 ? 2 : field == 3 && wire == 0 ? 3 : 0))
{
  if (field == 2U && wire == 2U) return 2U;
  if (field == 3U && wire == 0U) return 3U;
  return 0U;
}

/* Only the distance measure is a varint in FindNearest. */
static inline uint32_t femu_fs_rpc_nearest_field(uint32_t field, uint32_t wire)
  _ensures(return == (field >= 1 && field <= 6 && wire == (field == 3 ? 0 : 2) ? field : 0))
{
  if (field > 6U) return 0U;
  if (field == 3U) return wire == 0U ? 3U : 0U;
  return wire == 2U ? field : 0U;
}

/* Missing fields are reported in wire schema order, independent of the order in which they arrived. */
static inline uint32_t femu_fs_rpc_nearest_issue(size_t path_len, bool vector, uint32_t measure, bool limit)
  _ensures(return == (path_len == 0 ? 1 : !vector ? 2 : measure == 0 ? 3 : !limit ? 4 : 0))
{
  if (path_len == 0U) return 1U;
  if (!vector) return 2U;
  if (measure == 0U) return 3U;
  return limit ? 0U : 4U;
}

/* Narrow only supported distance measures. Zero is the refusal sentinel, including for overflowing varints. */
static inline uint32_t femu_fs_rpc_distance_measure(uint64_t raw)
  _ensures(return == (raw >= 1 && raw <= 3 ? raw : 0))
{
  return raw <= 3ULL ? (uint32_t)raw : 0U;
}

/* Only a sixth aggregation is refused (2). A nested structured query remains legal after the fifth. */
static inline uint32_t femu_fs_rpc_aggregation_field(uint32_t field, uint32_t wire, size_t count)
  _ensures(return == (wire != 2 ? 0 : field == 1 ? 1 : field != 3 ? 0 : count >= 5 ? 2 : 3))
  _ensures(return == 3 ==> count < 5)
{
  if (wire != 2U) return 0U;
  if (field == 1U) return 1U;
  if (field == 3U) return count < 5U ? 3U : 2U;
  return 0U;
}

/* Count, sum, average and alias are length-delimited. Only the first three designate operators. */
static inline uint32_t femu_fs_rpc_aggregation_member(uint32_t field, uint32_t wire)
  _ensures(return == (wire == 2 && (field == 1 || field == 2 || field == 3 || field == 7) ? field : 0))
{
  if (wire != 2U) return 0U;
  return field <= 3U || field == 7U ? field : 0U;
}

/* Accept an empty field reference when the enclosing clause supplies its own error. A failed nonempty allocation always rejects it. */
static inline bool femu_fs_rpc_reference_copied(uint32_t start, uint32_t end, uint32_t limit, bool storage)
  _ensures(return == (start <= end && end <= limit && (storage || start == end)))
{
  if (end > limit || start > end) return false;
  return storage || end == start;
}
#endif
