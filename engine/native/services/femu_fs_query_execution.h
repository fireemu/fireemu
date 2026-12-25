#ifndef FEMU_FS_QUERY_EXECUTION_H
#define FEMU_FS_QUERY_EXECUTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: execution_order */

/* Explicit order, distinct inequalities, then space for either the key or the required aggregation fields. Zero signals that the array would not fit. */
static inline size_t femu_fs_query_order_capacity(size_t explicit_count, size_t inequalities, size_t extra, size_t max_count)
  _requires(extra > 0)
  _ensures((return == 0) == ((_specint)explicit_count + (_specint)inequalities + (_specint)extra > (_specint)max_count))
  _ensures(return != 0 ==> (_specint)return == (_specint)explicit_count + (_specint)inequalities + (_specint)extra)
  _ensures(return <= max_count)
{
  if (explicit_count > max_count || inequalities > max_count - explicit_count) return 0U;
  size_t ordered = explicit_count + inequalities;
  if (extra > max_count - ordered) return 0U;
  return ordered + extra;
}

/* An absent key needs a tiebreaker (1). A key before any other clause, including another key, is invalid (2). */
static inline uint32_t femu_fs_query_key_position(size_t first, size_t count)
  _ensures(return == (first >= count ? 1 : (_specint)first + 1 < (_specint)count ? 2 : 0))
{
  if (first >= count) return 1U;
  return count - first > 1U ? 2U : 0U;
}

/* An aggregation adds its fields to the order. After an explicit `__name__`, which already decides the order, they only
 * say which fields a document must hold (true); a clause the query itself puts after the key is refused elsewhere. */
static inline bool femu_fs_fields_after_key(size_t key, size_t count, size_t total)
  _ensures(return == ((_specint)key + 1 == (_specint)count && count < total))
{
  if (count >= total) return false;
  return count > key && count - key == 1U;
}

/* A collection at the root (1) or below a document (2) narrows the scan. Descendant and kindless queries use the database prefix (0). */
static inline uint32_t femu_fs_query_scan_prefix(bool descendants, size_t collection, size_t parent)
  _ensures(return == (descendants || collection == 0 ? 0 : parent == 0 ? 1 : 2))
{
  if (descendants || collection == 0U) return 0U;
  return parent == 0U ? 1U : 2U;
}

/* Order by the composite key (1), compare path components (2), or retain the tree order for a single collection (0). */
static inline uint32_t femu_fs_query_sort(size_t count, bool fold, uint32_t prefix)
  _ensures(return == (count < 2 ? 0 : !fold ? 1 : prefix == 0 ? 2 : 0))
{
  if (count < 2U) return 0U;
  if (!fold) return 1U;
  return prefix == 0U ? 2U : 0U;
}

/* Only rows inside both cursors reach this step. Offset consumes rows (1) before a limit stops the scan (2). */
static inline uint32_t femu_fs_query_window(size_t skipped, uint32_t offset, size_t staged, bool limited, uint32_t limit)
  _ensures(return == (skipped < offset ? 1 : limited && staged >= limit ? 2 : 0))
{
  if (skipped < offset) return 1U;
  return limited && staged >= limit ? 2U : 0U;
}

/* Proof group: execution_vector */

/* An omitted select (0) retains the document. An explicit empty select (1) drops all fields. A nonempty mask (2) selects paths. */
static inline uint32_t femu_fs_query_projection(bool present, size_t paths)
  _ensures(return == (paths > 0 ? 2 : present ? 1 : 0))
{
  if (paths != 0U) return 2U;
  return present ? 1U : 0U;
}

/* The query and its vector index count the same stored vectors. */
static inline bool femu_fs_query_vector_matches(uint32_t kind, size_t dimension, size_t required)
  _ensures(return == (kind == 10 && dimension == required))
{
  return kind == 10U && dimension == required;
}

/* Choose Euclidean (1), cosine (2), or dot product (3). A zero cosine input is skipped (0) or refused in strict mode (4). */
static inline uint32_t femu_fs_query_vector_action(uint32_t measure, bool zero, bool strict)
  _ensures(return == (measure == 1 ? 1 : measure != 2 ? 3 : !zero ? 2 : strict ? 4 : 0))
{
  if (measure == 1U) return 1U;
  if (measure != 2U) return 3U;
  if (!zero) return 2U;
  return strict ? 4U : 0U;
}

/* The inclusive threshold reverses for a dot product. An unordered comparison is rejected when a threshold is present. */
static inline bool femu_fs_query_distance_passes(uint32_t measure, bool bounded, bool at_least, bool at_most)
  _ensures(return == (!bounded || (measure == 3 ? at_least : at_most)))
{
  if (!bounded) return true;
  return measure == 3U ? at_least : at_most;
}

/* Without a projection, inject a requested distance (1). With selected fields, look for a projected prefix (2). */
static inline uint32_t femu_fs_query_distance_projection(size_t depth, uint32_t projection)
  _ensures(return == (depth == 0 || projection == 1 ? 0 : projection == 0 ? 1 : 2))
{
  if (depth == 0U || projection == 1U) return 0U;
  return projection == 0U ? 1U : 2U;
}

/* Proof group: execution_aggregation */

/* Invalid operands (0), COUNT (1), a required SUM or AVG field (2), and the special document key refusal (3). */
static inline uint32_t femu_fs_query_aggregate_operand(uint32_t op, bool capped, int64_t cap, size_t field, bool key)
  _ensures(return == (op == 1 ? (capped && cap < 0 ? 0 : 1) :
                      (op != 2 && op != 3) || field == 0 ? 0 : key ? 3 : 2))
{
  if (op == 1U) return capped && cap < 0 ? 0U : 1U;
  if ((op != 2U && op != 3U) || field == 0U) return 0U;
  return key ? 3U : 2U;
}

/* Alias generation is independent of an aggregate's position. Only unnamed aggregates advance the one-based ordinal. */
static inline size_t femu_fs_query_alias_ordinal(size_t previous, size_t alias_length)
  _requires(previous < 5)
  _ensures(return == (alias_length == 0 ? previous + 1 : previous))
  _ensures(return <= 5)
{
  return alias_length == 0U ? previous + 1U : previous;
}

#endif
