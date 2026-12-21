#ifndef FEMU_PIPELINE_QUERY_DECISIONS_H
#define FEMU_PIPELINE_QUERY_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A missing state permits automatic builds only. The default scope is a single collection. */
static inline bool femu_query_index(bool state, bool ready, bool manual, bool scope, bool collection)
  _ensures(return == ((state ? ready : !manual) && (!scope || collection)))
{
  if (state ? !ready : manual) return false;
  return !scope || collection;
}

static inline bool femu_query_score(bool name, size_t arguments, bool empty_options)
  _ensures(return == (name && arguments == 0 && empty_options))
{
  return name && !arguments && empty_options;
}

/* A negated OR is invalid before tokenization. Other quoted or negative clauses need a searchable token. */
static inline uint32_t femu_query_clause(bool quoted, bool excluded, bool connector, size_t tokens)
  _ensures(return == (excluded && connector ? 1 : !tokens && (quoted || excluded) ? 2 : 0))
{
  if (excluded && connector) return 1U;
  return !tokens && (quoted || excluded) ? 2U : 0U;
}

/* A lone OR stays a word. Between clauses, a connector is removed only when both neighbors are positive terms. */
static inline uint32_t femu_query_context(bool connector, size_t count, size_t position, bool left, bool right)
  _requires(position < count)
  _ensures(return == (!connector || count <= 1 ? 0 : position == 0 || position + 1 == count || !left || !right ? 1 : 2))
  _ensures(return == 2 ==> position > 0 && position + 1 < count)
{
  if (!connector || count <= 1U) return 0U;
  if (!position || position + 1U == count) return 1U;
  return left && right ? 2U : 1U;
}

/* Sorting by score requires one ordering with exactly an expression and a direction. */
static inline uint32_t femu_query_order(bool array, size_t entries, bool map, size_t fields, bool score, bool ascending, bool descending)
  _ensures(return == (!array ? 1 : entries != 1 ? 2 : !map ? 3 : fields != 2 || !score ? 4 : ascending ? 5 : descending ? 0 : 4))
{
  if (!array) return 1U;
  if (entries != 1U) return 2U;
  if (!map) return 3U;
  if (fields != 2U || !score) return 4U;
  if (ascending) return 5U;
  return descending ? 0U : 4U;
}

static inline uint32_t femu_query_option(bool recognized, bool select)
  _ensures(return == (recognized ? 0 : select ? 1 : 2))
{
  if (recognized) return 0U;
  return select ? 1U : 2U;
}

static inline uint32_t femu_query_sort(bool invalid, bool strict, bool ok, bool missing)
  _ensures(return == (invalid && strict ? 1 : ok && missing ? 2 : 0))
{
  if (invalid && strict) return 1U;
  return ok && missing ? 2U : 0U;
}

/* Recency is descending in seconds and nanos, with the document path as the final tie breaker. */
static inline int32_t femu_query_newest(int64_t left, int64_t right, uint32_t left_ns, uint32_t right_ns, int32_t tie)
  _ensures(return == (left > right ? -1 : left < right ? 1 : left_ns > right_ns ? -1 : left_ns < right_ns ? 1 : tie))
{
  if (left != right) return left > right ? -1 : 1;
  if (left_ns != right_ns) return left_ns > right_ns ? -1 : 1;
  return tie;
}

#endif
