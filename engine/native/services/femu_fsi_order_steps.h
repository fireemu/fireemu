#ifndef FEMU_FSI_ORDER_STEPS_H
#define FEMU_FSI_ORDER_STEPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Inequality and aggregation fields inherit the last direction. The document name is handled separately. */
static inline uint32_t femu_fsi_extend_order(bool name, bool present, bool descending)
  _ensures(return == (name || present ? 0 : descending ? 2 : 1))
{
  if (name || present) return 0U;
  return descending ? 2U : 1U;
}

/* Reserve one final name slot in addition to each of the three possible sources of order fields. */
static inline size_t femu_fsi_order_slots(size_t orders, size_t inequalities, size_t aggregates, size_t limit)
  _ensures((_specint)return == ((_specint)orders + inequalities + aggregates < (_specint)limit ? (_specint)orders + inequalities + aggregates + 1 : 0))
  _ensures(return <= limit)
{
  if (orders >= limit || inequalities >= limit - orders) return 0U;
  size_t used = orders + inequalities;
  if (aggregates >= limit - used) return 0U;
  return used + aggregates + 1U;
}

/* Only COUNT carries an optional upper bound. The default case follows the query reader's AVG fallback. */
static inline uint32_t femu_fsi_aggregation(uint32_t op, bool up_to, _out bool *bounded)
  _ensures(return == (op == 1 ? 0 : op == 2 ? 1 : 2))
  _ensures(*bounded == (op == 1 && up_to))
{
  *bounded = op == 1U && up_to;
  if (op == 1U) return 0U;
  return op == 2U ? 1U : 2U;
}

/* An absent path and a bad vector size both make the query unplanned. */
static inline uint32_t femu_fsi_vector_dimensions(bool valid_path, size_t count)
  _ensures((_specint)return == (valid_path && count >= 1 && count <= 2048 ? (_specint)count : 0))
{
  if (!valid_path || count == 0U || count > 2048U) return 0U;
  return (uint32_t)count;
}

/* Keep the vector field for the final entry. Explicit ordering by document name is omitted in a nearest scan. */
static inline uint32_t femu_fsi_vector_field(bool vector, bool ordered, bool name, bool descending)
  _ensures(return == (vector || (ordered && name) ? 0 : ordered && descending ? 2 : 1))
{
  if (vector || (ordered && name)) return 0U;
  return ordered && descending ? 2U : 1U;
}

/* A collection-only definition cannot cover a collection group. The prefix holds the equalities and the array field, and
 * must fit the index. The ordered fields start after it. */
static inline bool femu_fsi_composite_prefix(bool same_collection, bool index_group, bool query_group, size_t fields, size_t equalities, bool contains, _out size_t *order)
  _ensures(return == (same_collection && (index_group || !query_group) && (_specint)equalities + (contains ? 1 : 0) <= (_specint)fields))
  _ensures((_specint)*order == (return ? (_specint)equalities + (contains ? 1 : 0) : 0))
  _ensures(*order <= fields)
{
  *order = 0U;
  if (!same_collection || (query_group && !index_group)) return false;
  if (equalities > fields || (contains && equalities == fields)) return false;
  *order = contains ? equalities + 1U : equalities;
  return true;
}

/* The next ordered term must exist, name the same field and request exactly this direction. */
static inline bool femu_fsi_order_match(size_t index, size_t count, bool same, uint32_t mode, bool descending)
  _ensures(return == (index < count && same && mode == (descending ? 2 : 1)))
{
  return index < count && same && mode == (descending ? 2U : 1U);
}

/* The shift ends just after the old last entry. Reject any extension without a reserved slot. */
static inline bool femu_fsi_aggregate_shift(size_t count, size_t at, size_t capacity, _out size_t *move)
  _ensures(return == (at <= count && count < capacity))
  _ensures(!return ==> *move == 0)
  _ensures(return ==> ((_specint)at + *move == (_specint)count && (_specint)at + *move + 1 <= (_specint)capacity))
{
  *move = 0U;
  if (at > count || count >= capacity) return false;
  *move = count - at;
  return true;
}

#endif
