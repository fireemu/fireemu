#ifndef FEMU_FS_QUERY_LIMITS_H
#define FEMU_FS_QUERY_LIMITS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Standard Firestore query limit classes (`gateway.rs:162-165, 550-558`).
 * 0 = FS-QUERY-LIMIT-DNF-DISJUNCTIONS (>30), 1 = FS-QUERY-LIMIT-ARRAY-CONTAINS-PER-DISJUNCTION (>1):
 * both are refused by the official emulator as well and therefore always refuse regardless of `enforce_limits`.
 * >= 2 = production-only Standard query limits (NOT_IN >10, INEQUALITY_FIELDS >10, COMPONENTS >100, etc.):
 * refuse iff `enforce_limits` is true. */
static inline bool femu_fs_query_limit_refuses(bool enforce_limits, uint8_t limit_kind)
  _ensures(return == (limit_kind <= 1U || enforce_limits))
{
  return limit_kind <= 1U || enforce_limits;
}

/* Maximum values in a `NOT_IN` filter (`FS-QUERY-LIMIT-NOT-IN-VALUES` = 10). */
static inline bool femu_fs_query_not_in_ok(size_t count)
  _ensures(return == (count <= 10U))
{
  return count <= 10U;
}

/* Maximum distinct inequality fields in a Standard query (`FS-QUERY-LIMIT-INEQUALITY-FIELDS` = 10). */
static inline bool femu_fs_query_inequality_ok(size_t count)
  _ensures(return == (count <= 10U))
{
  return count <= 10U;
}

/* Maximum total components (filters + sort orders + ancestor) in a Standard query (`FS-QUERY-LIMIT-COMPONENTS` = 100). */
static inline bool femu_fs_query_components_ok(size_t total)
  _ensures(return == (total <= 100U))
{
  return total <= 100U;
}

#endif
