#ifndef FEMU_FS_QUERY_LIMITS_H
#define FEMU_FS_QUERY_LIMITS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Standard Firestore query limit classes (`gateway.rs:162-165, 550-558`).
 * 0 = FS-QUERY-LIMIT-DNF-DISJUNCTIONS (>30), 1 = FS-QUERY-LIMIT-ARRAY-CONTAINS-PER-DISJUNCTION (>1) and emulator NOT_IN (>10):
 * both are refused by the official emulator as well and therefore always refuse regardless of `enforce_limits`.
 * >= 2 = switchable Standard query limits (strict NOT_IN >10, INEQUALITY_FIELDS >10, COMPONENTS >100, etc.):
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

/* Saturating 64-bit addition for DNF disjunction / component counts. */
static inline uint64_t femu_fs_sat_add_u64(uint64_t a, uint64_t b)
  _ensures(return >= a && return >= b && ((a == 0ULL && b == 0ULL) ==> return == 0ULL))
{
  return (a > 18446744073709551615ULL - b) ? 18446744073709551615ULL : (a + b);
}

/* Saturating 64-bit multiplication for DNF Cartesian product counts. */
static inline uint64_t femu_fs_sat_mul_u64(uint64_t a, uint64_t b)
  _ensures((a == 0ULL || b == 0ULL) ==> return == 0ULL)
{
  if (a == 0ULL || b == 0ULL) return 0ULL;
  return (a > 18446744073709551615ULL / b) ? 18446744073709551615ULL : (a * b);
}

/* Component count of `AND(lhs, rhs)` in DNF: `C = C1 * D2 + C2 * D1` (saturated). */
static inline uint64_t femu_fs_dnf_and_comps(uint64_t c1, uint64_t d1, uint64_t c2, uint64_t d2)
  _ensures((d1 == 0ULL && d2 == 0ULL) ==> return == 0ULL)
{
  uint64_t p1 = femu_fs_sat_mul_u64(c1, d2);
  uint64_t p2 = femu_fs_sat_mul_u64(c2, d1);
  return femu_fs_sat_add_u64(p1, p2);
}

#endif
