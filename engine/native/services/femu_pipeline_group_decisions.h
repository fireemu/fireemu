#ifndef FEMU_PIPELINE_GROUP_DECISIONS_H
#define FEMU_PIPELINE_GROUP_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_group_projection(bool fields, size_t count)
  _ensures(return == (fields && count <= 64))
{
  return fields && count <= 64U;
}

/* A missing selection needs its own path handling. Other absent fields are removed unless they form a group key. */
static inline uint32_t femu_group_assign(bool absent, bool select, bool group)
  _ensures(return == (absent && select ? 1 : absent && !group ? 2 : 0))
{
  if (!absent) return 0U;
  if (select) return 1U;
  return group ? 0U : 2U;
}

/* Empty global aggregation has a single initial group. Distinct requires at least one field. */
static inline uint32_t femu_group_initial(bool fields, bool aggregate, size_t width, size_t rows)
  _ensures(return == (!fields || (!aggregate && !width) ? 1 : !rows && !width ? 2 : 0))
{
  if (!fields || (!aggregate && !width)) return 1U;
  return !rows && !width ? 2U : 0U;
}

/* Reject unsupported operations before checking the count. Only count accepts no argument. */
static inline uint32_t femu_group_arity(size_t length, bool supported, bool count)
  _ensures(return == (!supported ? 1 : length != 1 && !(count && length == 0) ? 2 : 0))
{
  if (!supported) return 1U;
  return length == 1U || (count && !length) ? 0U : 2U;
}

static inline bool femu_group_item(bool missing, bool null_value, bool predicate, bool truth, bool arithmetic, bool numeric)
  _ensures(return == (!missing && !null_value && (!predicate || truth) && (!arithmetic || numeric)))
{
  if (missing || null_value || (predicate && !truth)) return false;
  return !arithmetic || numeric;
}

/* Distinct counts skip null and absent values. Arrays enforce the size limit after duplicate elimination. */
static inline uint32_t femu_group_unique(bool array, bool missing, bool null_value, size_t used)
  _ensures(return == (!array && (missing || null_value) ? 1 : array && used >= 4096 ? 2 : 0))
{
  if (!array) return missing || null_value ? 1U : 0U;
  return used >= 4096U ? 2U : 0U;
}

/* A requested index for a non-array takes precedence over missing or scalar assignment. */
static inline uint32_t femu_group_expand(bool array, bool index, bool missing)
  _ensures(return == (!array && index ? 1 : missing ? 2 : !array ? 3 : 0))
{
  if (!array && index) return 1U;
  if (missing) return 2U;
  return array ? 0U : 3U;
}

/* A scalar subquery ends in one projected expression. Earlier stages filter, order or slice. */
static inline bool femu_group_scalar_stage(bool last, bool select, bool filter, bool sort, size_t arguments, size_t fields)
  _ensures(return == (last ? select && arguments == 1 && fields == 1 : sort ? arguments > 0 : filter && arguments == 1))
{
  if (last) return select && arguments == 1U && fields == 1U;
  if (sort) return arguments > 0U;
  return filter && arguments == 1U;
}

/* Charge one unit per invocation, even for empty sources, plus one per copied row. */
static inline bool femu_group_scalar_fits(size_t remaining, size_t rows)
  _ensures(return == (rows < remaining))
{
  return rows < remaining;
}

#endif
