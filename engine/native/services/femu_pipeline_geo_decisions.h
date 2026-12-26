#ifndef FEMU_PIPELINE_GEO_DECISIONS_H
#define FEMU_PIPELINE_GEO_DECISIONS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* IEEE comparisons are performed by the caller. NaN and infinity are never valid radii. */
static inline bool femu_geo_radius(bool numeric, bool finite, bool negative)
  _ensures(return == (numeric && finite && !negative))
{
  return numeric && finite && !negative;
}

/* A bad stored value is absent. A bad query operand invalidates the request. */
static inline uint32_t femu_geo_operand(bool absent, bool field, bool valid)
  _ensures(return == (absent ? 1 : valid ? 0 : field ? 1 : 2))
{
  if (absent) return 1U;
  if (valid) return 0U;
  return field ? 1U : 2U;
}

/* Text and distance leaves occupy separate bits in a Boolean search tree. */
static inline uint32_t femu_geo_leaf(bool text, bool distance)
  _ensures(return == (text ? 1 : distance ? 2 : 0))
{
  if (text) return 1U;
  return distance ? 2U : 0U;
}

static inline bool femu_geo_shape(bool distance, bool options, uint64_t arguments, bool field, bool point)
  _ensures(return == (distance && !options && arguments == 2 && field && point))
{
  return distance && !options && arguments == 2U && field && point;
}

/* Index readiness is shared with text search via femu_query_index. An explicit
 * state must be READY. An omitted state is ready unless the build is manual. */
static inline uint32_t femu_geo_access(bool exact, bool strict, bool lte)
  _ensures(return == (exact ? 1 : strict && !lte ? 2 : 0))
{
  if (exact) return 1U;
  return strict && !lte ? 2U : 0U;
}

/* The order is the three-way comparison of distance with radius. */
static inline bool femu_geo_match(int32_t order, bool upper, bool inclusive)
  _requires(order >= -1 && order <= 1)
  _ensures(return == (upper ? (inclusive ? order <= 0 : order < 0) : (inclusive ? order >= 0 : order > 0)))
{
  if (order == 0) return inclusive;
  return upper ? order < 0 : order > 0;
}

/* Nonnegative binary64 encodings are monotone. The bounds encode 90 and 180 degrees.
 * Both infinities and all NaNs sort above the finite bounds after fabs. */
static inline bool femu_geo_point(uint64_t latitude, uint64_t longitude)
  _ensures(return == (latitude <= 0x4056800000000000ULL && longitude <= 0x4066800000000000ULL))
{
  if (latitude > 0x4056800000000000ULL) return false;
  return longitude <= 0x4066800000000000ULL;
}

#endif
