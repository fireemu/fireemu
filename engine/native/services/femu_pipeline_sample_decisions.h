#ifndef FEMU_PIPELINE_SAMPLE_DECISIONS_H
#define FEMU_PIPELINE_SAMPLE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A nonnegative integer count saturates at the host's maximum row count. */
static inline bool femu_sample_count(bool integer, int64_t value, uint64_t maximum, _out uint64_t *count)
  _ensures(return == (integer && value >= 0))
  _ensures(return ==> *count == ((uint64_t)value > maximum ? maximum : (uint64_t)value))
  _ensures(!return ==> *count == 0)
  _ensures(*count <= maximum)
{
  *count = 0U;
  if (!integer || value < 0) return false;
  *count = (uint64_t)value > maximum ? maximum : (uint64_t)value;
  return true;
}

static inline uint32_t femu_sample_type(bool documents, bool percent, bool integer, bool real)
  _ensures(return == (!documents && !percent ? 1 : !integer && (documents || !real) ? 2 : 0))
{
  if (!documents && !percent) return 1U;
  return !integer && (documents || !real) ? 2U : 0U;
}

/* Wrong decoded kind, negative count or percentage outside the closed unit interval. */
static inline uint32_t femu_sample_value(bool documents, bool integer, bool negative, bool numeric, bool in_range)
  _ensures(return == (documents ? (!integer ? 1 : negative ? 2 : 0) : !numeric ? 1 : !in_range ? 3 : 0))
{
  if (documents) {
    if (!integer) return 1U;
    return negative ? 2U : 0U;
  }
  if (!numeric) return 1U;
  return in_range ? 0U : 3U;
}

/* The two fixed parts occupy 21 or 62 bytes including their terminator. */
static inline size_t femu_sample_message(bool expected, size_t label, size_t actual, size_t capacity)
  _ensures(expected ==> (_specint)return == ((_specint)label + (_specint)actual + 21 > (_specint)capacity ? 0 : (_specint)label + (_specint)actual + 21))
  _ensures(!expected ==> (_specint)return == ((_specint)actual + 62 > (_specint)capacity ? 0 : (_specint)actual + 62))
  _ensures(return <= capacity)
{
  size_t size = expected ? 21U : 62U;
  if (size > capacity || actual > capacity - size) return 0U;
  size += actual;
  if (!expected) return size;
  if (label > capacity - size) return 0U;
  return size + label;
}

/* Non-vector fields are refused in strict mode. Both modes skip incompatible dimensions. */
static inline uint32_t femu_sample_candidate(bool vector, bool strict, size_t dimensions, size_t query)
  _ensures(return == (!vector ? (strict ? 1 : 2) : dimensions != query ? 2 : 0))
{
  if (!vector) return strict ? 1U : 2U;
  return dimensions == query ? 0U : 2U;
}

static inline uint32_t femu_sample_measure(bool dot, bool cosine, bool euclidean, size_t arguments, size_t alias, bool vector)
  _ensures(return == (!dot && !cosine && !euclidean ? 1 : arguments != 3 || !alias || !vector ? 2 : 0))
{
  if (!dot && !cosine && !euclidean) return 1U;
  return arguments != 3U || !alias || !vector ? 2U : 0U;
}

#endif
