#ifndef FEMU_PIPELINE_ENVELOPE_DECISIONS_H
#define FEMU_PIPELINE_ENVELOPE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Bits for function metadata, timestamp range and field metadata. Strict refusals omit all three. */
static inline uint32_t femu_envelope_details(bool strict, bool function, bool timestamp, bool field)
  _ensures(return == (strict ? 0 : (function ? 1 : 0) + (timestamp ? 2 : 0) + (field ? 4 : 0)))
  _ensures(return <= 7)
{
  if (strict) return 0U;
  uint32_t result = function ? 1U : 0U;
  if (timestamp) result += 2U;
  if (field) result += 4U;
  return result;
}

/* Length and nesting have more specific messages than the general overlap. */
static inline uint32_t femu_envelope_overlap(bool field, bool too_long, bool nested)
  _ensures(return == (!field ? 0 : too_long ? 1 : nested ? 2 : 3))
{
  if (!field) return 0U;
  if (too_long) return 1U;
  return nested ? 2U : 3U;
}

static inline bool femu_envelope_root(size_t fields, bool bogus, bool array, size_t stages)
  _ensures(return == (fields == 2 && bogus && array && stages == 1))
{
  return fields == 2U && bogus && array && stages == 1U;
}

static inline bool femu_envelope_structured(bool options, bool pipeline, size_t fields)
  _ensures(return == (options && pipeline && fields == 1))
{
  return options && pipeline && fields == 1U;
}

static inline bool femu_envelope_step(bool options, bool string, bool collection, bool array, size_t args)
  _ensures(return == (options && string && collection && array && args == 1))
{
  return options && string && collection && array && args == 1U;
}

static inline bool femu_envelope_argument(bool present, bool string, size_t fields)
  _ensures(return == (present && string && fields == 1))
{
  return present && string && fields == 1U;
}

/* No error, checker allocation failure, unobserved description, or a generic malformed payload. */
static inline uint32_t femu_envelope_reply(bool oom, size_t errors, bool unobserved)
  _ensures(return == (oom ? 1 : errors == 0 ? 0 : unobserved ? 2 : 3))
{
  if (oom) return 1U;
  if (!errors) return 0U;
  return unobserved ? 2U : 3U;
}

static inline bool femu_envelope_literal(bool string, bool json, bool proto)
  _ensures(return == (string && (json || proto)))
{
  return string && (json || proto);
}

static inline bool femu_envelope_retry(bool present, bool string, bool valid)
  _ensures(return == (present && string && !valid))
{
  return present && string && !valid;
}

/* Null coordinates are omitted. A type error takes precedence over any numeric range error. */
static inline uint32_t femu_envelope_coordinate(bool given, bool numeric, bool finite, bool below, bool above)
  _ensures(return == (!given ? 0 : !numeric ? 1 : !finite || below || above ? 2 : 0))
{
  if (!given) return 0U;
  if (!numeric) return 1U;
  return !finite || below || above ? 2U : 0U;
}

/* A nested expression and a non-string tag take precedence over malformed vector payloads. */
static inline uint32_t femu_envelope_vector_shape(bool expression, bool text, bool value, bool array, size_t fields, size_t items)
  _ensures(return == (expression ? 1 : !text ? 2 : !value ? 3 : !array ? 4 : fields != 2 ? 5 : items == 0 ? 6 : 0))
{
  if (expression) return 1U;
  if (!text) return 2U;
  if (!value) return 3U;
  if (!array) return 4U;
  if (fields != 2U) return 5U;
  return !items ? 6U : 0U;
}

/* Strict mode excludes a negative zero and infinities without a matching recording. */
static inline bool femu_envelope_vector_observed(bool strict, bool negative_zero, bool infinite, bool recorded)
  _ensures(return == (!strict || (!negative_zero && (!infinite || recorded))))
{
  return !strict || (!negative_zero && (!infinite || recorded));
}

/* A NaN outranks length, which in turn outranks an unobserved literal. */
static inline uint32_t femu_envelope_vector_error(bool nan, size_t count, bool unobserved)
  _ensures(return == (nan ? 1 : count > 2048 ? 2 : unobserved ? 3 : 0))
{
  if (nan) return 1U;
  if (count > 2048U) return 2U;
  return unobserved ? 3U : 0U;
}

#endif
