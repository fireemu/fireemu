#ifndef FEMU_PIPELINE_POLICY_DECISIONS_H
#define FEMU_PIPELINE_POLICY_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  SCALAR, RECORDED_STRING, FLOAT_INPUT, GENERIC, VECTOR_INPUT, NEGATE, CONSTANT,
  ACCESS, ARRAY_JOIN, ARRAY_COUNT, JOIN, INDEX, INDEX_ALL, CONTAINS,
  MERGE, REMOVE, GET_MAP, SET_MAP,
  CONTROL, LOGIC, EXTREMA, CONCAT, STRING_TEST,
  CALENDAR, SHIFT, FEMU_PIPELINE_DIFFERENCE
} Policy;

/* A strict mixed failure takes precedence over null propagation and position-specific failures. */
static inline uint32_t femu_policy_issue(Policy policy, bool strict, size_t wrong, size_t first, bool missing, bool null_input)
  _ensures(return == (strict && wrong > 0 && (wrong > 1 || missing) &&
                      (policy == ARRAY_JOIN || policy == REMOVE || policy == SET_MAP || policy == ARRAY_COUNT) ? 1 :
                      strict && policy == MERGE && wrong > 1 ? 2 :
                      strict && policy == MERGE && wrong > 0 && missing ? 3 :
                      strict && policy == GET_MAP && wrong > 0 && (wrong > 1 || missing) ? 4 :
                      strict && wrong > 0 && missing && (policy == SCALAR || policy == STRING_TEST || policy == CALENDAR || policy == SHIFT || policy == FEMU_PIPELINE_DIFFERENCE) ? 5 :
                      wrong == 0 || ((policy == REMOVE || policy == SET_MAP) && null_input) ||
                      ((policy == ACCESS || policy == ARRAY_COUNT || policy == INDEX) && missing && first > 0) ? 6 :
                      policy == ACCESS && first > 0 ? 7 : policy == SET_MAP && first > 0 ? 8 : 0))
  _ensures(return != 6 ==> wrong > 0)
{
  if (strict && wrong && (wrong > 1U || missing)) {
    if (policy == ARRAY_JOIN || policy == REMOVE || policy == SET_MAP || policy == ARRAY_COUNT) return 1U;
    if (policy == MERGE) return wrong > 1U ? 2U : 3U;
    if (policy == GET_MAP) return 4U;
    if (missing && (policy == SCALAR || policy == STRING_TEST || policy == CALENDAR || policy == SHIFT || policy == FEMU_PIPELINE_DIFFERENCE)) return 5U;
  }
  if (!wrong || ((policy == REMOVE || policy == SET_MAP) && null_input)) return 6U;
  if ((policy == ACCESS || policy == ARRAY_COUNT || policy == INDEX) && missing && first) return 6U;
  if (policy == ACCESS && first) return 7U;
  return policy == SET_MAP && first ? 8U : 0U;
}

/* These literal constraints precede ordinary argument errors. */
static inline uint32_t femu_policy_literal(Policy policy, bool strict, size_t wrong, bool missing, bool null_input, bool null_array, bool absent, bool null_length)
  _ensures(return == (!strict ? 0 : policy == SET_MAP && !wrong && missing && !null_input ? 1 :
                      policy == LOGIC && null_array ? 2 : policy == FLOAT_INPUT && absent ? 3 : null_length ? 4 : 0))
{
  if (!strict) return 0U;
  if (policy == SET_MAP && !wrong && missing && !null_input) return 1U;
  if (policy == LOGIC && null_array) return 2U;
  if (policy == FLOAT_INPUT && absent) return 3U;
  return null_length ? 4U : 0U;
}

/* These policies depend on the current input or profile and cannot be folded eagerly. */
static inline bool femu_policy_constant(Policy policy)
  _ensures(return == (policy != SCALAR && policy != FLOAT_INPUT && policy != STRING_TEST && policy != SHIFT &&
                      policy != FEMU_PIPELINE_DIFFERENCE && policy != CALENDAR && policy != CONCAT && policy != RECORDED_STRING && policy != VECTOR_INPUT))
{
  if (policy == SCALAR || policy == FLOAT_INPUT || policy == STRING_TEST) return false;
  if (policy == SHIFT || policy == FEMU_PIPELINE_DIFFERENCE || policy == CALENDAR || policy == CONCAT) return false;
  return policy != RECORDED_STRING && policy != VECTOR_INPUT;
}

/* At most three fixed arguments fit the local array. Control expressions evaluate only the condition eagerly. */
static inline size_t femu_policy_width(bool known, bool variadic, size_t count, Policy policy)
  _ensures(return == (known && !variadic && count <= 3 && !(policy == EXTREMA && count > 1) ? (policy == CONTROL ? 1 : count) : 0))
  _ensures(return <= 3 && (count > 0 ==> return <= count))
{
  if (!known || variadic || count > 3U || (policy == EXTREMA && count > 1U)) return 0U;
  return policy == CONTROL ? 1U : count;
}

#endif
