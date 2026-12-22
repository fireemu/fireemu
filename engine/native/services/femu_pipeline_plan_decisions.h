#ifndef FEMU_PIPELINE_PLAN_DECISIONS_H
#define FEMU_PIPELINE_PLAN_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Skip a key without a literal or a valid string. A reference has its own type name. */
static inline uint32_t femu_plan_map_key(bool literal, bool oom, bool string, bool reference)
  _ensures(return == (!literal ? (oom ? 1 : 0) : string ? 0 : reference ? 2 : 3))
{
  if (!literal) return oom ? 1U : 0U;
  if (string) return 0U;
  return reference ? 2U : 3U;
}

/* Check the order container, expression and direction in diagnostic order. */
static inline uint32_t femu_plan_order_shape(bool map, bool expression, bool direction, bool string)
  _ensures(return == (!map ? 1 : !expression ? 2 : !direction ? 3 : !string ? 4 : 0))
{
  if (!map) return 1U;
  if (!expression) return 2U;
  if (!direction) return 3U;
  return !string ? 4U : 0U;
}

static inline uint32_t femu_plan_direction(bool descending, bool ascending, size_t members)
  _ensures(return == (!descending && !ascending ? 1 : members > 2 ? 2 : 0))
{
  if (!descending && !ascending) return 1U;
  return members > 2U ? 2U : 0U;
}

static inline uint32_t femu_plan_order_problem(bool oom, bool problem, bool nested)
  _ensures(return == (oom ? 1 : !problem ? 0 : nested ? 2 : 3))
{
  if (oom) return 1U;
  if (!problem) return 0U;
  return nested ? 2U : 3U;
}

/* Empty sort inputs always reach the arity diagnostic. */
static inline bool femu_plan_sort(bool sort, bool args, bool null_args, bool array, size_t count, bool empty_options)
  _ensures(return == (sort && (!args || null_args || (array && (count == 0 || empty_options)))))
{
  return sort && (!args || null_args || (array && (!count || empty_options)));
}

/* Decode the first keyed operand, all removal references, or neither. */
static inline uint32_t femu_plan_inputs(size_t count, bool where, bool remove, bool unnest, bool replace)
  _ensures(return == (count == 1 && where ? 1 : remove ? 2 :
                      (count == 2 && unnest) || ((count == 1 || count == 2) && replace) ? 1 : 0))
  _ensures(return == 1 ==> count == 1 || count == 2)
{
  if (count == 1U && where) return 1U;
  if (remove) return 2U;
  if (count == 2U && unnest) return 1U;
  return (count == 1U || count == 2U) && replace ? 1U : 0U;
}

/* An aggregate has two operand maps. Only projections and assignments need the late map-key check. */
static inline uint32_t femu_plan_alias_kind(size_t count, bool aggregate, bool distinct, bool projection)
  _ensures(return == (aggregate ? (count == 2 ? 1 : 0) : count == 1 && distinct ? 2 : count == 1 && projection ? 3 : 0))
{
  if (aggregate) return count == 2U ? 1U : 0U;
  if (count != 1U) return 0U;
  if (distinct) return 2U;
  return projection ? 3U : 0U;
}

/* Visit accumulator arguments instead of treating the accumulator itself as an operand. */
static inline size_t femu_plan_width(bool aggregate, size_t index, bool args, size_t count)
  _ensures(return == (aggregate && index == 0 ? (args ? count : 0) : 1))
{
  if (!aggregate || index) return 1U;
  return args ? count : 0U;
}

/* Undo only the names appended by this failed documents source. */
static inline bool femu_plan_pop(size_t before, size_t *count)
  _ensures(return == (_old(*count) > before))
  _ensures(return ==> (*count == _old(*count) - 1 && before <= *count))
  _ensures(!return ==> *count == _old(*count))
{
  if (*count <= before) return false;
  (*count)--;
  return true;
}

static inline size_t femu_plan_document_count(size_t count, size_t capacity, bool found)
  _ensures(return == (found && count < capacity ? count + 1 : count))
  _ensures(count <= capacity ==> return <= capacity)
{
  if (!found || count >= capacity) return count;
  return count + 1U;
}

/* A documents source sorts by name. A collection sorts by scan order. A database is already ordered. */
static inline uint32_t femu_plan_order(bool documents, bool collection, size_t count)
  _ensures(return == (count < 2 ? 0 : documents ? 1 : collection ? 2 : 0))
{
  if (count < 2U) return 0U;
  if (documents) return 1U;
  return collection ? 2U : 0U;
}

/* An invalid path precedes a failed load. A missing document still needs a rules check with no fields. */
static inline uint32_t femu_plan_load(bool parsed, bool loaded, bool exists)
  _ensures(return == (!parsed ? 1 : !loaded ? 2 : exists ? 3 : 0))
{
  if (!parsed) return 1U;
  if (!loaded) return 2U;
  return exists ? 3U : 0U;
}

#endif
