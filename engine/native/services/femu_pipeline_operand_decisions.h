#ifndef FEMU_PIPELINE_OPERAND_DECISIONS_H
#define FEMU_PIPELINE_OPERAND_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A call does not consume a nesting level. For a literal, test the incoming depth before incrementing it. */
static inline uint32_t femu_operand_depth(uint32_t depth, bool object, size_t keys)
  _ensures(return == (depth >= 100 ? 1 : !object ? 2 : keys != 1 ? 3 : 0))
  _ensures(return == 0 ==> depth + 1 <= 100)
{
  if (depth >= 100U) return 1U;
  if (!object) return 2U;
  return keys != 1U ? 3U : 0U;
}

/* Only the unary array expression accepts the subcollection and select form. */
static inline bool femu_operand_nested(bool named, bool array_call, bool args, size_t count)
  _ensures(return == (named && array_call && args && count == 1))
{
  return named && array_call && args && count == 1U;
}

static inline bool femu_operand_pair(bool source, bool subcollection, bool output, bool select)
  _ensures(return == (source && subcollection && output && select))
{
  return source && subcollection && output && select;
}

/* Missing container, wrong shape or unstable gRPC order, or a traversable list of children. */
static inline uint32_t femu_operand_container(bool map, bool items, bool object, bool array, bool grpc, size_t count)
  _ensures(return == (!items ? 0 : (map ? !object || (grpc && count > 1) : !array) ? 1 : 2))
{
  if (!items) return 0U;
  if (map) return !object || (grpc && count > 1U) ? 1U : 2U;
  return array ? 2U : 1U;
}

/* Sorting has its own descriptor. Alias maps and predicates pass distinct flags to the value decoder. */
static inline uint32_t femu_operand_stage(bool named_stage, bool sort, bool aliases, bool predicate)
  _ensures(return == (!named_stage ? 0 : sort ? 1 : aliases ? 2 : predicate ? 3 : 0))
{
  if (!named_stage) return 0U;
  if (sort) return 1U;
  if (aliases) return 2U;
  return predicate ? 3U : 0U;
}

/* Prefer a non-null JSON value. Only nullValue also treats a JSON null as explicitly present. */
static inline uint32_t femu_operand_member(bool present, bool null_member, bool null_tag)
  _ensures(return == (present && (!null_member || null_tag) ? 1 : null_tag ? 2 : 3))
{
  if (present && (!null_member || null_tag)) return 1U;
  return null_tag ? 2U : 3U;
}

/* Stop formatting a truncated expression before checking the depth of another child. */
static inline uint32_t femu_operand_start(size_t used, uint32_t depth)
  _ensures(return == (used > 8207 ? 1 : depth > 100 ? 2 : 0))
{
  if (used > 8207U) return 1U;
  return depth > 100U ? 2U : 0U;
}

/* Retain one extra byte as a truncation marker. */
static inline size_t femu_operand_amount(size_t used, size_t bytes)
  _ensures(return <= bytes)
  _ensures(return == (used > 8207 ? 0 : bytes > 8208 - used ? 8208 - used : bytes))
  _ensures(used <= 8207 ==> used + return <= 8208)
{
  if (used > 8207U) return 0U;
  size_t room = 8207U - used;
  return bytes <= room ? bytes : room + 1U;
}

static inline bool femu_operand_number(bool finite, bool nonzero, bool small, bool large)
  _ensures(return == (finite && (!nonzero || (!small && !large))))
{
  return finite && !(nonzero && (small || large));
}

/* Options text, a bounded range, a fixed count, or the full function signature. */
static inline uint32_t femu_operand_arity_format(bool options, uint32_t low, uint32_t high, bool signature)
  _ensures(return == (options ? 1 : low != high && high != 4294967295 ? 2 : !signature ? 3 : 4))
{
  if (options) return 1U;
  if (low != high && high != UINT32_MAX) return 2U;
  return signature ? 4U : 3U;
}

static inline bool femu_operand_reference(size_t argc, bool exists, bool absent, bool reference)
  _ensures(return == (argc == 1 && (exists || absent) && !reference))
{
  return argc == 1U && (exists || absent) && !reference;
}

/* Only arguments between the collection and the callback bind local aliases. */
static inline size_t femu_operand_scope(size_t argc, bool filter, bool transform)
  _ensures(return == ((argc == 3 && (filter || transform)) ? 1 : argc == 4 && transform ? 2 : 0))
  _ensures(return <= 2)
  _ensures(return > 0 ==> return + 2 == argc)
{
  if (argc == 3U && (filter || transform)) return 1U;
  if (argc == 4U && transform) return 2U;
  return 0U;
}

static inline uint32_t femu_operand_bad_alias(bool literal, size_t index, bool transform, bool property)
  _ensures(return == (literal ? 0 : index == 1 && transform && property ? 1 : 2))
{
  if (literal) return 0U;
  return index == 1U && transform && property ? 1U : 2U;
}

/* A branch of a lazy operation cannot be evaluated in isolation. */
static inline bool femu_operand_deferred(bool enclosing, bool callback, bool recover, bool switch_case, bool coalesce)
  _ensures(return == (enclosing || callback || recover || switch_case || coalesce))
{
  return enclosing || callback || recover || switch_case || coalesce;
}

/* Failure to finalize the attempted operand text precedes the strict refusal and emulator fallback. */
static inline uint32_t femu_operand_fallback(bool oom, bool finished, bool strict)
  _ensures(return == (oom || !finished ? 1 : strict ? 2 : 0))
{
  if (oom || !finished) return 1U;
  return strict ? 2U : 0U;
}

/* A diagnostic can supply a function name, a detail string or both. On failure neither output may change. */
static inline uint32_t femu_operand_wrong_output(bool formatted, bool name, bool detail)
  _ensures(return == (!formatted ? 0 : 1 + (name ? 2 : 0) + (detail ? 4 : 0)))
{
  if (!formatted) return 0U;
  uint32_t result = 1U;
  if (name) result += 2U;
  if (detail) result += 4U;
  return result;
}

#endif
