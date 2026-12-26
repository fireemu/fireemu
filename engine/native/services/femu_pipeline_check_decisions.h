#ifndef FEMU_PIPELINE_CHECK_DECISIONS_H
#define FEMU_PIPELINE_CHECK_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The type label is checked before parsing, and only a decoded negative count sets the deferred flag. */
static inline uint32_t femu_check_count_problem(bool present, bool parsed, int64_t value)
  _ensures(return == (!present ? 1 : !parsed ? 2 : value < 0 ? 3 : 0))
{
  if (!present) return 1U;
  if (!parsed) return 2U;
  return value < 0 ? 3U : 0U;
}

static inline bool femu_check_detail(bool invalid, bool wrong_type, bool text, size_t length)
  _ensures(return == (invalid && wrong_type && text && length > 0))
{
  return invalid && wrong_type && text && length;
}

static inline bool femu_check_unrecorded(bool strict, bool path, bool remove, bool function)
  _ensures(return == (strict && ((path && !remove) || function)))
{
  return strict && ((path && !remove) || function);
}

/* A bad option can be named only after the transform has its expected number of arguments. */
static inline bool femu_check_option_arity(bool variadic, bool aggregate, bool unary, size_t count)
  _ensures(return == ((variadic && count > 0) || (aggregate && count == 2) || (unary && count == 1)))
{
  if (variadic && count) return true;
  return (aggregate && count == 2U) || (unary && count == 1U);
}

/* Stages whose options are validated by the query or alias logic. */
static inline bool femu_check_option_mode(bool search, bool nearest, bool unnest)
  _ensures(return == (search || nearest || unnest))
{
  return search || nearest || unnest;
}

static inline bool femu_check_sort_arity(bool sort, bool args, bool null_args, bool array, size_t count)
  _ensures(return == (sort && (!args || null_args || (array && count == 0))))
{
  return sort && (!args || null_args || (array && !count));
}

static inline bool femu_check_registry_input(bool object, bool present, bool null_name, bool string)
  _ensures(return == (object && (!present || null_name || string)))
{
  return object && (!present || null_name || string);
}

/* A known SDK stage missing locally is not an invalid gRPC argument. */
static inline bool femu_check_window_unsupported(bool strict, bool grpc, bool add_window_fields)
  _ensures(return == (strict && grpc && add_window_fields))
{
  return strict && grpc && add_window_fields;
}

/* Source placement is checked before write refusal and unknown official stage diagnostics. */
static inline uint32_t femu_check_registry_error(bool official, bool write, bool source)
  _ensures(return == (source ? 3 : write ? 2 : official ? 1 : 0))
{
  if (source) return 3U;
  if (write) return 2U;
  return official ? 1U : 0U;
}

static inline uint32_t femu_check_search_action(size_t index, bool query)
  _ensures(return == (index != 1 ? 1 : !query ? 2 : 0))
{
  if (index != 1U) return 1U;
  return query ? 0U : 2U;
}

static inline bool femu_check_replace_mode(bool string, bool prefer_nest, bool prefer_parent)
  _ensures(return == (string && (prefer_nest || prefer_parent)))
{
  return string && (prefer_nest || prefer_parent);
}

static inline bool femu_check_has_arguments(bool name, bool string, bool args, bool array, size_t count)
  _ensures(return == (name && string && args && array && count > 0))
{
  return name && string && args && array && count;
}

/* Debit the plan-wide stage budget only when this branch is within both limits. */
static inline bool femu_check_union_take(uint32_t depth, size_t count, size_t *left)
  _ensures(return == (depth <= 32 && count <= _old(*left)))
  _ensures(return ==> *left == _old(*left) - count)
  _ensures(!return ==> *left == _old(*left))
{
  if (depth > 32U || count > *left) return false;
  *left -= count;
  return true;
}

/* In the emulator a later argument error can take precedence over an unsupported stage. */
static inline bool femu_check_later_stages(bool refused, bool strict, uint16_t status)
  _ensures(return == (refused && !strict && status == 501))
{
  return refused && !strict && status == 501U;
}

static inline bool femu_check_deferred(bool message, bool refused, bool negative, bool strict, uint16_t status)
  _ensures(return == (message && (!refused || negative || (!strict && status == 501))))
{
  return message && (!refused || negative || (!strict && status == 501U));
}

/* Selection, ordering, removal, offset or limit for a checked simple pipeline. */
static inline uint32_t femu_check_window_action(bool select, bool sort, bool remove, bool offset)
  _ensures(return == (select ? 1 : sort ? 2 : remove ? 3 : offset ? 4 : 5))
{
  if (select) return 1U;
  if (sort) return 2U;
  if (remove) return 3U;
  return offset ? 4U : 5U;
}

/* Dispatch the post-operand check. The replace mode exists only for a two-argument replace_with. */
static inline uint32_t femu_check_stage_group(bool select, bool add, bool remove, bool replace, bool window, bool branch)
  _ensures(return == (select ? 1 : add ? 2 : remove ? 3 : replace ? 4 : window ? 5 : branch ? 6 : 0))
{
  if (select) return 1U;
  if (add) return 2U;
  if (remove) return 3U;
  if (replace) return 4U;
  if (window) return 5U;
  return branch ? 6U : 0U;
}

/* Success, allocation failure, unobserved shape or a diagnostic supplied by the expression. */
static inline uint32_t femu_check_operand_status(bool success, bool oom, bool unsupported)
  _ensures(return == (success ? 0 : oom ? 1 : unsupported ? 2 : 3))
{
  if (success) return 0U;
  if (oom) return 1U;
  return unsupported ? 2U : 3U;
}

/* A distance operand can fail with a specific refusal or only a service error. */
static inline uint32_t femu_check_distance_error(bool success, size_t length)
  _ensures(return == (success ? 0 : length > 0 ? 1 : 2))
{
  if (success) return 0U;
  return length ? 1U : 2U;
}

/* After a refused stage only counts, assigned aliases and selections can replace the refusal. */
static inline uint32_t femu_check_rest_action(bool window, bool names, bool select)
  _ensures(return == (window ? 1 : names ? 2 : select ? 3 : 0))
{
  if (window) return 1U;
  if (names) return 2U;
  return select ? 3U : 0U;
}

#endif
