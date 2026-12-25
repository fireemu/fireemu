#ifndef FEMU_PIPELINE_ARGUMENTS_DECISIONS_H
#define FEMU_PIPELINE_ARGUMENTS_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Select the first, second or third parameter. Value positions of a map_set pair are unconstrained. */
static inline uint32_t femu_args_parameter(size_t index, bool map_set, bool third)
  _ensures(return == (map_set && index > 0 && index % 2 == 0 ? 3 : index == 0 ? 0 : index == 1 || !third ? 1 : 2))
{
  if (!index) return 0U;
  if (map_set && !(index % 2U)) return 3U;
  return index == 1U || !third ? 1U : 2U;
}

/* A null array can finish a contains call before ordinary type checking unless an earlier operand was wrong. */
static inline uint32_t femu_args_null(bool strict, bool contains, bool null_value, size_t wrong, size_t index, bool absent, bool all)
  _ensures(return == (!contains || !null_value || wrong != 0 ? 0 : strict && !absent && (index == 0 || all) ? 2 : 1))
{
  if (!contains || !null_value || wrong) return 0U;
  return strict && !absent && (!index || all) ? 2U : 1U;
}

/* The first non-null argument establishes the type. A later mismatch has its own strict-mode refusal. */
static inline uint32_t femu_args_concat(bool known, bool valid, bool same, bool strict, bool text, bool null_value)
  _ensures(return == (!known ? (valid ? 0 : strict ? 1 : 2) : same ? 0 : strict && (!text || null_value) ? 3 : 4))
{
  if (!known) {
    if (valid) return 0U;
    return strict ? 1U : 2U;
  }
  if (same) return 0U;
  return strict && (!text || null_value) ? 3U : 4U;
}

/* The list is comma-space separated. A missing space at the end cannot advance past the input. */
static inline size_t femu_args_unit(_array const uint8_t *list, size_t len, size_t start, _out size_t *next)
  _requires(start < len && len <= list._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> list[return] == 44)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> list[j] != 44))
  _ensures(*next == (len - return >= 2 ? return + 2 : len))
  _ensures(start < *next && *next <= len)
{
  size_t i = start;
  while (i < len && list[i] != 44U)
    _invariant(start <= i && i <= len && len <= list._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> list[j] != 44))
    _decreases(len - i)
  {
    ++i;
  }
  *next = len - i >= 2U ? i + 2U : len;
  return i;
}

static inline uint32_t femu_args_direction(bool strict, bool missing, size_t wrong, size_t first)
  _ensures(return == (strict && (missing || (wrong > 0 && first == 0)) ? 1 : (!wrong || first > 0) && !missing ? 2 : 0))
{
  if (missing || (wrong && !first)) return strict ? 1U : 0U;
  return 2U;
}

/* Ambiguity, missing, byte element, wrong argument by position, and ordinary invalid element, in that order. */
static inline uint32_t femu_args_join(bool strict, bool missing, size_t wrong, size_t first, bool invalid, bool bytes)
  _ensures(return == (strict && ((missing && (wrong > 0 || invalid)) || (wrong > 1 && first == 0)) ? 1 :
                      missing ? 2 : (!wrong || first > 0) && bytes ? 3 : wrong > 0 ? (first == 0 ? 4 : first == 1 ? 5 : 6) : invalid ? 7 : 0))
{
  if (strict && ((missing && (wrong || invalid)) || (wrong > 1U && !first))) return 1U;
  if (missing) return 2U;
  if ((!wrong || first) && bytes) return 3U;
  if (wrong) return !first ? 4U : first == 1U ? 5U : 6U;
  return invalid ? 7U : 0U;
}

static inline uint32_t femu_args_pair(bool split, bool text_bytes, size_t count, bool bytes, bool same_parameter, bool same_kind)
  _ensures(return == (split && count == 1 && bytes ? 1 : count == 2 && (text_bytes || split) && same_parameter && !same_kind ? 2 : 0))
{
  if (split && count == 1U && bytes) return 1U;
  return count == 2U && (text_bytes || split) && same_parameter && !same_kind ? 2U : 0U;
}

static inline uint32_t femu_args_float(bool finite, bool negative_zero, bool truncates)
  _ensures(return == (!finite || (negative_zero && !truncates) ? 1 : negative_zero ? 2 : 0))
{
  if (!finite || (negative_zero && !truncates)) return 1U;
  return negative_zero ? 2U : 0U;
}

#endif
