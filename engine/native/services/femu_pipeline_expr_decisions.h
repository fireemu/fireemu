#ifndef FEMU_PIPELINE_EXPR_DECISIONS_H
#define FEMU_PIPELINE_EXPR_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Invalid alias map, implicit empty object or explicit fields. */
static inline uint32_t femu_expr_fields(bool map, bool fields, bool object)
  _ensures(return == (!map ? 0 : !fields ? 1 : object ? 2 : 0))
{
  if (!map) return 0U;
  if (!fields) return 1U;
  return object ? 2U : 0U;
}

/* The basic executor accepts one sort, and either a single select or any number of removals. */
static inline uint32_t femu_expr_stage(uint32_t step, bool sorted, bool selected, bool removed)
  _ensures(return == (step == 1 && sorted ? 4 : step == 2 && selected ? 4 :
                      step == 3 && (removed || selected) ? 4 : step))
{
  if (step == 1U && sorted) return 4U;
  if (step == 2U && selected) return 4U;
  if (step == 3U && (removed || selected)) return 4U;
  return step;
}

static inline bool femu_expr_projection(uint32_t output_name, uint32_t input_name, bool reference)
  _ensures(return == (output_name != 0 || input_name != 0 || !reference))
{
  return output_name != 0U || input_name != 0U || !reference;
}

/* Order keys have two distinct unsupported cases, ahead of allocation and malformed input. */
static inline uint32_t femu_expr_key_error(bool large, bool deep, bool ok, bool oom)
  _ensures(return == (large ? 1 : deep ? 2 : ok ? 0 : oom ? 3 : 4))
{
  if (large) return 1U;
  if (deep) return 2U;
  if (ok) return 0U;
  return oom ? 3U : 4U;
}

/* Unicode decoding uses signed 32-bit positions. The empty string can be returned directly. */
static inline uint32_t femu_expr_case(uint64_t bytes)
  _ensures(return == (bytes > 2147483647 ? 2 : bytes == 0 ? 1 : 0))
  _ensures(return == 0 ==> bytes > 0 && bytes <= 2147483647)
{
  if (bytes > 2147483647ULL) return 2U;
  return bytes == 0U ? 1U : 0U;
}

/* What a compiled regex_* pattern answers: 0 the program, 1 out of memory, 2 the refusal of an unrecorded construct,
 * 3 the refusal of a local limit, 4 the syntax error. */
static inline uint32_t femu_expr_regex_compiled(bool compiled, bool no_memory, bool unrecorded, bool limited)
  _ensures(return == (no_memory ? 1 : unrecorded ? 2 : limited ? 3 : compiled ? 0 : 4))
{
  if (no_memory) return 1U;
  if (unrecorded) return 2U;
  if (limited) return 3U;
  return compiled ? 0U : 4U;
}

/* Full match and containment allow multiple capture groups. Extraction accepts zero or one. */
static inline uint32_t femu_expr_regex(bool full, bool contains, bool all, uint32_t groups)
  _ensures(return == (full ? 1 : contains ? 2 : groups > 1 ? 0 : all ? 4 : 3))
  _ensures((return == 3 || return == 4) ==> groups <= 1)
{
  if (full) return 1U;
  if (contains) return 2U;
  if (groups > 1U) return 0U;
  return all ? 4U : 3U;
}

/* Allocate eight slots at first, then double the old allocation. Zero signals an unrepresentable size. */
static inline size_t femu_expr_grow(size_t capacity, size_t maximum)
  _ensures(capacity == 0 ==> return == (maximum < 8 ? 0 : 8))
  _ensures(capacity > 0 ==> (_specint)return == ((_specint)capacity * 2 <= (_specint)maximum ? (_specint)capacity * 2 : 0))
  _ensures(return == 0 || (return > capacity && return <= maximum))
{
  if (!capacity) return maximum < 8U ? 0U : 8U;
  if (capacity > maximum || capacity > maximum - capacity) return 0U;
  return capacity + capacity;
}

#endif
