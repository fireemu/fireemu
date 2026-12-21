#ifndef FEMU_PIPELINE_LIST_DECISIONS_H
#define FEMU_PIPELINE_LIST_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A null operand short-circuits the operation. Only non-null operands can fail a type check. */
static inline uint32_t femu_list_kind(bool null_value, bool compatible)
  _ensures(return == (null_value ? 1 : compatible ? 0 : 2))
{
  if (null_value) return 1U;
  return compatible ? 0U : 2U;
}

/* A key search stops at the first matching entry or at the end. Keep, remove, overwrite, append or refuse. */
static inline uint32_t femu_list_edit(size_t used, size_t capacity, size_t index, bool value)
  _requires(index <= used && used <= capacity)
  _ensures(return == (!value ? (index < used ? 1 : 0) : index < used ? 2 : used < capacity ? 3 : 4))
  _ensures((return == 1 || return == 2) ==> index < used)
  _ensures(return == 3 ==> index == used && used < capacity && used + 1 <= capacity)
{
  if (!value) return index < used ? 1U : 0U;
  if (index < used) return 2U;
  return used < capacity ? 3U : 4U;
}

/* Use the reference generator's rejection threshold before reducing a draw modulo the requested range. */
static inline bool femu_list_sample(uint64_t draw, uint64_t bound, _out uint64_t *result)
  _requires(bound > 0)
  _ensures(bound > 0 ==> return == (draw < 18446744073709551615 - 18446744073709551615 % bound))
  _ensures(bound > 0 ==> *result == (return ? draw % bound : 0))
  _ensures(*result < bound)
{
  if (draw >= UINT64_MAX - UINT64_MAX % bound) {
    *result = 0U;
    return false;
  }
  *result = draw % bound;
  return true;
}

static inline size_t femu_list_rank(size_t count, size_t index, bool maximum)
  _requires(index < count)
  _ensures(return < count && return == (maximum ? count - 1 - index : index))
{
  return maximum ? count - 1U - index : index;
}

#endif
