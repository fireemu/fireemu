#ifndef FEMU_FS_INDEX_SCALAR_H
#define FEMU_FS_INDEX_SCALAR_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Scalar decisions of the index planner (femu_fs_index.c). */

/* The order of two lengths, kinds or operators: -1, 0 or 1. */
static inline int femu_fs_count_order(size_t a, size_t b)
  _ensures(return == (a < b ? -1 : a > b ? 1 : 0))
{
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/* Two index modes are the same; a dimension counts only for a vector mode (`FEMU_FS_INDEX_VECTOR`, 4). */
static inline bool femu_fs_index_mode_same(uint32_t a, uint32_t a_dimension, uint32_t b, uint32_t b_dimension)
  _ensures(return == (a == b && (a != 4 || a_dimension == b_dimension)))
{
  return a == b && (a != 4U || a_dimension == b_dimension);
}

/* The written field behind position `i` of an index whose implied `__name__` stands at `at` (when it has one). */
static inline size_t femu_fs_implied_source(size_t i, bool implied, size_t at)
  _requires(!(implied && i == at))
  _ensures((_specint)return == ((implied && i > at) ? (_specint)i - 1 : (_specint)i))
{
  return implied && i > at ? i - 1U : i;
}

#endif
