#ifndef FEMU_FSI_MATCH_H
#define FEMU_FSI_MATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fsi_same_index(bool same_collection, bool group_a, bool group_b, size_t n, size_t m)
  _ensures(return == (same_collection && group_a == group_b && n == m))
{
  return same_collection && group_a == group_b && n == m;
}

/* Visiting overrides newest first, a tie keeps the earlier visit. Only a longer matching prefix can replace it. */
static inline bool femu_fsi_override_candidate(size_t depth, size_t length, bool found, size_t best)
  _ensures(return == (depth <= length && (!found || depth > best)))
{
  if (depth > length) return false;
  return !found || depth > best;
}

#define FEMU_FSI_UNEQUAL 0U
#define FEMU_FSI_COMPARE_FIELD 1U
#define FEMU_FSI_COMPARE_UNARY 2U
#define FEMU_FSI_COMPARE_CHILDREN 3U

/* Pick the remaining structural comparison only after checking the tag, operator or child count. */
static inline uint32_t femu_fsi_filter_comparison(uint32_t left, uint32_t right, int op_a, int op_b, size_t n, size_t m)
  _ensures(return == (left != right ? 0 : left <= 1 ? (op_a != op_b ? 0 : left + 1) : (n != m ? 0 : 3)))
{
  if (left != right) return FEMU_FSI_UNEQUAL;
  if (left <= 1U) {
    if (op_a != op_b) return FEMU_FSI_UNEQUAL;
    return left == 0U ? FEMU_FSI_COMPARE_FIELD : FEMU_FSI_COMPARE_UNARY;
  }
  return n == m ? FEMU_FSI_COMPARE_CHILDREN : FEMU_FSI_UNEQUAL;
}

#endif
