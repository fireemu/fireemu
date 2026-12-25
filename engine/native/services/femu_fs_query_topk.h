#ifndef FEMU_FS_QUERY_TOPK_H
#define FEMU_FS_QUERY_TOPK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A limited query keeps the first offset + limit rows of its order in a binary heap whose top is the last of them.
 * The rows themselves and their comparison stay in femu_fs_query.inc. */

/* The rows a limited query can need: those the offset passes over and those it returns. */
static inline uint64_t femu_fs_topk_window(uint32_t offset, uint32_t limit)
  _ensures((_specint)return == (_specint)offset + (_specint)limit)
{
  return (uint64_t)offset + limit;
}

/* Only a limited query that must sort its rows is bounded. A scan in result order stops at the window instead. */
static inline bool femu_fs_topk_bounded(bool limited, bool fold, bool natural)
  _ensures(return == (limited && !fold && !natural))
{
  return limited && !fold && !natural;
}

/* A new row is kept next to the others (1), takes the place of the last kept row (2), or is dropped (0).
 * `order` compares the new row with the last kept one and only decides when the window is full. */
static inline uint32_t femu_fs_topk_step(bool bounded, size_t count, uint64_t window, int order)
  _ensures(return == (!bounded || (_specint)count < (_specint)window ? 1 : (count > 0 && order < 0) ? 2 : 0))
{
  if (!bounded || (uint64_t)count < window) return 1U;
  return count > 0U && order < 0 ? 2U : 0U;
}

/* A scan in result order needs no row after the window. */
static inline bool femu_fs_topk_scan_more(bool natural, bool limited, size_t count, uint64_t window)
  _ensures(return == (!natural || !limited || (_specint)count < (_specint)window))
{
  return !natural || !limited || (uint64_t)count < window;
}

/* The heap is zero-based. The parent is strictly closer to the top. */
static inline size_t femu_fs_topk_parent(size_t at)
  _requires(at > 0)
  _ensures(return < at && return == (at - 1) / 2)
{
  return (at - 1U) / 2U;
}

/* The left child, with the right one after it; `count` stands for a child that is not there. */
static inline size_t femu_fs_topk_children(size_t at, size_t count, _out size_t *right)
  _ensures(return == (2 * (_specint)at + 1 < (_specint)count ? 2 * (_specint)at + 1 : (_specint)count))
  _ensures(*right == (2 * (_specint)at + 2 < (_specint)count ? 2 * (_specint)at + 2 : (_specint)count))
  _ensures(return <= *right && *right <= count && (return == count || return > at))
{
  if (at >= count / 2U) {
    *right = count;
    return count;
  }
  size_t left = at + at + 1U;
  *right = left + 1U;
  return left;
}

#endif
