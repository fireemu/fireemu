#ifndef FEMU_FS_AGGREGATION_ORDER_H
#define FEMU_FS_AGGREGATION_ORDER_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* An unrestricted aggregate folds in scan order. A window or vector query selects ordered documents first. */
static inline bool femu_fs_fold_scan_order(bool aggregate, bool nearest, bool limited, uint32_t offset)
  _ensures(return == (aggregate && !nearest && !limited && offset == 0))
{
  return aggregate && !nearest && !limited && offset == 0U;
}

/* Cursor-free folds need only field existence (1). A single collection also permits immediate reduction (2). */
static inline uint32_t femu_fs_fold_mode(bool fold, bool start, bool end, uint32_t prefix)
  _ensures(return == (!fold || start || end ? 0 : prefix == 0 ? 1 : 2))
{
  if (!fold || start || end) return 0U;
  return prefix == 0U ? 1U : 2U;
}

/* A slash ends a component before any additional byte in that component. */
static inline bool femu_fs_path_byte_less(uint8_t a, uint8_t b)
  _ensures(return == (a != b && (a == 47 || (b != 47 && a < b))))
{
  if (b == 47U) return false;
  return a == 47U || a < b;
}

static inline bool femu_fs_aggregate_cursor_fits(size_t orders, size_t start, size_t end)
  _ensures(return == (orders >= start && orders >= end))
{
  return start <= orders && end <= orders;
}

#define FEMU_FS_PATH_LESS(x, y) (x != y && (x == 47 || (y != 47 && x < y)))

/* Document names in path order: the first differing byte decides (a slash first), else the shorter name. */
static inline int femu_fs_path_order_bytes(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures(_forall(size_t p, (p < a_len && p < b_len && a[p] != b[p] && _forall(size_t j, j < p ==> a[j] == b[j])) ==>
                              return == (FEMU_FS_PATH_LESS(a[p], b[p]) ? -1 : 1)))
  _ensures(_forall(size_t j, (j < a_len && j < b_len) ==> a[j] == b[j]) ==>
           return == (a_len > b_len ? 1 : a_len < b_len ? -1 : 0))
{
  size_t n = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a_len && n <= b_len && a_len <= a._length && b_len <= b._length)
    _invariant(n == (a_len < b_len ? a_len : b_len))
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(n - i)
  {
    if (a[i] != b[i]) return femu_fs_path_byte_less(a[i], b[i]) ? -1 : 1;
    i++;
  }
  if (a_len > b_len) return 1;
  if (a_len < b_len) return -1;
  return 0;
}

#endif
