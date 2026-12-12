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

#ifndef C2PULSE
#include "femu_slice.h"
static inline int femu_fs_path_order(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  for (size_t i = 0U; i < n; i++) {
    if (a.ptr[i] != b.ptr[i]) return femu_fs_path_byte_less(a.ptr[i], b.ptr[i]) ? -1 : 1;
  }
  return (a.len > b.len) - (a.len < b.len);
}
#endif
#endif
