#ifndef FEMU_POOL_ASSET_RULES_H
#define FEMU_POOL_ASSET_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

static inline bool femu_pool_can_extend(bool has_hole, size_t high, size_t capacity)
  _ensures(return == (!has_hole && high < capacity))
{
  return !has_hole && high < capacity;
}

static inline bool femu_asset_complete(bool success, size_t actual, size_t expected)
  _ensures(return == (success && actual == expected))
{
  return success && actual == expected;
}

static inline bool femu_listen_counted(bool allocated, bool closing)
  _ensures(return == (allocated && !closing))
{
  return allocated && !closing;
}

static inline size_t femu_pool_cursor(size_t cursor, size_t high)
  _requires(high > 0)
  _ensures(return < high)
  _ensures(return == (cursor < high ? cursor : 0))
{
  if (cursor < high) return cursor;
  return 0U;
}
#endif
