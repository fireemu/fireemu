#ifndef FEMU_RTBDATA_STORAGE_H
#define FEMU_RTBDATA_STORAGE_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Grow a full array. The caller passes SIZE_MAX / sizeof(element) as the largest representable count. */
static inline size_t rtbdata_grow_array(size_t cap, size_t initial, size_t maximum)
  _requires(initial > 0)
  _ensures(cap == 0 ==> return == (initial <= maximum ? initial : 0))
  _ensures(cap > 0 ==> return == (2 * (_specint)cap <= (_specint)maximum ? 2 * (_specint)cap : 0))
  _ensures(return == 0 || (cap < return && return <= maximum))
{
  if (cap == 0U) return initial <= maximum ? initial : 0U;
  if (cap > maximum / 2U) return 0U;
  return cap + cap;
}

/* A nonempty array's allocation size, or zero when it would wrap. */
static inline size_t rtbdata_array_bytes(size_t count, size_t width, size_t maximum)
  _requires(width > 0)
  _ensures((_specint)return == ((_specint)count * (_specint)width <= (_specint)maximum ? (_specint)count * (_specint)width : 0))
{
  if (count > maximum / width) return 0U;
  return count * width;
}

/* Every allocation has a spare entry for the empty case. Keep zero as the failure sentinel. */
static inline size_t rtbdata_spare_slots(size_t count, size_t maximum)
  _ensures(return == (count < maximum ? (_specint)count + 1 : 0))
  _ensures(return == 0 || (count < return && return <= maximum))
{
  if (count >= maximum) return 0U;
  return count + 1U;
}

#endif
