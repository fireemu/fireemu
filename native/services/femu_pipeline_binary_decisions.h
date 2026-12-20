#ifndef FEMU_PIPELINE_BINARY_DECISIONS_H
#define FEMU_PIPELINE_BINARY_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A negative index is relative to the end. An index before the first element is missing for lookup and zero for slicing. */
static inline uint64_t femu_binary_index(int64_t index, uint64_t count, bool clip)
  _ensures(return <= count)
  _ensures(index >= 0 ==> return == ((uint64_t)index < count ? (uint64_t)index : count))
  _ensures(index < 0 && (_specint)count + (_specint)index < 0 ==> return == (clip ? 0 : count))
  _ensures(index < 0 && (_specint)count + (_specint)index >= 0 ==> (_specint)return == (_specint)count + (_specint)index)
{
  if (index >= 0) return (uint64_t)index < count ? (uint64_t)index : count;
  uint64_t distance = (uint64_t)(-(index + 1)) + 1U;
  if (distance > count) return clip ? 0U : count;
  return count - distance;
}

static inline bool femu_binary_compare(int32_t order, bool equal, bool different, bool less, bool at_most, bool greater)
  _ensures(return == (equal ? order == 0 : different ? order != 0 : less ? order < 0 : at_most ? order <= 0 : greater ? order > 0 : order >= 0))
{
  if (equal) return order == 0;
  if (different) return order != 0;
  if (less) return order < 0;
  if (at_most) return order <= 0;
  return greater ? order > 0 : order >= 0;
}

/* A LIKE pattern has a four-byte prefix and appends at most two bytes per input byte. */
static inline size_t femu_binary_pattern(size_t length, size_t capacity)
  _ensures((_specint)length * 2 + 4 <= (_specint)capacity ==> return == length * 2 + 4)
  _ensures((_specint)length * 2 + 4 > (_specint)capacity ==> return == 0)
  _ensures(return <= capacity)
{
  if (capacity < 4U || length > (capacity - 4U) / 2U) return 0U;
  return length * 2U + 4U;
}

/* A replacement document ID is a single nonempty segment other than "." or "..". */
static inline bool femu_binary_id(_array const uint8_t *id, size_t length)
  _requires(length <= id._length)
  _ensures(return == (length > 0 && length <= 1500 && !(length == 1 && id[0] == 46) &&
                      !(length == 2 && id[0] == 46 && id[1] == 46) && _forall(size_t k, k < length ==> id[k] != 47)))
{
  if (!length || length > 1500U) return false;
  if (length == 1U && id[0] == 46U) return false;
  if (length == 2U && id[0] == 46U && id[1] == 46U) return false;
  size_t i = 0;
  while (i < length)
    _invariant(i <= length && length <= id._length)
    _invariant(_forall(size_t k, k < i ==> id[k] != 47))
    _decreases(length - i)
  {
    if (id[i] == 47U) return false;
    ++i;
  }
  return true;
}

/* The caller has already restricted both operands to numbers in the strict profile. */
static inline uint32_t femu_binary_mixed(bool rounding, bool divide, bool modulo, bool left_integer, bool right_integer, bool nonnegative)
  _ensures(return == (rounding && left_integer && right_integer && nonnegative ? 1 :
                      divide && left_integer && !right_integer ? 2 : modulo && left_integer != right_integer ? 3 : 0))
{
  if (rounding && left_integer && right_integer && nonnegative) return 1U;
  if (divide && left_integer && !right_integer) return 2U;
  return modulo && left_integer != right_integer ? 3U : 0U;
}

#endif
