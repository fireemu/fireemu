#ifndef FEMU_FS_RAW_VALUE_H
#define FEMU_FS_RAW_VALUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The values that a stored document and a returned one encode alike (femu_fs_raw_row.h). */

/* Whether [first, last) is one integer in the shortest form that 64 bits hold. */
static inline bool femu_fs_raw_integer(_array const uint8_t *b, size_t first, size_t last)
  _requires(first <= last && last <= b._length)
  _ensures(return == (last - first >= 1 && last - first <= 10 && b[last - 1] < 128 &&
                      (last - first == 1 || b[last - 1] > 0) && (last - first < 10 || b[last - 1] == 1) &&
                      _forall(size_t j, (first <= j && j < last - 1) ==> b[j] >= 128)))
{
  size_t size = last - first;
  if (size == 0U || size > 10U) return false;
  size_t end = last - 1U;
  uint8_t top = b[end];
  if (top >= 128U) return false;
  if (size > 1U && top == 0U) return false;
  if (size == 10U && top != 1U) return false;
  size_t i = first;
  while (i < end)
    _invariant(first <= i && i <= end && end == last - 1 && last <= b._length)
    _invariant(_forall(size_t j, (first <= j && j < i) ==> b[j] >= 128))
    _decreases(end - i)
  {
    if (b[i] < 128U) return false;
    i++;
  }
  return true;
}

/* The form of the value in [first, last), with the position after its tag in `body`:
 * 1 complete (null, a boolean or a double), 2 an integer, 3 a string, 4 bytes or a reference, 5 a timestamp or a point,
 * 6 an array, 7 a map, 0 anything else. From 2 on, the bytes after the tag are still to be checked. */
#define FEMU_FS_RAW_FORM(b, first, last) \
  (last - first < 2 ? 0 : \
   b[first] == 88 ? (last - first == 2 && b[first + 1] == 0 ? 1 : 0) : \
   b[first] == 8 ? (last - first == 2 && b[first + 1] <= 1 ? 1 : 0) : \
   b[first] == 25 ? (last - first == 9 ? 1 : 0) : \
   b[first] == 16 ? 2 : \
   b[first] == 138 ? (b[first + 1] == 1 ? 3 : 0) : \
   b[first] == 146 ? (b[first + 1] == 1 ? 4 : 0) : \
   b[first] == 42 ? 4 : \
   b[first] == 82 || b[first] == 66 ? 5 : \
   b[first] == 74 ? 6 : \
   b[first] == 50 ? 7 : 0)

static inline uint32_t femu_fs_raw_form(_array const uint8_t *b, size_t first, size_t last, _out size_t *body)
  _requires(first <= last && last <= b._length)
  _ensures((_specint)return == FEMU_FS_RAW_FORM(b, first, last))
  _ensures(return != 0 ==> *body == (b[first] == 138 || b[first] == 146 ? first + 2 : first + 1))
  _ensures(first <= *body && *body <= last)
{
  *body = first;
  size_t size = last - first;
  if (size < 2U) return 0U;
  uint8_t tag = b[first];
  uint8_t next = b[first + 1U];
  *body = first + 1U;
  if (tag == 88U) return size == 2U && next == 0U ? 1U : 0U;
  if (tag == 8U) return size == 2U && next <= 1U ? 1U : 0U;
  if (tag == 25U) return size == 9U ? 1U : 0U;
  if (tag == 16U) return 2U;
  if (tag == 42U) return 4U;
  if (tag == 82U || tag == 66U) return 5U;
  if (tag == 74U) return 6U;
  if (tag == 50U) return 7U;
  *body = first + 2U;
  if (tag == 138U) return next == 1U ? 3U : 0U;
  if (tag == 146U) return next == 1U ? 4U : 0U;
  return 0U;
}

/* Whether [first, last) holds only array members that are doubles, eleven bytes each: the elements of a vector. */
static inline bool femu_fs_raw_doubles(_array const uint8_t *b, size_t first, size_t last)
  _requires(first <= last && last <= b._length)
  _ensures(return == ((last - first) % 11 == 0 &&
                      _forall(size_t j, j < (last - first) / 11 ==>
                              (b[first + 11 * j] == 10 && b[first + 11 * j + 1] == 9 && b[first + 11 * j + 2] == 25))))
{
  size_t count = (last - first) / 11U;
  if ((last - first) % 11U != 0U) return false;
  size_t i = 0U;
  size_t at = first;
  while (i < count)
    _invariant(i <= count && count == (last - first) / 11 && (last - first) % 11 == 0 && last <= b._length)
    _invariant((_specint)at == (_specint)first + 11 * (_specint)i)
    _invariant(_forall(size_t j, j < i ==>
                       (b[first + 11 * j] == 10 && b[first + 11 * j + 1] == 9 && b[first + 11 * j + 2] == 25)))
    _decreases(count - i)
  {
    if (b[at] != 10U || b[at + 1U] != 9U || b[at + 2U] != 25U) return false;
    i++;
    at += 11U;
  }
  return true;
}

#endif
