#ifndef FEMU_STORAGE_NAMES_H
#define FEMU_STORAGE_NAMES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The names that a read (`get`) or a delete refuses before it looks for an object: a control byte or DEL in the bucket, or
 * a NUL or a carriage return in the object. A line feed alone is refused by a delete only: production answers the read as
 * not found, and that answer hides none of the other faults. */
static inline bool femu_storage_names_refused(_array const uint8_t *bucket, size_t bucket_len, _array const uint8_t *name,
                                              size_t len, bool get)
  _requires(bucket_len <= bucket._length && len <= name._length)
  _ensures(return == (_exists(size_t j, j < bucket_len && (bucket[j] < 32 || bucket[j] == 127)) ||
                      _exists(size_t j, j < len && (name[j] == 0 || name[j] == 13 || (name[j] == 10 && !get)))))
{
  for (size_t i = 0U; i < bucket_len; i++)
    _invariant(i <= bucket_len && bucket_len <= bucket._length)
    _invariant(_forall(size_t j, j < i ==> !(bucket[j] < 32 || bucket[j] == 127)))
    _decreases(bucket_len - i)
  {
    if (bucket[i] < 32U || bucket[i] == 127U) return true;
  }
  for (size_t at = 0U; at < len; at++)
    _invariant(at <= len && len <= name._length)
    _invariant(_forall(size_t j, j < at ==> (name[j] != 0 && name[j] != 13 && (name[j] != 10 || get))))
    _decreases(len - at)
  {
    if (name[at] == 0U || name[at] == 13U) return true;
    if (name[at] == 10U && !get) return true;
  }
  return false;
}
#endif
