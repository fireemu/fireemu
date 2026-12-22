#ifndef FEMU_FS_TRANSCODER_ECHO_H
#define FEMU_FS_TRANSCODER_ECHO_H

#include "femu_fs_transcoder_rules.h"

/* The diagnostic writer appends to the fixed prefix array in fs_tc_refuse. Recursive calls reuse that array. */
static inline size_t fs_tc_bounded_puts(_array char *data, size_t used, size_t capacity,
                                        _array const char *text, size_t count)
  _requires(count <= text._length)
  _requires(capacity <= data._length)
  _ensures(used >= capacity ==> return == used)
  _ensures(used < capacity ==> return == used + (count < capacity - used ? count : capacity - used))
  _ensures(return >= used && return - used <= count)
  _ensures(_forall(size_t j, j < return - used ==> data[used + j] == text[j]))
  _ensures(_forall(size_t j, (j < data._length && (j < used || j >= return)) ==> data[j] == _old(data[j])))
{
  if (used >= capacity) return used;
  size_t n = femu_fs_tc_literal_size(used, capacity, count);
  size_t i = 0U;
  while (i < n)
    _invariant(used < capacity && capacity <= data._length)
    _invariant(i <= n && n <= count && count <= text._length && n <= capacity - used)
    _invariant(n == (count < capacity - used ? count : capacity - used))
    _invariant(_forall(size_t j, j < i ==> data[used + j] == text[j]))
    _invariant(_forall(size_t j, (j < data._length && (j < used || j >= used + i)) ==> data[j] == _old(data[j])))
    _decreases(n - i)
  {
    data[used + i] = text[i];
    i++;
  }
  return used + n;
}

#endif
