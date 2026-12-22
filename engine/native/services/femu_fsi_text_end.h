#ifndef FEMU_FSI_TEXT_END_H
#define FEMU_FSI_TEXT_END_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The byte length excludes the first NUL. No earlier byte ends the string. */
static inline size_t femu_fsi_text_length(_array const uint8_t *text)
  _requires(_exists(size_t j, j < text._length && text[j] == 0))
  _ensures(return < text._length && text[return] == 0)
  _ensures(_forall(size_t j, j < return ==> text[j] != 0))
{
  size_t i = 0U;
  while (text[i] != 0U)
    _invariant(i < text._length)
    _invariant(_exists(size_t j, j < text._length && text[j] == 0))
    _invariant(_forall(size_t j, j < i ==> text[j] != 0))
    _decreases(text._length - i)
  {
    i++;
  }
  return i;
}

/* Equality of two C strings without scanning either one beyond the first mismatch. */
static inline bool femu_fsi_text_equal(_array const uint8_t *a, _array const uint8_t *b)
  _requires(_exists(size_t j, j < a._length && a[j] == 0))
  _requires(_exists(size_t j, j < b._length && b[j] == 0))
  _ensures(return == _exists(size_t e, e < a._length && e < b._length && a[e] == 0 && b[e] == 0 &&
                                 _forall(size_t j, j < e ==> a[j] != 0 && a[j] == b[j])))
{
  size_t i = 0U;
  while (a[i] != 0U)
    _invariant(i < a._length && i < b._length)
    _invariant(_exists(size_t j, j < a._length && a[j] == 0))
    _invariant(_exists(size_t j, j < b._length && b[j] == 0))
    _invariant(_forall(size_t j, j < i ==> a[j] != 0 && a[j] == b[j]))
    _decreases(a._length - i)
  {
    if (a[i] != b[i]) return false;
    i++;
  }
  return b[i] == 0U;
}

#endif
