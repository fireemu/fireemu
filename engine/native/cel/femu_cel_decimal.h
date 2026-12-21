#ifndef FEMU_CEL_DECIMAL_H
#define FEMU_CEL_DECIMAL_H

#include <stdint.h>
#include "pal.h"

/* Remove the decimal point from the unsigned mantissa. A point at the end denotes a mantissa without a point. */
static inline uint32_t femu_cel_float_digits(_array const uint8_t *text, uint32_t point, uint32_t end, _array uint8_t *digits)
  _requires(1 <= point && point <= end && end <= text._length && end <= digits._length)
  _ensures(digits._length == _old(digits._length))
  _ensures(return == (point < end ? end - 1 : end) && point <= return && return <= end)
  _ensures(_forall(_specint j, 0 <= j && j < point ==> digits[j] == text[j]))
  _ensures(_forall(_specint j, point <= j && j < return ==> digits[j] == text[j + 1]))
{
  uint32_t count = point < end ? end - 1U : end;
  for (uint32_t i = 0U; i < count; i++)
    _invariant(i <= count && point <= count && count <= end && end <= text._length && end <= digits._length)
    _invariant(count == (point < end ? end - 1 : end) && digits._length == _old(digits._length))
    _invariant(_forall(_specint j, 0 <= j && j < i && j < point ==> digits[j] == text[j]))
    _invariant(_forall(_specint j, point <= j && j < i ==> digits[j] == text[j + 1]))
    _decreases(count - i)
  {
    if (i < point) {
      digits[i] = text[i];
    } else {
      digits[i] = text[i + 1U];
    }
  }
  return count;
}

/* Skip the leading zeros of a fixed-point number, leaving one digit even for zero. */
static inline uint32_t femu_cel_float_first(_array const uint8_t *digits, uint32_t count)
  _requires(1 <= count && count <= digits._length)
  _ensures(return < count && (return == count - 1 || digits[return] != 48))
  _ensures(_forall(_specint j, 0 <= j && j < return ==> digits[j] == 48))
{
  uint32_t at = 0U;
  while (at < count - 1U)
    _invariant(at < count && count <= digits._length)
    _invariant(_forall(_specint j, 0 <= j && j < at ==> digits[j] == 48))
    _decreases(count - at)
  {
    if (digits[at] != '0') return at;
    at++;
  }
  return at;
}

#endif
