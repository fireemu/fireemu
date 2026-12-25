#ifndef FEMU_UI_CHUNK_H
#define FEMU_UI_CHUNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define UI_CRLF(s, i) ((s)[i] == 13 && (s)[(i) + 1] == 10)

/* Return the first CRLF, or n for an incomplete line, including a trailing CR. */
static inline size_t femu_ui_line_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (n - return >= 2 && UI_CRLF(s, return)))
  _ensures(_forall(size_t j, start <= j && j < return && j + 1 < n ==> !UI_CRLF(s, j)))
{
  size_t i = start;
  while (n - i >= 2U)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> !UI_CRLF(s, j)))
    _decreases(n - i)
  {
    if (UI_CRLF(s, i)) return i;
    i++;
  }
  return n;
}

#define UI_CHUNK_SEP(c) ((c) == 59 || (c) == 32 || (c) == 9)

static inline size_t femu_ui_chunk_digits_end(_array const uint8_t *s, size_t end, size_t start)
  _requires(start <= end && end <= s._length)
  _ensures(start <= return && return <= end)
  _ensures(return < end ==> UI_CHUNK_SEP(s[return]))
  _ensures(_forall(size_t j, start <= j && j < return ==> !UI_CHUNK_SEP(s[j])))
{
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> !UI_CHUNK_SEP(s[j])))
    _decreases(end - i)
  {
    if (UI_CHUNK_SEP(s[i])) return i;
    i++;
  }
  return end;
}

static inline bool femu_ui_chunk_digit(uint64_t value, int digit, _out uint64_t *next)
  _requires(digit <= 15)
  _ensures(return == (digit >= 0 && value <= 1152921504606846975))
  _ensures(return ==> *next == value * 16 + digit)
  _ensures(!return ==> *next == 0)
{
  *next = 0U;
  if (digit < 0 || value > 1152921504606846975ULL) return false;
  *next = value * 16U + (uint64_t)digit;
  return true;
}

static inline bool femu_ui_chunk_fits(size_t n, size_t pos, uint64_t size)
  _requires(pos <= n)
  _ensures(return == (n - pos >= 2 && (_specint)size <= (_specint)n - (_specint)pos - 2))
{
  if (n - pos < 2U) return false;
  return size <= (uint64_t)(n - pos - 2U);
}

#undef UI_CRLF
#undef UI_CHUNK_SEP
#endif
