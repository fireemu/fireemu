#ifndef FEMU_UI_RESPONSE_H
#define FEMU_UI_RESPONSE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define UI_BLANK(s,i) ((s)[i] == 13 && (s)[(i)+1] == 10 && (s)[(i)+2] == 13 && (s)[(i)+3] == 10)

static inline size_t femu_ui_response_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> (n - return >= 4 && UI_BLANK(s,return)))
  _ensures(_forall(size_t j, j < return && j + 3 < n ==> !UI_BLANK(s,j)))
{
  size_t i = 0U;
  while (n - i >= 4U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> !UI_BLANK(s,j)))
    _decreases(n - i)
  {
    if (UI_BLANK(s,i)) return i;
    i++;
  }
  return n;
}

#undef UI_BLANK

#define UI_OWS_BYTE(c) ((c) == 32 || (c) == 9)

static inline size_t femu_ui_value_start(_array const uint8_t *s, size_t start, size_t end)
  _requires(start <= end && end <= s._length)
  _ensures(start <= return && return <= end)
  _ensures(return < end ==> !UI_OWS_BYTE(s[return]))
  _ensures(_forall(size_t j, start <= j && j < return ==> UI_OWS_BYTE(s[j])))
{
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> UI_OWS_BYTE(s[j])))
    _decreases(end - i)
  {
    if (!UI_OWS_BYTE(s[i])) return i;
    i++;
  }
  return i;
}

#undef UI_OWS_BYTE

#define UI_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define UI_STATUS(a,b,c) (((a) - 48) * 100 + ((b) - 48) * 10 + (c) - 48)

static inline uint32_t femu_ui_status_code(_array const uint8_t *s)
  _requires(12 <= s._length)
  _ensures(return <= 999)
  _ensures(UI_DIGIT(s[9]) && UI_DIGIT(s[10]) && UI_DIGIT(s[11]) ==> return == UI_STATUS(s[9],s[10],s[11]))
  _ensures(return != 0 ==> (UI_DIGIT(s[9]) && UI_DIGIT(s[10]) && UI_DIGIT(s[11])))
{
  if (!UI_DIGIT(s[9]) || !UI_DIGIT(s[10]) || !UI_DIGIT(s[11])) return 0U;
  return (uint32_t)UI_STATUS(s[9],s[10],s[11]);
}

#undef UI_STATUS
#undef UI_DIGIT

static inline bool femu_ui_decimal_step(uint64_t value, uint8_t c, _out uint64_t *next)
  _requires(value <= 1844674407370955161)
  _ensures(return == (c >= 48 && c <= 57 && value * 10 + (c - 48) <= 18446744073709551615))
  _ensures(return ==> *next == value * 10 + (c - 48))
  _ensures(!return ==> *next == 0)
{
  *next = 0U;
  if (c < 48U || c > 57U) return false;
  if (value == 1844674407370955161ULL && c > 53U) return false;
  *next = value * 10U + (uint64_t)(c - 48U);
  return true;
}
#endif
