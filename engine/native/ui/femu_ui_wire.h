#ifndef FEMU_UI_WIRE_H
#define FEMU_UI_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A successful step consumes both the complete payload and its terminating CRLF. */
static inline size_t femu_ui_chunk_next(_array const uint8_t *s, size_t at, size_t width)
  _requires(at <= s._length && width <= s._length - at && s._length - at - width >= 2)
  _ensures(return <= s._length)
  _ensures(return == ((s[at + width] == 13 && s[at + width + 1] == 10) ? at + width + 2 : 0))
{
  size_t end = at + width;
  if (s[end] != 13U || s[end + 1U] != 10U) return 0U;
  return end + 2U;
}

#define UI_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))

static inline bool femu_ui_same_field(_array const uint8_t *a, _array const uint8_t *b, size_t n)
  _requires(n <= a._length && n <= b._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_LOWER(a[j]) == UI_LOWER(b[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a._length && n <= b._length)
    _invariant(_forall(size_t j, j < i ==> UI_LOWER(a[j]) == UI_LOWER(b[j])))
    _decreases(n - i)
  {
    if (UI_LOWER(a[i]) != UI_LOWER(b[i])) return false;
    i++;
  }
  return true;
}

#undef UI_LOWER

/* Locate a project key only at a parameter boundary, including an empty value. */
#define UI_PROJECT_AT(s,i) (((i) == 0 || (s)[i - 1] == 38) && (s)[i] == 112 && (s)[i + 1] == 114 && (s)[i + 2] == 111 && (s)[i + 3] == 106 && (s)[i + 4] == 101 && (s)[i + 5] == 99 && (s)[i + 6] == 116 && (s)[i + 7] == 61)

static inline bool femu_ui_project_present(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _exists(size_t j, j < n && n - j >= 8 && UI_PROJECT_AT(s,j)))
{
  size_t i = 0U;
  while (n - i >= 8U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> !UI_PROJECT_AT(s,j)))
    _decreases(n - i)
  {
    if (UI_PROJECT_AT(s,i)) return true;
    i++;
  }
  return false;
}

#undef UI_PROJECT_AT

/* The status line requires the HTTP/1. prefix and a space before the three digits. The minor version is opaque. */
static inline bool femu_ui_status_prefix(_array const uint8_t *s, size_t end)
  _requires(end <= s._length)
  _ensures(return == (end >= 12 && s[0] == 72 && s[1] == 84 && s[2] == 84 && s[3] == 80 && s[4] == 47 && s[5] == 49 && s[6] == 46 && s[8] == 32))
{
  if (end < 12U || s[8] != 32U) return false;
  if (s[0] != 'H' || s[1] != 'T' || s[2] != 'T' || s[3] != 'P') return false;
  return s[4] == '/' && s[5] == '1' && s[6] == '.';
}
#endif
