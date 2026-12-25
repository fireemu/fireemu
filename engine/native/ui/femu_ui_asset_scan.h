#ifndef FEMU_UI_ASSET_SCAN_H
#define FEMU_UI_ASSET_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Trim all leading slashes, including repeated slashes after the UI mount point. */
static inline size_t femu_ui_relative_offset(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n && (return == n || s[return] != 47))
  _ensures(_forall(size_t j, j < return ==> s[j] == 47))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == 47))
    _decreases(n - i)
  {
    if (s[i] != '/') return i;
    i++;
  }
  return i;
}

#define FEMU_UI_DOT_PAIR(s, n) _exists(size_t j, j > 0 && j < (n) && (s)[j - 1] == 46 && (s)[j] == 46)

/* The reference rejects any occurrence of "..", including one inside a file name. */
static inline bool femu_ui_dot_pair(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_UI_DOT_PAIR(s, n))
{
  if (!n) return false;
  size_t i = 1U;
  while (i < n)
    _invariant(1 <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, j > 0 && j < i ==> (s[j - 1] != 46 || s[j] != 46)))
    _decreases(n - i)
  {
    if (s[i - 1U] == '.' && s[i] == '.') return true;
    i++;
  }
  return false;
}

#define FEMU_UI_ASSETS(s,n,o) (n - (o) >= 7 && ((s)[o] == 97 || (s)[o] == 65) && (s)[(o)+1] == 115 && (s)[(o)+2] == 115 && (s)[(o)+3] == 101 && (s)[(o)+4] == 116 && (s)[(o)+5] == 115 && (s)[(o)+6] == 47)
#define FEMU_UI_FILE(s,n,o) (FEMU_UI_ASSETS(s,n,o) || ((s)[o] == 46) || (_forall(size_t k, (o) <= k && k < (n) ==> (s)[k] != 47) && _exists(size_t j, (o) <= j && j < (n) && (s)[j] == 46)))

/* Reserve assets, hidden paths and dotted root files. Nested IDs can contain dots. */
static inline bool femu_ui_file_only(_array const uint8_t *s, size_t n, size_t off)
  _requires(off < n && n <= s._length)
  _ensures(return == FEMU_UI_FILE(s,n,off))
{
  if (FEMU_UI_ASSETS(s,n,off) || s[off] == '.') return true;
  bool dot = false;
  size_t i = off;
  while (i < n)
    _invariant(off <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t k, off <= k && k < i ==> s[k] != 47))
    _invariant(dot == _exists(size_t j, off <= j && j < i && s[j] == 46))
    _decreases(n - i)
  {
    if (s[i] == '/') return false;
    if (s[i] == '.') dot = true;
    i++;
  }
  return dot;
}

#endif
