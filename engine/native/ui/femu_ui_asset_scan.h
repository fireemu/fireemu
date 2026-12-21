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

#define FEMU_UI_DOTTED(s, n) _exists(size_t j, j < (n) && (s)[j] == 46 && _forall(size_t k, j < k && k < (n) ==> (s)[k] != 47))

/* Only a dot in the final component suppresses the single-page app fallback. */
static inline bool femu_ui_last_dotted(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_UI_DOTTED(s, n))
{
  size_t i = n;
  while (i > 0U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, i <= k && k < n ==> (s[k] != 47 && s[k] != 46)))
    _decreases(i)
  {
    i--;
    if (s[i] == '.') return true;
    if (s[i] == '/') return false;
  }
  return false;
}

#endif
