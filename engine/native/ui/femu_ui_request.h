#ifndef FEMU_UI_REQUEST_H
#define FEMU_UI_REQUEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Include the trailing NUL in every successful allocation request. */
static inline bool femu_ui_output_size(size_t len, size_t add, size_t limit, _out size_t *need)
  _ensures(return == ((_specint)len + add + 1 <= limit))
  _ensures(return ==> (_specint)*need == (_specint)len + add + 1)
  _ensures(!return ==> *need == 0)
{
  *need = 0U;
  if (len >= limit || add >= limit - len) return false;
  *need = len + add + 1U;
  return true;
}

/* The first '=' splits the field. A bare key has equal == end. */
static inline size_t femu_ui_query_field(_array const uint8_t *p, size_t len, size_t off, _out size_t *equal)
  _requires(off <= len && len <= p._length)
  _ensures(off <= *equal && *equal <= return && return <= len)
  _ensures(return == len || p[return] == 38)
  _ensures(*equal == return || p[*equal] == 61)
  _ensures(_forall(size_t j, (off <= j && j < return) ==> p[j] != 38))
  _ensures(_forall(size_t j, (off <= j && j < *equal) ==> p[j] != 61))
{
  size_t i = off;
  size_t cut = off;
  *equal = off;
  while (i < len)
    _invariant(off <= cut && cut <= i && i <= len && len <= p._length)
    _invariant(cut == i || p[cut] == 61)
    _invariant(_forall(size_t j, (off <= j && j < i) ==> p[j] != 38))
    _invariant(_forall(size_t j, (off <= j && j < cut) ==> p[j] != 61))
    _decreases(len - i)
  {
    uint8_t c = p[i];
    if (c == '&') {
      *equal = cut;
      return i;
    }
    if (cut == i && c != '=') ++cut;
    ++i;
  }
  *equal = cut;
  return i;
}

static inline size_t femu_ui_literal_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return == n || s[return] < 32 || s[return] == 34 || s[return] == 92)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] >= 32 && s[j] != 34 && s[j] != 92)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] >= 32 && s[j] != 34 && s[j] != 92)))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (c < 32U || c == '"' || c == '\\') return i;
    ++i;
  }
  return i;
}

#endif
