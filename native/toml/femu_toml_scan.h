#ifndef FEMU_TOML_SCAN_H
#define FEMU_TOML_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_TOML_KEY_BYTE(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 95 || (c) == 45)

static inline size_t femu_toml_key_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (!FEMU_TOML_KEY_BYTE(s[return])))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (FEMU_TOML_KEY_BYTE(s[j]))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (FEMU_TOML_KEY_BYTE(s[j]))))
    _decreases(n - i)
  {
    if (!FEMU_TOML_KEY_BYTE(s[i])) return i;
    i++;
  }
  return i;
}

static inline int hex_value(uint8_t ch)
  _ensures(return == ((ch >= 48 && ch <= 57) ? ch - 48 : ((ch >= 97 && ch <= 102) ? ch - 87 : ((ch >= 65 && ch <= 70) ? ch - 55 : -1))))
{
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

#endif
