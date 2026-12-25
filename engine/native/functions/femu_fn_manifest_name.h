#ifndef FEMU_FN_MANIFEST_NAME_H
#define FEMU_FN_MANIFEST_NAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FN_NAME_BYTE(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 45 || (c) == 95)

/* A function name of a manifest: not empty, and only ASCII letters, digits, `-` and `_`. */
static inline bool femu_fn_manifest_name_ok(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && _forall(size_t j, j < n ==> FEMU_FN_NAME_BYTE(s[j]))))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FN_NAME_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_')) return false;
    i++;
  }
  return true;
}

#endif
