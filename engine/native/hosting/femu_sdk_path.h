#ifndef FEMU_SDK_PATH_H
#define FEMU_SDK_PATH_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Stop at the separator or the first unsafe byte. A dot cannot start a component or follow a dot. */
#define SDK_BYTE(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 45 || (c) == 95)
#define SDK_SAFE(s,i) (SDK_BYTE(s[i]) || (s[i] == 46 && (i) > 0 && s[i - 1] != 46))
static inline size_t hosting_sdk_component(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t k, k < return ==> SDK_SAFE(s,k)))
  _ensures(return < n ==> !SDK_SAFE(s,return))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> SDK_SAFE(s,k)))
    _decreases(n - i)
  {
    if (!SDK_SAFE(s,i)) return i;
    i++;
  }
  return n;
}
#undef SDK_SAFE
#undef SDK_BYTE

/* Offset of the filename in version/filename, or n for a missing separator or invalid suffix. */
static inline size_t hosting_sdk_filename(_array const uint8_t *s, size_t n, size_t sep)
  _requires(n <= s._length && sep <= n)
  _ensures(return == ((sep > 0 && n - sep >= 5 && s[sep] == 47 && s[n-3] == 46 && s[n-2] == 106 && s[n-1] == 115) ? sep + 1 : n))
{
  if (sep == 0U || n - sep < 5U) return n;
  if (s[sep] != 47U || s[n-3] != 46U || s[n-2] != 106U || s[n-1] != 115U) return n;
  return sep + 1U;
}
#endif
