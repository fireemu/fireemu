#ifndef FEMU_REFERER_H
#define FEMU_REFERER_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* The origin validator checks scheme, authority and port. Restrict numeric IPv4 to 127.0.0.1. */
static inline size_t srv_referer_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(n < 8 ==> return == 0)
  _ensures(return != 0 ==> (return >= 8 && (return == n || s[return] == 47)))
  _ensures(_forall(size_t j, 8 <= j && j < return ==> s[j] != 47))
{
  if (n < 8U) return 0U;
  size_t i = 8U;
  while (i < n)
    _invariant(8 <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, 8 <= j && j < i ==> s[j] != 47))
    _decreases(n - i)
  {
    if (s[i] == '/') return i;
    i++;
  }
  return n;
}

#define SRV_REF_HOST(s,n,i) ((s)[i] != 49 || (n - (i) >= 9 && (s)[(i)+4] == 48 && (s)[(i)+5] == 46 && (s)[(i)+6] == 48 && (s)[(i)+7] == 46 && (s)[(i)+8] == 49 && (n - (i) == 9 || (s)[(i)+9] == 58)))
static inline bool srv_referer_host(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 8 && ((s[4] == 58 && SRV_REF_HOST(s,n,7)) || (s[4] != 58 && SRV_REF_HOST(s,n,8)))))
{
  if (n <= 8U) return false;
  if (s[4] == ':') return SRV_REF_HOST(s,n,7);
  return SRV_REF_HOST(s,n,8);
}

#endif
