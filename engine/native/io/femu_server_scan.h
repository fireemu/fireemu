#ifndef FEMU_SERVER_SCAN_H
#define FEMU_SERVER_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_HDR_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))

static inline size_t hdr_name_prefix(_array const uint8_t *name, _array const uint8_t *lower, size_t len)
  _requires(len <= name._length && len <= lower._length)
  _ensures(return <= len)
  _ensures(return < len ==> FEMU_HDR_LOWER(name[return]) != lower[return])
  _ensures(_forall(size_t j, j < return ==> FEMU_HDR_LOWER(name[j]) == lower[j]))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && len <= lower._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_HDR_LOWER(name[j]) == lower[j]))
    _decreases(len - i)
  {
    uint8_t c = name[i];
    if (c >= 65U && c <= 90U) c = (uint8_t)(c + 32U);
    if (c != lower[i]) return i;
    i++;
  }
  return i;
}

#endif
