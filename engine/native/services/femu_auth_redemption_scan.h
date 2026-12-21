#ifndef FEMU_AUTH_REDEMPTION_SCAN_H
#define FEMU_AUTH_REDEMPTION_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A plain refresh token begins with the three-byte prefix and at least one payload byte. */
static inline size_t femu_auth_redemption_start(_array const uint8_t *bytes, size_t length)
  _requires(length <= bytes._length)
  _ensures(return == (length > 3 && bytes[0] == 114 && bytes[1] == 116 && bytes[2] == 46 ? 3 : 0))
  _ensures(return != 0 ==> return < length)
{
  if (length <= 3U) return 0U;
  return bytes[0] == 'r' && bytes[1] == 't' && bytes[2] == '.' ? 3U : 0U;
}

/* Split at the first dot or the end. Result 1 continues, 0 refuses, 3 to 5 give the exact completed field count. */
static inline uint32_t femu_auth_redemption_field(bool strict, uint32_t part, size_t start, size_t end, size_t length,
                                                 _out size_t *next, _out size_t *width)
  _requires(start <= end && end <= length && part < 5)
  _ensures((_specint)*width == (_specint)end - (_specint)start)
  _ensures((_specint)*next == (end < length ? (_specint)end + 1 : (_specint)length))
  _ensures(end < length ==> return == (part < (strict ? 4 : 2) ? 1 : 0))
  _ensures(end == length ==> return == (strict ? (part == 3 ? 4 : (part == 4 ? 5 : 0)) : (part == 2 ? 3 : 0)))
  _ensures(return == 1 ==> (*next > start && *next <= length && part < 4))
  _ensures(return > 1 ==> (return == part + 1 && return <= 5 && end == length))
{
  *width = end - start;
  *next = length;
  if (end < length) {
    *next = end + 1U;
    return part < (strict ? 4U : 2U) ? 1U : 0U;
  }
  if (!strict) return part == 2U ? 3U : 0U;
  if (part == 3U) return 4U;
  return part == 4U ? 5U : 0U;
}

#endif
