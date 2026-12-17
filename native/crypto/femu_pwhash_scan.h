#ifndef FEMU_PWHASH_SCAN_H
#define FEMU_PWHASH_SCAN_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static uint64_t pw_rotr64(uint64_t x, unsigned n)
  _requires(n > 0 && n < 64)
  _ensures(return == ((x >> n) | (x << (64 - n))))
{
  return (x >> n) | (x << (64U - n));
}

static uint32_t pw_rotl32(uint32_t x, unsigned n)
  _requires(n > 0 && n < 32)
  _ensures(return == ((x << n) | (x >> (32 - n))))
{
  return (x << n) | (x >> (32U - n));
}

/* The value of one character of either alphabet, or 64. */
static uint32_t pw_base64_value(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 :
                      ((c >= 48 && c <= 57) ? c + 4 : ((c == 43 || c == 45) ? 62 : ((c == 47 || c == 95) ? 63 : 64))))))
{
  if (c >= 'A' && c <= 'Z') return (uint32_t)(c - 'A');
  if (c >= 'a' && c <= 'z') return 26U + (uint32_t)(c - 'a');
  if (c >= '0' && c <= '9') return 52U + (uint32_t)(c - '0');
  if (c == '+' || c == '-') return 62U;
  if (c == '/' || c == '_') return 63U;
  return 64U;
}

#endif
