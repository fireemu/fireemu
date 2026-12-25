#ifndef FEMU_AUTH_SESSION_COOKIE_H
#define FEMU_AUTH_SESSION_COOKIE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The default lifetime wins over saturation for infinities. Only case zero permits integer conversion. */
static inline uint32_t femu_auth_cookie_number(bool finite, bool zero, bool high, bool low)
  _ensures(return == (!finite || zero ? 1 : (high ? 2 : (low ? 3 : 0))))
  _ensures((return == 0) == (finite && !zero && !high && !low))
{
  if (!finite || zero) return 1U;
  if (high) return 2U;
  return low ? 3U : 0U;
}

/* Rewrite exactly iat, exp and iss. Longer names with the same prefix are ordinary claims. */
static inline bool femu_auth_cookie_rewrite(_array const uint8_t *name, size_t length)
  _requires(length <= name._length)
  _ensures(return == (length == 3 &&
    ((name[0] == 105 && name[1] == 97 && name[2] == 116) ||
     (name[0] == 101 && name[1] == 120 && name[2] == 112) ||
     (name[0] == 105 && name[1] == 115 && name[2] == 115))))
{
  if (length != 3U) return false;
  if (name[0] == 101U) return name[1] == 120U && name[2] == 112U;
  if (name[0] != 105U) return false;
  return (name[1] == 97U && name[2] == 116U) || (name[1] == 115U && name[2] == 115U);
}

/* Strict mode decodes a supplied lifetime before reading the token. Null and missing values use emulator defaults. */
static inline uint32_t femu_auth_cookie_decoding(bool strict, bool present, bool text, bool integer, bool parsed)
  _ensures(return == (!strict || !present ? 0 : ((!text && !integer) || !parsed ? 1 : 2)))
{
  if (!strict || !present) return 0U;
  return (!text && !integer) || !parsed ? 1U : 2U;
}

/* A missing or mistyped token takes precedence over an out-of-range lifetime. */
static inline uint32_t femu_auth_cookie_refusal(bool missing, bool text, int64_t lifetime, int64_t minimum, int64_t maximum)
  _ensures(return == (missing ? 1 : (!text ? 2 : (lifetime < minimum || lifetime > maximum ? 3 : 0))))
  _ensures(return == 0 ==> (!missing && text && minimum <= lifetime && lifetime <= maximum))
{
  if (missing) return 1U;
  if (!text) return 2U;
  return lifetime < minimum || lifetime > maximum ? 3U : 0U;
}

#endif
