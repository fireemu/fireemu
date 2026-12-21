#ifndef FEMU_AUTH_SAML_VERIFY_RULES_H
#define FEMU_AUTH_SAML_VERIFY_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool saml_size_ok(size_t encoded, size_t decoded)
  _ensures(return == (encoded > 0 && encoded <= 349528 && decoded > 0 && decoded <= 262144))
{
  return encoded > 0U && encoded <= 349528U && decoded > 0U && decoded <= 262144U;
}

static inline bool saml_space(uint8_t b)
  _ensures(return == (b == 32 || b == 9 || b == 10 || b == 13))
{
  return b == 32U || b == 9U || b == 10U || b == 13U;
}

static inline bool saml_live(int64_t expiry, int64_t now, bool occupied)
  _ensures(return == (occupied && now < expiry))
{
  return occupied && now < expiry;
}

static inline int64_t saml_expiry(int64_t now)
  _ensures(return == (now > 9223372036854772207 ? 9223372036854775807 : now + 3600))
{
  if (now > INT64_MAX - 3600) return INT64_MAX;
  return now + 3600;
}

static inline uint32_t saml_selection(bool response, bool assertion, bool anywhere)
  _ensures(return == (assertion ? 1 : (response ? 2 : (anywhere ? 3 : 4))))
{
  if (assertion) return 1U;
  if (response) return 2U;
  if (anywhere) return 3U;
  return 4U;
}

static inline uint32_t saml_bits(bool a, bool b, bool c, bool d)
  _ensures(return == (a ? 160 : (b ? 256 : (c ? 384 : (d ? 512 : 0)))))
{
  if (a) return 160U;
  if (b) return 256U;
  if (c) return 384U;
  if (d) return 512U;
  return 0U;
}

static inline bool saml_methods(bool enveloped, bool exclusive, uint32_t digest, uint32_t signature)
  _ensures(return == (enveloped && exclusive && digest != 0 && signature != 0))
{
  return enveloped && exclusive && digest != 0U && signature != 0U;
}

static inline bool saml_config_text(_array const uint8_t *p, size_t n)
  _requires(p._length == n)
  _ensures(return == (_forall(size_t k, k < n ==> p[k] != 0)))
{
  size_t i = 0;
  while (i < n)
    _invariant(i <= n)
    _invariant(_forall(size_t j, j < i ==> p[j] != 0))
    _decreases(n - i)
  {
    if (!p[i]) return false;
    ++i;
  }
  return true;
}

static inline size_t saml_block_size(size_t remaining)
  _ensures(return == (remaining > 65535 ? 65535 : remaining))
  _ensures(return <= remaining && return <= 65535)
  _ensures(remaining == 0 || return > 0)
{
  if (remaining > 65535U) return 65535U;
  return remaining;
}
#endif


