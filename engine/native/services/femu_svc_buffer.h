#ifndef FEMU_SVC_BUFFER_H
#define FEMU_SVC_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* 0 refuses, 1 succeeds without touching memory, 2 copies in place and 3 grows first. */
static inline uint32_t femu_svc_append_action(bool failed, uint64_t used, uint64_t capacity, uint64_t extra, uint64_t limit)
  _ensures(return == (failed ? 0 : extra == 0 ? 1 : (_specint)used + extra > limit ? 0 :
                      (_specint)used + extra <= capacity ? 2 : 3))
  _ensures(return >= 2 ==> ((_specint)used + extra <= limit && extra != 0))
{
  if (failed) return 0U;
  if (extra == 0U) return 1U;
  if (used > limit || extra > limit - used) return 0U;
  return used + extra <= capacity ? 2U : 3U;
}

_include_pulse(SvcGrowth,
  let rec target (c n m: nat) : Tot nat (decreases (if n > c then n - c else 0)) =
    if c = 0 || n <= c then c
    else if 2 * c > m then n
    else target (2 * c) n m
)
#define FEMU_SVC_TARGET(c, n, m) ((_specint)_inline_pulse(SvcGrowth.target ($((_specint)(c))) (UInt64.v $(n)) (UInt64.v $(m))))

/* The first doubling that fits, with an exact-size fallback before the next doubling would overflow. */
static inline uint64_t femu_svc_grow(uint64_t capacity, uint64_t need, uint64_t limit)
  _requires(capacity < need && need <= limit && limit >= 256)
  _ensures(need <= return && return <= limit)
  _ensures((_specint)return == FEMU_SVC_TARGET(capacity == 0 ? 256 : capacity, need, limit))
{
  uint64_t cap = capacity == 0U ? 256U : capacity;
  while (cap < need)
    _invariant(0 < cap && cap <= limit && need <= limit)
    _invariant(FEMU_SVC_TARGET(cap, need, limit) == FEMU_SVC_TARGET(capacity == 0 ? 256 : capacity, need, limit))
    _decreases(need - cap)
  {
    if (cap > limit / 2U) return need;
    cap *= 2U;
  }
  return cap;
}

static inline uint64_t femu_svc_finish_size(bool failed, uint64_t used, uint64_t limit)
  _ensures((_specint)return == (failed || used >= limit ? 0 : (_specint)used + 1))
{
  if (failed || used >= limit) return 0U;
  return used + 1U;
}

/* Use the compact initial buffer when even the worst-case escaped string fits. */
static inline uint64_t femu_svc_escape_capacity(uint64_t size, uint64_t limit)
  _ensures((_specint)return == ((_specint)size * 3 + 8 <= limit ? (_specint)size * 3 + 8 : 0))
{
  if (limit < 8U || size > (limit - 8U) / 3U) return 0U;
  return size * 3U + 8U;
}

/* A draw outside the four complete alphabet cycles has no character. */
static inline uint8_t femu_svc_auto_char(uint8_t draw)
  _ensures((_specint)return == (draw >= 248 ? 0 : (_specint)draw % 62 +
                                (draw % 62 < 26 ? 65 : draw % 62 < 52 ? 71 : -4)))
{
  if (draw >= 248U) return 0U;
  uint32_t index = draw % 62U;
  if (index < 26U) return (uint8_t)(index + 65U);
  if (index < 52U) return (uint8_t)(index + 71U);
  return (uint8_t)(index - 4U);
}

static inline uint8_t femu_svc_uuid_octet(uint8_t draw, uint32_t offset)
  _ensures((_specint)return == (offset == 6 ? (_specint)draw % 16 + 64 : offset == 8 ? (_specint)draw % 64 + 128 : (_specint)draw))
{
  if (offset == 6U) return (uint8_t)(64U + draw % 16U);
  if (offset == 8U) return (uint8_t)(128U + draw % 64U);
  return draw;
}

/* Convert the signed remainder of truncating division to a nanosecond field and its seconds correction. */
static inline uint32_t femu_svc_time_remainder(int32_t remainder, _out int32_t *carry)
  _requires(-1000000000 < remainder && remainder < 1000000000)
  _ensures(return < 1000000000 && *carry == (remainder < 0 ? -1 : 0))
  _ensures((_specint)remainder == (_specint)*carry * 1000000000 + return)
{
  *carry = remainder < 0 ? -1 : 0;
  if (remainder < 0) return (uint32_t)(remainder + 1000000000);
  return (uint32_t)remainder;
}

#endif
