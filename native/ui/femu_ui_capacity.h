#ifndef FEMU_UI_CAPACITY_H
#define FEMU_UI_CAPACITY_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

/* Include one probe byte so that EOF and a response above the limit remain distinguishable. */
static inline uint64_t femu_ui_receive_capacity(uint64_t current, uint64_t limit)
  _requires(current <= limit && limit < 18446744073709551615)
  _ensures(current < return && return <= limit + 1)
  _ensures(current == 0 ==> return == (limit < 65536 ? limit + 1 : 65536))
  _ensures(current > 0 ==> return == (current > limit - current ? limit + 1 : current * 2))
{
  uint64_t max = limit + 1U;
  if (current == 0U) return max < 65536U ? max : 65536U;
  if (current > limit - current) return max;
  return current * 2U;
}

/* Reserve the parser's initial block even when discovery has no answer. */
static inline uint64_t femu_ui_config_capacity(uint64_t body, uint64_t limit)
  _requires(limit >= 65536)
  _ensures(return <= limit)
  _ensures(return == (body <= (limit - 65536) / 8 ? body * 8 + 65536 : 0))
{
  if (body > (limit - 65536U) / 8U) return 0U;
  return body * 8U + 65536U;
}

/* The owned query includes its terminator. Only the database continuation retains a body. */
static inline uint64_t femu_ui_service_capacity(uint64_t base, uint64_t query, uint64_t body, bool ps, uint64_t limit)
  _requires(base <= limit)
  _ensures(return <= limit)
  _ensures((return == 0) == (query >= limit - base || (!ps && body > limit - base - query - 1)))
  _ensures(return != 0 ==> return == base + query + 1 + (ps ? 0 : body))
{
  if (query >= limit - base) return 0U;
  uint64_t size = base + query + 1U;
  if (ps) return size;
  if (body > limit - size) return 0U;
  return size + body;
}

/* Each complete quartet emits three bytes. Ignored padding and whitespace can only reduce the count. */
static inline uint64_t femu_ui_decode_capacity(uint64_t n)
  _requires(n <= 18446744073709551614)
  _ensures(return == (n / 4) * 3 + ((n % 4) * 6) / 8 + 1)
  _ensures(return > 0 && return <= n + 1)
{
  return (n / 4U) * 3U + ((n % 4U) * 6U) / 8U + 1U;
}

#endif
