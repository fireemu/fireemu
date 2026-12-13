#ifndef FEMU_EVENTS_CONFIG_H
#define FEMU_EVENTS_CONFIG_H

#include <stdint.h>

#include "pal.h"

/* Clamps `events.maxAttempts` into `[1, UINT32_MAX]`, matching Rust `config.rs:5580`:
 * `u32::try_from(n).unwrap_or(u32::MAX).max(1)`. */
static inline uint32_t femu_events_max_attempts_clamp(uint64_t raw)
  _ensures(return >= 1U)
  _ensures(raw == 0ULL ==> return == 1U)
  _ensures(raw >= 1ULL && raw <= 4294967295ULL ==> (uint64_t)return == raw)
  _ensures(raw > 4294967295ULL ==> return == 4294967295U)
{
  if (raw == 0ULL) return 1U;
  if (raw > 4294967295ULL) return 4294967295U;
  return (uint32_t)raw;
}

#endif
