#ifndef FEMU_DX_H
#define FEMU_DX_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Keep the conventional path for missing-environment diagnostics. */
static inline bool femu_dx_hidden_venv(bool conventional, bool hidden)
  _ensures(return == (!conventional && hidden))
{
  return !conventional && hidden;
}

/* The task clock uses unsigned nanoseconds. Zero denotes no future deadline. */
static inline bool femu_dx_earlier(uint32_t reason, uint64_t hi, uint64_t lo, uint64_t best_hi, uint64_t best_lo)
  _ensures(return == ((reason == 2 || reason == 3) && (hi != 0 || lo != 0) &&
                      ((best_hi == 0 && best_lo == 0) || hi < best_hi || (hi == best_hi && lo < best_lo))))
{
  if (reason != 2U && reason != 3U) return false;
  if (hi == 0U && lo == 0U) return false;
  return (best_hi == 0U && best_lo == 0U) || hi < best_hi || (hi == best_hi && lo < best_lo);
}

/* Divide in base 2^32 so rounding up also works beyond 2^64 nanoseconds. */
static inline uint64_t femu_dx_seconds(uint64_t hi, uint64_t lo)
  _requires(hi < 999999999)
  _requires(hi != 0 || lo != 0)
  _ensures((_specint)return == ((_specint)hi * 18446744073709551616 + (_specint)lo + 999999999) / 1000000000)
{
  uint64_t upper = hi * 4294967296U + lo / 4294967296U;
  uint64_t lower = (upper % 1000000000U) * 4294967296U + lo % 4294967296U;
  return (upper / 1000000000U) * 4294967296U + (lower + 999999999U) / 1000000000U;
}

/* State 1 follows the word version. State 2 completes the call prefix. */
static inline uint32_t femu_dx_rc_step(uint32_t prev, bool version, bool open)
  _requires(prev <= 1)
  _ensures(return == (prev == 1 && open ? 2 : version ? 1 : 0))
{
  if (prev == 1U && open) return 2U;
  return version ? 1U : 0U;
}
#endif
