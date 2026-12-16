#ifndef FEMU_CLI_RELOAD_H
#define FEMU_CLI_RELOAD_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_reload_stable(bool same_time, bool same_length, bool same_digest)
  _ensures(return == (same_time && same_length && same_digest))
{
  return same_time && same_length && same_digest;
}

static inline bool femu_reload_warn(bool failed, bool same_reason)
  _ensures(return == (failed && !same_reason))
{
  return failed && !same_reason;
}

static inline uint32_t femu_reload_delay(uint32_t previous, bool repeated)
  _requires(previous <= 8000)
  _requires(!repeated || previous >= 750)
  _ensures(return >= 750 && return <= 8000)
  _ensures(repeated || return == 750)
  _ensures(!repeated || previous >= 4000 || return == previous * 2)
  _ensures(!repeated || previous < 4000 || return == 8000)
{
  if (!repeated) return 750U;
  return previous >= 4000U ? 8000U : previous * 2U;
}

#endif
