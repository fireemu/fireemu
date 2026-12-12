#ifndef FEMU_PS_CLOCK_POLL_H
#define FEMU_PS_CLOCK_POLL_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A shared-clock change wakes delivery even when the next wall-clock poll is still in the future. */
static inline bool femu_ps_clock_poll_due(bool stale, uint64_t now, uint64_t next)
  _ensures(return == (stale || now >= next))
{
  return stale || now >= next;
}

#endif
