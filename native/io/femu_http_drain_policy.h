#ifndef FEMU_HTTP_DRAIN_POLICY_H
#define FEMU_HTTP_DRAIN_POLICY_H

#include <stdint.h>
#include "pal.h"

/* The bytes consumed by one bounded drain step. */
static inline uint64_t femu_http_drain_take(uint64_t remaining, uint64_t available)
  _ensures(return <= remaining)
  _ensures(return <= available)
  _ensures(remaining <= available ==> return == remaining)
  _ensures(available < remaining ==> return == available)
{
  return remaining < available ? remaining : available;
}

#endif
