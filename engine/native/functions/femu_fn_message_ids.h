#ifndef FEMU_FN_MESSAGE_IDS_H
#define FEMU_FN_MESSAGE_IDS_H
#include <stdint.h>
#include "pal.h"

/* The broker and Functions each use half of the ten-trillion counter space. */
static inline uint64_t femu_fn_message_advance(uint64_t position, uint64_t step)
  _requires(position < 5000000000000ULL && step < 5000000000000ULL)
  _ensures(return < 5000000000000ULL)
  _ensures(return == (position + step) % 5000000000000ULL)
{
  uint64_t next = position + step;
  if (next >= 5000000000000ULL) return next - 5000000000000ULL;
  return next;
}

static inline uint64_t femu_fn_message_counter(uint64_t position)
  _requires(position < 5000000000000ULL)
  _ensures(return == position + 5000000000001ULL)
  _ensures(return > 5000000000000ULL && return <= 10000000000000ULL)
{
  return position + 5000000000001ULL;
}
#endif
