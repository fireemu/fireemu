#ifndef FEMU_FN_EVENT_FORMAT_H
#define FEMU_FN_EVENT_FORMAT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fn_event_binary(uint8_t generation, bool strict, bool standalone, bool runner_binary)
  _ensures(return == (generation == 2 && ((!standalone && strict) || (standalone && runner_binary))))
{
  return generation == 2U && ((!standalone && strict) || (standalone && runner_binary));
}

#endif
