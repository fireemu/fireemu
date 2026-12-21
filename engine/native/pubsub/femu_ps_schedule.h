#ifndef FEMU_PS_SCHEDULE_H
#define FEMU_PS_SCHEDULE_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_PS_SCHEDULE_NONE 0U
#define FEMU_PS_SCHEDULE_REGIONAL 1U
#define FEMU_PS_SCHEDULE_EMULATOR 2U

/* Strict first-generation jobs publish to a regional topic. Strict second-generation jobs use HTTP. */
static inline uint8_t femu_ps_schedule_resources(bool strict, uint8_t generation)
  _ensures((return == 0) == (strict && generation != 1))
  _ensures((return == 1) == (strict && generation == 1))
  _ensures((return == 2) == !strict)
{
  if (!strict) return FEMU_PS_SCHEDULE_EMULATOR;
  return generation == 1U ? FEMU_PS_SCHEDULE_REGIONAL : FEMU_PS_SCHEDULE_NONE;
}
#endif
