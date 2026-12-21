#ifndef FEMU_PS_EVENT_BRIDGE_H
#define FEMU_PS_EVENT_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ps_stage_events(bool enabled, bool local, bool subscribed)
  _ensures(return == (enabled && local && subscribed))
{
  return enabled && local && subscribed;
}

/* Retain the function name, event type and topics/ subject with each delivery. */
static inline uint64_t femu_ps_event_metadata(uint32_t name, uint32_t type, uint32_t topic)
  _ensures(return == (uint64_t)name + (uint64_t)type + (uint64_t)topic + 7)
{
  return (uint64_t)name + (uint64_t)type + (uint64_t)topic + 7ULL;
}

#endif
