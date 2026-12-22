#ifndef FEMU_EVENTARC_REGISTRY_IMPL_H
#define FEMU_EVENTARC_REGISTRY_IMPL_H

/* Included by femu_eventarc.c. Registry initialization does not need the parser or channel store. */
#include <string.h>
#include "femu_eventarc.h"

_Static_assert(FEMU_EA_MAX_REGISTERED_TRIGGERS == 4096U && FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES == 16777216U,
               "registry limits match the initialization contract");

void femu_ea_registry_init(_out femu_ea_registry_t *reg, size_t max_count, size_t max_bytes)
{
  memset(reg, 0, sizeof(*reg));
  reg->max_count = max_count == 0U ? FEMU_EA_MAX_REGISTERED_TRIGGERS : max_count;
  reg->max_bytes = max_bytes == 0U ? (size_t)FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES : max_bytes;
}

#endif
