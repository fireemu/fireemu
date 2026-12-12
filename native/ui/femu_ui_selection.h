#ifndef FEMU_UI_SELECTION_H
#define FEMU_UI_SELECTION_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Only embedded Storage can fall back to a shared listener. Zero means there is no address to publish. */
static inline uint16_t femu_ui_service_port(bool selected, uint16_t dedicated, uint16_t shared)
  _ensures(!selected ==> return == 0)
  _ensures(selected ==> return == (dedicated != 0 ? dedicated : shared))
{
  if (!selected) return 0U;
  return dedicated != 0U ? dedicated : shared;
}

#endif
