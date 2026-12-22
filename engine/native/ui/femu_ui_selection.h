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

/* The control plane also serves selected Auth routes when there is no shared data listener. */
static inline bool femu_ui_auth_uses_control(bool auth_disabled, uint16_t data_port)
  _ensures(return == (!auth_disabled && data_port == 0))
{
  return !auth_disabled && data_port == 0U;
}

/* Listing is read-only, rules can be replaced, and data also admits partial writes and deletion. */
static inline bool femu_ui_database_method(bool listing, bool rules, bool get, bool put, bool patch_or_delete)
  _ensures(return == (get || (!listing && (put || (!rules && patch_or_delete)))))
{
  if (get) return true;
  if (listing) return false;
  if (put) return true;
  return !rules && patch_or_delete;
}

#endif
