#ifndef FEMU_HUB_POLICY_H
#define FEMU_HUB_POLICY_H

#include <stdbool.h>
#include "pal.h"

static inline bool femu_hub_best_effort(bool cli, bool daemon, bool firebase)
  _ensures(return == (!cli && !daemon && !firebase))
{
  return !(cli || daemon || firebase);
}

/* Export always requires a capability. Non-browser Functions clients may toggle without one. */
static inline bool femu_hub_requires_token(bool exporting, bool toggle, bool browser)
  _ensures(return == (exporting || (toggle && browser)))
{
  return exporting || (toggle && browser);
}

#endif
