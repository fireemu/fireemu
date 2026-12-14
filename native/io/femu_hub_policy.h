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

/* A root-owned sticky parent is the sole exception for a shared directory. */
static inline bool femu_hub_trusted_directory(bool owner, bool shared, bool sticky_parent)
  _ensures(return == (owner && (!shared || sticky_parent)))
{
  return owner && (!shared || sticky_parent);
}

/* An empty staging ACL permits no entry, even a deny. */
static inline bool femu_hub_acl_entry_allowed(bool stage, bool deny, bool allow, bool trusted_user)
  _ensures(return == (!stage && (deny || (allow && trusted_user))))
{
  return !stage && (deny || (allow && trusted_user));
}

#endif
