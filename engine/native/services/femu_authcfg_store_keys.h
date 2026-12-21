#ifndef FEMU_AUTHCFG_STORE_KEYS_H
#define FEMU_AUTHCFG_STORE_KEYS_H

#include <stddef.h>
#include "pal.h"

/* Definitions for femu_auth_config.c. An account wipe preserves exactly these three configuration records. */
#define FEMU_AUTHCFG_PROJECT_KEY "cfg/project"
#define FEMU_AUTHCFG_MFA_KEY "cfg/mfa"
#define FEMU_AUTHCFG_DOCUMENT_KEY "cfg/doc"

size_t auth_config_store_key_count(void)
  _ensures(return == 3)
{
  return 3U;
}

/* The order used when copying settings across an account wipe. */
const char *auth_config_store_key_at(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 102y :: 103y :: 47y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 102y :: 103y :: 47y :: 109y :: 102y :: 97y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 102y :: 103y :: 47y :: 100y :: 111y :: 99y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2) ==> return == NULL)
{
  if (index == 0U) return FEMU_AUTHCFG_PROJECT_KEY;
  if (index == 1U) return FEMU_AUTHCFG_MFA_KEY;
  if (index == 2U) return FEMU_AUTHCFG_DOCUMENT_KEY;
  return NULL;
}

#endif
