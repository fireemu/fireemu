#ifndef FEMU_AUTHCFG_CLIENT_TEXT_H
#define FEMU_AUTHCFG_CLIENT_TEXT_H

#include <stddef.h>
#include "pal.h"

/* The two stored enforcement fields in client response order. */
static inline const char *femu_authcfg_enforcement_key(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 109y :: 97y :: 105y :: 108y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 69y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 83y :: 116y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 104y :: 111y :: 110y :: 101y :: 69y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 83y :: 116y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures((index != 0 && index != 1) ==> return == NULL)
{
  if (index == 0U) return "emailPasswordEnforcementState";
  if (index == 1U) return "phoneEnforcementState";
  return NULL;
}

/* The public provider name paired with each enforcement field. */
static inline const char *femu_authcfg_provider_name(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (69y :: 77y :: 65y :: 73y :: 76y :: 95y :: 80y :: 65y :: 83y :: 83y :: 87y :: 79y :: 82y :: 68y :: 95y :: 80y :: 82y :: 79y :: 86y :: 73y :: 68y :: 69y :: 82y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 72y :: 79y :: 78y :: 69y :: 95y :: 80y :: 82y :: 79y :: 86y :: 73y :: 68y :: 69y :: 82y :: 0y :: []))))
  _ensures((index != 0 && index != 1) ==> return == NULL)
{
  if (index == 0U) return "EMAIL_PASSWORD_PROVIDER";
  if (index == 1U) return "PHONE_PROVIDER";
  return NULL;
}

#endif
