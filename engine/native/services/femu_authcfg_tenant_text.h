#ifndef FEMU_AUTHCFG_TENANT_TEXT_H
#define FEMU_AUTHCFG_TENANT_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A masked edit records which optional object must be visible in subsequent replies. */
static inline const char *femu_authcfg_tenant_marker(bool privacy, bool client)
  _ensures(((privacy)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (95y :: 112y :: 114y :: 105y :: 118y :: 97y :: 99y :: 121y :: 87y :: 114y :: 105y :: 116y :: 116y :: 101y :: 110y :: 0y :: []))))
  _ensures((!(privacy) && (client)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (95y :: 99y :: 108y :: 105y :: 101y :: 110y :: 116y :: 87y :: 114y :: 105y :: 116y :: 116y :: 101y :: 110y :: 0y :: []))))
  _ensures((!(privacy) && !(client)) ==> return == NULL)
{
  if (privacy) return "_privacyWritten";
  if (client) return "_clientWritten";
  return NULL;
}

/* Reject a non-object entry before diagnosing its missing identifier. */
static inline const char *femu_authcfg_tenant_entry_error(bool object, bool id_string)
  _ensures(((!object)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 32y :: 116y :: 101y :: 110y :: 97y :: 110y :: 116y :: 32y :: 105y :: 115y :: 32y :: 97y :: 110y :: 32y :: 111y :: 98y :: 106y :: 101y :: 99y :: 116y :: 0y :: []))))
  _ensures((!(!object) && (!id_string)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 101y :: 110y :: 97y :: 110y :: 116y :: 73y :: 100y :: 32y :: 105y :: 115y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 100y :: 44y :: 32y :: 97y :: 32y :: 115y :: 116y :: 114y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures((!(!object) && !(!id_string)) ==> return == NULL)
{
  if (!object) return "a tenant is an object";
  if (!id_string) return "tenantId is required, a string";
  return NULL;
}

/* The wire order of the tenant switches preceding the hash configuration. */
static inline const char *femu_authcfg_tenant_switch(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 108y :: 108y :: 111y :: 119y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 83y :: 105y :: 103y :: 110y :: 117y :: 112y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 110y :: 97y :: 98y :: 108y :: 101y :: 69y :: 109y :: 97y :: 105y :: 108y :: 76y :: 105y :: 110y :: 107y :: 83y :: 105y :: 103y :: 110y :: 105y :: 110y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 105y :: 115y :: 97y :: 98y :: 108y :: 101y :: 65y :: 117y :: 116y :: 104y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2) ==> return == NULL)
{
  if (index == 0U) return "allowPasswordSignup";
  if (index == 1U) return "enableEmailLinkSignin";
  if (index == 2U) return "disableAuth";
  return NULL;
}

/* A written false privacy switch leaves an empty object on the wire. */
static inline const char *femu_authcfg_privacy_text(bool enabled)
  _ensures(((enabled)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 34y :: 101y :: 110y :: 97y :: 98y :: 108y :: 101y :: 73y :: 109y :: 112y :: 114y :: 111y :: 118y :: 101y :: 100y :: 69y :: 109y :: 97y :: 105y :: 108y :: 80y :: 114y :: 105y :: 118y :: 97y :: 99y :: 121y :: 34y :: 58y :: 116y :: 114y :: 117y :: 101y :: 125y :: 0y :: []))))
  _ensures((!(enabled)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 125y :: 0y :: []))))
{
  if (enabled) return "{\"enableImprovedEmailPrivacy\":true}";
  return "{}";
}

#endif
