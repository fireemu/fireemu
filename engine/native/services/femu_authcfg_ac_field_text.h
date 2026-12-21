#ifndef FEMU_AUTHCFG_AC_FIELD_TEXT_H
#define FEMU_AUTHCFG_AC_FIELD_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* One error per section field, shared by type and value validation. */
static inline const char *femu_authcfg_ac_field_error(uint32_t field)
  _ensures(field == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 110y :: 97y :: 98y :: 108y :: 101y :: 100y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 97y :: 32y :: 98y :: 111y :: 111y :: 108y :: 101y :: 97y :: 110y :: 0y :: []))))
  _ensures(field == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 83y :: 105y :: 103y :: 110y :: 105y :: 110y :: 103y :: 32y :: 115y :: 117y :: 112y :: 112y :: 111y :: 114y :: 116y :: 115y :: 32y :: 111y :: 110y :: 108y :: 121y :: 32y :: 34y :: 105y :: 110y :: 115y :: 116y :: 97y :: 110y :: 99y :: 101y :: 45y :: 114y :: 115y :: 97y :: 34y :: 0y :: []))))
  _ensures(field == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 84y :: 116y :: 108y :: 83y :: 101y :: 99y :: 111y :: 110y :: 100y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 97y :: 110y :: 32y :: 105y :: 110y :: 116y :: 101y :: 103y :: 101y :: 114y :: 32y :: 102y :: 114y :: 111y :: 109y :: 32y :: 49y :: 56y :: 48y :: 48y :: 32y :: 116y :: 111y :: 32y :: 54y :: 48y :: 52y :: 56y :: 48y :: 48y :: 0y :: []))))
  _ensures(field == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 98y :: 117y :: 103y :: 84y :: 111y :: 107y :: 101y :: 110y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 34y :: 97y :: 110y :: 121y :: 34y :: 32y :: 111y :: 114y :: 32y :: 34y :: 114y :: 101y :: 103y :: 105y :: 115y :: 116y :: 101y :: 114y :: 101y :: 100y :: 34y :: 0y :: []))))
  _ensures(field == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 116y :: 111y :: 114y :: 97y :: 103y :: 101y :: 83y :: 101y :: 114y :: 118y :: 101y :: 114y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 34y :: 108y :: 111y :: 111y :: 112y :: 98y :: 97y :: 99y :: 107y :: 34y :: 32y :: 111y :: 114y :: 32y :: 34y :: 99y :: 97y :: 112y :: 97y :: 98y :: 105y :: 108y :: 105y :: 116y :: 121y :: 34y :: 0y :: []))))
  _ensures(field == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 101y :: 114y :: 118y :: 105y :: 99y :: 101y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 97y :: 110y :: 32y :: 111y :: 98y :: 106y :: 101y :: 99y :: 116y :: 0y :: []))))
  _ensures(field == 7 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 112y :: 112y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 97y :: 110y :: 32y :: 97y :: 114y :: 114y :: 97y :: 121y :: 0y :: []))))
  _ensures((field != 1 && field != 2 && field != 3 && field != 4 && field != 5 && field != 6 && field != 7) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 32y :: 107y :: 101y :: 121y :: 0y :: []))))
{
  if (field == 1U) return "enabled must be a boolean";
  if (field == 2U) return "tokenSigning supports only \"instance-rsa\"";
  if (field == 3U) return "tokenTtlSeconds must be an integer from 1800 to 604800";
  if (field == 4U) return "debugTokens must be \"any\" or \"registered\"";
  if (field == 5U) return "storageServerRequests must be \"loopback\" or \"capability\"";
  if (field == 6U) return "services must be an object";
  if (field == 7U) return "apps must be an array";
  return "unknown key";
}

#endif
