#ifndef FEMU_AUTHCFG_CONFIG_TEXT_H
#define FEMU_AUTHCFG_CONFIG_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The CLI explains a malformed shape. The Admin API uses its standard invalid-argument envelope. */
static inline const char *femu_authcfg_mfa_error_text(uint32_t reason, bool cli)
  _ensures(((reason == 3 && cli)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 104y :: 101y :: 32y :: 118y :: 97y :: 108y :: 117y :: 101y :: 32y :: 105y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 97y :: 110y :: 32y :: 73y :: 100y :: 101y :: 110y :: 116y :: 105y :: 116y :: 121y :: 32y :: 80y :: 108y :: 97y :: 116y :: 102y :: 111y :: 114y :: 109y :: 32y :: 109y :: 102y :: 97y :: 32y :: 99y :: 111y :: 110y :: 102y :: 105y :: 103y :: 32y :: 40y :: 115y :: 116y :: 97y :: 116y :: 101y :: 44y :: 32y :: 101y :: 110y :: 97y :: 98y :: 108y :: 101y :: 100y :: 80y :: 114y :: 111y :: 118y :: 105y :: 100y :: 101y :: 114y :: 115y :: 44y :: 32y :: 112y :: 114y :: 111y :: 118y :: 105y :: 100y :: 101y :: 114y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 115y :: 41y :: 0y :: []))))
  _ensures((!(reason == 3 && cli) && (reason == 3)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 82y :: 71y :: 85y :: 77y :: 69y :: 78y :: 84y :: 0y :: []))))
  _ensures((!(reason == 3 && cli) && !(reason == 3) && (reason == 2)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 68y :: 74y :: 65y :: 67y :: 69y :: 78y :: 84y :: 95y :: 73y :: 78y :: 84y :: 69y :: 82y :: 86y :: 65y :: 76y :: 95y :: 82y :: 65y :: 78y :: 71y :: 69y :: 32y :: 58y :: 32y :: 65y :: 108y :: 108y :: 111y :: 119y :: 101y :: 100y :: 32y :: 110y :: 117y :: 109y :: 98y :: 101y :: 114y :: 32y :: 111y :: 102y :: 32y :: 97y :: 100y :: 106y :: 97y :: 99y :: 101y :: 110y :: 116y :: 32y :: 105y :: 110y :: 116y :: 101y :: 114y :: 118y :: 97y :: 108y :: 115y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 98y :: 101y :: 32y :: 98y :: 101y :: 116y :: 119y :: 101y :: 101y :: 110y :: 32y :: 48y :: 32y :: 97y :: 110y :: 100y :: 32y :: 49y :: 48y :: 44y :: 32y :: 105y :: 110y :: 99y :: 108y :: 117y :: 115y :: 105y :: 118y :: 101y :: 0y :: []))))
  _ensures((!(reason == 3 && cli) && !(reason == 3) && !(reason == 2)) ==> return == NULL)
{
  if (reason == 3 && cli) return "the value is not an Identity Platform mfa config (state, enabledProviders, providerConfigs)";
  if (reason == 3) return "INVALID_ARGUMENT";
  if (reason == 2) return "INVALID_ADJACENT_INTERVAL_RANGE : Allowed number of adjacent intervals must be between 0 and 10, inclusive";
  return NULL;
}

/* Names for the three stored quota modes. Other values are not modes. */
static inline const char *femu_authcfg_quota_mode_text(uint32_t mode)
  _ensures(mode == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 102y :: 102y :: 0y :: []))))
  _ensures(mode == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 98y :: 115y :: 101y :: 114y :: 118y :: 101y :: 0y :: []))))
  _ensures(mode == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 0y :: []))))
  _ensures((mode != 0 && mode != 1 && mode != 2) ==> return == NULL)
{
  if (mode == 0U) return "off";
  if (mode == 1U) return "observe";
  if (mode == 2U) return "enforce";
  return NULL;
}

#endif
