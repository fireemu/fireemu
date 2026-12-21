#ifndef FEMU_AUTHCFG_POLICY_TEXT_H
#define FEMU_AUTHCFG_POLICY_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An unspecified state is omitted in stored JSON and spelled out in the client response. */
static inline const char *femu_authcfg_policy_label(uint32_t state, bool client)
  _ensures(((state == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (69y :: 78y :: 70y :: 79y :: 82y :: 67y :: 69y :: 0y :: []))))
  _ensures((!(state == 1) && (state == 0)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 70y :: 70y :: 0y :: []))))
  _ensures((!(state == 1) && !(state == 0) && (client)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (69y :: 78y :: 70y :: 79y :: 82y :: 67y :: 69y :: 77y :: 69y :: 78y :: 84y :: 95y :: 83y :: 84y :: 65y :: 84y :: 69y :: 95y :: 85y :: 78y :: 83y :: 80y :: 69y :: 67y :: 73y :: 70y :: 73y :: 69y :: 68y :: 0y :: []))))
  _ensures((!(state == 1) && !(state == 0) && !(client) && (state == 2)) ==> return == NULL)
  _ensures((!(state == 1) && !(state == 0) && !(client) && !(state == 2)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 70y :: 70y :: 0y :: []))))
{
  if (state == 1) return "ENFORCE";
  if (state == 0) return "OFF";
  if (client) return "ENFORCEMENT_STATE_UNSPECIFIED";
  if (state == 2) return NULL;
  return "OFF";
}

/* The order and exact spellings of unmet character requirements. */
static inline const char *femu_authcfg_missing_requirement(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 99y :: 111y :: 110y :: 116y :: 97y :: 105y :: 110y :: 32y :: 97y :: 32y :: 108y :: 111y :: 119y :: 101y :: 114y :: 32y :: 99y :: 97y :: 115y :: 101y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 99y :: 111y :: 110y :: 116y :: 97y :: 105y :: 110y :: 32y :: 97y :: 110y :: 32y :: 117y :: 112y :: 112y :: 101y :: 114y :: 32y :: 99y :: 97y :: 115y :: 101y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 99y :: 111y :: 110y :: 116y :: 97y :: 105y :: 110y :: 32y :: 97y :: 32y :: 110y :: 117y :: 109y :: 101y :: 114y :: 105y :: 99y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 0y :: []))))
  _ensures(index == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 109y :: 117y :: 115y :: 116y :: 32y :: 99y :: 111y :: 110y :: 116y :: 97y :: 105y :: 110y :: 32y :: 97y :: 32y :: 110y :: 111y :: 110y :: 45y :: 97y :: 108y :: 112y :: 104y :: 97y :: 110y :: 117y :: 109y :: 101y :: 114y :: 105y :: 99y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2 && index != 3) ==> return == NULL)
{
  if (index == 0U) return "Password must contain a lower case character";
  if (index == 1U) return "Password must contain an upper case character";
  if (index == 2U) return "Password must contain a numeric character";
  if (index == 3U) return "Password must contain a non-alphanumeric character";
  return NULL;
}

#endif
