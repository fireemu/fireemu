#ifndef FEMU_AUTHCFG_MEMBER_TEXT_H
#define FEMU_AUTHCFG_MEMBER_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The built-in project defaults that are parsed as JSON. */
static inline const char *femu_authcfg_initial_text(bool mobile, bool region, bool monitoring)
  _ensures(((mobile)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 34y :: 100y :: 111y :: 109y :: 97y :: 105y :: 110y :: 34y :: 58y :: 34y :: 72y :: 79y :: 83y :: 84y :: 73y :: 78y :: 71y :: 95y :: 68y :: 79y :: 77y :: 65y :: 73y :: 78y :: 34y :: 125y :: 0y :: []))))
  _ensures((!(mobile) && (region)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 34y :: 97y :: 108y :: 108y :: 111y :: 119y :: 108y :: 105y :: 115y :: 116y :: 79y :: 110y :: 108y :: 121y :: 34y :: 58y :: 123y :: 125y :: 125y :: 0y :: []))))
  _ensures((!(mobile) && !(region) && (monitoring)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (123y :: 34y :: 114y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 76y :: 111y :: 103y :: 103y :: 105y :: 110y :: 103y :: 34y :: 58y :: 123y :: 125y :: 125y :: 0y :: []))))
  _ensures((!(mobile) && !(region) && !(monitoring)) ==> return == NULL)
{
  if (mobile) return "{\"domain\":\"HOSTING_DOMAIN\"}";
  if (region) return "{\"allowlistOnly\":{}}";
  if (monitoring) return "{\"requestLogging\":{}}";
  return NULL;
}

#endif
