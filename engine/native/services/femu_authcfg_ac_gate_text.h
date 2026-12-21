#ifndef FEMU_AUTHCFG_AC_GATE_TEXT_H
#define FEMU_AUTHCFG_AC_GATE_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Default Firestore REST names for requests without a custom method. */
static inline const char *femu_authcfg_ac_rest_label(uint32_t operation)
  _ensures(operation == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 101y :: 116y :: 0y :: []))))
  _ensures(operation == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 114y :: 101y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(operation == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 97y :: 116y :: 99y :: 104y :: 0y :: []))))
  _ensures(operation == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 108y :: 101y :: 116y :: 101y :: 0y :: []))))
  _ensures((operation != 1 && operation != 2 && operation != 3 && operation != 4) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: []))))
{
  if (operation == 1U) return "get";
  if (operation == 2U) return "create";
  if (operation == 3U) return "patch";
  if (operation == 4U) return "delete";
  return "request";
}

/* Only denials have a public reason. Internal verifier diagnoses stay private. */
static inline const char *femu_authcfg_ac_public_reason(bool allowed, uint8_t category)
  _ensures(((allowed)) ==> return == NULL)
  _ensures((!(allowed) && (category == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 82y :: 69y :: 81y :: 85y :: 73y :: 82y :: 69y :: 68y :: 0y :: []))))
  _ensures((!(allowed) && !(category == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 0y :: []))))
{
  if (allowed) return NULL;
  if (category == 1) return "APP_CHECK_REQUIRED";
  return "APP_CHECK_INVALID";
}

/* HTTP and gRPC share the Firestore denial text. Each other product names its own enforcement. */
static inline const char *femu_authcfg_ac_denial_text(uint32_t shape, uint32_t category)
  _ensures(((category != 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 112y :: 112y :: 32y :: 67y :: 104y :: 101y :: 99y :: 107y :: 32y :: 116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 105y :: 115y :: 32y :: 105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 46y :: 0y :: []))))
  _ensures((!(category != 1) && (shape == 0)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 112y :: 112y :: 32y :: 67y :: 104y :: 101y :: 99y :: 107y :: 32y :: 116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 105y :: 115y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 100y :: 32y :: 98y :: 121y :: 32y :: 116y :: 104y :: 105y :: 115y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 39y :: 115y :: 32y :: 67y :: 108y :: 111y :: 117y :: 100y :: 32y :: 70y :: 105y :: 114y :: 101y :: 115y :: 116y :: 111y :: 114y :: 101y :: 32y :: 101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 46y :: 0y :: []))))
  _ensures((!(category != 1) && !(shape == 0) && (shape == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 112y :: 112y :: 32y :: 67y :: 104y :: 101y :: 99y :: 107y :: 32y :: 116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 105y :: 115y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 100y :: 32y :: 98y :: 121y :: 32y :: 116y :: 104y :: 105y :: 115y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 39y :: 115y :: 32y :: 70y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 32y :: 65y :: 117y :: 116y :: 104y :: 101y :: 110y :: 116y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 32y :: 101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 46y :: 0y :: []))))
  _ensures((!(category != 1) && !(shape == 0) && !(shape == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 112y :: 112y :: 32y :: 67y :: 104y :: 101y :: 99y :: 107y :: 32y :: 116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 105y :: 115y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 100y :: 32y :: 98y :: 121y :: 32y :: 116y :: 104y :: 105y :: 115y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 39y :: 115y :: 32y :: 67y :: 108y :: 111y :: 117y :: 100y :: 32y :: 83y :: 116y :: 111y :: 114y :: 97y :: 103y :: 101y :: 32y :: 101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 46y :: 0y :: []))))
{
  if (category != 1) return "App Check token is invalid.";
  if (shape == 0) return "App Check token is required by this project's Cloud Firestore enforcement.";
  if (shape == 1) return "App Check token is required by this project's Firebase Authentication enforcement.";
  return "App Check token is required by this project's Cloud Storage enforcement.";
}

#endif
