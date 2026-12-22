#ifndef FEMU_AUTHCFG_PROFILE_VALUES_H
#define FEMU_AUTHCFG_PROFILE_VALUES_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* The spelling of each binary setting whose value is a named mode. */
static inline const char *femu_profile_binary_text(uint32_t key, bool enabled)
  _ensures((key == 2 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 105y :: 103y :: 110y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 2 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 105y :: 120y :: 116y :: 117y :: 114y :: 101y :: 0y :: []))))
  _ensures((key == 3 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 3 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 101y :: 114y :: 109y :: 105y :: 115y :: 115y :: 105y :: 118y :: 101y :: 0y :: []))))
  _ensures((key == 4 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 110y :: 101y :: 72y :: 111y :: 117y :: 114y :: 0y :: []))))
  _ensures((key == 4 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 108y :: 105y :: 109y :: 105y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 5 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (103y :: 101y :: 110y :: 101y :: 114y :: 97y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 5 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 97y :: 100y :: 97y :: 98y :: 108y :: 101y :: 0y :: []))))
  _ensures((key == 8 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 97y :: 109y :: 0y :: []))))
  _ensures((key == 8 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 109y :: 112y :: 108y :: 105y :: 99y :: 105y :: 116y :: 0y :: []))))
  _ensures((key == 9 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 110y :: 121y :: 0y :: []))))
  _ensures((key == 9 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 103y :: 105y :: 115y :: 116y :: 101y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 10 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (108y :: 111y :: 99y :: 107y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 10 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 112y :: 101y :: 110y :: 0y :: []))))
  _ensures((key == 11 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 11 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 12 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 117y :: 110y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 12 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 111y :: 100y :: 101y :: 98y :: 97y :: 115y :: 101y :: 0y :: []))))
  _ensures((key == 13 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 13 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (110y :: 111y :: 110y :: 101y :: 0y :: []))))
  _ensures((key == 14 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 103y :: 110y :: 111y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 14 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (104y :: 111y :: 110y :: 111y :: 117y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 18 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 18 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 19 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((key == 19 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 99y :: 108y :: 97y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures((key == 21 && enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 108y :: 111y :: 99y :: 107y :: 0y :: []))))
  _ensures((key == 21 && !enabled) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 108y :: 111y :: 99y :: 107y :: 79y :: 114y :: 87y :: 97y :: 108y :: 108y :: 0y :: []))))
  _ensures((key != 2 && key != 3 && key != 4 && key != 5 && key != 8 && key != 9 && key != 10 && key != 11 && key != 12 && key != 13 && key != 14 && key != 18 && key != 19 && key != 21) ==> return == NULL)
{
  if (key == 2U) {
    if (enabled) return "signed";
    return "fixture";
  }
  if (key == 3U) {
    if (enabled) return "production";
    return "permissive";
  }
  if (key == 4U) {
    if (enabled) return "oneHour";
    return "unlimited";
  }
  if (key == 5U) {
    if (enabled) return "generated";
    return "readable";
  }
  if (key == 8U) {
    if (enabled) return "iam";
    return "implicit";
  }
  if (key == 9U) {
    if (enabled) return "any";
    return "registered";
  }
  if (key == 10U) {
    if (enabled) return "locked";
    return "open";
  }
  if (key == 11U) {
    if (enabled) return "production";
    return "emulated";
  }
  if (key == 12U) {
    if (enabled) return "function";
    return "codebase";
  }
  if (key == 13U) {
    if (enabled) return "production";
    return "none";
  }
  if (key == 14U) {
    if (enabled) return "ignored";
    return "honoured";
  }
  if (key == 18U) {
    if (enabled) return "production";
    return "emulated";
  }
  if (key == 19U) {
    if (enabled) return "production";
    return "declared";
  }
  if (key == 21U) {
    if (enabled) return "clock";
    return "clockOrWall";
  }
  return NULL;
}

#endif
