#ifndef FEMU_AUTHCFG_AC_REGISTER_TEXT_H
#define FEMU_AUTHCFG_AC_REGISTER_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The first refusal before consulting existing registrations. */
static inline const char *femu_authcfg_ac_registration_error(uint32_t problem)
  _ensures(problem == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 73y :: 100y :: 0y :: []))))
  _ensures(problem == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 78y :: 117y :: 109y :: 98y :: 101y :: 114y :: 0y :: []))))
  _ensures(problem == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 97y :: 112y :: 112y :: 73y :: 100y :: 0y :: []))))
  _ensures(problem == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 111y :: 32y :: 109y :: 97y :: 110y :: 121y :: 32y :: 100y :: 101y :: 98y :: 117y :: 103y :: 32y :: 116y :: 111y :: 107y :: 101y :: 110y :: 115y :: 32y :: 102y :: 111y :: 114y :: 32y :: 111y :: 110y :: 101y :: 32y :: 97y :: 112y :: 112y :: 0y :: []))))
  _ensures(problem == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 104y :: 101y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 32y :: 110y :: 117y :: 109y :: 98y :: 101y :: 114y :: 32y :: 105y :: 110y :: 115y :: 105y :: 100y :: 101y :: 32y :: 97y :: 112y :: 112y :: 73y :: 100y :: 32y :: 105y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 78y :: 117y :: 109y :: 98y :: 101y :: 114y :: 0y :: []))))
  _ensures(problem == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 111y :: 32y :: 109y :: 97y :: 110y :: 121y :: 32y :: 97y :: 112y :: 112y :: 115y :: 0y :: []))))
  _ensures((problem != 1 && problem != 2 && problem != 3 && problem != 4 && problem != 5 && problem != 6) ==> return == NULL)
{
  if (problem == 1U) return "invalid projectId";
  if (problem == 2U) return "invalid projectNumber";
  if (problem == 3U) return "invalid appId";
  if (problem == 4U) return "too many debug tokens for one app";
  if (problem == 5U) return "the project number inside appId is not projectNumber";
  if (problem == 6U) return "too many apps";
  return NULL;
}

/* Stable diagnostics for conflicts identified by femu_appcheck_binding_problem. */
static inline const char *femu_authcfg_ac_binding_error(uint32_t problem)
  _ensures(problem == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 117y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 101y :: 32y :: 97y :: 112y :: 112y :: 0y :: []))))
  _ensures(problem == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 110y :: 101y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 32y :: 119y :: 105y :: 116y :: 104y :: 32y :: 116y :: 119y :: 111y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 32y :: 110y :: 117y :: 109y :: 98y :: 101y :: 114y :: 115y :: 0y :: []))))
  _ensures(problem == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 110y :: 101y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 32y :: 110y :: 117y :: 109y :: 98y :: 101y :: 114y :: 32y :: 102y :: 111y :: 114y :: 32y :: 116y :: 119y :: 111y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 115y :: 0y :: []))))
  _ensures(problem == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 110y :: 101y :: 32y :: 97y :: 112y :: 112y :: 73y :: 100y :: 32y :: 105y :: 110y :: 32y :: 116y :: 119y :: 111y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 115y :: 0y :: []))))
  _ensures((problem != 1 && problem != 2 && problem != 3 && problem != 4) ==> return == NULL)
{
  if (problem == 1U) return "duplicate app";
  if (problem == 2U) return "one project with two project numbers";
  if (problem == 3U) return "one project number for two projects";
  if (problem == 4U) return "one appId in two projects";
  return NULL;
}

#endif
