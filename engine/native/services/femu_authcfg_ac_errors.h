#ifndef FEMU_AUTHCFG_AC_ERRORS_H
#define FEMU_AUTHCFG_AC_ERRORS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An incomplete entry is rejected before inspecting its optional digest count. */
static inline const char *femu_authcfg_ac_row_error(bool project, bool number, bool app, size_t count)
  _ensures(((!project || !number || !app)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 110y :: 32y :: 97y :: 112y :: 112y :: 115y :: 32y :: 101y :: 110y :: 116y :: 114y :: 121y :: 32y :: 110y :: 101y :: 101y :: 100y :: 115y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 73y :: 100y :: 44y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 78y :: 117y :: 109y :: 98y :: 101y :: 114y :: 32y :: 97y :: 110y :: 100y :: 32y :: 97y :: 112y :: 112y :: 73y :: 100y :: 0y :: []))))
  _ensures((!(!project || !number || !app) && (count > 128)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 111y :: 32y :: 109y :: 97y :: 110y :: 121y :: 32y :: 100y :: 101y :: 98y :: 117y :: 103y :: 84y :: 111y :: 107y :: 101y :: 110y :: 83y :: 104y :: 97y :: 50y :: 53y :: 54y :: 32y :: 101y :: 110y :: 116y :: 114y :: 105y :: 101y :: 115y :: 0y :: []))))
  _ensures((!(!project || !number || !app) && !(count > 128)) ==> return == NULL)
{
  if (!project || !number || !app) return "an apps entry needs projectId, projectNumber and appId";
  if (count > 128) return "too many debugTokenSha256 entries";
  return NULL;
}

/* A metadata inspector needs a visitor before allocating an isolated view. */
static inline const char *femu_authcfg_ac_view_error(bool visitor, bool allocated)
  _ensures(((!visitor)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 105y :: 115y :: 115y :: 105y :: 110y :: 103y :: 32y :: 99y :: 111y :: 110y :: 102y :: 105y :: 103y :: 117y :: 114y :: 97y :: 116y :: 105y :: 111y :: 110y :: 32y :: 118y :: 105y :: 115y :: 105y :: 116y :: 111y :: 114y :: 0y :: []))))
  _ensures((!(!visitor) && (!allocated)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 117y :: 116y :: 32y :: 111y :: 102y :: 32y :: 109y :: 101y :: 109y :: 111y :: 114y :: 121y :: 0y :: []))))
  _ensures((!(!visitor) && !(!allocated)) ==> return == NULL)
{
  if (!visitor) return "missing configuration visitor";
  if (!allocated) return "out of memory";
  return NULL;
}

#endif
