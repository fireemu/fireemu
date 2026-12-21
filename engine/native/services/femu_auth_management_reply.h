#ifndef FEMU_AUTH_MANAGEMENT_REPLY_H
#define FEMU_AUTH_MANAGEMENT_REPLY_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The response body belongs to the caller. Successful management routes agree on the HTTP metadata. */
static inline bool femu_auth_management_ok(_out uint16_t *out_status, _out const char **out_reason, _out const char **out_content_type)
  _ensures(return && *out_status == 200)
  _ensures(*out_reason == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 75y :: 0y :: [])))
  _ensures(*out_content_type == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 112y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 47y :: 106y :: 115y :: 111y :: 110y :: 0y :: [])))
{
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Continuation refusals and unrecognized page tokens use the same JSON error metadata. */
static inline bool femu_auth_management_bad_request(_out uint16_t *out_status, _out const char **out_reason, _out const char **out_content_type)
  _ensures(return && *out_status == 400)
  _ensures(*out_reason == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: [])))
  _ensures(*out_content_type == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 112y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 47y :: 106y :: 115y :: 111y :: 110y :: 0y :: [])))
{
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

#endif
