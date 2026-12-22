#ifndef FEMU_AUTHCFG_BEARER_RULES_H
#define FEMU_AUTHCFG_BEARER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The unsigned decoder checks the algorithm before rejecting an unexpected signature. */
static inline uint32_t femu_bearer_unsigned_header(bool alg_none, size_t signature_len)
  _ensures(return == (!alg_none ? 2 : (signature_len > 0 ? 1 : 0)))
{
  if (!alg_none) return 2U;
  if (signature_len != 0U) return 1U;
  return 0U;
}

/* Only strict sessions without a signer consult tenant and epoch state for unsigned claims. */
static inline bool femu_bearer_scope_required(bool strict, bool signs, bool present)
  _ensures(return == (strict && !signs && present))
{
  if (!strict || signs) return false;
  return present;
}

/* Both required time claims accept equality, but neither accepts an absent or non-integral value. */
static inline bool femu_bearer_time_valid(bool whole, int64_t at, int64_t now)
  _ensures(return == (whole && at <= now))
{
  return whole && at <= now;
}

/* The initial reservation for a refusal includes room for the surrounding labels. */
static inline size_t femu_bearer_message_capacity(size_t a, size_t b, size_t limit)
  _ensures((_specint)a + (_specint)b + 64 > (_specint)limit ==> return == 0)
  _ensures((_specint)a + (_specint)b + 64 <= (_specint)limit ==> (_specint)return == (_specint)a + (_specint)b + 64)
{
  if (limit < 64U || a > limit - 64U || b > limit - 64U - a) return 0U;
  return 64U + a + b;
}

/* Refusals with no claim to interpolate. NULL means the caller must inspect the actual claim. */
static inline const char *femu_bearer_fixed_refusal(uint32_t verdict)
  _ensures(verdict == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 107y :: 105y :: 100y :: 32y :: 100y :: 111y :: 101y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 110y :: 97y :: 109y :: 101y :: 32y :: 116y :: 104y :: 101y :: 32y :: 115y :: 101y :: 115y :: 115y :: 105y :: 111y :: 110y :: 32y :: 107y :: 101y :: 121y :: 0y :: []))))
  _ensures(verdict == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 115y :: 105y :: 103y :: 110y :: 97y :: 116y :: 117y :: 114y :: 101y :: 32y :: 100y :: 111y :: 101y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 118y :: 101y :: 114y :: 105y :: 102y :: 121y :: 0y :: []))))
  _ensures(verdict == 11 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 101y :: 110y :: 97y :: 110y :: 116y :: 32y :: 99y :: 108y :: 97y :: 105y :: 109y :: 115y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 32y :: 97y :: 32y :: 114y :: 101y :: 103y :: 105y :: 115y :: 116y :: 101y :: 114y :: 101y :: 100y :: 32y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 0y :: []))))
  _ensures(verdict == 8 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 101y :: 120y :: 112y :: 105y :: 114y :: 101y :: 100y :: 0y :: []))))
  _ensures(verdict == 13 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 105y :: 114y :: 101y :: 101y :: 109y :: 117y :: 32y :: 115y :: 101y :: 115y :: 115y :: 105y :: 111y :: 110y :: 32y :: 101y :: 112y :: 111y :: 99y :: 104y :: 32y :: 100y :: 111y :: 101y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 109y :: 97y :: 116y :: 99y :: 104y :: 32y :: 116y :: 104y :: 101y :: 32y :: 115y :: 101y :: 115y :: 115y :: 105y :: 111y :: 110y :: 39y :: 115y :: 0y :: []))))
  _ensures(verdict == 9 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 111y :: 107y :: 101y :: 110y :: 32y :: 115y :: 117y :: 98y :: 106y :: 101y :: 99y :: 116y :: 32y :: 105y :: 115y :: 32y :: 110y :: 111y :: 116y :: 32y :: 97y :: 32y :: 107y :: 110y :: 111y :: 119y :: 110y :: 32y :: 117y :: 115y :: 101y :: 114y :: 0y :: []))))
  _ensures(verdict == 10 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 115y :: 101y :: 114y :: 32y :: 105y :: 115y :: 32y :: 100y :: 105y :: 115y :: 97y :: 98y :: 108y :: 101y :: 100y :: 0y :: []))))
  _ensures((verdict != 3 && verdict != 4 && verdict != 11 && verdict != 8 && verdict != 13 && verdict != 9 && verdict != 10) ==> return == NULL)
{
  if (verdict == 3U) return "token kid does not name the session key";
  if (verdict == 4U) return "token signature does not verify";
  if (verdict == 11U) return "tenant claims require a registered project";
  if (verdict == 8U) return "token expired";
  if (verdict == 13U) return "fireemu session epoch does not match the session's";
  if (verdict == 9U) return "token subject is not a known user";
  if (verdict == 10U) return "user is disabled";
  return NULL;
}

#endif
