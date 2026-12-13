#ifndef FEMU_AUTH_BLOCKING_H
#define FEMU_AUTH_BLOCKING_H

#include <stdint.h>

#include "pal.h"

/* Returns 1 iff `auth.blockingFunctions.forwardInboundCredentials` is consistent with
 * `auth.forwardInboundCredentials` (`config.rs:797-803`): no individual token may be
 * enabled while global forwarding is false. */
static inline uint8_t femu_auth_blocking_forward_ok(uint8_t global_forward,
                                                    uint8_t id_token,
                                                    uint8_t access_token,
                                                    uint8_t refresh_token)
    /*@ requires true;
        ensures result == ((global_forward != 0 || (id_token == 0 && access_token == 0 && refresh_token == 0)) ? 1 : 0);
    @*/
{
  if (global_forward != 0U) return 1U;
  if (id_token == 0U && access_token == 0U && refresh_token == 0U) return 1U;
  return 0U;
}

/* Returns 1 iff a single inbound credential token may be forwarded to a blocking Auth function
 * (`functions.rs:6918-6939`): requires global forwarding enabled, the selected function opting in,
 * and (when `has_restrict != 0`) the config restriction allowing that token kind. */
static inline uint8_t femu_auth_blocking_token_allowed(uint8_t global_forward,
                                                       uint8_t fn_wants,
                                                       uint8_t has_restrict,
                                                       uint8_t restrict_allows)
    /*@ requires true;
        ensures result == ((global_forward != 0 && fn_wants != 0 && (has_restrict == 0 || restrict_allows != 0)) ? 1 : 0);
    @*/
{
  if (global_forward == 0U || fn_wants == 0U) return 0U;
  if (has_restrict != 0U && restrict_allows == 0U) return 0U;
  return 1U;
}

#endif
