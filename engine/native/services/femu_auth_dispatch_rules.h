#ifndef FEMU_AUTH_DISPATCH_RULES_H
#define FEMU_AUTH_DISPATCH_RULES_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Reservation and claim failures after verification cannot be fixed with fixture mode. */
static inline uint32_t femu_auth_idp_note(bool refused_before_reservation, bool unverified, uint32_t bit)
  _ensures(return == (refused_before_reservation && unverified ? bit : 0))
{
  return refused_before_reservation && unverified ? bit : 0U;
}

/* A Firestore request can share the port but has its own body limit. */
static inline bool femu_auth_dispatch_size(bool strict, size_t length, size_t limit, bool firestore)
  _ensures(return == (strict && length > limit && !firestore))
{
  return strict && length > limit && !firestore;
}

/* Release the reservation on failure (0), accept the result (1) or finish a deferred OIDC continuation (2). */
static inline uint32_t femu_auth_dispatch_finish(bool left, bool answered, uint16_t status, bool continuation)
  _ensures(return == (!left || !answered || status != 200 ? 0 : (continuation ? 2 : 1)))
{
  if (!left || !answered || status != 200U) return 0U;
  return continuation ? 2U : 1U;
}

/* Preserve the distinction between a failed store access, a missing account and a disabled account. */
static inline uint32_t femu_auth_mint_candidate(bool loaded, bool found, bool disabled)
  _ensures(return == (!loaded ? 3 : (!found ? 1 : (disabled ? 2 : 0))))
{
  if (!loaded) return 3U;
  if (!found) return 1U;
  return disabled ? 2U : 0U;
}

/* Unknown paths fall through (0). Both pages require GET (1). Only the handler (3) needs the query parameters. */
static inline uint32_t femu_auth_widget_route(bool handler, bool iframe, bool get)
  _ensures(return == (!handler && !iframe ? 0 : (!get ? 1 : (iframe ? 2 : 3))))
{
  if (!handler && !iframe) return 0U;
  if (!get) return 1U;
  return iframe ? 2U : 3U;
}

#endif
