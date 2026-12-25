#ifndef FEMU_AUTH_CUSTOM_RULES_H
#define FEMU_AUTH_CUSTOM_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Strict sign-in and every configuration with trusted signers use production validation. */
static inline bool femu_auth_custom_profile(bool strict, size_t signers)
  _ensures(return == (strict || signers > 0))
{
  return strict || signers != 0U;
}

/* An empty string is a format error in production. A missing or mistyped token is always missing. */
static inline uint32_t femu_auth_custom_input(bool production, bool string, size_t length)
  _ensures(return == (!string ? 1 : (length > 0 ? 0 : (production ? 2 : 1))))
{
  if (!string) return 1U;
  if (length > 0U) return 0U;
  return production ? 2U : 1U;
}

/* Java Admin SDK emulator tokens use RS256 with an empty signature. Keep other named algorithms on the
 * verification path when signers are configured. A nonempty signature always requires verification. */
static inline bool femu_auth_unsigned_jwt(bool alg_string, bool alg_none, bool rs256, bool signers, bool allow_unsigned, size_t signature_len)
  _ensures(return == (alg_string && signature_len == 0 && (alg_none || !signers || (rs256 && allow_unsigned))))
{
  return alg_string && signature_len == 0U && (alg_none || !signers || (rs256 && allow_unsigned));
}

/* An unsigned JWT never falls through to signed verification. Configured signers take priority over JSON. */
static inline uint32_t femu_auth_custom_route(bool decoded, bool allow_unsigned, bool production, bool signers, bool json)
  _ensures(return == (decoded ? (allow_unsigned ? 1 : 0) : (signers ? 2 : (production || !allow_unsigned ? 0 : (json ? 3 : 4)))))
{
  if (decoded) return allow_unsigned ? 1U : 0U;
  if (signers) return 2U;
  if (production || !allow_unsigned) return 0U;
  return json ? 3U : 4U;
}

/* The first non-space byte of the raw assertion, or the end if it contains only ASCII whitespace. */
static inline size_t femu_auth_token_start(_array const uint8_t *token, size_t length)
  _requires(length <= token._length)
  _ensures(return <= length)
  _ensures(return < length ==> token[return] != 32 && (token[return] < 9 || token[return] > 13))
  _ensures(_forall(size_t k, k < return ==> (token[k] == 32 || (token[k] >= 9 && token[k] <= 13))))
{
  size_t i = 0U;
  while (i < length && (token[i] == 32U || (token[i] >= 9U && token[i] <= 13U)))
    _invariant(i <= length && length <= token._length)
    _invariant(_forall(size_t k, k < i ==> (token[k] == 32 || (token[k] >= 9 && token[k] <= 13))))
    _decreases(length - i)
  {
    i++;
  }
  return i;
}

/* A whitespace-only token has no first byte. */
static inline bool femu_auth_json_prefix(_array const uint8_t *token, size_t length, size_t start)
  _requires(length <= token._length)
  _ensures(return == (start < length && token[start] == 123))
{
  return start < length && token[start] == 123U;
}

/* Strings are borrowed, integers are rendered and all other kinds lack an identifier. */
static inline uint32_t femu_auth_custom_uid(uint32_t kind)
  _ensures(return == (kind == 4 ? 1 : (kind == 2 ? 2 : 0)))
{
  if (kind == 4U) return 1U;
  return kind == 2U ? 2U : 0U;
}

/* Validate the name before checking the total byte limit of the developer claims. */
static inline uint32_t femu_auth_custom_name_error(size_t length, bool reserved)
  _ensures(return == (length == 0 ? 1 : (reserved ? 2 : 0)))
{
  if (length == 0U) return 1U;
  return reserved ? 2U : 0U;
}

static inline bool femu_auth_claims_hold(bool audience, bool issuer, bool subject, bool equal, bool times)
  _ensures(return == (audience && issuer && subject && equal && times))
{
  return audience && issuer && subject && equal && times;
}

/* If the virtual clock does not match, only clockOrWall may consult the system clock. */
static inline uint32_t femu_auth_custom_clock(bool valid, bool clock_only)
  _ensures(return == (valid ? 1 : (clock_only ? 0 : 2)))
{
  if (valid) return 1U;
  return clock_only ? 0U : 2U;
}

/* Only production reports a backend error for a missing tenant during a tenant exchange. Invalid and mismatched claims have distinct client errors. */
static inline uint32_t femu_auth_custom_tenant(bool production, bool present, bool string, bool scoped, bool same)
  _ensures(return == (present ? (!string ? 1 : (!scoped || !same ? 2 : 0)) : (production && scoped ? 3 : 0)))
{
  if (!present) return production && scoped ? 3U : 0U;
  if (!string) return 1U;
  return scoped && same ? 0U : 2U;
}

static inline uint32_t femu_auth_custom_length(bool named, size_t count, size_t limit)
  _ensures(return == (!named ? 1 : (count == 0 || count > limit ? 2 : 0)))
{
  if (!named) return 1U;
  return count == 0U || count > limit ? 2U : 0U;
}

#endif
