#ifndef FEMU_AUTH_CLAIM_RULES_H
#define FEMU_AUTH_CLAIM_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The project accepts an absent tenant. A tenant accepts only its own name. */
static inline bool femu_auth_token_scope(size_t tenant, bool named, bool same)
  _ensures(return == (tenant == 0 ? !named : (named && same)))
{
  return tenant == 0U ? !named : named && same;
}

/* A project sign-in without a request for a secure token uses the legacy credential in strict mode. */
static inline bool auth_wants_legacy_token(bool strict, size_t tenant, bool secure)
  _ensures(return == (strict && tenant == 0 && !secure))
{
  return strict && tenant == 0U && !secure;
}

/* Do not retry when the primary verifier identified a missing, disabled or revoked account. */
static inline bool femu_auth_legacy_fallback(bool strict, bool accepted, bool invalid)
  _ensures(return == (!accepted && strict && invalid))
{
  return !accepted && strict && invalid;
}

/* The leeway is zero for callable requests and five minutes for legacy credentials. A deadline which cannot be represented is refused. */
static inline bool femu_auth_whole_times(int64_t issued, int64_t expires, int64_t now, int64_t leeway)
  _requires(leeway >= 0)
  _ensures(return == (issued <= now && (_specint)expires + (_specint)leeway <= 9223372036854775807 &&
                       (_specint)now < (_specint)expires + (_specint)leeway))
{
  return issued <= now && expires <= INT64_MAX - leeway && now < expires + leeway;
}

/* Report the first account failure in the order used by the two token verifiers. */
static inline uint32_t femu_auth_session_result(bool found, bool disabled, bool revocable, bool recent)
  _ensures(return == (!found ? 1 : (disabled ? 2 : (revocable && !recent ? 3 : 0))))
{
  if (!found) return 1U;
  if (disabled) return 2U;
  return revocable && !recent ? 3U : 0U;
}

/* Strict client requests always select the verified account. Admin requests may explicitly select a matching local ID. */
static inline uint32_t femu_auth_uid_source(bool admin, bool strict, bool local, bool token, bool missing, bool equal, bool named)
  _ensures(!admin && strict ==> return == (token ? 1 : (missing ? 3 : 4)))
  _ensures(!admin && !strict ==> return == (!token ? (local ? 5 : 3) : (local && !equal ? 5 : 1)))
  _ensures(admin ==> return == (local && token && !equal ? 4 : (local || named ? 2 : 6)))
{
  if (!admin && strict) return token ? 1U : (missing ? 3U : 4U);
  if (!admin) {
    if (!token) return local ? 5U : 3U;
    return local && !equal ? 5U : 1U;
  }
  if (local && token && !equal) return 4U;
  return local || named ? 2U : 6U;
}

/* Session claims live in the firebase object, except for legacy claims at the root. */
static inline uint32_t femu_auth_claim_source(bool legacy, bool firebase_object)
  _ensures(return == (legacy ? 2 : (firebase_object ? 1 : 0)))
{
  return legacy ? 2U : (firebase_object ? 1U : 0U);
}

/* Empty arrays and [null] become zero. Singletons recurse except for boolean and object elements. */
static inline uint32_t femu_auth_js_array(size_t count, uint32_t kind)
  _ensures(return == (count == 0 ? 1 : (count > 1 ? 0 : (kind == 0 ? 1 : (kind == 1 || kind == 6 ? 0 : 2)))))
{
  if (count == 0U) return 1U;
  if (count > 1U) return 0U;
  if (kind == 0U) return 1U;
  return kind == 1U || kind == 6U ? 0U : 2U;
}

/* Allocate the key and value arrays separately. Each must accommodate a new element and fit the byte limit. */
static inline size_t femu_auth_scan_grow(size_t capacity, size_t initial, size_t width, size_t limit)
  _requires(width > 0 && initial > 0)
  _ensures(capacity == 0 ==> return == (limit / width >= initial ? initial : 0))
  _ensures(capacity > 0 ==> (_specint)return == (capacity <= limit / width / 2 ? (_specint)capacity * 2 : 0))
  _ensures(return > 0 ==> capacity < return && return <= limit / width)
{
  size_t available = limit / width;
  if (capacity == 0U) return available >= initial ? initial : 0U;
  if (capacity > available / 2U) return 0U;
  return capacity * 2U;
}

#endif
