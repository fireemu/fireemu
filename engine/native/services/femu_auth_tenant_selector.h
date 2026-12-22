#ifndef FEMU_AUTH_TENANT_SELECTOR_H
#define FEMU_AUTH_TENANT_SELECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_auth_tenant_routes.h"

/* An escaped tenantId takes at most 24 bytes. Longer pairs cannot name any selector that this route consumes. */
static inline bool femu_tn_escaped_selector(_array const uint8_t *name, size_t length)
  _requires(length <= name._length)
  _ensures(return == (length <= 24 && _exists(size_t k, k < length && name[k] == 37)))
{
  if (length > 24U) return false;
  return femu_svc_find(name, 0U, length, 37U) < length;
}

#define FEMU_TN_PAIR_IGNORE 0U
#define FEMU_TN_PAIR_REJECT 1U
#define FEMU_TN_PAIR_KEY 2U
#define FEMU_TN_PAIR_TENANT 3U
/* key and apiKey share a slot. The first occurrence of each recognized selector must have a nonempty, well-formed value. */
static inline uint32_t femu_tn_selector_step(bool key, bool tenant, bool assigned, size_t len, bool well_formed,
                                             bool seen_key, bool seen_tenant)
  _ensures(return == (!key && !tenant ? 0 : (!assigned || len == 0 || !well_formed ? 1 :
                      (key ? (seen_key ? 1 : 2) : (seen_tenant ? 1 : 3)))))
{
  if (!key && !tenant) return FEMU_TN_PAIR_IGNORE;
  if (!assigned || len == 0U || !well_formed) return FEMU_TN_PAIR_REJECT;
  if (key) return seen_key ? FEMU_TN_PAIR_REJECT : FEMU_TN_PAIR_KEY;
  return seen_tenant ? FEMU_TN_PAIR_REJECT : FEMU_TN_PAIR_TENANT;
}

#define FEMU_TN_QUERY_CONTINUE 0U
#define FEMU_TN_QUERY_OOM 1U
#define FEMU_TN_QUERY_INVALID 2U
#define FEMU_TN_QUERY_MISMATCH 3U
/* Parsing the selector precedes a path mismatch. A failed allocation is reported only when query parsing failed. */
static inline uint32_t femu_tn_selector_result(bool parsed, bool failed, bool mismatch)
  _ensures(return == (!parsed ? (failed ? 1 : 2) : (mismatch ? 3 : 0)))
{
  if (!parsed) return failed ? FEMU_TN_QUERY_OOM : FEMU_TN_QUERY_INVALID;
  if (mismatch) return FEMU_TN_QUERY_MISMATCH;
  return FEMU_TN_QUERY_CONTINUE;
}

/* A collection admits GET or POST and an item admits GET, PATCH or DELETE. The optional host and admin prefix were stripped logically. */
static inline bool femu_tn_saml_verb(size_t count, size_t base, _array const uint8_t *method, size_t len)
  _requires(base <= 2 && len <= method._length)
  _ensures(return == (FEMU_TN_IS_GET(method, len) || (count == base + 5 ?
                      (FEMU_TN_IS_PATCH(method, len) || FEMU_TN_IS_DELETE(method, len)) : FEMU_TN_IS_POST(method, len))))
{
  return femu_tn_method(count == base + 5U, method, len) != FEMU_TN_BAD_METHOD;
}

/* Convert the split offsets to the encoded tenant and inner token lengths without a subtraction on an invalid range. */
static inline bool femu_tn_refresh_lengths(size_t token, size_t separator, size_t digit_end, size_t inner,
                                           _out size_t *encoded, _out size_t *remaining)
  _ensures(return == (separator >= 2 && separator < digit_end && digit_end < inner && inner < token))
  _ensures(return ==> *encoded + 2 == separator && *remaining + inner == token && *remaining > 0)
  _ensures(!return ==> *encoded == 0 && *remaining == 0)
{
  *encoded = 0U;
  *remaining = 0U;
  if (separator < 2U || separator >= digit_end || digit_end >= inner || inner >= token) return false;
  *encoded = separator - 2U;
  *remaining = token - inner;
  return true;
}

#endif
