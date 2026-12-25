#ifndef FEMU_FN_AUTH_EVENT_H
#define FEMU_FN_AUTH_EVENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_fn_runtime_delivery.h"

/* Whether a 2nd gen Auth trigger takes an event. Without a `tenantid` filter it takes every event, and the SDK itself
 * skips tenant users for `IS_NOT_TENANT`. With a filter it takes only the events of that tenant. */
static inline bool femu_fn_auth_tenant_delivers(bool filtered, bool scoped, bool same)
  _ensures(return == (!filtered || (scoped && same)))
{
  return !filtered || (scoped && same);
}

/* Whether a trigger takes a created user by its origin. A first sign-in with a custom token fires no 2nd gen trigger. The
 * 1st gen one takes every user. */
static inline bool femu_fn_auth_origin_delivers(bool second_gen, bool from_custom_token)
  _ensures(return == !(second_gen && from_custom_token))
{
  return !second_gen || !from_custom_token;
}

/* What the 2nd gen user record does with a member of the 1st gen one: 0 drop it, 1 copy it, 2 copy `metadata` with
 * `creationTime` renamed to `createTime`. An unset member is absent in 2nd gen, and null in 1st gen. */
static inline uint32_t femu_fn_auth_v2_member(bool null, bool legacy, bool metadata)
  _ensures(return == ((null || legacy) ? 0 : (metadata ? 2 : 1)))
{
  if (null || legacy) return 0U;
  return metadata ? 2U : 1U;
}

/* The bytes of one user's deliveries: `first` events of `first_size` bytes and `second` events of `second_size`. */
static inline bool femu_fn_auth_batch_bytes(uint64_t first_size, uint32_t first, uint64_t second_size, uint32_t second,
                                            uint64_t limit, _out uint64_t *bytes)
  _ensures(return == ((first > 0 || second > 0) &&
                      (_specint)first_size * (_specint)first + (_specint)second_size * (_specint)second <= (_specint)limit))
  _ensures(return ==> (_specint)*bytes == (_specint)first_size * (_specint)first + (_specint)second_size * (_specint)second)
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  if (first == 0U && second == 0U) return false;
  uint64_t left = 0U;
  if (first > 0U) {
    if (!femu_fn_rt_deliveries_fit(first_size, first, limit)) return false;
    left = first_size * (uint64_t)first;
  }
  uint64_t right = 0U;
  if (second > 0U) {
    if (!femu_fn_rt_deliveries_fit(second_size, second, limit)) return false;
    right = second_size * (uint64_t)second;
  }
  if (right > limit - left) return false;
  *bytes = left + right;
  return true;
}

#endif
