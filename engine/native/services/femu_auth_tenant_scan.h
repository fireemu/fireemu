#ifndef FEMU_AUTH_TENANT_SCAN_H
#define FEMU_AUTH_TENANT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The decisions of Auth's tenants and of the read-only view other services take of Auth (femu_auth_tenant.c,
 * femu_auth_view.c), proved with PAL. */

#define FEMU_AUTH_TENANT_ID_BYTE(c) \
  ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 45)

/* A name a tenant can have (`tn_id_ok`): 1 to 128 letters, digits and hyphens. No other name reaches a store key. */
static inline bool femu_auth_tenant_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= 128 && _forall(size_t k, k < len ==> FEMU_AUTH_TENANT_ID_BYTE(s[k]))))
{
  if (len == 0U || len > 128U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_AUTH_TENANT_ID_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!((c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 45U)) return false;
    i++;
  }
  return true;
}

/* A stored account record is read only when it was copied and parsed and is an object; anything else is a store
 * that cannot be read, not a missing account. */
static inline bool femu_auth_record_readable(bool parsed, bool is_object)
  _ensures(return == (parsed && is_object))
{
  if (!parsed) return false;
  return is_object;
}

#define FEMU_AUTH_VIEW_UNREADABLE 0U
#define FEMU_AUTH_VIEW_UNKNOWN 1U
#define FEMU_AUTH_VIEW_DISABLED 2U
#define FEMU_AUTH_VIEW_ACTIVE 3U

/* An account as another service sees it: only a live tenant (or the project, `tenant_given` false) has accounts and
 * an empty uid names none; a store that could not be read answers unreadable; otherwise the account is unknown,
 * disabled or active. `readable` and `found` are only consulted where they were read. */
static inline uint32_t femu_auth_view_account_verdict(bool tenant_given, bool tenant_live, bool uid_empty, bool readable,
                                                      bool found, bool disabled)
  _ensures(return == ((tenant_given && !tenant_live) ? 1 :
                      ((tenant_given && uid_empty) ? 1 : (!readable ? 0 : (!found ? 1 : (disabled ? 2 : 3))))))
{
  if (tenant_given && !tenant_live) return FEMU_AUTH_VIEW_UNKNOWN;
  if (tenant_given && uid_empty) return FEMU_AUTH_VIEW_UNKNOWN;
  if (!readable) return FEMU_AUTH_VIEW_UNREADABLE;
  if (!found) return FEMU_AUTH_VIEW_UNKNOWN;
  if (disabled) return FEMU_AUTH_VIEW_DISABLED;
  return FEMU_AUTH_VIEW_ACTIVE;
}

#endif
