#ifndef FEMU_BEARER_SCAN_H
#define FEMU_BEARER_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_scan.h"

/* The decisions of the bearer-token checks other services make (femu_bearer.c), over scalars and bytes, proved with
 * PAL. The numbers returned are those of `femu_bearer_verdict_t`, pinned beside the caller. */

#define FEMU_BEARER_SAT_SUM(a, b) \
  ((_specint)a + (_specint)b > 9223372036854775807 ? 9223372036854775807 : \
   ((_specint)a + (_specint)b < -9223372036854775808 ? -9223372036854775808 : (_specint)a + (_specint)b))

/* Whether `now` has reached `exp + leeway`, the sum saturating as the reference adds. */
static inline bool femu_bearer_expired_at(int64_t exp, int64_t leeway, int64_t now)
  _ensures(return == ((_specint)now >= FEMU_BEARER_SAT_SUM(exp, leeway)))
{
  return now >= auth_sat_add_i64(exp, leeway);
}

/* The verdict on `exp`: the strict profile needs a whole number; otherwise an absent one never expires, a number
 * (whole or not) is compared and one of another kind is malformed. `expired` is the comparison of the number read. */
static inline uint32_t femu_bearer_expiry_verdict(bool strict, bool present, bool is_int, bool is_double, bool expired)
  _ensures(strict ==> return == (!is_int ? 1 : (expired ? 8 : 0)))
  _ensures(!strict ==> return == (!present ? 0 : ((!is_int && !is_double) ? 1 : (expired ? 8 : 0))))
{
  if (strict && !is_int) return 1U;
  if (!strict && !present) return 0U;
  if (!is_int && !is_double) return 1U;
  if (expired) return 8U;
  return 0U;
}

/* The issuer names the project: exactly `prefix` then the nonempty `project`. */
static inline bool femu_bearer_issuer_ok(_array const uint8_t *iss, size_t iss_len, _array const uint8_t *prefix,
                                         size_t prefix_len, _array const uint8_t *project, size_t project_len)
  _requires(iss_len <= iss._length && prefix_len <= prefix._length && project_len <= project._length)
  _ensures(return == (project_len > 0 && (_specint)iss_len == (_specint)prefix_len + (_specint)project_len &&
                      _forall(size_t k, k < prefix_len ==> iss[k] == prefix[k]) &&
                      _forall(size_t k, k < project_len ==> iss[prefix_len + k] == project[k])))
{
  if (project_len == 0U) return false;
  if (iss_len < prefix_len) return false;
  if (iss_len - prefix_len != project_len) return false;
  if (!femu_svc_prefix(iss, iss_len, prefix, prefix_len)) return false;
  return femu_svc_prefix(iss + prefix_len, project_len, project, project_len);
}

#define FEMU_BEARER_PLAIN_BYTE(c) (c >= 32 && c <= 126 && c != 34 && c != 92)

/* Whether a value the token carried may be quoted in a message: 1 to 256 bytes of printable ASCII, no quote or
 * backslash. */
static inline bool femu_bearer_plain(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= 256 && _forall(size_t k, k < len ==> FEMU_BEARER_PLAIN_BYTE(s[k]))))
{
  if (len == 0U || len > 256U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_BEARER_PLAIN_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < 32U || c > 126U || c == 34U || c == 92U) return false;
    i++;
  }
  return true;
}

/* Cloud Storage's routing of a tenant's token: none passes; one whose audience is another project is refused as
 * such (11); one whose project has no store or whose tenant is not live names an unknown tenant (7). `live` is only
 * consulted where it was looked up. */
static inline uint32_t femu_bearer_tenant_route(bool has_tenant, bool foreign, bool owner_has_store, bool live)
  _ensures(return == (!has_tenant ? 0 : (foreign ? 11 : ((!owner_has_store || !live) ? 7 : 0))))
{
  if (!has_tenant) return 0U;
  if (foreign) return 11U;
  if (!owner_has_store || !live) return 7U;
  return 0U;
}

/* The verdict on the token's subject from Auth's view of the account (`femu_auth_view_account_t`: 0 unreadable,
 * 1 unknown, 2 disabled, 3 active): active passes, unknown and disabled are named, anything else is malformed. */
static inline uint32_t femu_bearer_account_verdict(uint32_t view)
  _ensures(return == (view == 3 ? 0 : (view == 1 ? 9 : (view == 2 ? 10 : 1))))
{
  if (view == 3U) return 0U;
  if (view == 1U) return 9U;
  if (view == 2U) return 10U;
  return 1U;
}

static inline bool femu_bearer_revoked(bool check, bool has_since, int64_t since, int64_t auth_time)
  _ensures(return == (check && has_since && auth_time < since))
{
  return check && has_since && auth_time < since;
}

#endif
