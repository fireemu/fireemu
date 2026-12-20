#ifndef FEMU_AUTH_TENANT_ROUTES_H
#define FEMU_AUTH_TENANT_ROUTES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_TN_BAD_METHOD 0U
#define FEMU_TN_LIST 1U
#define FEMU_TN_CREATE 2U
#define FEMU_TN_READ 3U
#define FEMU_TN_PATCH 4U
#define FEMU_TN_DELETE 5U

#define FEMU_TN_IS_GET(s, n) (n == 3 && s[0] == 71 && s[1] == 69 && s[2] == 84)
#define FEMU_TN_IS_POST(s, n) (n == 4 && s[0] == 80 && s[1] == 79 && s[2] == 83 && s[3] == 84)
#define FEMU_TN_IS_PATCH(s, n) (n == 5 && s[0] == 80 && s[1] == 65 && s[2] == 84 && s[3] == 67 && s[4] == 72)
#define FEMU_TN_IS_DELETE(s, n) (n == 6 && s[0] == 68 && s[1] == 69 && s[2] == 76 && s[3] == 69 && s[4] == 84 && s[5] == 69)

/* Tenant and SAML management use the same five operations. A collection accepts GET or POST, an item GET, PATCH or DELETE. */
static inline uint8_t femu_tn_method(bool item, _array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (FEMU_TN_IS_GET(s, n) ? (item ? 3 : 1) :
                      (!item ? (FEMU_TN_IS_POST(s, n) ? 2 : 0) :
                       (FEMU_TN_IS_PATCH(s, n) ? 4 : (FEMU_TN_IS_DELETE(s, n) ? 5 : 0)))))
{
  if (n == 3U && s[0] == 71U && s[1] == 69U && s[2] == 84U) return item ? FEMU_TN_READ : FEMU_TN_LIST;
  if (!item) {
    if (n == 4U && s[0] == 80U && s[1] == 79U && s[2] == 83U && s[3] == 84U) return FEMU_TN_CREATE;
    return FEMU_TN_BAD_METHOD;
  }
  if (n == 5U && s[0] == 80U && s[1] == 65U && s[2] == 84U && s[3] == 67U && s[4] == 72U) return FEMU_TN_PATCH;
  if (n == 6U && s[0] == 68U && s[1] == 69U && s[2] == 76U && s[3] == 69U && s[4] == 84U && s[5] == 69U) return FEMU_TN_DELETE;
  return FEMU_TN_BAD_METHOD;
}

/* An optional service host is followed by at most one admin segment. */
static inline size_t femu_tn_route_base(size_t n, bool host, bool admin)
  _ensures(return <= 2 && return <= n)
  _ensures(return == (n == 0 ? 0 : (host ? (n > 1 && admin ? 2 : 1) : (admin ? 1 : 0))))
{
  if (n == 0U) return 0U;
  size_t base = host ? 1U : 0U;
  if (admin && base < n) base++;
  return base;
}

#define FEMU_TN_NO_RESOURCE 0U
#define FEMU_TN_COLLECTION 1U
#define FEMU_TN_ITEM 2U

/* The management path must name a project and never has a custom method. */
static inline uint8_t femu_tn_management(size_t n, size_t base, size_t custom, bool v2, bool projects, size_t project, bool tenants)
  _requires(base <= 2)
  _ensures(return == (custom == 0 && v2 && projects && project > 0 && tenants ?
                      (n == base + 4 ? 1 : (n == base + 5 ? 2 : 0)) : 0))
  _ensures(return > 0 ==> base + 3 < n)
  _ensures(return == 2 ==> base + 4 < n)
{
  if (custom != 0U || !v2 || !projects || project == 0U || !tenants) return FEMU_TN_NO_RESOURCE;
  if (n == base + 4U) return FEMU_TN_COLLECTION;
  return n == base + 5U ? FEMU_TN_ITEM : FEMU_TN_NO_RESOURCE;
}

#define FEMU_TN_WRONG_PROJECT 0U
#define FEMU_TN_LOCAL_PROJECT 1U
#define FEMU_TN_CHECK_SWITCH 2U

/* Only strict mode reads the multi-tenancy switch, and only after a nonempty project matches. */
static inline uint8_t femu_tn_project(size_t default_len, bool same, bool strict)
  _ensures(return == (default_len == 0 || !same ? 0 : (strict ? 2 : 1)))
{
  if (default_len == 0U || !same) return FEMU_TN_WRONG_PROJECT;
  return strict ? FEMU_TN_CHECK_SWITCH : FEMU_TN_LOCAL_PROJECT;
}

/* Route values match tn_route_t. The legacy relying-party path and the emulator's seven-segment form precede the general API routes. */
static inline uint8_t femu_tn_service_route(size_t count, bool secure_host, bool v1, bool token, bool www,
                                             bool toolkit, bool emulator, bool projects, bool tenants)
  _ensures(return == (count == (secure_host ? 3 : 2) && v1 && token ? 5 :
                      (count == 5 && www && toolkit ? 3 : (count == 7 && emulator && v1 && projects && tenants ? 2 : 0))))
{
  if (count == (secure_host ? 3U : 2U) && v1 && token) return 5U;
  if (count == 5U && www && toolkit) return 3U;
  if (count == 7U && emulator && v1 && projects && tenants) return 2U;
  return 0U;
}

/* In v2 the tenant forms with an IDP collection are accepted alongside the project-level SAML collection. */
static inline uint8_t femu_tn_provider_route(size_t count, size_t base, bool v2, bool projects, bool scoped,
                                              uint32_t collection, size_t custom)
  _requires(base <= 2)
  _ensures(return == (!v2 || !projects || custom > 0 ? 0 :
                      (scoped && (count == base + 6 || count == base + 7) ? (collection < 2 ? 7 : (collection == 2 ? 8 : 0)) :
                       (!scoped && (count == base + 4 || count == base + 5) && collection == 2 ? 8 : 0))))
  _ensures(return != 0 && scoped ==> base + 5 < count)
{
  if (!v2 || !projects || custom != 0U) return 0U;
  if (scoped) {
    if (count != base + 6U && count != base + 7U) return 0U;
    if (collection < 2U) return 7U;
  } else if (count != base + 4U && count != base + 5U) return 0U;
  return collection == 2U ? 8U : 0U;
}

/* The v2 account path needs the service host. A custom project action needs no accounts segment. */
static inline uint8_t femu_tn_user_route(size_t n, size_t base, bool v1, bool v2, bool accounts, bool projects,
                                         bool admin_accounts, bool client_config, size_t custom)
  _requires(base <= 1)
  _ensures(return == ((v1 && accounts && n == base + 2) || (v2 && accounts && base == 1 && n == 4) ? 3 :
                      (v1 && projects && ((n == base + 4 && admin_accounts) || (n == base + 3 && custom > 0)) ? 4 :
                       (n == base + 2 && v2 && client_config ? 6 : 0))))
{
  if (v1 && accounts && n == base + 2U) return 3U;
  if (base == 1U && n == 4U && v2 && accounts) return 3U;
  if (v1 && projects && ((n == base + 4U && admin_accounts) || (n == base + 3U && custom > 0U))) return 4U;
  if (n == base + 2U && v2 && client_config) return 6U;
  return 0U;
}

/* Strip the tenants marker and its ID. All retained tail segments have a source two places to the right. */
static inline size_t femu_tn_normalize(size_t count, size_t marker, _out size_t *tenant)
  _ensures(return == (marker + (_specint)1 < count ? count - 2 : count))
  _ensures(*tenant == (marker + (_specint)1 < count ? marker + 1 : count))
  _ensures(*tenant < count ==> (marker <= return && _forall(size_t k, (marker <= k && k < return) ==> k + 2 < count)))
{
  if (marker >= count || count - marker < 2U) {
    *tenant = count;
    return count;
  }
  *tenant = marker + 1U;
  return count - 2U;
}

#endif
