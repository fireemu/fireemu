#ifndef FEMU_AUTH_ROUTE_MATCH_H
#define FEMU_AUTH_ROUTE_MATCH_H

#include "femu_auth_route_scan.h"

/* Identity Toolkit accepts client forms with or without the service host. Secure Token has its own parser. */
static inline bool femu_auth_client_form(bool user, uint8_t first, uint32_t endpoint, uint8_t method)
  _ensures(return == (first != 10 && (user || (endpoint == 1 && method == 2))))
{
  return first != FEMU_AR_ST_HOST && (user || (endpoint == 1U && method == FEMU_AR_M_V1_ACCOUNT));
}

/* Collapse exactly one empty final segment before the cookie method, before authorization and tenant selection. */
#define AR_COOKIE_SLASH(c, n, a) \
  (AR_V1_PROJECT_AT(c, a) && ((n == a + 4 && c[a + 3] == 0) || \
   (n == a + 6 && c[a + 3] == 24 && c[a + 4] != 0 && c[a + 5] == 0)))
static inline bool femu_auth_cookie_slash(_array const uint8_t *c, size_t n, uint8_t m)
  _requires(c._length == 8)
  _ensures(return == (m == 7 && (c[0] == 2 ? AR_COOKIE_SLASH(c, n, 1) : AR_COOKIE_SLASH(c, n, 0))))
  _ensures(return ==> n >= 4 && n <= 7)
{
  if (m != FEMU_AR_M_CREATE_SESSION_COOKIE) return false;
  size_t a = c[0] == FEMU_AR_IT_HOST ? 1U : 0U;
  if (c[a] != FEMU_AR_V1 || c[a + 1U] != FEMU_AR_PROJECTS || c[a + 2U] == FEMU_AR_EMPTY) return false;
  if (n == a + 4U) return c[a + 3U] == FEMU_AR_EMPTY;
  return n == a + 6U && c[a + 3U] == FEMU_AR_TENANTS && c[a + 4U] != FEMU_AR_EMPTY && c[a + 5U] == FEMU_AR_EMPTY;
}

/* Return 1 for a user account path, 2 for a project collection, 3 for queryAccounts and 4 for createSessionCookie. Only the project routes select a segment. */
static inline uint32_t femu_auth_account_endpoint(_array const uint8_t *c, size_t n, uint8_t m, _out size_t *project)
  _requires(c._length == 8)
  _ensures(return <= 4)
  _ensures((return == 1) == ((n == 3 && c[0] == 2 && c[1] == 3 && c[2] == 6) || (n == 2 && c[0] == 3 && c[1] == 6)))
  _ensures((return == 2) == ((n == 5 && c[0] == 2 && c[1] == 3 && c[2] == 5 && c[3] != 0 && c[4] == 6) ||
                             (n == 4 && c[0] == 3 && c[1] == 5 && c[2] != 0 && c[3] == 6)))
  _ensures((return == 3) == (m == 6 && ((n == 4 && c[0] == 2 && c[1] == 3 && c[2] == 5 && c[3] != 0) ||
                                       (n == 3 && c[0] == 3 && c[1] == 5 && c[2] != 0))))
  _ensures((return == 4) == (m == 7 && ((n == 4 && c[0] == 2 && c[1] == 3 && c[2] == 5 && c[3] != 0) ||
                                       (n == 3 && c[0] == 3 && c[1] == 5 && c[2] != 0))))
  _ensures(*project == (return < 2 ? 0 : (c[0] == 2 ? 3 : 2)))
  _ensures(*project != 0 ==> *project < n)
{
  *project = 0U;
  bool host = c[0] == FEMU_AR_IT_HOST;
  size_t first = host ? 1U : 0U;
  if (c[first] != FEMU_AR_V1) return 0U;
  if (n == first + 2U && c[first + 1U] == FEMU_AR_ACCOUNTS) return 1U;
  if (c[first + 1U] != FEMU_AR_PROJECTS || c[first + 2U] == FEMU_AR_EMPTY) return 0U;
  if (n == first + 4U && c[first + 3U] == FEMU_AR_ACCOUNTS) {
    *project = first + 2U;
    return 2U;
  }
  if (n != first + 3U || (m != FEMU_AR_M_QUERY_ACCOUNTS && m != FEMU_AR_M_CREATE_SESSION_COOKIE)) return 0U;
  *project = first + 2U;
  return m == FEMU_AR_M_QUERY_ACCOUNTS ? 3U : 4U;
}

#endif
