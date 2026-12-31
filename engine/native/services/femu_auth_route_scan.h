#ifndef FEMU_AUTH_ROUTE_SCAN_H
#define FEMU_AUTH_ROUTE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Which Identity Toolkit route a path is, decided over codes of its first eight segments and of its custom method
 * (`auth_route_codes` in femu_auth.c writes them), proved with PAL. A segment past the eighth is never read: every
 * route below is shorter. */

/* Segment codes: the index of the word in kAuthRouteWords. */
#define FEMU_AR_EMPTY 0U
#define FEMU_AR_OTHER 1U
#define FEMU_AR_IT_HOST 2U           /* identitytoolkit.googleapis.com */
#define FEMU_AR_V1 3U
#define FEMU_AR_V2 4U
#define FEMU_AR_PROJECTS 5U
#define FEMU_AR_ACCOUNTS 6U
#define FEMU_AR_ADMIN 7U
#define FEMU_AR_MFA_ENROLLMENT 8U
#define FEMU_AR_MFA_SIGN_IN 9U
#define FEMU_AR_ST_HOST 10U          /* securetoken.googleapis.com */
#define FEMU_AR_TOKEN 11U
#define FEMU_AR_WWW_HOST 12U         /* www.googleapis.com */
#define FEMU_AR_IDENTITYTOOLKIT 13U
#define FEMU_AR_V3 14U
#define FEMU_AR_RELYINGPARTY 15U
#define FEMU_AR_RECAPTCHA_PARAMS 16U
#define FEMU_AR_PASSWORD_POLICY 17U
#define FEMU_AR_RECAPTCHA_CONFIG 18U
#define FEMU_AR_CONFIG 19U
#define FEMU_AR_RP_FIRST 20U         /* signupNewUser, verifyPassword, getAccountInfo, verifyCustomToken */
#define FEMU_AR_RP_LAST 23U
#define FEMU_AR_TENANTS 24U
#define FEMU_AR_IDENTITY_PLATFORM 25U
#define FEMU_AR_WORDS 26U

/* Custom method codes. */
#define FEMU_AR_M_NONE 0U
#define FEMU_AR_M_OTHER 1U
#define FEMU_AR_M_V1_ACCOUNT 2U      /* the thirteen `v1/accounts:<m>` end-user methods */
#define FEMU_AR_M_START 3U
#define FEMU_AR_M_FINALIZE 4U
#define FEMU_AR_M_WITHDRAW 5U
#define FEMU_AR_M_QUERY_ACCOUNTS 6U
#define FEMU_AR_M_CREATE_SESSION_COOKIE 7U
#define FEMU_AR_M_INITIALIZE_AUTH 8U

#define AR_MFA3(m) (m == 3 || m == 4 || m == 5)
#define AR_END_USER(c, n, m)                                                                                         \
  ((n == 3 && c[0] == 10) ? (m == 0 && c[1] == 3 && c[2] == 11) :                                                    \
   (n == 5 && c[0] == 12) ? (m == 0 && c[1] == 13 && c[2] == 14 && c[3] == 15 && c[4] >= 20 && c[4] <= 23) :       \
   (n < 3 || c[0] != 2) ? false :                                                                                    \
   (n == 3 && c[1] == 3) ? (c[2] == 6 ? m == 2 : (m == 0 && (c[2] == 5 || c[2] == 16))) :                            \
   (n == 3 && c[1] == 4) ? (m == 0 && (c[2] == 17 || c[2] == 18)) :                                                  \
   (n == 4 && c[1] == 4 && c[2] == 6) ? (c[3] == 8 ? AR_MFA3(m) : (c[3] == 9 && (m == 3 || m == 4))) : false)

/* `routes.rs`, every `end_user` route whatever its method. */
static inline bool femu_auth_route_end_user(_array const uint8_t *c, size_t n, uint8_t m)
  _requires(c._length == 8)
  _ensures(return == AR_END_USER(c, n, m))
{
  if (n == 3U && c[0] == FEMU_AR_ST_HOST) return m == FEMU_AR_M_NONE && c[1] == FEMU_AR_V1 && c[2] == FEMU_AR_TOKEN;
  if (n == 5U && c[0] == FEMU_AR_WWW_HOST) {
    return m == FEMU_AR_M_NONE && c[1] == FEMU_AR_IDENTITYTOOLKIT && c[2] == FEMU_AR_V3 && c[3] == FEMU_AR_RELYINGPARTY &&
           c[4] >= FEMU_AR_RP_FIRST && c[4] <= FEMU_AR_RP_LAST;
  }
  if (n < 3U || c[0] != FEMU_AR_IT_HOST) return false;
  if (n == 3U && c[1] == FEMU_AR_V1) {
    if (c[2] == FEMU_AR_ACCOUNTS) return m == FEMU_AR_M_V1_ACCOUNT;
    return m == FEMU_AR_M_NONE && (c[2] == FEMU_AR_PROJECTS || c[2] == FEMU_AR_RECAPTCHA_PARAMS);
  }
  if (n == 3U && c[1] == FEMU_AR_V2) {
    return m == FEMU_AR_M_NONE && (c[2] == FEMU_AR_PASSWORD_POLICY || c[2] == FEMU_AR_RECAPTCHA_CONFIG);
  }
  if (n == 4U && c[1] == FEMU_AR_V2 && c[2] == FEMU_AR_ACCOUNTS) {
    if (c[3] == FEMU_AR_MFA_ENROLLMENT) return m == FEMU_AR_M_START || m == FEMU_AR_M_FINALIZE || m == FEMU_AR_M_WITHDRAW;
    return c[3] == FEMU_AR_MFA_SIGN_IN && (m == FEMU_AR_M_START || m == FEMU_AR_M_FINALIZE);
  }
  return false;
}

/* `[identitytoolkit.googleapis.com/]v2/accounts/{mfaEnrollment,mfaSignIn}:<method>` by POST: the index of the
 * resource segment, or 0 for another route. */
#define AR_HOST_AT(c, n, k) ((n == k + 1 && c[0] == 2) ? 1 : 0)
#define AR_V2_MFA_AT(c, at) (c[at] == 4 && c[at + 1] == 6 && (c[at + 2] == 8 || c[at + 2] == 9))
static inline size_t femu_auth_route_v2_mfa(_array const uint8_t *c, size_t n, uint8_t m, bool post)
  _requires(c._length == 8)
  _ensures((!post || m == 0 || (n != 3 && n != 4) || (n == 4 && c[0] != 2)) ==> return == 0)
  _ensures((post && m != 0 && n == 3) ==> return == (AR_V2_MFA_AT(c, 0) ? 2 : 0))
  _ensures((post && m != 0 && n == 4 && c[0] == 2) ==> return == (AR_V2_MFA_AT(c, 1) ? 3 : 0))
{
  if (!post || m == FEMU_AR_M_NONE) return 0U;
  size_t at = 0U;
  if (n == 4U) {
    if (c[0] != FEMU_AR_IT_HOST) return 0U;
    at = 1U;
  } else if (n != 3U) {
    return 0U;
  }
  if (c[at] == FEMU_AR_V2 && c[at + 1U] == FEMU_AR_ACCOUNTS &&
      (c[at + 2U] == FEMU_AR_MFA_ENROLLMENT || c[at + 2U] == FEMU_AR_MFA_SIGN_IN)) {
    return at + 2U;
  }
  return 0U;
}

/* `[identitytoolkit.googleapis.com/]v1/projects/{p}:<want>`: the index of the project segment, or 0. */
#define AR_V1_PROJECT_AT(c, at) (c[at] == 3 && c[at + 1] == 5 && c[at + 2] != 0)
static inline size_t femu_auth_route_project_method(_array const uint8_t *c, size_t n, uint8_t m, uint8_t want)
  _requires(c._length == 8)
  _ensures((m != want || (n != 3 && n != 4) || (n == 4 && c[0] != 2)) ==> return == 0)
  _ensures((m == want && n == 3) ==> return == (AR_V1_PROJECT_AT(c, 0) ? 2 : 0))
  _ensures((m == want && n == 4 && c[0] == 2) ==> return == (AR_V1_PROJECT_AT(c, 1) ? 3 : 0))
{
  if (m != want) return 0U;
  size_t at = 0U;
  if (n == 4U && c[0] == FEMU_AR_IT_HOST) {
    at = 1U;
  } else if (n != 3U) {
    return 0U;
  }
  if (c[at] == FEMU_AR_V1 && c[at + 1U] == FEMU_AR_PROJECTS && c[at + 2U] != FEMU_AR_EMPTY) return at + 2U;
  return 0U;
}

/* `[identitytoolkit.googleapis.com/][admin/]v2/projects/{p}/config` without a custom method: the index of the
 * project segment, or 0. */
#define AR_HOST1(c) (c[0] == 2 ? 1 : 0)
#define AR_ADMIN_AT(c, n) ((AR_HOST1(c) < n && c[AR_HOST1(c)] == 7) ? AR_HOST1(c) + 1 : AR_HOST1(c))
#define AR_CONFIG_AT(c, at) (c[at] == 4 && c[at + 1] == 5 && c[at + 2] != 0 && c[at + 3] == 19)
static inline size_t femu_auth_route_admin_config(_array const uint8_t *c, size_t n, uint8_t m)
  _requires(c._length == 8)
  _ensures((m != 0 || n < 4) ==> return == 0)
  _ensures((m == 0 && n >= 4) ==>
           return == ((n == AR_ADMIN_AT(c, n) + 4 && AR_CONFIG_AT(c, AR_ADMIN_AT(c, n))) ? AR_ADMIN_AT(c, n) + 2 : 0))
{
  if (m != FEMU_AR_M_NONE || n < 4U) return 0U;
  size_t at = 0U;
  if (c[0] == FEMU_AR_IT_HOST) at = 1U;
  if (at < n && c[at] == FEMU_AR_ADMIN) at++;
  if (n == at + 4U && c[at] == FEMU_AR_V2 && c[at + 1U] == FEMU_AR_PROJECTS && c[at + 2U] != FEMU_AR_EMPTY &&
      c[at + 3U] == FEMU_AR_CONFIG) {
    return at + 2U;
  }
  return 0U;
}

/* `[identitytoolkit.googleapis.com/]<version>/<leaf>` with no custom method. */
static inline bool femu_auth_route_client(_array const uint8_t *c, size_t n, uint8_t m, uint8_t version, uint8_t leaf)
  _requires(c._length == 8)
  _ensures(return == (m == 0 && n == AR_HOST_AT(c, n, 2) + 2 && c[AR_HOST_AT(c, n, 2)] == version &&
                      c[AR_HOST_AT(c, n, 2) + 1] == leaf))
{
  if (m != FEMU_AR_M_NONE) return false;
  size_t at = (n == 3U && c[0] == FEMU_AR_IT_HOST) ? 1U : 0U;
  return n == at + 2U && c[at] == version && c[at + 1U] == leaf;
}

/* An Admin route below a project (`routes.rs`, `RouteClass::Admin`): the project configuration, `:queryAccounts`
 * and `:createSessionCookie` on a project, anything below `identitytoolkit.googleapis.com/[admin/]{v1,v2}/projects/
 * {p}`, `v2/projects/{p}/identityPlatform:initializeAuth`, and `v1/projects/{p}/accounts...`. */
/* The routes femu_auth_route_admin_config and femu_auth_route_project_method accept (a nonzero index). */
#define AR_ADMIN_CONFIG(c, n, m) (m == 0 && n >= 4 && n == AR_ADMIN_AT(c, n) + 4 && AR_CONFIG_AT(c, AR_ADMIN_AT(c, n)))
#define AR_PROJECT_METHOD(c, n, m, want) \
  (m == want && ((n == 3 && AR_V1_PROJECT_AT(c, 0)) || (n == 4 && c[0] == 2 && AR_V1_PROJECT_AT(c, 1))))
#define AR_ADMIN_BELOW(c, n, m)                                                                                       \
  (c[0] == 2 ? (n >= AR_ADMIN_AT(c, n) + 3 && (c[AR_ADMIN_AT(c, n)] == 3 || c[AR_ADMIN_AT(c, n)] == 4) &&          \
                c[AR_ADMIN_AT(c, n) + 1] == 5 && c[AR_ADMIN_AT(c, n) + 2] != 0)                                    \
             : ((n >= 4 && c[0] == 3 && c[1] == 5 && c[2] != 0 && c[3] == 6) ||                                     \
                (n == 4 && c[0] == 4 && c[1] == 5 && c[2] != 0 && c[3] == 25 && m == 8) ||                          \
                (n == 5 && c[0] == 7 && c[1] == 4 && c[2] == 5 && c[3] != 0 && c[4] == 25 && m == 8)))
static inline bool femu_auth_route_admin(_array const uint8_t *c, size_t n, uint8_t m)
  _requires(c._length == 8)
  _ensures(n == 0 ==> !return)
  _ensures((n > 0 && (AR_ADMIN_CONFIG(c, n, m) || AR_PROJECT_METHOD(c, n, m, 6) || AR_PROJECT_METHOD(c, n, m, 7))) ==>
           return)
  _ensures((n > 0 && !AR_ADMIN_CONFIG(c, n, m) && !AR_PROJECT_METHOD(c, n, m, 6) && !AR_PROJECT_METHOD(c, n, m, 7)) ==>
           return == AR_ADMIN_BELOW(c, n, m))
{
  if (n == 0U) return false;
  if (femu_auth_route_admin_config(c, n, m) != 0U ||
      femu_auth_route_project_method(c, n, m, FEMU_AR_M_QUERY_ACCOUNTS) != 0U ||
      femu_auth_route_project_method(c, n, m, FEMU_AR_M_CREATE_SESSION_COOKIE) != 0U) {
    return true;
  }
  if (c[0] == FEMU_AR_IT_HOST) {
    size_t at = 1U;
    if (at < n && c[at] == FEMU_AR_ADMIN) at++;
    return n >= at + 3U && (c[at] == FEMU_AR_V1 || c[at] == FEMU_AR_V2) && c[at + 1U] == FEMU_AR_PROJECTS &&
           c[at + 2U] != FEMU_AR_EMPTY;
  }
  if (n == 4U && c[0] == FEMU_AR_V2 && c[1] == FEMU_AR_PROJECTS && c[2] != FEMU_AR_EMPTY &&
      c[3] == FEMU_AR_IDENTITY_PLATFORM && m == FEMU_AR_M_INITIALIZE_AUTH) return true;
  if (n == 5U && c[0] == FEMU_AR_ADMIN && c[1] == FEMU_AR_V2 && c[2] == FEMU_AR_PROJECTS &&
      c[3] != FEMU_AR_EMPTY && c[4] == FEMU_AR_IDENTITY_PLATFORM && m == FEMU_AR_M_INITIALIZE_AUTH) return true;
  return n >= 4U && c[0] == FEMU_AR_V1 && c[1] == FEMU_AR_PROJECTS && c[2] != FEMU_AR_EMPTY && c[3] == FEMU_AR_ACCOUNTS;
}

#endif
