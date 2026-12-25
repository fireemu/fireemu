#ifndef FEMU_AUTH_PROJECT_SCAN_H
#define FEMU_AUTH_PROJECT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Which Auth paths are project- or tenant-scoped routes (`identity_toolkit/routes.rs`, Pattern::Project, Tenant,
 * ProjectResource, TenantResource), decided over the codes of the path's first eight segments (femu_auth_project.c
 * reads them), proved with PAL. */

#define FEMU_PJ_EMPTY 0U
#define FEMU_PJ_OTHER 1U
#define FEMU_PJ_EMULATOR 2U
#define FEMU_PJ_V1 3U
#define FEMU_PJ_PROJECTS 4U
#define FEMU_PJ_TENANTS 5U
#define FEMU_PJ_HOST 6U /* identitytoolkit.googleapis.com */
#define FEMU_PJ_V2 7U
#define FEMU_PJ_ADMIN 8U
#define FEMU_PJ_ACCOUNTS 9U
#define FEMU_PJ_CONFIG 10U
#define FEMU_PJ_OOB_CODES 11U
#define FEMU_PJ_VERIFICATION_CODES 12U
#define FEMU_PJ_TOTP_CODES 13U
#define FEMU_PJ_OAUTH_IDP 14U
#define FEMU_PJ_DEFAULT_IDP 15U
#define FEMU_PJ_SAML 16U

/* Custom methods (`:name`). */
#define FEMU_PJ_M_NONE 0U
#define FEMU_PJ_M_OTHER 1U
#define FEMU_PJ_M_SESSION_COOKIE 2U
#define FEMU_PJ_M_QUERY_ACCOUNTS 3U
#define FEMU_PJ_M_ACCOUNTS 4U /* lookup, batchCreate, batchGet, batchDelete, delete, update, query, sendOobCode */

#define PJ_TEN_RES(c) (c == 9 || c == 11 || c == 12 || c == 13)
#define PJ_EMU_RES(c) (c == 10 || PJ_TEN_RES(c))
#define PJ_IDP(c) (c == 14 || c == 15 || c == 16)
#define PJ_ACCT(m) (m == 0 || m == 4)

/* emulator/v1/projects/{p}/{resource} and emulator/v1/projects/{p}/tenants/{t}/{resource}, without a method. */
#define PJ_EMULATOR(c, n, m) \
  ((n == 5 && PJ_EMU_RES(c[4])) || (n == 7 && c[4] == 5 && c[5] != 0 && PJ_TEN_RES(c[6])))
/* identitytoolkit.googleapis.com/v1/projects/{p}[:method], .../accounts[:method] and the same under tenants/{t}. */
#define PJ_V1(c, n, m) \
  ((n == 4 && (m == 2 || m == 3)) || (n == 5 && c[4] == 9 && PJ_ACCT(m)) || \
   (n == 6 && c[4] == 5 && c[5] != 0 && m == 2) || (n == 7 && c[4] == 5 && c[5] != 0 && c[6] == 9 && PJ_ACCT(m)))
/* identitytoolkit.googleapis.com/v2/projects/{p}/..., without a method. */
#define PJ_V2(c, n, m) \
  (m == 0 && ((n == 5 && (c[4] == 5 || c[4] == 10 || PJ_IDP(c[4]))) || \
              (n == 6 && (c[4] == 5 || PJ_IDP(c[4])) && c[5] != 0) || \
              (n == 7 && c[4] == 5 && c[5] != 0 && PJ_IDP(c[6])) || \
              (n == 8 && c[4] == 5 && c[5] != 0 && c[7] != 0 && PJ_IDP(c[6]))))
/* identitytoolkit.googleapis.com/admin/v2/projects/{p}/... */
#define PJ_ADMIN(c, n) ((n == 6 && (c[5] == 10 || PJ_IDP(c[5]))) || (n == 7 && PJ_IDP(c[5]) && c[6] != 0))
/* identitytoolkit.googleapis.com/emulator/v1/projects/{p}/... */
#define PJ_HOST_EMULATOR(c, n) ((n == 6 && PJ_EMU_RES(c[5])) || (n == 8 && c[5] == 5 && c[6] != 0 && PJ_TEN_RES(c[7])))

#define PJ_IS_EMULATOR(c, m) (c[0] == 2 && c[1] == 3 && c[2] == 4 && c[3] != 0 && m == 0)
#define PJ_IS_V1(c) (c[1] == 3 && c[2] == 4 && c[3] != 0)
#define PJ_IS_V2(c) (c[1] == 7 && c[2] == 4 && c[3] != 0)
#define PJ_IS_ADMIN(c, n, m) (n >= 5 && c[1] == 8 && c[2] == 7 && c[3] == 4 && c[4] != 0 && m == 0)
#define PJ_IS_HOST_EMULATOR(c, n, m) (n >= 5 && c[1] == 2 && c[2] == 3 && c[3] == 4 && c[4] != 0 && m == 0)

/* Whether a path of `count` segments, whose first eight have the codes `c` (0 for an empty segment and for those
 * past the end), is one of these routes. Paths that are not are left to the daemon's project. */
static inline bool femu_auth_project_scoped(_array const uint8_t *c, size_t count, uint8_t m)
  _requires(c._length == 8)
  _ensures(count < 4 ==> !return)
  _ensures((count >= 4 && PJ_IS_EMULATOR(c, m)) ==> return == PJ_EMULATOR(c, count, m))
  _ensures((count >= 4 && !PJ_IS_EMULATOR(c, m) && c[0] != 6) ==> !return)
  _ensures((count >= 4 && !PJ_IS_EMULATOR(c, m) && c[0] == 6 && PJ_IS_V1(c)) ==> return == PJ_V1(c, count, m))
  _ensures((count >= 4 && !PJ_IS_EMULATOR(c, m) && c[0] == 6 && !PJ_IS_V1(c) && PJ_IS_V2(c)) ==>
           return == PJ_V2(c, count, m))
  _ensures((count >= 4 && !PJ_IS_EMULATOR(c, m) && c[0] == 6 && !PJ_IS_V1(c) && !PJ_IS_V2(c) &&
            PJ_IS_ADMIN(c, count, m)) ==> return == PJ_ADMIN(c, count))
  _ensures((count >= 4 && !PJ_IS_EMULATOR(c, m) && c[0] == 6 && !PJ_IS_V1(c) && !PJ_IS_V2(c) &&
            !PJ_IS_ADMIN(c, count, m)) ==> return == (PJ_IS_HOST_EMULATOR(c, count, m) && PJ_HOST_EMULATOR(c, count)))
{
  if (count < 4U) return false;
  if (c[0] == FEMU_PJ_EMULATOR && c[1] == FEMU_PJ_V1 && c[2] == FEMU_PJ_PROJECTS && c[3] != FEMU_PJ_EMPTY &&
      m == FEMU_PJ_M_NONE) {
    if (count == 5U) return PJ_EMU_RES(c[4]);
    if (count == 7U && c[4] == FEMU_PJ_TENANTS && c[5] != FEMU_PJ_EMPTY) return PJ_TEN_RES(c[6]);
    return false;
  }
  if (c[0] != FEMU_PJ_HOST) return false;
  if (c[1] == FEMU_PJ_V1 && c[2] == FEMU_PJ_PROJECTS && c[3] != FEMU_PJ_EMPTY) {
    if (count == 4U) return m == FEMU_PJ_M_SESSION_COOKIE || m == FEMU_PJ_M_QUERY_ACCOUNTS;
    if (count == 5U && c[4] == FEMU_PJ_ACCOUNTS) return PJ_ACCT(m);
    if (count == 6U && c[4] == FEMU_PJ_TENANTS && c[5] != FEMU_PJ_EMPTY) return m == FEMU_PJ_M_SESSION_COOKIE;
    if (count == 7U && c[4] == FEMU_PJ_TENANTS && c[5] != FEMU_PJ_EMPTY && c[6] == FEMU_PJ_ACCOUNTS) return PJ_ACCT(m);
    return false;
  }
  if (c[1] == FEMU_PJ_V2 && c[2] == FEMU_PJ_PROJECTS && c[3] != FEMU_PJ_EMPTY) {
    if (m != FEMU_PJ_M_NONE) return false;
    if (count == 5U) return c[4] == FEMU_PJ_TENANTS || c[4] == FEMU_PJ_CONFIG || PJ_IDP(c[4]);
    if (count == 6U) return (c[4] == FEMU_PJ_TENANTS || PJ_IDP(c[4])) && c[5] != FEMU_PJ_EMPTY;
    if (count == 7U && c[4] == FEMU_PJ_TENANTS && c[5] != FEMU_PJ_EMPTY) return PJ_IDP(c[6]);
    if (count == 8U && c[4] == FEMU_PJ_TENANTS && c[5] != FEMU_PJ_EMPTY && c[7] != FEMU_PJ_EMPTY) return PJ_IDP(c[6]);
    return false;
  }
  if (count >= 5U && c[1] == FEMU_PJ_ADMIN && c[2] == FEMU_PJ_V2 && c[3] == FEMU_PJ_PROJECTS && c[4] != FEMU_PJ_EMPTY &&
      m == FEMU_PJ_M_NONE) {
    if (count == 6U) return c[5] == FEMU_PJ_CONFIG || PJ_IDP(c[5]);
    if (count == 7U) return PJ_IDP(c[5]) && c[6] != FEMU_PJ_EMPTY;
    return false;
  }
  if (count >= 5U && c[1] == FEMU_PJ_EMULATOR && c[2] == FEMU_PJ_V1 && c[3] == FEMU_PJ_PROJECTS &&
      c[4] != FEMU_PJ_EMPTY && m == FEMU_PJ_M_NONE) {
    if (count == 6U) return PJ_EMU_RES(c[5]);
    if (count == 8U && c[5] == FEMU_PJ_TENANTS && c[6] != FEMU_PJ_EMPTY) return PJ_TEN_RES(c[7]);
    return false;
  }
  return false;
}

#endif
