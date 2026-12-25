#ifndef FEMU_AUTH_OIDC_SCAN_H
#define FEMU_AUTH_OIDC_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* The decisions of Auth's OIDC sign-in (femu_auth_oidc.c), over scalars and bytes, proved with PAL. */

#define FEMU_OIDC_AUTHORITY_SIGNED 1U
#define FEMU_OIDC_AUTHORITY_FIXTURE 2U

/* The authority's name (`idp_continuation_authority`), whose length counts toward the bounds:
 * "strict-signed-oidc-v1" or "fixture-idp-v1". */
static inline size_t oidc_authority_len(uint8_t authority)
  _ensures(return == (authority == 1 ? 21 : 14))
{
  if (authority == FEMU_OIDC_AUTHORITY_SIGNED) return 21U;
  return 14U;
}

#endif
