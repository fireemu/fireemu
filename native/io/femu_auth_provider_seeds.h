#ifndef FEMU_AUTH_PROVIDER_SEEDS_H
#define FEMU_AUTH_PROVIDER_SEEDS_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* `auth.providers.{oidc,saml}[*].name` must be a provider ID (`oidc.<id>` / `saml.<id>`), not a resource path (`/`). */
static inline bool femu_auth_provider_name_byte_ok(uint8_t b)
  _ensures(return == (b != 47U))
{
  return b != 47U;
}

/* Provider seed kind tag: 0 = OIDC, 1 = SAML. */
static inline bool femu_auth_provider_seed_kind_ok(uint8_t kind)
  _ensures(return == (kind <= 1U))
{
  return kind <= 1U;
}

/* Whether any provider seed list (OIDC or SAML) is declared. */
static inline bool femu_auth_provider_seed_present(bool oidc_present, bool saml_present)
  _ensures(return == (oidc_present || saml_present))
{
  return oidc_present || saml_present;
}

#endif
