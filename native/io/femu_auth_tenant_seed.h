#ifndef FEMU_AUTH_TENANT_SEED_H
#define FEMU_AUTH_TENANT_SEED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Readable tenant IDs (`auth.tenantIdFormat == "readable"`): 1..63 ASCII bytes, starting with a letter,
 * followed by ASCII letters, digits, or `-` (`tenant_seed.rs:57-66`). */
static inline bool femu_auth_tenant_readable_id_len_ok(size_t len)
  _ensures(return == (len >= 1 && len <= 63))
{
  return len >= 1U && len <= 63U;
}

static inline bool femu_auth_tenant_readable_id_first_ok(uint8_t b)
  _ensures(return == ((b >= 65U && b <= 90U) || (b >= 97U && b <= 122U)))
{
  return (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U);
}

static inline bool femu_auth_tenant_readable_id_byte_ok(uint8_t b)
  _ensures(return == ((b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 45U))
{
  return (b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 45U;
}

/* Generated tenant ID suffix (`auth.tenantIdFormat == "generated"`): 5 bytes of `[a-z0-9]` (`tenant_seed.rs:69-78`). */
static inline bool femu_auth_tenant_gen_suffix_byte_ok(uint8_t b)
  _ensures(return == ((b >= 97U && b <= 122U) || (b >= 48U && b <= 57U)))
{
  return (b >= 97U && b <= 122U) || (b >= 48U && b <= 57U);
}

/* ASCII lowercase fold for case-insensitive duplicate tenantId detection (`tenant_seed.rs:155`). */
static inline uint8_t femu_auth_tenant_ascii_lower(uint8_t b)
  _ensures((b >= 65U && b <= 90U) ==> return == b + 32U)
  _ensures(!(b >= 65U && b <= 90U) ==> return == b)
{
  if (b >= 65U && b <= 90U) return (uint8_t)(b + 32U);
  return b;
}

/* Under the strict profile, non-empty `auth.tenants` requires effective `allowTenants == true` (`config.rs:3622`). */
static inline bool femu_auth_tenants_allow_ok(bool emulator, size_t tenant_count, bool effective_allow_tenants)
  _ensures(return == (emulator || tenant_count == 0 || effective_allow_tenants))
{
  return emulator || tenant_count == 0U || effective_allow_tenants;
}

#endif
