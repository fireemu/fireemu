#ifndef FEMU_AUTH_PROVIDER_SEED_SCAN_H
#define FEMU_AUTH_PROVIDER_SEED_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "femu_auth_provider_seeds.h"

/* The configuration file names a provider directly. A slash would make it a resource path. */
static inline bool femu_idp_seed_name(_array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures(return == _forall(size_t k, k < len ==> name[k] != 47))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length)
    _invariant(_forall(size_t k, k < i ==> name[k] != 47))
    _decreases(len - i)
  {
    if (!femu_auth_provider_name_byte_ok(name[i])) return false;
    i++;
  }
  return true;
}

/* Only remove a pair of quotes that is actually present. */
static inline bool femu_idp_quoted(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 2 && s[0] == 34 && s[len - 1] == 34))
{
  if (len < 2U) return false;
  return s[0] == 34U && s[len - 1U] == 34U;
}

/* snprintf takes a signed precision. Restrict the number of bytes before converting a JSON length to int. */
static inline size_t femu_idp_precision(size_t len, size_t max)
  _ensures(return == (len < max ? len : max))
  _ensures(return <= max && return <= len)
{
  if (len > max) return max;
  return len;
}

#define FEMU_IDP_SEED_SKIP 0U
#define FEMU_IDP_SEED_TYPE 1U
#define FEMU_IDP_SEED_CAPACITY 2U
#define FEMU_IDP_SEED_ROWS 3U
/* An omitted array leaves the configured collection alone. An empty array explicitly resets it. */
static inline uint32_t femu_idp_seed_array(bool absent, bool array, size_t count, size_t max_rows)
  _ensures(return == (absent ? 0 : (!array ? 1 : (count > max_rows ? 2 : 3))))
  _ensures(return == 3 ==> (array && count <= max_rows))
{
  if (absent) return FEMU_IDP_SEED_SKIP;
  if (!array) return FEMU_IDP_SEED_TYPE;
  if (count > max_rows) return FEMU_IDP_SEED_CAPACITY;
  return FEMU_IDP_SEED_ROWS;
}

/* An empty slice does not require a backing allocation. A missing copy of any nonempty slice aborts the batch. */
static inline bool femu_idp_seed_copies(size_t name, bool id_ok, size_t body, bool body_ok, size_t display, bool display_ok)
  _ensures(return == ((name == 0 || id_ok) && (body == 0 || body_ok) && (display == 0 || display_ok)))
{
  if (name > 0U && !id_ok) return false;
  if (body > 0U && !body_ok) return false;
  if (display > 0U && !display_ok) return false;
  return true;
}

/* The same acceptance criterion governs validation in the scratch store and replay in the fork. */
static inline bool femu_idp_seed_ok(bool handled, uint16_t status, bool exhausted)
  _ensures(return == (handled && status == 200 && !exhausted))
{
  return handled && status == 200U && !exhausted;
}

/* Never begin removal from an incomplete snapshot. */
static inline bool femu_idp_keys_ready(bool failed, bool exhausted, size_t count, size_t cap)
  _ensures(return == (!failed && !exhausted && count <= cap))
{
  return !failed && !exhausted && count <= cap;
}

/* All of these fields are read while producing the configuration display. */
static inline bool femu_idp_saml_display(bool certificates, bool idp, bool sso, bool callback, bool sp)
  _ensures(return == (certificates && idp && sso && callback && sp))
{
  return certificates && idp && sso && callback && sp;
}

#endif
