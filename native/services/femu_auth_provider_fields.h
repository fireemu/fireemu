#ifndef FEMU_AUTH_PROVIDER_FIELDS_H
#define FEMU_AUTH_PROVIDER_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_auth_provider_scan.h"

/* Appending one component to the bounded resource name preserves earlier components and any unused tail. */
static inline size_t femu_idp_append_component(_array uint8_t *dst, size_t space, size_t used, _array const uint8_t *src, size_t len)
  _requires(used <= space && space == dst._length && len <= src._length)
  _ensures(dst._length == space && used <= return && return <= space)
  _ensures(return == (len <= space - used ? used + len : space))
  _ensures(_forall(size_t k, k < return - used ==> dst[used + k] == src[k]))
  _ensures(_forall(size_t k, (k < used || (return <= k && k < space)) ==> dst[k] == _old(dst[k])))
{
  size_t take = femu_idp_component_bytes(used, len, space);
  size_t i = 0U;
  while (i < take)
    _invariant(used <= space && space == dst._length && len <= src._length)
    _invariant(i <= take && take == (len <= space - used ? len : space - used))
    _invariant(_forall(size_t k, k < i ==> dst[used + k] == src[k]))
    _invariant(_forall(size_t k, (k < used || (used + i <= k && k < space)) ==> dst[k] == _old(dst[k])))
    _decreases(take - i)
  {
    dst[used + i] = src[i];
    i++;
  }
  return used + take;
}

/* A comma ends the current field. SAML visits an empty trailing field, whereas OIDC and default providers stop at the end. */
static inline bool femu_idp_mask_part(_array const uint8_t *mask, size_t len, size_t at, _out size_t *width, _out size_t *next)
  _requires(at <= len && len <= mask._length)
  _ensures(*width <= len - at && at <= *next && *next <= len)
  _ensures(_forall(size_t k, (at <= k && k < at + *width) ==> mask[k] != 44))
  _ensures(return ==> at + *width < len && mask[at + *width] == 44 && *next == at + *width + 1)
  _ensures(!return ==> at + *width == len && *next == len)
  _ensures(at < len ==> *next > at)
{
  size_t end = femu_svc_find(mask, at, len, 44U);
  *width = end - at;
  *next = end < len ? end + 1U : end;
  return end < len;
}

/* The profile accepts exactly the two lowercase provider arrays, including when either array is empty. */
static inline bool femu_idp_seed_key_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 4 && ((s[0] == 111 && s[1] == 105 && s[2] == 100 && s[3] == 99) ||
                                   (s[0] == 115 && s[1] == 97 && s[2] == 109 && s[3] == 108))))
{
  if (len != 4U) return false;
  if (s[0] == 'o') return s[1] == 'i' && s[2] == 'd' && s[3] == 'c';
  return s[0] == 's' && s[1] == 'a' && s[2] == 'm' && s[3] == 'l';
}

/* Locate the tenant marker and collection only when both are present in the unnormalized path. */
static inline bool femu_idp_raw_positions(size_t count, size_t base, _out size_t *marker, _out size_t *collection)
  _ensures(return == (base <= 2 && count >= (_specint)base + 6))
  _ensures(return ==> *marker == base + 3 && *collection == base + 5 && *marker < *collection && *collection < count)
  _ensures(!return ==> *marker == count && *collection == count)
{
  *marker = count;
  *collection = count;
  if (base > 2U || count < base + 6U) return false;
  *marker = base + 3U;
  *collection = base + 5U;
  return true;
}

#define FEMU_IDP_KEEP 3U
/* A missing nested SAML string preserves its previous value during a patch. Explicit null only clears an optional field. */
static inline uint32_t femu_idp_string_edit(bool missing, bool null_value, bool patch, bool optional, bool text, size_t len, bool plain)
  _ensures(return == (missing && patch ? 3 : (missing || null_value ? (optional ? 1 : 0) :
                      (text && (optional || len > 0) && plain ? 2 : 0))))
{
  if (missing && patch) return FEMU_IDP_KEEP;
  return femu_idp_string(missing || null_value, optional, text, len, plain);
}

#endif
