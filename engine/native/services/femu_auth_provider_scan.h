#ifndef FEMU_AUTH_PROVIDER_SCAN_H
#define FEMU_AUTH_PROVIDER_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Field readers distinguish a rejected member from a defaulted member and a supplied value. */
#define FEMU_IDP_INVALID 0U
#define FEMU_IDP_ABSENT 1U
#define FEMU_IDP_VALUE 2U

/* Missing and JSON null are equivalent for optional strings. An empty required string is invalid even if the text is otherwise valid. */
static inline uint32_t femu_idp_string(bool absent, bool optional, bool text, size_t length, bool plain)
  _ensures(return == (absent ? (optional ? 1 : 0) : (text && (optional || length > 0) && plain ? 2 : 0)))
{
  if (absent) return optional ? FEMU_IDP_ABSENT : FEMU_IDP_INVALID;
  if (!text || (!optional && length == 0U) || !plain) return FEMU_IDP_INVALID;
  return FEMU_IDP_VALUE;
}

#define FEMU_IDP_FALSE 1U
#define FEMU_IDP_TRUE 2U
/* A missing flag uses the caller's default. Only a patch that permits null may default an explicitly null flag. */
static inline uint32_t femu_idp_boolean(bool supplied, bool null_value, bool allow_null, bool boolean, bool value, bool fallback)
  _ensures(return == (!supplied || (null_value && allow_null) ? (fallback ? 2 : 1) : (boolean ? (value ? 2 : 1) : 0)))
{
  if (!supplied || (null_value && allow_null)) return fallback ? FEMU_IDP_TRUE : FEMU_IDP_FALSE;
  if (!boolean) return FEMU_IDP_INVALID;
  return value ? FEMU_IDP_TRUE : FEMU_IDP_FALSE;
}

/* Apple accepts an optional object up to 4096 bytes after JSON serialization. */
static inline uint32_t femu_idp_apple(bool absent, bool object, bool written, size_t length)
  _ensures(return == (absent ? 1 : (object && written && length <= 4096 ? 2 : 0)))
{
  if (absent) return FEMU_IDP_ABSENT;
  if (!object || !written || length > 4096U) return FEMU_IDP_INVALID;
  return FEMU_IDP_VALUE;
}

/* An absent responseType selects the ID-token flow. An explicit object instead defaults each of its flags to false. */
static inline uint32_t femu_idp_response_mode(bool supplied, bool object)
  _ensures(return == (!supplied ? 1 : (object ? 2 : 0)))
{
  if (!supplied) return FEMU_IDP_ABSENT;
  return object ? FEMU_IDP_VALUE : FEMU_IDP_INVALID;
}

/* The final provider must select just one supported flow. The code flow also requires a nonempty client secret. */
static inline bool femu_idp_valid_config(bool token, bool id_token, bool code, bool has_secret, size_t secret_len)
  _ensures(return == (!token && id_token != code && (!code || (has_secret && secret_len != 0))))
{
  if (token || id_token == code) return false;
  return !code || (has_secret && secret_len > 0U);
}

#define FEMU_IDP_CREATE_OK 0U
#define FEMU_IDP_CREATE_CLIENT 1U
#define FEMU_IDP_CREATE_ISSUER 2U
#define FEMU_IDP_CREATE_BOTH 3U
#define FEMU_IDP_CREATE_SECRET 4U
/* The strict endpoint reports the first of four field errors before the common configuration parser runs. */
static inline uint32_t femu_idp_create_check(bool client_ok, bool issuer_ok, bool id_token, bool code, bool secret_ok)
  _ensures(return == (!client_ok ? 1 : (!issuer_ok ? 2 : (id_token && code ? 3 : (code && !secret_ok ? 4 : 0)))))
{
  if (!client_ok) return FEMU_IDP_CREATE_CLIENT;
  if (!issuer_ok) return FEMU_IDP_CREATE_ISSUER;
  if (id_token && code) return FEMU_IDP_CREATE_BOTH;
  if (code && !secret_ok) return FEMU_IDP_CREATE_SECRET;
  return FEMU_IDP_CREATE_OK;
}

/* A raw tenant adds two segments to the base route. Return the collection index only for a collection or an item. */
static inline size_t femu_idp_route_span(size_t count, size_t base, bool raw)
  _requires(base <= 2)
  _ensures(return == ((count == base + (raw ? 6 : 4) || count == base + (raw ? 7 : 5)) ? base + (raw ? 5 : 3) : 0))
  _ensures(return != 0 ==> (base + 2 < return && return < count && count <= return + 2))
{
  size_t k = base + (raw ? 5U : 3U);
  if (count != k + 1U && count != k + 2U) return 0U;
  return k;
}

/* OIDC, default and SAML use the values of auth_idp_collection_t. Three means an unknown path. */
static inline uint32_t femu_idp_collection(bool oidc, bool standard, bool saml)
  _ensures(return == (oidc ? 0 : (standard ? 1 : (saml ? 2 : 3))))
{
  if (oidc) return 0U;
  if (standard) return 1U;
  if (saml) return 2U;
  return 3U;
}

#define FEMU_IDP_DECLINE 0U
#define FEMU_IDP_OWNER_REQUIRED 1U
#define FEMU_IDP_UNKNOWN_TENANT 2U
#define FEMU_IDP_HANDLE 3U
/* Method mismatches decline before owner authentication. A raw tenant reports missing configuration only after authentication. */
static inline uint32_t femu_idp_admission(bool item, bool post, bool get, bool patch, bool remove, bool owner, bool raw)
  _ensures(return == (!(item ? get || patch || remove : post || get) ? 0 : (!owner ? 1 : (raw ? 2 : 3))))
{
  if (item ? !(get || patch || remove) : !(post || get)) return FEMU_IDP_DECLINE;
  if (!owner) return FEMU_IDP_OWNER_REQUIRED;
  if (raw) return FEMU_IDP_UNKNOWN_TENANT;
  return FEMU_IDP_HANDLE;
}

/* A strict public reply omits false flags. Storage and the emulator always emit them. */
#define FEMU_IDP_OMIT 0U
static inline uint32_t femu_idp_render_flag(bool value, bool complete)
  _ensures(return == (value ? 2 : (complete ? 1 : 0)))
{
  if (value) return FEMU_IDP_TRUE;
  return complete ? FEMU_IDP_FALSE : FEMU_IDP_OMIT;
}

/* The resource name needs a following comma exactly when another field will be written. */
static inline bool femu_idp_fields(bool emulator, bool enabled, bool client, bool secret, size_t apple)
  _ensures(return == (emulator || enabled || client || secret || apple > 0))
{
  return emulator || enabled || client || secret || apple != 0U;
}

/* The first position of the contiguous run of larger creation numbers before the current entry. Equal numbers keep their order. */
static inline size_t femu_idp_insert_at(_array const uint64_t *keys, size_t at)
  _requires(at < keys._length)
  _ensures(return <= at && (return == 0 || keys[return - 1] <= keys[at]))
  _ensures(_forall(size_t k, (return <= k && k < at) ==> keys[k] > keys[at]))
{
  size_t i = at;
  while (i > 0U)
    _invariant(i <= at && at < keys._length)
    _invariant(_forall(size_t k, (i <= k && k < at) ==> keys[k] > keys[at]))
    _decreases(i)
  {
    if (keys[i - 1U] <= keys[at]) return i;
    i--;
  }
  return i;
}

/* A supplied page token must name a record. Zero signals an unknown token and a token naming the last item selects an empty page. */
static inline size_t femu_idp_page_start(size_t at, size_t count)
  _ensures(return == (at < count ? at + 1 : 0))
  _ensures(return <= count)
{
  if (at >= count) return 0U;
  return at + 1U;
}

#define FEMU_IDP_PAGE_OMIT 0U
#define FEMU_IDP_PAGE_LAST 1U
#define FEMU_IDP_PAGE_NEXT 2U
/* Compute the visible slice and the response shape. A continuation names its final entry, which must exist. */
static inline uint32_t femu_idp_window(size_t count, size_t start, size_t page, bool emulator, _out size_t *shown)
  _requires(start <= count && page > 0)
  _ensures(*shown == (count - start > page ? page : count - start))
  _ensures(return == (count - start > page ? 2 : (count > start || emulator ? 1 : 0)))
  _ensures(start + *shown <= count && (return == 2 ==> (*shown > 0 && start + *shown < count)))
{
  size_t remaining = count - start;
  if (remaining > page) {
    *shown = page;
    return FEMU_IDP_PAGE_NEXT;
  }
  *shown = remaining;
  return remaining != 0U || emulator ? FEMU_IDP_PAGE_LAST : FEMU_IDP_PAGE_OMIT;
}

/* Take as much as fits of the next component of a bounded resource name. */
static inline size_t femu_idp_component_bytes(size_t used, size_t length, size_t limit)
  _ensures(return == (used >= limit ? 0 : (length < limit - used ? length : limit - used)))
  _ensures(return <= length && (used <= limit ==> used + return <= limit))
{
  if (used >= limit) return 0U;
  return length <= limit - used ? length : limit - used;
}

/* Refuse growth if either parallel allocation could overflow. The caller passes the smaller element limit. */
static inline size_t femu_idp_grow(size_t cap, size_t limit)
  _ensures(return == (cap == 0 ? (limit < 16 ? 0 : 16) : (2 * (_specint)cap > limit ? 0 : 2 * (_specint)cap)))
  _ensures(return == 0 || (cap < return && return <= limit))
{
  if (cap == 0U) return limit < 16U ? 0U : 16U;
  if (cap > limit / 2U) return 0U;
  return cap * 2U;
}

/* Space for the envelope and up to four variable-length members of a provider document. */
static inline size_t femu_idp_document_space(size_t a, size_t b, size_t c, size_t d, size_t limit)
  _ensures((return == 0) == (256 + (_specint)a + b + c + d > limit))
  _ensures(return > 0 ==> (return <= limit && (_specint)return == 256 + (_specint)a + b + c + d))
{
  if (limit < 256U || a > limit - 256U) return 0U;
  size_t used = 256U + a;
  if (b > limit - used) return 0U;
  used += b;
  if (c > limit - used) return 0U;
  used += c;
  if (d > limit - used) return 0U;
  return used + d;
}

/* The list writer starts with 256 bytes per visible record and one envelope. */
static inline size_t femu_idp_page_space(size_t shown, size_t limit)
  _ensures((return == 0) == (256 + 256 * (_specint)shown > limit))
  _ensures(return > 0 ==> (return <= limit && (_specint)return == 256 + 256 * (_specint)shown))
{
  if (limit < 256U || shown > (limit - 256U) / 256U) return 0U;
  return 256U + 256U * shown;
}

/* Provider storage prefixes end in a slash. The ID occupies the remaining bytes. */
static inline size_t femu_idp_key_space(size_t prefix, size_t id, size_t limit)
  _requires(prefix > 0)
  _ensures(return == ((_specint)prefix + id > limit ? 0 : (_specint)prefix + id))
  _ensures(return <= limit)
{
  if (prefix > limit || id > limit - prefix) return 0U;
  return prefix + id;
}

/* Updating a provider does not advance the sequence. A failed document write must never update it. */
static inline bool femu_idp_write_sequence(bool successful, bool creating)
  _ensures(return == (successful && creating))
{
  return successful && creating;
}

/* The query component of a provider seed escapes all but the unreserved ASCII bytes. */
static inline bool femu_idp_unreserved(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ||
                      c == 45 || c == 95 || c == 46 || c == 126))
{
  return (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) ||
         c == 45U || c == 95U || c == 46U || c == 126U;
}

#define FEMU_IDP_HEX(v) ((v) < 10 ? (v) + 48 : (v) + 55)
static inline void femu_idp_escape(uint8_t c, _array uint8_t *dst)
  _requires(dst._length == 3)
  _ensures(dst._length == 3 && dst[0] == 37 && dst[1] == FEMU_IDP_HEX(c / 16) && dst[2] == FEMU_IDP_HEX(c % 16))
{
  uint8_t hi = c / 16U;
  uint8_t lo = c % 16U;
  dst[0] = 37U;
  dst[1] = (uint8_t)(hi < 10U ? hi + 48U : hi + 55U);
  dst[2] = (uint8_t)(lo < 10U ? lo + 48U : lo + 55U);
}

static inline size_t femu_idp_escape_space(size_t len, size_t limit)
  _ensures(return == (3 * (_specint)len + 16 > limit ? 0 : 3 * (_specint)len + 16))
  _ensures(return <= limit)
{
  if (limit < 16U || len > (limit - 16U) / 3U) return 0U;
  return 3U * len + 16U;
}

#endif
