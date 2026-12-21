#ifndef FEMU_AUTH_OIDC_TEXT_H
#define FEMU_AUTH_OIDC_TEXT_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Locate the first fragment and the first question mark before it. A '?' in a fragment never starts the query. */
static inline void femu_oidc_uri_delimiters(_array const uint8_t *uri, size_t len, _out size_t *query, _out size_t *fragment)
  _requires(len <= uri._length)
  _ensures(*query <= *fragment && *fragment <= len)
  _ensures((*fragment < len ==> uri[*fragment] == 35) && _forall(size_t k, k < *fragment ==> uri[k] != 35))
  _ensures((*query < *fragment ==> uri[*query] == 63) && _forall(size_t k, k < *query ==> uri[k] != 63))
{
  *fragment = femu_svc_find(uri, 0U, len, 35U);
  *query = femu_svc_find(uri, 0U, *fragment, 63U);
}

/* A mixed-case configuration ID never matches the lowercased lookup. */
static inline bool femu_oidc_upper(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t k, k < len && s[k] >= 65 && s[k] <= 90))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] < 65 || s[k] > 90)))
    _decreases(len - i)
  {
    if (s[i] >= 65U && s[i] <= 90U) return true;
    i++;
  }
  return false;
}

/* OIDC normalizes ASCII email letters and preserves every other byte. */
static inline void femu_oidc_email_copy(_array const uint8_t *src, size_t len, _array uint8_t *dst)
  _requires(len <= src._length && len <= dst._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, k < len ==> dst[k] == (src[k] >= 65 && src[k] <= 90 ? src[k] + 32 : src[k])))
  _ensures(_forall(size_t k, (len <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= src._length && len <= dst._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> dst[k] == (src[k] >= 65 && src[k] <= 90 ? src[k] + 32 : src[k])))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[i] = femu_svc_lower(src[i]);
    i++;
  }
}

/* The refusal envelope writes the same message twice. */
static inline size_t femu_oidc_error_space(size_t len, size_t limit)
  _ensures(return == (128 + 2 * (_specint)len > limit ? 0 : 128 + 2 * (_specint)len))
  _ensures(return <= limit)
{
  if (limit < 128U || len > (limit - 128U) / 2U) return 0U;
  return 128U + 2U * len;
}

/* Two variable-length fields plus the response envelope, with one failure value for every overflow. */
static inline size_t femu_oidc_response_space(size_t first, size_t second, size_t envelope, size_t limit)
  _requires(envelope > 0)
  _ensures((return == 0) == ((_specint)first + second + envelope > limit))
  _ensures(return != 0 ==> ((_specint)return == (_specint)first + second + envelope && return <= limit))
{
  if (envelope > limit || first > limit - envelope) return 0U;
  size_t used = envelope + first;
  if (second > limit - used) return 0U;
  return used + second;
}

#define FEMU_OIDC_STRING_ABSENT 0U
#define FEMU_OIDC_STRING_EMPTY 1U
#define FEMU_OIDC_STRING_VALUE 2U
/* Preserve a supplied string of length zero even when the JSON parser used a null data pointer. */
static inline uint32_t femu_oidc_string_kind(bool object, bool text, bool backed)
  _ensures(return == (!object || !text ? 0 : (backed ? 2 : 1)))
{
  if (!object || !text) return FEMU_OIDC_STRING_ABSENT;
  if (!backed) return FEMU_OIDC_STRING_EMPTY;
  return FEMU_OIDC_STRING_VALUE;
}

/* Only claims outside the standard set are exported. Preserve their order and allocate on the first retained member. */
#define FEMU_OIDC_ATTRIBUTE_SKIP 0U
#define FEMU_OIDC_ATTRIBUTE_ALLOCATE 1U
#define FEMU_OIDC_ATTRIBUTE_COPY 2U
static inline uint32_t femu_oidc_attribute(bool standard, size_t used, size_t index, size_t count)
  _requires(used <= index && index < count)
  _ensures(return == (standard ? 0 : (used == 0 ? 1 : 2)))
  _ensures(return != 0 ==> used + 1 <= count)
{
#ifndef C2PULSE
  (void)index;
  (void)count;
#endif
  if (standard) return FEMU_OIDC_ATTRIBUTE_SKIP;
  if (used == 0U) return FEMU_OIDC_ATTRIBUTE_ALLOCATE;
  return FEMU_OIDC_ATTRIBUTE_COPY;
}

#endif
