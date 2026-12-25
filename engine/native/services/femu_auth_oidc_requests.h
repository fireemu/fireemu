#ifndef FEMU_AUTH_OIDC_REQUESTS_H
#define FEMU_AUTH_OIDC_REQUESTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The bytes after a present delimiter end at the next delimiter or the end of the input. An empty part can still be present. */
static inline bool femu_oidc_part(size_t delimiter, size_t end, _out size_t *start, _out size_t *length)
  _ensures(return == (delimiter < end))
  _ensures(*start <= end && *length == end - *start)
  _ensures(return ==> *start == delimiter + 1)
  _ensures(!return ==> *start == end && *length == 0)
{
  *start = end;
  *length = 0U;
  if (delimiter >= end) return false;
  *start = delimiter + 1U;
  *length = end - *start;
  return true;
}

/* Iterate from the last fragment value through the form to the first query value. The first match in this order wins. */
static inline bool femu_oidc_previous_param(size_t query, size_t form, size_t fragment, size_t offset,
                                            _out size_t *layer, _out size_t *index)
  _ensures(return == (query <= 32 && form <= 32 && fragment <= 32 && offset < (_specint)query + form + fragment))
  _ensures(return ==> offset < 96 && *layer < 3 && *index < 32)
  _ensures(return && offset < fragment ==> *layer == 2 && *index + offset + 1 == fragment)
  _ensures(return && fragment <= offset && offset < fragment + form ==> *layer == 1 && *index + offset + 1 == fragment + form)
  _ensures(return && fragment + form <= offset ==> *layer == 0 && *index + offset + 1 == fragment + form + query)
  _ensures(!return ==> *layer == 3 && *index == 0)
{
  *layer = 3U;
  *index = 0U;
  if (query > 32U || form > 32U || fragment > 32U) return false;
  if (offset < fragment) {
    *layer = 2U;
    *index = fragment - offset - 1U;
    return true;
  }
  size_t tail = fragment + form;
  if (offset < tail) {
    *layer = 1U;
    *index = tail - offset - 1U;
    return true;
  }
  if (offset >= tail + query) return false;
  *layer = 0U;
  *index = tail + query - offset - 1U;
  return true;
}

/* A compact token signs the header, the first dot and the payload. Check every length before selecting the signed prefix. */
static inline bool femu_oidc_signed_prefix(size_t token, size_t header, size_t payload, size_t signature, _out size_t *prefix)
  _ensures(return == ((_specint)header + payload + signature + 2 == token))
  _ensures(return ==> *prefix == header + payload + 1 && *prefix < token && *prefix + signature + 1 == token)
  _ensures(!return ==> *prefix == 0)
{
  *prefix = 0U;
  if (header >= token || payload >= token - header - 1U) return false;
  size_t signed_length = header + 1U + payload;
  if (token - signed_length - 1U != signature) return false;
  *prefix = signed_length;
  return true;
}

/* Decimal magnitude of an issued-at timestamp, including the minimum signed 64-bit integer. */
static inline uint64_t femu_oidc_signed_seconds(int64_t seconds, _out bool *negative)
  _ensures(*negative == (seconds < 0))
  _ensures((_specint)return == (seconds < 0 ? 0 - (_specint)seconds : (_specint)seconds))
{
  *negative = seconds < 0;
  if (seconds >= 0) return (uint64_t)seconds;
  return (uint64_t)(-(seconds + 1)) + 1U;
}

#define FEMU_OIDC_DEFAULT_UNKNOWN 0U
#define FEMU_OIDC_DEFAULT_REFUSE 1U
#define FEMU_OIDC_DEFAULT_PARSE 2U
/* An unconfigured provider takes precedence. Only a configured Google token can trigger a quoted parse error. */
static inline uint32_t femu_oidc_default_action(bool configured, bool google, bool token)
  _ensures(return == (!configured ? 0 : (google && token ? 2 : 1)))
{
  if (!configured) return FEMU_OIDC_DEFAULT_UNKNOWN;
  if (google && token) return FEMU_OIDC_DEFAULT_PARSE;
  return FEMU_OIDC_DEFAULT_REFUSE;
}

/* Fold the optional scopes in one pass. A repeated or unrelated scope never removes an earlier match. */
static inline void femu_oidc_scope_step(_array const uint8_t *s, size_t len, bool *email, bool *profile)
  _requires(len <= s._length)
  _ensures(*email == (_old(*email) || (len == 5 && s[0] == 101 && s[1] == 109 && s[2] == 97 && s[3] == 105 && s[4] == 108)))
  _ensures(*profile == (_old(*profile) || (len == 7 && s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 102 &&
                                           s[4] == 105 && s[5] == 108 && s[6] == 101)))
{
  if (len == 5U && s[0] == 'e' && s[1] == 'm' && s[2] == 'a' && s[3] == 'i' && s[4] == 'l') *email = true;
  if (len == 7U && s[0] == 'p' && s[1] == 'r' && s[2] == 'o' && s[3] == 'f' && s[4] == 'i' && s[5] == 'l' && s[6] == 'e') {
    *profile = true;
  }
}

#endif
