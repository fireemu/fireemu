#ifndef FEMU_AUTH_TEXT_SCAN_H
#define FEMU_AUTH_TEXT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "femu_auth_tenant_seed.h"

/* Checks of the identifiers and texts that Auth's configuration, App Check and the session scope read, over bytes,
 * proved with PAL. */

#define FEMU_AUTH_ID_BYTE(c) \
  ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 46 || c == 95 || c == 45)

/* An identifier: `prefix`, then at least one byte of `[A-Za-z0-9._-]`, `max` bytes at most in all (the IDs of
 * default IdPs, OIDC and SAML providers, and session snapshot names). */
static inline bool femu_auth_prefixed_id_ok(_array const uint8_t *s, size_t len, _array const uint8_t *prefix,
                                            size_t prefix_len, size_t max)
  _requires(len <= s._length && prefix_len <= prefix._length)
  _ensures(return == (len > prefix_len && len <= max && _forall(size_t k, k < prefix_len ==> s[k] == prefix[k]) &&
                      _forall(size_t k, (prefix_len <= k && k < len) ==> FEMU_AUTH_ID_BYTE(s[k]))))
{
  if (len <= prefix_len || len > max) return false;
  if (!femu_svc_prefix(s, len, prefix, prefix_len)) return false;
  size_t i = prefix_len;
  while (i < len)
    _invariant(prefix_len <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (prefix_len <= k && k < i) ==> FEMU_AUTH_ID_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!((c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 46U || c == 95U || c == 45U)) {
      return false;
    }
    i++;
  }
  return true;
}

/* A provider's display text: at most `max` bytes, none below 0x20 and no DEL. */
static inline bool femu_auth_plain_text_ok(_array const uint8_t *s, size_t len, size_t max)
  _requires(len <= s._length)
  _ensures(return == (len <= max && _forall(size_t k, k < len ==> (s[k] >= 32 && s[k] != 127))))
{
  if (len > max) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] >= 32 && s[k] != 127)))
    _decreases(len - i)
  {
    if (s[i] < 32U || s[i] == 127U) return false;
    i++;
  }
  return true;
}

/* An App Check token header value: 1 to `max` bytes of visible ASCII without a comma (a comma would join two). */
static inline bool femu_appcheck_header_value_ok(_array const uint8_t *s, size_t len, size_t max)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= max && _forall(size_t k, k < len ==> (s[k] >= 33 && s[k] <= 126 && s[k] != 44))))
{
  if (len == 0U || len > max) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] >= 33 && s[k] <= 126 && s[k] != 44)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < 33U || c > 126U || c == 44U) return false;
    i++;
  }
  return true;
}

/* A port: an optional `+`, then decimal digits of at most 65535. */
static inline bool femu_appcheck_port_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(len > 0 && s[0] == 43 ==> return == (1 < len && _forall(size_t j, (1 <= j && j < len) ==> FEMU_SVC_DIGIT(s[j])) &&
                                                 FEMU_SVC_DECIMAL(s, 1, len) <= 65535))
  _ensures(!(len > 0 && s[0] == 43) ==> return == (0 < len && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
                                                    FEMU_SVC_DECIMAL(s, 0, len) <= 65535))
{
  uint64_t value;
  size_t lo = 0U;
  if (len > 0U && s[0] == 43U) lo = 1U;
  return femu_svc_decimal_bounded(s, lo, len, 65535U, &value);
}

/* A test phone number as the configuration takes it: `+` and 7 to 15 digits. */
static inline bool femu_auth_config_phone_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 8 && len <= 16 && s[0] == 43 && _forall(size_t k, (1 <= k && k < len) ==> (s[k] >= 48 && s[k] <= 57))))
{
  if (len < 8U || len > 16U || s[0] != 43U) return false;
  size_t i = 1U;
  while (i < len)
    _invariant(1 <= i && i <= len && len <= s._length && len >= 8)
    _invariant(_forall(size_t k, (1 <= k && k < i) ==> (s[k] >= 48 && s[k] <= 57)))
    _decreases(len - i)
  {
    if (s[i] < 48U || s[i] > 57U) return false;
    i++;
  }
  return true;
}

/* An update mask field names `member` or a path under it: the member, then the end or a dot. */
static inline bool femu_auth_path_under(_array const uint8_t *field, size_t len, _array const uint8_t *member, size_t n)
  _requires(len <= field._length && n <= member._length)
  _ensures(return == (n <= len && _forall(size_t k, k < n ==> field[k] == member[k]) && (len == n || field[n] == 46)))
{
  if (!femu_svc_prefix(field, len, member, n)) return false;
  if (len == n) return true;
  return field[n] == 46U;
}

/* A readable tenant ID (`auth.tenantIdFormat == "readable"`): 1 to 63 bytes, a letter first, then letters, digits and
 * hyphens. */
static inline bool femu_auth_readable_tenant_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 63 && ((s[0] >= 65 && s[0] <= 90) || (s[0] >= 97 && s[0] <= 122)) &&
                      _forall(size_t k, k < len ==> ((s[k] >= 48 && s[k] <= 57) || (s[k] >= 65 && s[k] <= 90) ||
                                                     (s[k] >= 97 && s[k] <= 122) || s[k] == 45))))
{
  if (!femu_auth_tenant_readable_id_len_ok(len)) return false;
  if (!femu_auth_tenant_readable_id_first_ok(s[0])) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len >= 1)
    _invariant(_forall(size_t k, k < i ==> ((s[k] >= 48 && s[k] <= 57) || (s[k] >= 65 && s[k] <= 90) ||
                                            (s[k] >= 97 && s[k] <= 122) || s[k] == 45)))
    _decreases(len - i)
  {
    if (!femu_auth_tenant_readable_id_byte_ok(s[i])) return false;
    i++;
  }
  return true;
}

#endif
