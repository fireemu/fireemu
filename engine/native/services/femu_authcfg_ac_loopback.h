#ifndef FEMU_AUTHCFG_AC_LOOPBACK_H
#define FEMU_AUTHCFG_AC_LOOPBACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_appcheck_scan.h"
#include "femu_auth_text_scan.h"
#include "femu_svc_ascii.h"

/* Scans up to four hexadecimal digits of one IPv6 group starting at `start`. */
static inline size_t femu_authcfg_ac_ipv6_group_end(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len && return - start <= 4)
  _ensures(_forall(size_t k, (start <= k && k < return) ==> FEMU_AC_HEX_CI(s[k])))
  _ensures((return < len && return - start < 4) ==> !FEMU_AC_HEX_CI(s[return]))
{
  size_t i = start;
  while (i < len && i - start < 4U && femu_appcheck_hex_digit(s[i]) != 16U)
    _invariant(start <= i && i <= len && i - start <= 4 && len <= s._length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> FEMU_AC_HEX_CI(s[k])))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

/* Evaluates one to four hexadecimal digits of an IPv6 group into a 16-bit value. */
static inline uint16_t femu_authcfg_ac_ipv6_group_val(_array const uint8_t *s, size_t start, size_t end)
  _requires(start < end && end <= s._length && end - start <= 4)
  _requires(_forall(size_t k, (start <= k && k < end) ==> FEMU_AC_HEX_CI(s[k])))
  _ensures(return <= 65535)
  _ensures((return == 0) == _forall(size_t k, (start <= k && k < end) ==> s[k] == 48))
{
  uint32_t value = 0U;
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length && end - start <= 4)
    _invariant(_forall(size_t k, (start <= k && k < end) ==> FEMU_AC_HEX_CI(s[k])))
    _invariant(value < 65536)
    _invariant(i - start == 0 ==> value == 0)
    _invariant(i - start == 1 ==> value < 16)
    _invariant(i - start == 2 ==> value < 256)
    _invariant(i - start == 3 ==> value < 4096)
    _invariant((value == 0) == _forall(size_t k, (start <= k && k < i) ==> s[k] == 48))
    _decreases(end - i)
  {
    uint8_t d = femu_appcheck_hex_digit(s[i]);
    value = value * 16U + (uint32_t)d;
    i++;
  }
  return (uint16_t)value;
}

/* Checks whether `count` parsed IPv6 groups with an optional `::` gap at `gap` (or `gap > 8` for no gap)
 * expand to the loopback address `0:0:0:0:0:0:0:1`. */
static inline bool femu_authcfg_ac_ipv6_expand_loopback(_array const uint16_t *groups, size_t count, size_t gap)
  _requires(count <= 8 && count <= groups._length && (gap > 8 || gap <= count))
  _ensures(return == ((gap > 8 ? count == 8 : count <= 7) &&
                      count > 0 && (gap > 8 || gap < count) &&
                      groups[count - 1] == 1 &&
                      _forall(size_t k, k < count - 1 ==> groups[k] == 0)))
{
  if (gap > 8U) {
    if (count != 8U) return false;
  } else {
    if (count > 7U) return false;
  }
  if (count == 0U) return false;
  if (gap <= 8U && gap == count) return false;
  if (groups[count - 1U] != 1U) return false;
  size_t k = 0U;
  while (k < count - 1U)
    _invariant(k <= count - 1 && count > 0 && count <= 8 && count <= groups._length)
    _invariant(_forall(size_t j, j < k ==> groups[j] == 0))
    _decreases(count - 1 - k)
  {
    if (groups[k] != 0U) return false;
    k++;
  }
  return true;
}

typedef struct {
  bool valid;
  bool bracketed;
  size_t host_start;
  size_t host_len;
} femu_authcfg_ac_authority_t;

/* Splits a Host/authority header into host bytes and validates any optional `:port` suffix.
 * Rejects empty input, any `@` userinfo separator, unclosed `[` brackets, and invalid ports. */
static inline femu_authcfg_ac_authority_t femu_authcfg_ac_authority_split(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return.valid ==> (len > 0 && _forall(size_t k, k < len ==> s[k] != 64)))
  _ensures(return.valid ==> (return.host_start <= len && return.host_len <= len - return.host_start))
  _ensures(return.valid ==> (return.bracketed == (s[0] == 91)))
  _ensures((return.valid && return.bracketed) ==> (return.host_start == 1 && return.host_len + 1 < len && s[return.host_len + 1] == 93))
  _ensures((return.valid && !return.bracketed) ==> return.host_start == 0)
  _ensures(!return.valid ==> (return.host_start == 0 && return.host_len == 0 && !return.bracketed))
{
  femu_authcfg_ac_authority_t bad = {false, false, 0U, 0U};
  if (len == 0U || femu_svc_find(s, 0U, len, 64U) < len) return bad;
  if (s[0] == 91U) {
    size_t close = femu_svc_find(s, 0U, len, 93U);
    if (close == len) return bad;
    if (close + 1U < len) {
      if (s[close + 1U] != 58U) return bad;
      size_t port_off = close + 2U;
      if (!femu_appcheck_port_ok(s + port_off, len - port_off)) return bad;
    }
    femu_authcfg_ac_authority_t ok = {true, true, 1U, close - 1U};
    return ok;
  }
  size_t colon = femu_svc_find(s, 0U, len, 58U);
  if (colon < len) {
    size_t port_off = colon + 1U;
    if (!femu_appcheck_port_ok(s + port_off, len - port_off)) return bad;
    femu_authcfg_ac_authority_t ok = {true, false, 0U, colon};
    return ok;
  }
  femu_authcfg_ac_authority_t ok = {true, false, 0U, len};
  return ok;
}

/* Checks whether the first whitespace-delimited scheme word of an Authorization header is `firebase` (any case). */
static inline bool femu_authcfg_ac_auth_scheme_firebase(_array const uint8_t *v, size_t len)
  _requires(len <= v._length)
  _ensures(return == _exists(size_t start,
    start + 8 <= len &&
    _forall(size_t k, k < start ==> (v[k] == 32 || v[k] == 9)) &&
    (start + 8 == len || v[start + 8] == 32 || v[start + 8] == 9) &&
    FEMU_SVC_LOWER(v[start]) == 102 &&
    FEMU_SVC_LOWER(v[start + 1]) == 105 &&
    FEMU_SVC_LOWER(v[start + 2]) == 114 &&
    FEMU_SVC_LOWER(v[start + 3]) == 101 &&
    FEMU_SVC_LOWER(v[start + 4]) == 98 &&
    FEMU_SVC_LOWER(v[start + 5]) == 97 &&
    FEMU_SVC_LOWER(v[start + 6]) == 115 &&
    FEMU_SVC_LOWER(v[start + 7]) == 101))
{
  size_t start = 0U;
  while (start < len && (v[start] == 32U || v[start] == 9U))
    _invariant(start <= len && len <= v._length)
    _invariant(_forall(size_t k, k < start ==> (v[k] == 32 || v[k] == 9)))
    _decreases(len - start)
  {
    start++;
  }
  if (len - start < 8U) return false;
  if (len - start > 8U && v[start + 8U] != 32U && v[start + 8U] != 9U) return false;
  if (femu_svc_lower(v[start]) != 102U) return false;
  if (femu_svc_lower(v[start + 1U]) != 105U) return false;
  if (femu_svc_lower(v[start + 2U]) != 114U) return false;
  if (femu_svc_lower(v[start + 3U]) != 101U) return false;
  if (femu_svc_lower(v[start + 4U]) != 98U) return false;
  if (femu_svc_lower(v[start + 5U]) != 97U) return false;
  if (femu_svc_lower(v[start + 6U]) != 115U) return false;
  if (femu_svc_lower(v[start + 7U]) != 101U) return false;
  return true;
}

#endif
