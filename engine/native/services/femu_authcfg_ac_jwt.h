#ifndef FEMU_AUTHCFG_AC_JWT_H
#define FEMU_AUTHCFG_AC_JWT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Framing check for a compact JWS: 1..16384 bytes with exactly two `.` separators and three non-empty segments. */
static inline bool femu_authcfg_ac_jwt_dots(_array const uint8_t *tok, size_t len, _out size_t *dot0, _out size_t *dot1)
  _requires(len <= tok._length)
  _ensures(return == (len > 0 && len <= 16384 &&
                      _exists(size_t a, _exists(size_t b,
                        0 < a && a + 1 < b && b + 1 < len &&
                        tok[a] == 46 && tok[b] == 46 &&
                        _forall(size_t k, (k < len && k != a && k != b) ==> tok[k] != 46)))))
  _ensures(return ==> (0 < *dot0 && *dot0 + 1 < *dot1 && *dot1 + 1 < len &&
                       tok[*dot0] == 46 && tok[*dot1] == 46 &&
                       _forall(size_t k, (k < len && k != *dot0 && k != *dot1) ==> tok[k] != 46)))
  _ensures(!return ==> (*dot0 == 0 && *dot1 == 0))
{
  *dot0 = 0U;
  *dot1 = 0U;
  if (len == 0U || len > 16384U) return false;
  size_t a = 0U;
  size_t b = 0U;
  size_t count = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len > 0 && len <= 16384 && len <= tok._length && count <= 2 && *dot0 == 0 && *dot1 == 0)
    _invariant(count == 0 ==> _forall(size_t k, k < i ==> tok[k] != 46))
    _invariant(count == 1 ==> (a < i && tok[a] == 46 && _forall(size_t k, (k < i && k != a) ==> tok[k] != 46)))
    _invariant(count == 2 ==> (a < b && b < i && tok[a] == 46 && tok[b] == 46 &&
                               _forall(size_t k, (k < i && k != a && k != b) ==> tok[k] != 46)))
    _decreases(len - i)
  {
    if (tok[i] == 46U && count == 2U) return false;
    if (tok[i] == 46U) {
      if (count == 0U) {
        a = i;
      } else {
        b = i;
      }
      count++;
    }
    i++;
  }
  if (count != 2U || a == 0U || b <= a + 1U || b + 1U >= len) return false;
  *dot0 = a;
  *dot1 = b;
  return true;
}

/* JWT header validation order: 1=MALFORMED, 2=UNSUPPORTED_ALGORITHM, 3=UNKNOWN_KEY_ID, 0=NONE. */
static inline uint32_t femu_authcfg_ac_jwt_header_check(bool has_alg,
                                                        bool alg_rs256,
                                                        bool has_typ,
                                                        bool typ_jwt,
                                                        bool key_ok,
                                                        bool has_kid,
                                                        bool kid_eq)
  _ensures(return == (!has_alg ? 1 :
                      (!alg_rs256 || !has_typ || !typ_jwt) ? 2 :
                      (!key_ok || !has_kid || !kid_eq) ? 3 : 0))
{
  if (!has_alg) return 1U;
  if (!alg_rs256) return 2U;
  if (!has_typ || !typ_jwt) return 2U;
  if (!key_ok || !has_kid || !kid_eq) return 3U;
  return 0U;
}

/* JWT time claim validation: 1=MALFORMED, 5=NOT_YET_VALID, 6=EXPIRED, 0=NONE. */
static inline uint32_t femu_authcfg_ac_jwt_time_check(bool has_iat,
                                                      bool has_exp,
                                                      int64_t iat,
                                                      int64_t exp,
                                                      int64_t now_s,
                                                      bool allow_future_iat)
  _ensures(return == ((!has_iat || !has_exp || exp <= iat) ? 1 :
                      (!allow_future_iat && now_s < iat) ? 5 :
                      (now_s >= exp) ? 6 : 0))
{
  if (!has_iat || !has_exp || exp <= iat) return 1U;
  if (!allow_future_iat && now_s < iat) return 5U;
  if (now_s >= exp) return 6U;
  return 0U;
}

/* JWT issuer validation: 11=WRONG_PROJECT, 7=WRONG_ISSUER, 0=NONE. */
static inline uint32_t femu_authcfg_ac_jwt_issuer_check(bool has_project,
                                                        bool has_iss,
                                                        bool has_prefix,
                                                        bool number_eq,
                                                        bool known_number)
  _ensures(return == (!has_project ? 11 :
                      (!has_iss || !has_prefix) ? 7 :
                      !number_eq ? (known_number ? 11 : 7) : 0))
{
  if (!has_project) return 11U;
  if (!has_iss || !has_prefix) return 7U;
  if (!number_eq) return known_number ? 11U : 7U;
  return 0U;
}

/* JWT audience, subject, app, epoch and jti validation:
 * 1=MALFORMED, 8=WRONG_AUDIENCE, 9=UNKNOWN_APP, 10=APP_DISABLED, 11=WRONG_PROJECT, 12=WRONG_EPOCH, 0=NONE. */
static inline uint32_t femu_authcfg_ac_jwt_app_check(bool has_aud,
                                                     bool aud_ok,
                                                     bool has_sub,
                                                     size_t sub_len,
                                                     bool app_found,
                                                     bool known_anywhere,
                                                     bool app_enabled,
                                                     bool epoch_ok,
                                                     bool has_jti,
                                                     size_t jti_len)
  _ensures(return == (!has_aud ? 1 :
                      !aud_ok ? 8 :
                      (!has_sub || sub_len == 0) ? 1 :
                      !app_found ? (known_anywhere ? 11 : 9) :
                      !app_enabled ? 10 :
                      !epoch_ok ? 12 :
                      (!has_jti || jti_len == 0) ? 1 : 0))
{
  if (!has_aud) return 1U;
  if (!aud_ok) return 8U;
  if (!has_sub || sub_len == 0U) return 1U;
  if (!app_found) return known_anywhere ? 11U : 9U;
  if (!app_enabled) return 10U;
  if (!epoch_ok) return 12U;
  if (!has_jti || jti_len == 0U) return 1U;
  return 0U;
}

/* Checks whether `s[0..slen)` equals the concatenation `p[0..plen) + q[0..qlen)`. */
static inline bool femu_authcfg_ac_concat_eq(_array const uint8_t *s, size_t slen,
                                             _array const uint8_t *p, size_t plen,
                                             _array const uint8_t *q, size_t qlen)
  _requires(slen <= s._length && plen <= p._length && qlen <= q._length)
  _ensures(return == (plen <= slen && slen - plen == qlen &&
                      _forall(size_t k, k < plen ==> s[k] == p[k]) &&
                      _forall(size_t k, k < qlen ==> s[plen + k] == q[k])))
{
  if (plen > slen || slen - plen != qlen) return false;
  size_t i = 0U;
  while (i < plen)
    _invariant(i <= plen && plen <= slen && slen - plen == qlen && slen <= s._length && plen <= p._length && qlen <= q._length)
    _invariant(_forall(size_t k, k < i ==> s[k] == p[k]))
    _decreases(plen - i)
  {
    if (s[i] != p[i]) return false;
    i++;
  }
  size_t j = 0U;
  while (j < qlen)
    _invariant(j <= qlen && plen <= slen && slen - plen == qlen && slen <= s._length && plen <= p._length && qlen <= q._length)
    _invariant(_forall(size_t k, k < plen ==> s[k] == p[k]))
    _invariant(_forall(size_t k, k < j ==> s[plen + k] == q[k]))
    _decreases(qlen - j)
  {
    if (s[plen + j] != q[j]) return false;
    j++;
  }
  return true;
}

#endif
