#ifndef FEMU_AUTH_VALUE_SCAN_H
#define FEMU_AUTH_VALUE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "femu_auth_scan.h"
#include "femu_auth_tenant_seed.h"

/* Numbers and identifiers that Auth's configuration and requests read from text, over bytes, proved with PAL. */

#define FEMU_AUTH_WS(c) (c == 32 || (c >= 9 && c <= 13))

/* What `femu_svc_decimal_i64` accepts on the bytes from `lo` to `hi`: Rust's `i64::from_str`. */
#define FEMU_AUTH_I64_OK(s, lo, hi)                                                                              \
  ((lo < hi && (s[lo] == 43 || s[lo] == 45) && lo + 1 < hi &&                                                    \
    _forall(size_t j, (lo + 1 <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&                                       \
    FEMU_SVC_DECIMAL(s, lo + 1, hi) <= 9223372036854775807 + (s[lo] == 45 ? 1 : 0)) ||                           \
   (lo < hi && s[lo] != 43 && s[lo] != 45 && _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) && \
    FEMU_SVC_DECIMAL(s, lo, hi) <= 9223372036854775807))

/* Rust's `str::trim` then `i64::from_str`: `*lo` and `*hi` bound the text without its ASCII white space, and the
 * answer and `*value` are those of `femu_svc_decimal_i64` on it. */
static inline bool femu_auth_i64_text(_array const uint8_t *s, size_t len, _out size_t *lo, _out size_t *hi,
                                      _out int64_t *value)
  _requires(len <= s._length)
  _ensures(*lo <= *hi && *hi <= len)
  _ensures(_forall(size_t j, j < *lo ==> FEMU_AUTH_WS(s[j])))
  _ensures(_forall(size_t j, (*hi <= j && j < len) ==> FEMU_AUTH_WS(s[j])))
  _ensures(*lo < *hi ==> (!FEMU_AUTH_WS(s[*lo]) && !FEMU_AUTH_WS(s[*hi - 1])))
  _ensures(return == FEMU_AUTH_I64_OK(s, *lo, *hi))
  _ensures(!return ==> *value == 0)
  _ensures((return && s[*lo] == 45) ==> (_specint)*value == 0 - FEMU_SVC_DECIMAL(s, *lo + 1, *hi))
  _ensures((return && s[*lo] != 45) ==> (_specint)*value ==
           ((s[*lo] == 43) ? FEMU_SVC_DECIMAL(s, *lo + 1, *hi) : FEMU_SVC_DECIMAL(s, *lo, *hi)))
{
  size_t a = 0U;
  while (a < len && (s[a] == 32U || (s[a] >= 9U && s[a] <= 13U)))
    _invariant(a <= len && len <= s._length)
    _invariant(_forall(size_t j, j < a ==> FEMU_AUTH_WS(s[j])))
    _decreases(len - a)
  {
    a++;
  }
  size_t b = len;
  while (b > a && (s[b - 1U] == 32U || (s[b - 1U] >= 9U && s[b - 1U] <= 13U)))
    _invariant(a <= b && b <= len && len <= s._length)
    _invariant(_forall(size_t j, j < a ==> FEMU_AUTH_WS(s[j])) && (a < len ==> !FEMU_AUTH_WS(s[a])))
    _invariant(_forall(size_t j, (b <= j && j < len) ==> FEMU_AUTH_WS(s[j])))
    _decreases(b)
  {
    b--;
  }
  *lo = a;
  *hi = b;
  return femu_svc_decimal_i64(s, a, b, value);
}

/* A TOTP code given as text: one to eight decimal digits, and their number (eight digits never exceed 99999999; the
 * contract states the bound rather than a lemma for it). */
static inline bool femu_auth_totp_digits(_array const uint8_t *s, size_t len, _out uint32_t *value)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 8 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
                      FEMU_SVC_DECIMAL(s, 0, len) <= 99999999))
  _ensures(return ==> (_specint)*value == FEMU_SVC_DECIMAL(s, 0, len))
  _ensures(!return ==> *value == 0)
{
  *value = 0U;
  if (len == 0U || len > 8U) return false;
  uint64_t n;
  if (!femu_svc_decimal_bounded(s, 0U, len, 99999999U, &n)) return false;
  *value = (uint32_t)n;
  return true;
}

/* A TOTP code given as a JSON integer: within 0 to 2^32 - 1. */
static inline bool femu_auth_totp_int_ok(int64_t n)
  _ensures(return == (n >= 0 && n <= 4294967295))
{
  return n >= 0 && n <= 4294967295LL;
}

/* A tenant ID that the generated format gives a display name: the name, a hyphen, then five bytes of `[a-z0-9]`. */
static inline bool femu_auth_generated_tenant_id(_array const uint8_t *id, size_t id_len, _array const uint8_t *name,
                                                 size_t name_len)
  _requires(id_len <= id._length && name_len <= name._length && name_len <= 1048576)
  _ensures(return == (id_len == name_len + 6 && _forall(size_t k, k < name_len ==> id[k] == name[k]) &&
                      id[name_len] == 45 &&
                      _forall(size_t k, (name_len + 1 <= k && k < id_len) ==>
                                        ((id[k] >= 97 && id[k] <= 122) || (id[k] >= 48 && id[k] <= 57)))))
{
  if (id_len != name_len + 6U) return false;
  if (!femu_svc_prefix(id, id_len, name, name_len)) return false;
  if (id[name_len] != 45U) return false;
  size_t i = name_len + 1U;
  while (i < id_len)
    _invariant(name_len + 1 <= i && i <= id_len && id_len == name_len + 6 && id_len <= id._length)
    _invariant(_forall(size_t k, (name_len + 1 <= k && k < i) ==>
                                 ((id[k] >= 97 && id[k] <= 122) || (id[k] >= 48 && id[k] <= 57))))
    _decreases(id_len - i)
  {
    if (!femu_auth_tenant_gen_suffix_byte_ok(id[i])) return false;
    i++;
  }
  return true;
}

/* Order of two optional instants: an absent one first, then by value; -1, 0 or 1. */
static inline int32_t femu_auth_cmp_optional_i64(bool has_a, int64_t a, bool has_b, int64_t b)
  _ensures((!has_a && !has_b) ==> return == 0)
  _ensures((!has_a && has_b) ==> return == -1)
  _ensures((has_a && !has_b) ==> return == 1)
  _ensures((has_a && has_b) ==> return == (a < b ? -1 : (a > b ? 1 : 0)))
{
  if (!has_a || !has_b) {
    if (has_a == has_b) return 0;
    return has_a ? 1 : -1;
  }
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

#endif
