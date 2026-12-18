#ifndef FEMU_APPCHECK_SCAN_H
#define FEMU_APPCHECK_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_appcheck_text.h"
#include "femu_svc_decimal.h"

/* App Check's checks of debug tokens, digests, IP address digits and Firestore REST operations, over bytes, proved
 * with PAL. */

#define FEMU_AC_HEX_CI(c) ((c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70))
#define FEMU_AC_DASH_AT(i) (i == 8 || i == 13 || i == 18 || i == 23)
#define FEMU_AC_LOWER(c) ((c >= 65 && c <= 90) ? c + 32 : c)

/* A hexadecimal digit of either case: its value, or 16 for any other byte. */
static inline uint8_t femu_appcheck_hex_digit(uint8_t c)
  _ensures(return <= 16)
  _ensures((c >= 48 && c <= 57) ==> return == c - 48)
  _ensures((c >= 97 && c <= 102) ==> return == c - 87)
  _ensures((c >= 65 && c <= 70) ==> return == c - 55)
  _ensures(!FEMU_AC_HEX_CI(c) ==> return == 16)
{
  if (c >= 48U && c <= 57U) return (uint8_t)(c - 48U);
  if (c >= 97U && c <= 102U) return (uint8_t)(c - 87U);
  if (c >= 65U && c <= 70U) return (uint8_t)(c - 55U);
  return 16U;
}

/* A UUIDv4 debug token in either case (`8-4-4-4-12` hexadecimal digits, version 4, variant 8 to b), written in lower
 * case into `out` with a closing NUL. `out` is unspecified when the answer is false. */
static inline bool femu_appcheck_debug_token(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && out._length == 37)
  _ensures(out._length == 37)
  _ensures(return == (len == 36 &&
                      _forall(size_t i, i < 36 ==> (FEMU_AC_DASH_AT(i) ? s[i] == 45 : FEMU_AC_HEX_CI(s[i]))) &&
                      s[14] == 52 && (s[19] == 56 || s[19] == 57 || s[19] == 97 || s[19] == 98 || s[19] == 65 ||
                                      s[19] == 66)))
  _ensures(return ==> (out[36] == 0 && _forall(size_t i, i < 36 ==> out[i] == FEMU_AC_LOWER(s[i]))))
{
  if (len != 36U) return false;
  size_t i = 0U;
  while (i < 36U)
    _invariant(i <= 36 && len == 36 && len <= s._length && out._length == 37)
    _invariant(_forall(size_t k, k < i ==> (FEMU_AC_DASH_AT(k) ? s[k] == 45 : FEMU_AC_HEX_CI(s[k]))))
    _invariant(_forall(size_t k, k < i ==> out[k] == FEMU_AC_LOWER(s[k])))
    _decreases(36 - i)
  {
    uint8_t c = s[i];
    if (i == 8U || i == 13U || i == 18U || i == 23U) {
      if (c != 45U) return false;
    } else if (!((c >= 48U && c <= 57U) || (c >= 97U && c <= 102U) || (c >= 65U && c <= 70U))) {
      return false;
    }
    out[i] = (c >= 65U && c <= 90U) ? (uint8_t)(c + 32U) : c;
    i++;
  }
  out[36] = 0U;
  uint8_t v = s[19];
  return s[14] == 52U && (v == 56U || v == 57U || v == 97U || v == 98U || v == 65U || v == 66U);
}

#define FEMU_AC_HEX_LOWER_VALUE(c) ((c >= 48 && c <= 57) ? c - 48 : c - 87)
#define FEMU_AC_HEX_LOWER(c) ((c >= 48 && c <= 57) || (c >= 97 && c <= 102))

/* `2 * n` lower-case hexadecimal digits read into `n` bytes (a registered debug token's SHA-256). */
static inline bool femu_appcheck_digest(_array const uint8_t *s, size_t len, _array uint8_t *out, size_t n)
  _requires(len <= s._length && out._length == n && n <= 1024)
  _ensures(out._length == n)
  _ensures(return == (len == 2 * n && _forall(size_t k, k < len ==> FEMU_AC_HEX_LOWER(s[k]))))
  _ensures(return ==> _forall(size_t k, k < n ==>
                              out[k] == FEMU_AC_HEX_LOWER_VALUE(s[2 * k]) * 16 + FEMU_AC_HEX_LOWER_VALUE(s[2 * k + 1])))
{
  if (len != 2U * n) return false;
  size_t k = 0U;
  while (k < n)
    _invariant(k <= n && len == 2 * n && len <= s._length && out._length == n && n <= 1024)
    _invariant(_forall(size_t j, j < 2 * k ==> FEMU_AC_HEX_LOWER(s[j])))
    _invariant(_forall(size_t j, j < k ==>
                       out[j] == FEMU_AC_HEX_LOWER_VALUE(s[2 * j]) * 16 + FEMU_AC_HEX_LOWER_VALUE(s[2 * j + 1])))
    _decreases(n - k)
  {
    uint8_t hi = femu_appcheck_hex_value(s[2U * k]);
    uint8_t lo = femu_appcheck_hex_value(s[2U * k + 1U]);
    if (hi == 16U || lo == 16U) return false;
    out[k] = (uint8_t)(hi * 16U + lo);
    k++;
  }
  return true;
}

/* The operation a Firestore REST request names: its custom method when it has one (code 0), else by HTTP method
 * GET 1, POST 2, PATCH 3, DELETE 4, and 5 for any other. */
#define FEMU_AC_IS3(m, n, a, b, c) (n == 3 && m[0] == a && m[1] == b && m[2] == c)
static inline uint32_t femu_appcheck_rest_operation(_array const uint8_t *m, size_t len, bool has_custom)
  _requires(len <= m._length)
  _ensures(has_custom ==> return == 0)
  _ensures(!has_custom ==> return == (FEMU_AC_IS3(m, len, 71, 69, 84) ? 1 :
                                     (len == 4 && m[0] == 80 && m[1] == 79 && m[2] == 83 && m[3] == 84) ? 2 :
                                     (len == 5 && m[0] == 80 && m[1] == 65 && m[2] == 84 && m[3] == 67 && m[4] == 72) ? 3 :
                                     (len == 6 && m[0] == 68 && m[1] == 69 && m[2] == 76 && m[3] == 69 && m[4] == 84 &&
                                      m[5] == 69) ? 4 : 5))
{
  if (has_custom) return 0U;
  if (len == 3U && m[0] == 71U && m[1] == 69U && m[2] == 84U) return 1U;
  if (len == 4U && m[0] == 80U && m[1] == 79U && m[2] == 83U && m[3] == 84U) return 2U;
  if (len == 5U && m[0] == 80U && m[1] == 65U && m[2] == 84U && m[3] == 67U && m[4] == 72U) return 3U;
  if (len == 6U && m[0] == 68U && m[1] == 69U && m[2] == 76U && m[3] == 69U && m[4] == 84U && m[5] == 69U) return 4U;
  return 5U;
}

/* A registration's or observation's text: 1 to `max` bytes, valid UTF-8 (`utf8_ok`, which the caller has from
 * femu_utf8_validate), with no control character: no byte below 0x20, no DEL and no C1 character (C2 80..C2 9F). */
#define FEMU_AC_C1_ENDS_AT(s, j) (s[j - 1] == 194 && s[j] >= 128 && s[j] <= 159)
static inline bool femu_appcheck_text_ok(_array const uint8_t *s, size_t len, size_t max, bool utf8_ok)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= max && utf8_ok && _forall(size_t k, k < len ==> (s[k] >= 32 && s[k] != 127)) &&
                      _forall(size_t j, (0 < j && j < len) ==> !FEMU_AC_C1_ENDS_AT(s, j))))
{
  if (len == 0U || len > max || !utf8_ok) return false;
  size_t i = 0U;
  uint8_t before = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && (i > 0 ==> before == s[i - 1]) && (i == 0 ==> before == 0))
    _invariant(_forall(size_t k, k < i ==> (s[k] >= 32 && s[k] != 127)))
    _invariant(_forall(size_t j, (0 < j && j < i) ==> !FEMU_AC_C1_ENDS_AT(s, j)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < 32U || c == 127U) return false;
    if (before == 194U && c >= 128U && c <= 159U) return false;
    before = c;
    i++;
  }
  return true;
}

/* The end of an IPv4 octet's digits from `lo`: the first byte that is no digit, the end, or the third digit's
 * successor, whichever comes first. */
static inline size_t femu_appcheck_octet_end(_array const uint8_t *s, size_t lo, size_t len)
  _requires(lo <= len && len <= s._length)
  _ensures(lo <= return && return <= len && return - lo <= 3)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> (s[j] >= 48 && s[j] <= 57)))
  _ensures(return == len || return - lo == 3 || !(s[return] >= 48 && s[return] <= 57))
{
  size_t i = lo;
  while (i < len && i - lo < 3U && s[i] >= 48U && s[i] <= 57U)
    _invariant(lo <= i && i <= len && len <= s._length && i - lo <= 3)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

/* An IPv4 octet as Rust's `Ipv4Addr::from_str` takes it: the digits from `lo` to `hi` (all digits) spell at most
 * 255, without a leading zero. `*value` is the octet when the answer is true. */
static inline bool femu_appcheck_octet_ok(_array const uint8_t *s, size_t lo, size_t hi, _out uint8_t *value)
  _requires(lo <= hi && hi <= s._length)
  _requires(_forall(size_t j, (lo <= j && j < hi) ==> (s[j] >= 48 && s[j] <= 57)))
  _ensures(return == (lo < hi && FEMU_SVC_DECIMAL(s, lo, hi) <= 255 && (s[lo] != 48 || hi == lo + 1)))
  _ensures(return ==> (_specint)*value == FEMU_SVC_DECIMAL(s, lo, hi))
{
  *value = 0U;
  uint64_t n;
  if (!femu_svc_decimal_bounded(s, lo, hi, 255U, &n)) return false;
  if (s[lo] == 48U && hi != lo + 1U) return false;
  *value = (uint8_t)n;
  return true;
}

/* The bytes from `a` to `b` are one octet of a dotted IPv4 address: one to three digits, at most 255, no leading 0. */
#define FEMU_AC_OCTET(s, a, b)                                                                                       \
  (a < b && b <= a + 3 && _forall(size_t j, (a <= j && j < b) ==> (s[j] >= 48 && s[j] <= 57)) &&                   \
   FEMU_SVC_DECIMAL(s, a, b) <= 255 && (s[a] != 48 || b == a + 1))

/* One dotted IPv4 address from `lo` to `len` as Rust's `Ipv4Addr::from_str` reads it: four octets split by the dots
 * at `*d1`, `*d2` and `*d3`, their values in `out`. */
static inline bool femu_appcheck_ipv4(_array const uint8_t *s, size_t lo, size_t len, _array uint8_t *out,
                                      _out size_t *d1, _out size_t *d2, _out size_t *d3)
  _requires(lo <= len && len <= s._length && out._length == 4)
  _ensures(return ==> (lo < *d1 && *d1 < *d2 && *d2 < *d3 && *d3 < len && s[*d1] == 46 && s[*d2] == 46 &&
                       s[*d3] == 46))
  _ensures(return ==> (FEMU_AC_OCTET(s, lo, *d1) && FEMU_AC_OCTET(s, *d1 + 1, *d2) &&
                       FEMU_AC_OCTET(s, *d2 + 1, *d3) && FEMU_AC_OCTET(s, *d3 + 1, len)))
  _ensures(return ==> ((_specint)out[0] == FEMU_SVC_DECIMAL(s, lo, *d1) &&
                       (_specint)out[1] == FEMU_SVC_DECIMAL(s, *d1 + 1, *d2) &&
                       (_specint)out[2] == FEMU_SVC_DECIMAL(s, *d2 + 1, *d3) &&
                       (_specint)out[3] == FEMU_SVC_DECIMAL(s, *d3 + 1, len)))
{
  *d1 = lo;
  *d2 = lo;
  *d3 = lo;
  uint8_t v0 = 0U, v1 = 0U, v2 = 0U, v3 = 0U;
  size_t e0 = femu_appcheck_octet_end(s, lo, len);
  if (!femu_appcheck_octet_ok(s, lo, e0, &v0) || e0 == len || s[e0] != 46U) return false;
  size_t e1 = femu_appcheck_octet_end(s, e0 + 1U, len);
  if (!femu_appcheck_octet_ok(s, e0 + 1U, e1, &v1) || e1 == len || s[e1] != 46U) return false;
  size_t e2 = femu_appcheck_octet_end(s, e1 + 1U, len);
  if (!femu_appcheck_octet_ok(s, e1 + 1U, e2, &v2) || e2 == len || s[e2] != 46U) return false;
  size_t e3 = femu_appcheck_octet_end(s, e2 + 1U, len);
  if (!femu_appcheck_octet_ok(s, e2 + 1U, e3, &v3) || e3 != len) return false;
  out[0] = v0;
  out[1] = v1;
  out[2] = v2;
  out[3] = v3;
  *d1 = e0;
  *d2 = e1;
  *d3 = e2;
  return true;
}

/* A malformed percent escape at `i`: a `%` without two hexadecimal digits after it. */
#define FEMU_AC_BAD_ESCAPE(s, len, i) (s[i] == 37 && !(i + 1 < len && i + 2 < len && FEMU_AC_HEX_CI(s[i + 1]) && FEMU_AC_HEX_CI(s[i + 2])))

/* The escapes before `i` are complete: each `%` there has two hexadecimal digits after it, also before `i`. */
#define FEMU_AC_ESCAPES_DONE(s, i)                                                                                    \
  _forall(size_t j, (j < i && s[j] == 37) ==> (j + 1 < i && j + 2 < i && FEMU_AC_HEX_CI(s[j + 1]) && FEMU_AC_HEX_CI(s[j + 2])))

/* The first malformed percent escape of `s[0..len)`, or `len` when every `%` has two hexadecimal digits after it. One
 * pass that reads each byte once: `state` 1 follows a `%`, 2 its first digit. */
static inline size_t femu_appcheck_bad_escape(_array const uint8_t *s, size_t len)
  _requires(len <= s._length && len < 1073741824)
  _ensures(return <= len)
  _ensures(return == len ==> _forall(size_t i, i < len ==> !FEMU_AC_BAD_ESCAPE(s, len, i)))
  _ensures(return < len ==> FEMU_AC_BAD_ESCAPE(s, len, return))
{
  size_t i = 0U;
  uint32_t state = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len < 1073741824 && state <= 2)
    _invariant(state == 0 ==> FEMU_AC_ESCAPES_DONE(s, i))
    _invariant(state == 1 ==> (i >= 1 && s[i - 1] == 37 && FEMU_AC_ESCAPES_DONE(s, i - 1)))
    _invariant(state == 2 ==> (i >= 2 && s[i - 2] == 37 && FEMU_AC_HEX_CI(s[i - 1]) && FEMU_AC_ESCAPES_DONE(s, i - 2)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (state == 0U) {
      if (c == 37U) state = 1U;
    } else if (state == 1U) {
      if (!FEMU_AC_HEX_CI(c)) return i - 1U;
      state = 2U;
    } else {
      if (!FEMU_AC_HEX_CI(c)) return i - 2U;
      state = 0U;
    }
    i++;
  }
  if (state == 1U) return len - 1U;
  if (state == 2U) return len - 2U;
  return len;
}

#endif
