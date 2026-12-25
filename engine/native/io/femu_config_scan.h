#ifndef FEMU_CONFIG_SCAN_H
#define FEMU_CONFIG_SCAN_H
/* Checks of firebase.json and fireemu.toml values over their bytes, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_CONFIG_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_CONFIG_ALPHA(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90))
#define FEMU_CONFIG_LIMIT_BYTE(c) (((c) >= 65 && (c) <= 90) || FEMU_CONFIG_DIGIT(c) || (c) == 45)
/* Not allowed after `https://`: `?`, `#`, and ASCII white space. */
#define FEMU_CONFIG_URL_STOP(c) ((c) == 63 || (c) == 35 || (c) == 32 || ((c) >= 9 && (c) <= 13))
#define FEMU_CONFIG_LOW(c) (((c) >= 65 && (c) <= 90) ? c + 32 : c)
#define FEMU_CONFIG_IAM_AT(s, k) ((s)[k] == 46 && (s)[(k) + 1] == 105 && (s)[(k) + 2] == 97 && (s)[(k) + 3] == 109 && \
  (s)[(k) + 4] == 46 && (s)[(k) + 5] == 103 && (s)[(k) + 6] == 115 && (s)[(k) + 7] == 101 && (s)[(k) + 8] == 114 && \
  (s)[(k) + 9] == 118 && (s)[(k) + 10] == 105 && (s)[(k) + 11] == 99 && (s)[(k) + 12] == 101 && \
  (s)[(k) + 13] == 97 && (s)[(k) + 14] == 99 && (s)[(k) + 15] == 99 && (s)[(k) + 16] == 111 && \
  (s)[(k) + 17] == 117 && (s)[(k) + 18] == 110 && (s)[(k) + 19] == 116 && (s)[(k) + 20] == 46 && \
  (s)[(k) + 21] == 99 && (s)[(k) + 22] == 111 && (s)[(k) + 23] == 109)
/* `appspot` followed by the 24 bytes of `.gserviceaccount.com` with `.iam` dropped: `appspot.gserviceaccount.com`. */
#define FEMU_CONFIG_APPSPOT_AT(s, k) ((s)[k] == 97 && (s)[(k) + 1] == 112 && (s)[(k) + 2] == 112 && \
  (s)[(k) + 3] == 115 && (s)[(k) + 4] == 112 && (s)[(k) + 5] == 111 && (s)[(k) + 6] == 116 && \
  (s)[(k) + 7] == 46 && (s)[(k) + 8] == 103 && (s)[(k) + 9] == 115 && (s)[(k) + 10] == 101 && \
  (s)[(k) + 11] == 114 && (s)[(k) + 12] == 118 && (s)[(k) + 13] == 105 && (s)[(k) + 14] == 99 && \
  (s)[(k) + 15] == 101 && (s)[(k) + 16] == 97 && (s)[(k) + 17] == 99 && (s)[(k) + 18] == 99 && \
  (s)[(k) + 19] == 111 && (s)[(k) + 20] == 117 && (s)[(k) + 21] == 110 && (s)[(k) + 22] == 116 && \
  (s)[(k) + 23] == 46 && (s)[(k) + 24] == 99 && (s)[(k) + 25] == 111 && (s)[(k) + 26] == 109)

static inline bool femu_config_text_alpha(uint8_t c)
  _ensures(return == FEMU_CONFIG_ALPHA(c))
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* A limit ID: upper-case letters, digits and `-`, at least one. */
static inline bool femu_config_limit_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n != 0 && _forall(size_t j, j < n ==> FEMU_CONFIG_LIMIT_BYTE(s[j]))))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_CONFIG_LIMIT_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    if ((b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-') return false;
    i++;
  }
  return n != 0U;
}

/* A project or tenant ID in `auth.configOverrides`: not empty, no `/`. */
static inline bool femu_config_override_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n != 0 && _forall(size_t j, j < n ==> s[j] != 47)))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 47))
    _decreases(n - i)
  {
    if (s[i] == '/') return false;
    i++;
  }
  return true;
}

/* An identity provider's issuer: `https://`, a first byte that is not `/`, and no `?`, `#` or ASCII space. */
static inline bool femu_config_https_url(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 8 && s[0] == 104 && s[1] == 116 && s[2] == 116 && s[3] == 112 && s[4] == 115 &&
                      s[5] == 58 && s[6] == 47 && s[7] == 47 && s[8] != 47 &&
                      _forall(size_t j, (8 <= j && j < n) ==> !FEMU_CONFIG_URL_STOP(s[j]))))
{
  if (n <= 8U) return false;
  if (s[0] != 'h' || s[1] != 't' || s[2] != 't' || s[3] != 'p' || s[4] != 's' || s[5] != ':' || s[6] != '/' ||
      s[7] != '/' || s[8] == '/') {
    return false;
  }
  size_t i = 8U;
  while (i < n)
    _invariant(8 <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (8 <= j && j < i) ==> !FEMU_CONFIG_URL_STOP(s[j])))
    _decreases(n - i)
  {
    uint8_t ch = s[i];
    if (ch == '?' || ch == '#' || ch == ' ' || (ch >= 0x09U && ch <= 0x0DU)) return false;
    i++;
  }
  return true;
}

/* Whether a path ends in `.toml` in any letter case. */
static inline bool femu_config_ends_with_toml(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 5 && s[n - 5] == 46 && FEMU_CONFIG_LOW(s[n - 4]) == 116 && FEMU_CONFIG_LOW(s[n - 3]) == 111 &&
                      FEMU_CONFIG_LOW(s[n - 2]) == 109 && FEMU_CONFIG_LOW(s[n - 1]) == 108))
{
  if (n < 5U) return false;
  size_t e = n - 5U;
  return s[e] == '.' && FEMU_CONFIG_LOW(s[e + 1U]) == 't' && FEMU_CONFIG_LOW(s[e + 2U]) == 'o' &&
         FEMU_CONFIG_LOW(s[e + 3U]) == 'm' && FEMU_CONFIG_LOW(s[e + 4U]) == 'l';
}

/* The first `b`, or `n`. */
static inline size_t femu_config_first(_array const uint8_t *s, size_t n, uint8_t b)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == b)
  _ensures(_forall(size_t j, j < return ==> s[j] != b))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != b))
    _decreases(n - i)
  {
    if (s[i] == b) return i;
    i++;
  }
  return i;
}

/* Whether `.iam.gserviceaccount.com` starts at `k`. */
static inline bool femu_config_iam_at(_array const uint8_t *s, size_t k)
  _requires(k <= s._length && s._length - k >= 24)
  _ensures(return == FEMU_CONFIG_IAM_AT(s, k))
{
  return FEMU_CONFIG_IAM_AT(s, k);
}

/* Whether `appspot.gserviceaccount.com` starts at `k`. */
static inline bool femu_config_appspot_at(_array const uint8_t *s, size_t k)
  _requires(k <= s._length && s._length - k >= 27)
  _ensures(return == FEMU_CONFIG_APPSPOT_AT(s, k))
{
  return FEMU_CONFIG_APPSPOT_AT(s, k);
}

/* A service account address: after the first `@`, a domain that ends in `.iam.gserviceaccount.com` with something
 * before it, or a non-empty local part at exactly `appspot.gserviceaccount.com`. */
static inline bool femu_config_service_account(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (!_forall(size_t j, j < n ==> s[j] != 64) &&
                      _forall(size_t a, (a < n && s[a] == 64 && _forall(size_t j, j < a ==> s[j] != 64)) ==>
                        ((n - a - 1 > 24 && FEMU_CONFIG_IAM_AT(s, n - 24)) ||
                         (a > 0 && n - a - 1 == 27 && FEMU_CONFIG_APPSPOT_AT(s, a + 1))))))
{
  size_t at = femu_config_first(s, n, 64U);
  if (at == n) return false;
  size_t domain = n - at - 1U;
  if (domain > 24U) {
    if (femu_config_iam_at(s, n - 24U)) return true;
  }
  if (at == 0U || domain != 27U) return false;
  return femu_config_appspot_at(s, at + 1U);
}

/* Whether `s[from..to)` is all decimal digits. */
static inline bool femu_config_digits(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _ensures(return == _forall(size_t j, (from <= j && j < to) ==> FEMU_CONFIG_DIGIT(s[j])))
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> FEMU_CONFIG_DIGIT(s[j])))
    _decreases(to - i)
  {
    if (s[i] < '0' || s[i] > '9') return false;
    i++;
  }
  return true;
}

/* The shape of a protobuf duration's text before its `s`: digits, then optionally `.` and one to nine digits.
 * `*dot` is the first `.`, or `n`. */
static inline bool femu_config_duration_shape(_array const uint8_t *s, size_t n, _out size_t *dot)
  _requires(n <= s._length)
  _ensures(*dot <= n)
  _ensures(*dot < n ==> s[*dot] == 46)
  _ensures(_forall(size_t j, j < *dot ==> s[j] != 46))
  _ensures(return == (*dot > 0 && (*dot == n || (*dot + 2 <= n && n <= *dot + 10)) &&
                      _forall(size_t j, j < *dot ==> FEMU_CONFIG_DIGIT(s[j])) &&
                      _forall(size_t j, (*dot < j && j < n) ==> FEMU_CONFIG_DIGIT(s[j]))))
{
  size_t d = femu_config_first(s, n, 46U);
  *dot = d;
  if (d == 0U) return false;
  if (d < n && (n - d - 1U == 0U || n - d - 1U > 9U)) return false;
  if (!femu_config_digits(s, 0U, d)) return false;
  return d == n || femu_config_digits(s, d + 1U, n);
}

/* The code point of a well-formed UTF-8 sequence of `step` bytes at `i` (femu_utf8_step's answer). */
static inline uint32_t femu_config_utf8_value(_array const uint8_t *s, size_t i, size_t step)
  _requires(i < s._length && step >= 2 && step <= 4 && step <= s._length - i)
  _requires(s[i] >= 192 && _forall(size_t j, (i < j && j < i + step) ==> (s[j] >= 128 && s[j] <= 191)))
  _requires(step == 2 ==> s[i] <= 223)
  _requires(step == 3 ==> (s[i] >= 224 && s[i] <= 239))
  _requires(step == 4 ==> (s[i] >= 240 && s[i] <= 247))
  _ensures(step == 2 ==> return == (s[i] - 192) * 64 + (s[i + 1] - 128))
  _ensures(step == 3 ==> return == (s[i] - 224) * 4096 + (s[i + 1] - 128) * 64 + (s[i + 2] - 128))
  _ensures(step == 4 ==> return == (s[i] - 240) * 262144 + (s[i + 1] - 128) * 4096 + (s[i + 2] - 128) * 64 + (s[i + 3] - 128))
{
  if (step == 2U) return (uint32_t)(s[i] - 0xC0U) * 64U + (uint32_t)(s[i + 1U] - 0x80U);
  if (step == 3U) {
    return (uint32_t)(s[i] - 0xE0U) * 4096U + (uint32_t)(s[i + 1U] - 0x80U) * 64U + (uint32_t)(s[i + 2U] - 0x80U);
  }
  return (uint32_t)(s[i] - 0xF0U) * 262144U + (uint32_t)(s[i + 1U] - 0x80U) * 4096U +
         (uint32_t)(s[i + 2U] - 0x80U) * 64U + (uint32_t)(s[i + 3U] - 0x80U);
}

#endif
