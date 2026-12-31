#ifndef FEMU_CLI_GCP_RULES_H
#define FEMU_CLI_GCP_RULES_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

#define GCP_ID_BYTE(c,i,n) (((c) >= 97 && (c) <= 122) || ((i) > 0 && (((c) >= 48 && (c) <= 57) || ((c) == 45 && (i) + 1 < (n)))))
static inline bool femu_gcp_project_id_valid(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 6 && n <= 30 && _forall(size_t j, j < n ==> GCP_ID_BYTE(s[j],j,n))))
{
  if (n < 6U || n > 30U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && n <= 30 && n >= 6)
    _invariant(_forall(size_t j, j < i ==> GCP_ID_BYTE(s[j],j,n)))
    _decreases(n - i)
  {
    if (!GCP_ID_BYTE(s[i],i,n)) return false;
    i++;
  }
  return true;
}

#define GCP_TOKEN_BYTE(c) ((c) > 32 && (c) < 127 && (c) != 34 && (c) != 39 && (c) != 92)
static inline bool femu_gcp_token_valid(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && _forall(size_t j, j < n ==> GCP_TOKEN_BYTE(s[j]))))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> GCP_TOKEN_BYTE(s[j])))
    _decreases(n - i)
  {
    if (!GCP_TOKEN_BYTE(s[i])) return false;
    i++;
  }
  return true;
}

static inline uint32_t femu_gcp_status(uint32_t code)
  _ensures(return == (code == 401 ? 2 : code >= 200 && code < 300 ? 1 : 0))
{
  if (code == 401U) return 2U;
  return code >= 200U && code < 300U ? 1U : 0U;
}

static inline uint32_t femu_gcp_bucket(bool modern, bool legacy)
  _ensures(return == (modern ? (legacy ? 3 : 1) : (legacy ? 2 : 0)))
{
  if (modern) return legacy ? 3U : 1U;
  return legacy ? 2U : 0U;
}

static inline bool femu_gcp_secret_key(bool credential, bool certificate, bool phone)
  _ensures(return == (credential || certificate || phone))
{
  return credential || certificate || phone;
}
static inline bool femu_gcp_totp_interval(int64_t n)
  _ensures(return == (n >= 0 && n <= 10))
{
  return n >= 0 && n <= 10;
}

static inline uint32_t femu_gcp_enforcement(bool enforced, bool unenforced)
  _ensures(return == (enforced ? 2 : unenforced ? 1 : 0))
{
  if (enforced) return 2U;
  return unenforced ? 1U : 0U;
}

static inline uint32_t femu_gcp_http_code(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return == (a >= 49 && a <= 53 && b >= 48 && b <= 57 && c >= 48 && c <= 57 ? (a - 48) * 100 + (b - 48) * 10 + (c - 48) : 0))
{
  if (a < 49U || a > 53U || b < 48U || b > 57U || c < 48U || c > 57U) return 0U;
  return ((uint32_t)a - 48U) * 100U + ((uint32_t)b - 48U) * 10U + ((uint32_t)c - 48U);
}
/* Apply to each byte after femu_utf8_validate. Missing predecessors are zero. */
static inline bool femu_gcp_safe_byte(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return == (c >= 32 && c != 127 && !(b == 194 && c >= 128 && c <= 159) &&
    !(b == 216 && c == 156) && !(a == 226 && ((b == 128 && (c == 142 || c == 143 || (c >= 170 && c <= 174))) || (b == 129 && c >= 166 && c <= 169)))))
{
  if (c < 32 || c == 127) return false;
  if (b == 194 && c >= 128 && c <= 159) return false;
  if (b == 216 && c == 156) return false;
  if (a != 226) return true;
  if (b == 128 && (c == 142 || c == 143 || (c >= 170 && c <= 174))) return false;
  if (b == 129 && c >= 166 && c <= 169) return false;
  return true;
}
#define GCP_SAFE_AT(s,j) ((s)[j] >= 32 && (s)[j] != 127 && !((j) > 0 && (s)[j - 1] == 194 && (s)[j] >= 128 && (s)[j] <= 159) && !((j) > 0 && (s)[j - 1] == 216 && (s)[j] == 156) && !((j) >= 2 && (s)[j - 2] == 226 && (((s)[j - 1] == 128 && ((s)[j] == 142 || (s)[j] == 143 || ((s)[j] >= 170 && (s)[j] <= 174))) || ((s)[j - 1] == 129 && (s)[j] >= 166 && (s)[j] <= 169))))
static inline bool femu_gcp_safe_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> GCP_SAFE_AT(s,j)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> GCP_SAFE_AT(s,j)))
    _decreases(n - i)
  {
    uint8_t a = 0U;
    uint8_t b = 0U;
    if (i >= 2U) a = s[i-2U];
    if (i > 0U) b = s[i-1U];
    if (!femu_gcp_safe_byte(a, b, s[i])) return false;
    i++;
  }
  return true;
}
#endif
