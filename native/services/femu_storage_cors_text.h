#ifndef FEMU_STORAGE_CORS_TEXT_H
#define FEMU_STORAGE_CORS_TEXT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The entries a bucket's CORS rules may hold (femu_storage_config.c `sc_cors_rule`): each list takes `*`, or a
 * nonempty word of its own alphabet. */

#define FEMU_CORS_METHOD_BYTE(b) ((b >= 65 && b <= 90) || b == 45)
#define FEMU_CORS_ORIGIN_BYTE(b) (b >= 33 && b <= 126 && b != 92)
#define FEMU_CORS_TCHAR(b)                                                                                          \
  ((b >= 97 && b <= 122) || (b >= 65 && b <= 90) || (b >= 48 && b <= 57) || b == 33 || b == 35 || b == 36 ||      \
   b == 37 || b == 38 || b == 39 || b == 42 || b == 43 || b == 45 || b == 46 || b == 94 || b == 95 || b == 96 ||  \
   b == 124 || b == 126)

/* A method: `*`, or capital letters and hyphens. */
static inline bool femu_storage_cors_method_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((len == 1 && s[0] == 42) || (len > 0 && _forall(size_t k, k < len ==> FEMU_CORS_METHOD_BYTE(s[k])))))
{
  if (len == 1U && s[0] == 42U) return true;
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && !(len == 1 && s[0] == 42))
    _invariant(_forall(size_t k, k < i ==> FEMU_CORS_METHOD_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t b = s[i];
    if (!((b >= 65U && b <= 90U) || b == 45U)) return false;
    i++;
  }
  return true;
}

/* An origin: `*`, or visible ASCII without a backslash. */
static inline bool femu_storage_cors_origin_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((len == 1 && s[0] == 42) || (len > 0 && _forall(size_t k, k < len ==> FEMU_CORS_ORIGIN_BYTE(s[k])))))
{
  if (len == 1U && s[0] == 42U) return true;
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && !(len == 1 && s[0] == 42))
    _invariant(_forall(size_t k, k < i ==> FEMU_CORS_ORIGIN_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t b = s[i];
    if (b < 33U || b > 126U || b == 92U) return false;
    i++;
  }
  return true;
}

/* A response header name: `*`, or an HTTP token (RFC 9110 tchar). */
static inline bool femu_storage_cors_header_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((len == 1 && s[0] == 42) || (len > 0 && _forall(size_t k, k < len ==> FEMU_CORS_TCHAR(s[k])))))
{
  if (len == 1U && s[0] == 42U) return true;
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && !(len == 1 && s[0] == 42))
    _invariant(_forall(size_t k, k < i ==> FEMU_CORS_TCHAR(s[k])))
    _decreases(len - i)
  {
    uint8_t b = s[i];
    bool alnum = (b >= 97U && b <= 122U) || (b >= 65U && b <= 90U) || (b >= 48U && b <= 57U);
    bool mark = b == 33U || b == 35U || b == 36U || b == 37U || b == 38U || b == 39U || b == 42U || b == 43U ||
                b == 45U || b == 46U || b == 94U || b == 95U || b == 96U || b == 124U || b == 126U;
    if (!alnum && !mark) return false;
    i++;
  }
  return true;
}

#endif
