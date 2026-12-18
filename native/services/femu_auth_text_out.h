#ifndef FEMU_AUTH_TEXT_OUT_H
#define FEMU_AUTH_TEXT_OUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_scan.h"

/* Text the Auth service writes out (escaped widget text, hex keys, generated ids) and the imported-password check,
 * proved with PAL. */

#define FEMU_AUTH_ALNUM(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57))
#define FEMU_AUTH_HEX_LOWER(v) ((v) < 10 ? (v) + 48 : (v) + 87)

/* A byte `encodeURIComponent` leaves as it is: letters, digits and `-_.!~*'()`. */
static inline bool femu_auth_uri_comp_plain(uint8_t c)
  _ensures(return == (FEMU_AUTH_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 33 || c == 126 || c == 42 ||
                      c == 39 || c == 40 || c == 41))
{
  return (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U || c == 95U ||
         c == 46U || c == 33U || c == 126U || c == 42U || c == 39U || c == 40U || c == 41U;
}

/* A byte a CSS `url(...)` inside HTML may carry as it is (`&` still becomes `&amp;`): letters, digits and
 * `-_.~:/?#[]@!$&*+,;=%`. Every other byte is written as a CSS escape. */
static inline bool femu_auth_css_url_safe(uint8_t c)
  _ensures(return == (FEMU_AUTH_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 126 || c == 58 || c == 47 ||
                      c == 63 || c == 35 || c == 91 || c == 93 || c == 64 || c == 33 || c == 36 || c == 38 ||
                      c == 42 || c == 43 || c == 44 || c == 59 || c == 61 || c == 37))
{
  return (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U || c == 95U ||
         c == 46U || c == 126U || c == 58U || c == 47U || c == 63U || c == 35U || c == 91U || c == 93U || c == 64U ||
         c == 33U || c == 36U || c == 38U || c == 42U || c == 43U || c == 44U || c == 59U || c == 61U || c == 37U;
}

/* Which HTML entity a byte becomes: 1 `&amp;`, 2 `&lt;`, 3 `&gt;`, 4 `&quot;`, 5 `&#39;`, 0 none (written as it is). */
static inline uint32_t femu_auth_html_escape(uint8_t c)
  _ensures(return <= 5)
  _ensures((return == 1) == (c == 38) && (return == 2) == (c == 60) && (return == 3) == (c == 62) &&
           (return == 4) == (c == 34) && (return == 5) == (c == 39))
{
  if (c == 38U) return 1U;
  if (c == 60U) return 2U;
  if (c == 62U) return 3U;
  if (c == 34U) return 4U;
  if (c == 39U) return 5U;
  return 0U;
}

/* How Rust's `{:?}` writes a byte of a string: 1 a backslash and the byte (`"` and `\`), 2 `\0`, 3 `\t`, 4 `\r`, 5
 * `\n`, 6 `\u{hex}` (another control character), 0 as it is. */
static inline uint32_t femu_auth_debug_escape(uint8_t c)
  _ensures(return <= 6)
  _ensures((return == 1) == (c == 34 || c == 92) && (return == 2) == (c == 0) && (return == 3) == (c == 9) &&
           (return == 4) == (c == 13) && (return == 5) == (c == 10))
  _ensures((return == 6) == ((c < 32 || c == 127) && c != 0 && c != 9 && c != 13 && c != 10))
{
  if (c == 34U || c == 92U) return 1U;
  if (c == 0U) return 2U;
  if (c == 9U) return 3U;
  if (c == 13U) return 4U;
  if (c == 10U) return 5U;
  if (c < 32U || c == 127U) return 6U;
  return 0U;
}

/* The OIDC refresh owner prefix `or/<64 lowercase hex digits of the digest>/`. */
static inline void femu_auth_owner_prefix_text(_array const uint8_t *digest, _array uint8_t *key, size_t key_len)
  _requires(digest._length >= 32 && key._length == key_len && key_len == 68)
  _ensures(key._length == key_len)
  _ensures(key[0] == 111 && key[1] == 114 && key[2] == 47 && key[67] == 47)
  _ensures(_forall(size_t k, k < 32 ==> (key[3 + 2 * k] == FEMU_AUTH_HEX_LOWER(digest[k] / 16) &&
                                         key[4 + 2 * k] == FEMU_AUTH_HEX_LOWER(digest[k] % 16))))
{
#ifndef C2PULSE
  (void)key_len;
#endif
  key[0] = 111U;
  key[1] = 114U;
  key[2] = 47U;
  size_t i = 0U;
  while (i < 32U)
    _invariant(i <= 32 && digest._length >= 32 && key._length == key_len && key_len == 68)
    _invariant(key[0] == 111 && key[1] == 114 && key[2] == 47)
    _invariant(_forall(size_t k, k < i ==> (key[3 + 2 * k] == FEMU_AUTH_HEX_LOWER(digest[k] / 16) &&
                                            key[4 + 2 * k] == FEMU_AUTH_HEX_LOWER(digest[k] % 16))))
    _decreases(32 - i)
  {
    uint8_t hi = (uint8_t)(digest[i] / 16U);
    uint8_t lo = (uint8_t)(digest[i] % 16U);
    key[3U + 2U * i] = hi < 10U ? (uint8_t)(hi + 48U) : (uint8_t)(hi + 87U);
    key[4U + 2U * i] = lo < 10U ? (uint8_t)(lo + 48U) : (uint8_t)(lo + 87U);
    i++;
  }
  key[67] = 47U;
}

/* Byte `k` of a version-4 UUID drawn from `mac`: the version nibble 4 in byte 6 and the variant bits 10 in byte 8. */
#define FEMU_AUTH_UUID_BYTE(mac, k) \
  ((k) == 6 ? (mac[6] % 16) + 64 : ((k) == 8 ? (mac[8] % 64) + 128 : mac[k]))
#define FEMU_AUTH_UUID_PAIR(mac, out, k, at)                                                     \
  (out[at] == FEMU_AUTH_HEX_LOWER(FEMU_AUTH_UUID_BYTE(mac, k) / 16) &&                               \
   out[(at) + 1] == FEMU_AUTH_HEX_LOWER(FEMU_AUTH_UUID_BYTE(mac, k) % 16))

/* Byte `i` of the UUID as two lowercase hex digits at `out[at]` and `out[at + 1]`. */
#define FEMU_AUTH_UUID_PUT(i, at)                                                                              \
    uint8_t b = (i) == 6U ? (uint8_t)(mac[6] % 16U + 64U) : ((i) == 8U ? (uint8_t)(mac[8] % 64U + 128U) : mac[i]); \
    uint8_t hi = (uint8_t)(b / 16U);                                                                         \
    uint8_t lo = (uint8_t)(b % 16U);                                                                         \
    out[at] = hi < 10U ? (uint8_t)(hi + 48U) : (uint8_t)(hi + 87U);                                          \
    out[(at) + 1U] = lo < 10U ? (uint8_t)(lo + 48U) : (uint8_t)(lo + 87U)

#define FEMU_AUTH_UUID_G0(n) _forall(size_t k, k < (n) ==> FEMU_AUTH_UUID_PAIR(mac, out, k, 2 * k))
#define FEMU_AUTH_UUID_G1(n) _forall(size_t k, (4 <= k && k < (n)) ==> FEMU_AUTH_UUID_PAIR(mac, out, k, 2 * k + 1))
#define FEMU_AUTH_UUID_G2(n) _forall(size_t k, (6 <= k && k < (n)) ==> FEMU_AUTH_UUID_PAIR(mac, out, k, 2 * k + 2))
#define FEMU_AUTH_UUID_G3(n) _forall(size_t k, (8 <= k && k < (n)) ==> FEMU_AUTH_UUID_PAIR(mac, out, k, 2 * k + 3))
#define FEMU_AUTH_UUID_G4(n) _forall(size_t k, (10 <= k && k < (n)) ==> FEMU_AUTH_UUID_PAIR(mac, out, k, 2 * k + 4))
#define FEMU_AUTH_UUID_DASHES (out[8] == 45 && out[13] == 45 && out[18] == 45 && out[23] == 45)
#define FEMU_AUTH_UUID_FRAME (mac._length >= 16 && out._length == out_len && out_len == 36)

/* The lowercase `8-4-4-4-12` text of the version-4 UUID made from the first 16 bytes of `mac`: bytes 0..3, 4..5,
 * 6..7, 8..9 and 10..15 as hex, with dashes between the groups. */
static inline void femu_auth_uuid4_text(_array const uint8_t *mac, _array uint8_t *out, size_t out_len)
  _requires(mac._length >= 16 && out._length == out_len && out_len == 36)
  _ensures(out._length == out_len)
  _ensures(out[8] == 45 && out[13] == 45 && out[18] == 45 && out[23] == 45)
  _ensures(FEMU_AUTH_UUID_G0(4) && FEMU_AUTH_UUID_G1(6) && FEMU_AUTH_UUID_G2(8) && FEMU_AUTH_UUID_G3(10) && FEMU_AUTH_UUID_G4(16))
{
#ifndef C2PULSE
  (void)out_len;
#endif
  out[8] = 45U;
  out[13] = 45U;
  out[18] = 45U;
  out[23] = 45U;
  size_t i = 0U;
  while (i < 4U)
    _invariant(i <= 4 && FEMU_AUTH_UUID_FRAME && FEMU_AUTH_UUID_DASHES)
    _invariant(FEMU_AUTH_UUID_G0(i))
    _decreases(4 - i)
  {
    FEMU_AUTH_UUID_PUT(i, 2U * i);
    i++;
  }
  while (i < 6U)
    _invariant(4 <= i && i <= 6 && FEMU_AUTH_UUID_FRAME && FEMU_AUTH_UUID_DASHES)
    _invariant(FEMU_AUTH_UUID_G0(4) && FEMU_AUTH_UUID_G1(i))
    _decreases(6 - i)
  {
    FEMU_AUTH_UUID_PUT(i, 2U * i + 1U);
    i++;
  }
  while (i < 8U)
    _invariant(6 <= i && i <= 8 && FEMU_AUTH_UUID_FRAME && FEMU_AUTH_UUID_DASHES)
    _invariant(FEMU_AUTH_UUID_G0(4) && FEMU_AUTH_UUID_G1(6) && FEMU_AUTH_UUID_G2(i))
    _decreases(8 - i)
  {
    FEMU_AUTH_UUID_PUT(i, 2U * i + 2U);
    i++;
  }
  while (i < 10U)
    _invariant(8 <= i && i <= 10 && FEMU_AUTH_UUID_FRAME && FEMU_AUTH_UUID_DASHES)
    _invariant(FEMU_AUTH_UUID_G0(4) && FEMU_AUTH_UUID_G1(6) && FEMU_AUTH_UUID_G2(8) && FEMU_AUTH_UUID_G3(i))
    _decreases(10 - i)
  {
    FEMU_AUTH_UUID_PUT(i, 2U * i + 3U);
    i++;
  }
  while (i < 16U)
    _invariant(10 <= i && i <= 16 && FEMU_AUTH_UUID_FRAME && FEMU_AUTH_UUID_DASHES)
    _invariant(FEMU_AUTH_UUID_G0(4) && FEMU_AUTH_UUID_G1(6) && FEMU_AUTH_UUID_G2(8) && FEMU_AUTH_UUID_G3(10))
    _invariant(FEMU_AUTH_UUID_G4(i))
    _decreases(16 - i)
  {
    FEMU_AUTH_UUID_PUT(i, 2U * i + 4U);
    i++;
  }
}

/* The base-62 digit `d` as `[A-Za-z0-9]`. */
static inline uint8_t femu_auth_base62_char(uint64_t d)
  _requires(d < 62)
  _ensures(return == (d < 26 ? d + 65 : (d < 52 ? d + 71 : d - 4)))
  _ensures(FEMU_AUTH_ALNUM(return))
{
  if (d < 26U) return (uint8_t)(d + 65U);
  if (d < 52U) return (uint8_t)(d + 71U);
  return (uint8_t)(d - 4U);
}

/* A generated id of the official shape: 28 characters of `[A-Za-z0-9]`, ten base-62 digits (least significant first)
 * of each of the first three big-endian 64-bit words of `mac`, the third cut to eight. */
static inline void femu_auth_base62_id(_array const uint8_t *mac, _array uint8_t *out, size_t out_len)
  _requires(mac._length >= 24 && out._length == out_len && out_len == 28)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < 28 ==> FEMU_AUTH_ALNUM(out[k])))
{
#ifndef C2PULSE
  (void)out_len;
#endif
  size_t n = 0U;
  size_t w = 0U;
  while (w < 3U)
    _invariant(w <= 3 && n == (w < 3 ? 10 * w : 28) && mac._length >= 24 && out._length == out_len && out_len == 28)
    _invariant(_forall(size_t k, k < n ==> FEMU_AUTH_ALNUM(out[k])))
    _decreases(3 - w)
  {
    uint64_t word = 0U;
    size_t i = 0U;
    while (i < 8U)
      _invariant(i <= 8 && w < 3 && n == 10 * w && mac._length >= 24 && out._length == out_len && out_len == 28)
      _invariant(_forall(size_t k, k < n ==> FEMU_AUTH_ALNUM(out[k])))
      _decreases(8 - i)
    {
      word = word * 256U + mac[8U * w + i];
      i++;
    }
    size_t digits = w < 2U ? 10U : 8U;
    size_t d = 0U;
    while (d < digits)
      _invariant(d <= digits && digits == (w < 2 ? 10 : 8) && w < 3 && n == 10 * w + d && out._length == out_len &&
                 out_len == 28)
      _invariant(_forall(size_t k, k < n ==> FEMU_AUTH_ALNUM(out[k])))
      _decreases(digits - d)
    {
      out[n] = femu_auth_base62_char(word % 62U);
      word = word / 62U;
      n = n + 1U;
      d++;
    }
    w++;
  }
}

/* `validate_imported_password`'s local bounds: 1 for more than 4096 UTF-16 units, 2 for a control character, 0
 * otherwise. */
static inline uint32_t femu_auth_imported_password_code(_array const uint8_t *p, size_t len)
  _requires(len <= p._length && (_specint)len <= 4611686018427387903)
  _ensures(return <= 2)
  _ensures((return == 1) == (FEMU_AUTH_UNITS(p, len) > 4096))
  _ensures((return == 2) == (FEMU_AUTH_UNITS(p, len) <= 4096 && _exists(size_t j, j < len && FEMU_AUTH_CONTROL_AT(p, len, j))))
{
  if (femu_auth_utf16_units(p, len) > 4096U) return 1U;
  if (femu_auth_has_control(p, len)) return 2U;
  return 0U;
}

#endif
