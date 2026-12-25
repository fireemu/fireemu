#ifndef FEMU_AUTH_FIELD_SCAN_H
#define FEMU_AUTH_FIELD_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* Decisions over single Auth fields (session ids, stored e-mail addresses, region codes, durations), proved with PAL. */

/* The sequence number of a `vsess-<digits>` session id (`vsess-` then at most 20 digits, up to the first other
 * byte): 0 for another id or no digit, and UINT64_MAX for a number past it (it sorts last instead of wrapping). `*end`
 * is where the digits stop. */
static inline uint64_t femu_auth_session_seq(_array const uint8_t *s, size_t len, _out size_t *end)
  _requires(len <= s._length)
  _ensures(6 <= *end && *end <= 26 && (*end > 6 ==> *end <= len))
  _ensures(_forall(size_t j, (6 <= j && j < *end) ==> FEMU_SVC_DIGIT(s[j])))
  _ensures((*end < len && *end < 26 && *end > 6) ==> !FEMU_SVC_DIGIT(s[*end]))
  _ensures(!(len > 6 && s[0] == 118 && s[1] == 115 && s[2] == 101 && s[3] == 115 && s[4] == 115 && s[5] == 45) ==>
           (return == 0 && *end == 6))
  _ensures((len > 6 && s[0] == 118 && s[1] == 115 && s[2] == 101 && s[3] == 115 && s[4] == 115 && s[5] == 45 &&
            (6 == len || !FEMU_SVC_DIGIT(s[6]))) ==> (return == 0 && *end == 6))
  _ensures(*end > 6 ==> (_specint)return == (FEMU_SVC_DECIMAL(s, 6, *end) <= 18446744073709551615 ?
                                             FEMU_SVC_DECIMAL(s, 6, *end) : 18446744073709551615))
{
  *end = 6U;
  if (len <= 6U || s[0] != 118U || s[1] != 115U || s[2] != 101U || s[3] != 115U || s[4] != 115U || s[5] != 45U) {
    return 0U;
  }
  size_t i = 6U;
  while (i < len && i < 26U && s[i] >= 48U && s[i] <= 57U)
    _invariant(6 <= i && i <= len && i <= 26 && len <= s._length)
    _invariant(_forall(size_t j, (6 <= j && j < i) ==> FEMU_SVC_DIGIT(s[j])))
    _decreases(len - i)
  {
    i++;
  }
  *end = i;
  if (i == 6U) return 0U;
  uint64_t value = 0U;
  if (femu_svc_decimal_bounded(s, 6U, i, 18446744073709551615ULL, &value)) return value;
  return 18446744073709551615ULL;
}

/* Whether a control or white-space character (Unicode `Cc` and `White_Space`) of valid UTF-8 ends at `j`: a byte up
 * to 0x20, DEL, U+0080..U+00A0 (C2 80..C2 A0), U+1680 (E1 9A 80), U+2000..U+200A (E2 80 80..8A), U+2028, U+2029,
 * U+202F (E2 80 A8, A9, AF), U+205F (E2 81 9F) and U+3000 (E3 80 80). */
#define FEMU_AUTH_EMAIL_TRIPLE(x, y, z)                                                                               \
  ((x == 225 && y == 154 && z == 128) ||                                                                             \
   (x == 226 && y == 128 && ((z >= 128 && z <= 138) || z == 168 || z == 169 || z == 175)) ||                         \
   (x == 226 && y == 129 && z == 159) || (x == 227 && y == 128 && z == 128))
/* `z` ends a bad character after `y` and `x` (0 standing for no byte, which matches no lead byte). */
#define FEMU_AUTH_EMAIL_BAD3(x, y, z) \
  (z <= 32 || z == 127 || (y == 194 && z >= 128 && z <= 160) || FEMU_AUTH_EMAIL_TRIPLE(x, y, z))
#define FEMU_AUTH_EMAIL_BAD_END(s, j) \
  FEMU_AUTH_EMAIL_BAD3((j >= 2 ? s[j - 2] : 0), (j >= 1 ? s[j - 1] : 0), s[j])

/* 有効なUTF-8で、両側に文字がある唯一の@を含み、空白と制御文字を含まない。 */
static inline bool femu_auth_email_storable(_array const uint8_t *s, size_t len, bool utf8_ok)
  _requires(len <= s._length)
  _ensures(return == (utf8_ok && _exists(size_t j, j < len && s[j] == 64) &&
                      _forall(size_t j, (j < len && s[j] == 64) ==> (j > 0 && j + 1 < len &&
                        _forall(size_t k, (j < k && k < len) ==> s[k] != 64))) &&
                      _forall(size_t j, j < len ==> !FEMU_AUTH_EMAIL_BAD_END(s, j))))
{
  if (!utf8_ok) return false;
  uint8_t p1 = 0U, p2 = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant((i >= 1 ==> p1 == s[i - 1]) && (i == 0 ==> p1 == 0) && (i >= 2 ==> p2 == s[i - 2]) && (i < 2 ==> p2 == 0))
    _invariant(_forall(size_t j, j < i ==> !FEMU_AUTH_EMAIL_BAD_END(s, j)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (FEMU_AUTH_EMAIL_BAD3(p2, p1, c)) return false;
    p2 = p1;
    p1 = c;
    i++;
  }
  size_t at = femu_svc_find(s, 0U, len, 64U);
  if (at == len || at == 0U || at + 1U == len) return false;
  return femu_svc_find(s, at + 1U, len, 64U) == len;
}

/* ASCII upper case of a byte. */
#define FEMU_AUTH_UPPER(c) ((c >= 97 && c <= 122) ? c - 32 : c)

/* Whether the two bytes name a region of `table` (codes of two upper-case letters every third byte), either case. */
static inline bool femu_auth_region_code(_array const uint8_t *table, size_t tlen, _array const uint8_t *s, size_t len)
  _requires(tlen <= table._length && len <= s._length && tlen <= 1048576)
  _ensures(return == (len == 2 && _exists(size_t i, i % 3 == 0 && i + 1 < tlen && table[i] == FEMU_AUTH_UPPER(s[0]) &&
                                                     table[i + 1] == FEMU_AUTH_UPPER(s[1]))))
{
  if (len != 2U) return false;
  uint8_t a = s[0], b = s[1];
  if (a >= 97U && a <= 122U) a = (uint8_t)(a - 32U);
  if (b >= 97U && b <= 122U) b = (uint8_t)(b - 32U);
  size_t i = 0U;
  while (i + 1U < tlen)
    _invariant(i % 3 == 0 && i <= tlen + 2 && tlen <= table._length && tlen <= 1048576)
    _invariant(a == FEMU_AUTH_UPPER(s[0]) && b == FEMU_AUTH_UPPER(s[1]))
    _invariant(_forall(size_t k, (k % 3 == 0 && k < i && k + 1 < tlen) ==> !(table[k] == a && table[k + 1] == b)))
    _decreases(tlen + 2 - i)
  {
    if (table[i] == a && table[i + 1U] == b) return true;
    i += 3U;
  }
  return false;
}

/* A protobuf duration's text: `<seconds>[.<1 to 9 digits>]s`, seconds at least one digit and no sign. `*dot` is the
 * dot, or `len - 1` (where the `s` is) without one. */
#define FEMU_AUTH_DUR_DOT_OK(s, len, j) (j >= 1 && j + 1 < len - 1 && len - 1 - j - 1 <= 9)
static inline bool femu_auth_duration_text(_array const uint8_t *s, size_t len, _out size_t *dot)
  _requires(len <= s._length)
  _ensures(return == (len >= 2 && s[len - 1] == 115 &&
                      _forall(size_t j, j < len - 1 ==> (FEMU_SVC_DIGIT(s[j]) || s[j] == 46)) &&
                      _forall(size_t j, (j < len - 1 && s[j] == 46) ==> FEMU_AUTH_DUR_DOT_OK(s, len, j)) &&
                      _forall(size_t i, _forall(size_t j, (i < j && j < len - 1 && s[i] == 46) ==> s[j] != 46))))
  _ensures(return ==> (*dot <= len - 1 && (*dot < len - 1 ==> s[*dot] == 46) &&
                       _forall(size_t j, (j < len - 1 && j != *dot) ==> FEMU_SVC_DIGIT(s[j]))))
{
  *dot = 0U;
  if (len < 2U || s[len - 1U] != 115U) return false;
  size_t body = len - 1U;
  size_t at = body;
  size_t i = 0U;
  while (i < body)
    _invariant(i <= body && body + 1 == len && len <= s._length && at <= body)
    _invariant(at == body ==> _forall(size_t j, j < i ==> FEMU_SVC_DIGIT(s[j])))
    _invariant(at < body ==> (at < i && s[at] == 46 && FEMU_AUTH_DUR_DOT_OK(s, len, at) &&
                              _forall(size_t j, (j < i && j != at) ==> FEMU_SVC_DIGIT(s[j]))))
    _decreases(body - i)
  {
    uint8_t c = s[i];
    if (c == 46U) {
      if (at != body || i == 0U || i + 1U == body || body - i - 1U > 9U) return false;
      at = i;
    } else if (c < 48U || c > 57U) {
      return false;
    }
    i++;
  }
  *dot = at;
  return true;
}

#endif
