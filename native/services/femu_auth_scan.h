#ifndef FEMU_AUTH_SCAN_H
#define FEMU_AUTH_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* The checks of identifiers, emails, URIs, phone numbers, passwords and numbers that Auth requests carry. */

/* How many characters and UTF-16 units the bytes before `hi` count, reading every byte that does not continue a UTF-8
 * sequence as the start of a character, and one from 0xF0 up as a character outside the Basic Multilingual Plane. */
_include_pulse(FemuAuthText,
  let start (b: FStar.UInt8.t) : int = if FStar.UInt8.v b < 128 || FStar.UInt8.v b >= 192 then 1 else 0

  let rec chars (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else chars s (hi - 1) + start (Seq.index s (hi - 1))

  let rec units (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else units s (hi - 1) +
         (if FStar.UInt8.v (Seq.index s (hi - 1)) >= 240 then 2 else start (Seq.index s (hi - 1)))

  let rec chars_bound (s: Seq.seq FStar.UInt8.t) (hi: nat)
    : Lemma (ensures chars s hi <= hi) (decreases hi) =
    if hi = 0 then () else chars_bound s (hi - 1)

  let rec units_bound (s: Seq.seq FStar.UInt8.t) (hi: nat)
    : Lemma (ensures units s hi <= 2 * hi) (decreases hi) =
    if hi = 0 then () else units_bound s (hi - 1)
)

#define FEMU_AUTH_CHARS(s, hi) ((_specint)_inline_pulse(FemuAuthText.chars (reveal val_##s) $((_specint)(hi))))
#define FEMU_AUTH_UNITS(s, hi) ((_specint)_inline_pulse(FemuAuthText.units (reveal val_##s) $((_specint)(hi))))

/* A control character of Rust's `char::is_control` in UTF-8: a byte below 0x20, DEL, or 0xC2 then 0x80 to 0x9F. */
#define FEMU_AUTH_CONTROL_AT(s, len, j) \
  ((s)[j] < 32 || (s)[j] == 127 || ((s)[j] == 194 && (j) + 1 < (len) && (s)[(j) + 1] >= 128 && (s)[(j) + 1] <= 159))

/* ASCII white space as C's `isspace` reads it. */
static inline bool auth_is_ascii_space(uint8_t c)
  _ensures(return == (c == 32 || (c >= 9 && c <= 13)))
{
  return c == (uint8_t)' ' || (c >= 9U && c <= 13U);
}

/* `i64::saturating_add`. */
static inline int64_t auth_sat_add_i64(int64_t a, int64_t b)
  _ensures((_specint)return == ((_specint)a + (_specint)b > 9223372036854775807 ? 9223372036854775807 :
                                ((_specint)a + (_specint)b < -9223372036854775808 ? -9223372036854775808 :
                                 (_specint)a + (_specint)b)))
{
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

/* `i64::saturating_sub`. */
static inline int64_t auth_sat_sub_i64(int64_t a, int64_t b)
  _ensures((_specint)return == ((_specint)a - (_specint)b > 9223372036854775807 ? 9223372036854775807 :
                                ((_specint)a - (_specint)b < -9223372036854775808 ? -9223372036854775808 :
                                 (_specint)a - (_specint)b)))
{
  if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
  if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
  return a - b;
}

/* The whole second a millisecond epoch falls in (floored, so an instant before 1970 stays in its second). */
static inline int64_t auth_millis_whole_second(int64_t ms)
  _ensures((_specint)return * 1000 <= (_specint)ms && (_specint)ms < (_specint)return * 1000 + 1000)
{
  int64_t sec = ms / 1000LL;
  if (ms % 1000LL < 0) sec -= 1LL;
  return sec;
}

/* The digit of an upper-case letter on a phone keypad. */
/* The digit of the telephone keypad key that carries the upper-case letter `upper` (ABC 2, DEF 3, ... WXYZ 9). */
#define FEMU_AUTH_KEYPAD(upper) \
  ((upper) <= 67 ? 50 : ((upper) <= 70 ? 51 : ((upper) <= 73 ? 52 : ((upper) <= 76 ? 53 : \
   ((upper) <= 79 ? 54 : ((upper) <= 83 ? 55 : ((upper) <= 86 ? 56 : 57)))))))

static inline uint8_t auth_keypad_digit(uint8_t upper)
  _requires(upper >= 65 && upper <= 90)
  _ensures(return == FEMU_AUTH_KEYPAD(upper))
{
  if (upper <= 67U) return 50U;
  if (upper <= 70U) return 51U;
  if (upper <= 73U) return 52U;
  if (upper <= 76U) return 53U;
  if (upper <= 79U) return 54U;
  if (upper <= 83U) return 55U;
  if (upper <= 86U) return 56U;
  return 57U;
}

/* What `normalize_phone_number` keeps of a byte after the plus sign: a digit as itself, a letter as its keypad digit, 0
 * for a separator it drops, and 1 for a byte that makes the number none. */
static inline uint8_t femu_auth_phone_byte(uint8_t c)
  _ensures(FEMU_SVC_DIGIT(c) ==> return == c)
  _ensures(c >= 65 && c <= 90 ==> return == FEMU_AUTH_KEYPAD(c))
  _ensures(c >= 97 && c <= 122 ==> (_specint)return == FEMU_AUTH_KEYPAD((_specint)c - 32))
  _ensures((return == 0) == (c == 32 || c == 45 || c == 40 || c == 41 || c == 46 || c == 47))
  _ensures((return == 1) == (!FEMU_SVC_DIGIT(c) && !(c >= 65 && c <= 90) && !(c >= 97 && c <= 122) &&
                             c != 32 && c != 45 && c != 40 && c != 41 && c != 46 && c != 47))
{
  if (c >= 48U && c <= 57U) return c;
  if (c == 32U || c == 45U || c == 40U || c == 41U || c == 46U || c == 47U) return 0U;
  if (c >= 97U && c <= 122U) return auth_keypad_digit((uint8_t)(c - 32U));
  if (c >= 65U && c <= 90U) return auth_keypad_digit(c);
  return 1U;
}

/* The length of the JavaScript white space or line terminator at the start of `p` (`String.prototype.trim` drops it,
 * U+FEFF included and U+0085 not), or 0. */
static inline size_t auth_js_space_len(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == 0 || return == 1 || return == 2 || return == 3)
  _ensures(return <= n)
  _ensures((return == 1) == (n >= 1 && (p[0] == 32 || (p[0] >= 9 && p[0] <= 13))))
  _ensures((return == 2) == (n >= 2 && p[0] == 194 && p[1] == 160))
  _ensures((return == 3) == (n >= 3 && p[0] >= 224 && p[0] <= 239 && p[1] >= 128 && p[1] <= 191 && p[2] >= 128 &&
                             p[2] <= 191 &&
                             ((p[0] == 225 && p[1] == 154 && p[2] == 128) ||
                              (p[0] == 226 && p[1] == 128 && p[2] >= 128 && p[2] <= 138) ||
                              (p[0] == 226 && p[1] == 128 && (p[2] == 168 || p[2] == 169 || p[2] == 175)) ||
                              (p[0] == 226 && p[1] == 129 && p[2] == 159) ||
                              (p[0] == 227 && p[1] == 128 && p[2] == 128) ||
                              (p[0] == 239 && p[1] == 187 && p[2] == 191))))
{
  if (n >= 1U && (p[0] == 32U || (p[0] >= 9U && p[0] <= 13U))) return 1U;
  if (n >= 2U && p[0] == 194U && p[1] == 160U) return 2U;
  if (n < 3U) return 0U;
  if (p[0] < 224U || p[0] > 239U || p[1] < 128U || p[1] > 191U || p[2] < 128U || p[2] > 191U) return 0U;
  uint32_t cp = ((uint32_t)p[0] - 224U) * 4096U + ((uint32_t)p[1] - 128U) * 64U + ((uint32_t)p[2] - 128U);
  bool space = cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U || cp == 0x2029U ||
               cp == 0x202FU || cp == 0x205FU || cp == 0x3000U || cp == 0xFEFFU;
  return space ? 3U : 0U;
}

/* A control character starts at `at`. */
static inline bool femu_auth_control_at(_array const uint8_t *s, size_t len, size_t at)
  _requires(at < len && len <= s._length)
  _ensures(return == FEMU_AUTH_CONTROL_AT(s, len, at))
{
  uint8_t c = s[at];
  if (c < 32U || c == 127U) return true;
  if (c != 194U || len - at < 2U) return false;
  uint8_t next = s[at + 1U];
  return next >= 128U && next <= 159U;
}

/* Whether text holds a control character (Rust's `char::is_control`: U+0000-001F and U+007F-009F). */
static inline bool femu_auth_has_control(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t j, j < len && FEMU_AUTH_CONTROL_AT(s, len, j)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_AUTH_CONTROL_AT(s, len, j)))
    _decreases(len - i)
  {
    if (femu_auth_control_at(s, len, i)) return true;
    i++;
  }
  return false;
}

/* The number of characters of UTF-8 text: the bytes that do not continue a sequence. */
static inline size_t femu_auth_utf8_chars(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((_specint)return == FEMU_AUTH_CHARS(s, len))
  _ensures(return <= len)
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && count <= i)
    _invariant((_specint)count == FEMU_AUTH_CHARS(s, i))
    _decreases(len - i)
  {
    if (s[i] < 128U || s[i] >= 192U) count++;
    i++;
  }
  return count;
}

/* The number of UTF-16 units of UTF-8 text: one for each character, two for one from 0xF0 up. */
static inline uint64_t femu_auth_utf16_units(_array const uint8_t *s, size_t len)
  _requires(len <= s._length && (_specint)len <= 4611686018427387903)
  _ensures((_specint)return == FEMU_AUTH_UNITS(s, len))
{
  uint64_t count = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && (_specint)count <= 2 * (_specint)i)
    _invariant((_specint)count == FEMU_AUTH_UNITS(s, i))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c >= 240U) {
      count += 2U;
    } else if (c < 128U || c >= 192U) {
      count += 1U;
    }
    i++;
  }
  return count;
}

/* Why a uid cannot name an account: 0 it can, 1 it is empty, 2 it holds a control character or more than `max_chars`
 * characters. */
static inline uint32_t femu_auth_uid_refusal(_array const uint8_t *uid, size_t len, size_t max_chars)
  _requires(len <= uid._length)
  _ensures((return == 1) == (len == 0))
  _ensures((return == 2) == (len > 0 && (_exists(size_t j, j < len && FEMU_AUTH_CONTROL_AT(uid, len, j)) ||
                                         FEMU_AUTH_CHARS(uid, len) > (_specint)max_chars)))
  _ensures(return <= 2)
{
  if (len == 0U) return 1U;
  if (femu_auth_has_control(uid, len)) return 2U;
  return femu_auth_utf8_chars(uid, len) > max_chars ? 2U : 0U;
}

/* Why a registration password is refused (`validate_password`): 0 it is not, 1 fewer than 6 UTF-16 units, 2 more than
 * 4096, 3 a control character. */
static inline uint32_t femu_auth_password_refusal(_array const uint8_t *password, size_t len)
  _requires(len <= password._length && (_specint)len <= 4611686018427387903)
  _ensures((return == 1) == (FEMU_AUTH_UNITS(password, len) < 6))
  _ensures((return == 2) == (FEMU_AUTH_UNITS(password, len) > 4096))
  _ensures((return == 3) == (FEMU_AUTH_UNITS(password, len) >= 6 && FEMU_AUTH_UNITS(password, len) <= 4096 &&
                             _exists(size_t j, j < len && FEMU_AUTH_CONTROL_AT(password, len, j))))
  _ensures(return <= 3)
{
  uint64_t units = femu_auth_utf16_units(password, len);
  if (units < 6U) return 1U;
  if (units > 4096U) return 2U;
  return femu_auth_has_control(password, len) ? 3U : 0U;
}

/* An email identifier as Identity Toolkit takes it before looking it up: 3 to 320 bytes with no space, control byte or
 * DEL, and one `@` with a byte on either side. */
static inline bool femu_auth_email_identifier(_array const uint8_t *email, size_t len)
  _requires(len <= email._length)
  _ensures(return == (len >= 3 && len <= 320 && _forall(size_t j, j < len ==> (email[j] > 32 && email[j] != 127)) &&
                      _exists(size_t at, at > 0 && at + 1 < len && email[at] == 64 &&
                              _forall(size_t j, (j < len && j != at) ==> email[j] != 64))))
{
  if (len < 3U || len > 320U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= email._length && len <= 320)
    _invariant(_forall(size_t j, j < i ==> (email[j] > 32 && email[j] != 127)))
    _decreases(len - i)
  {
    if (email[i] <= 32U || email[i] == 127U) return false;
    i++;
  }
  size_t at = femu_svc_find(email, 0U, len, 64U);
  if (at == 0U || at == len || at + 1U == len) return false;
  return femu_svc_find(email, at + 1U, len, 64U) == len;
}

/* `http://` or `https://` and at least one more byte. */
static inline bool femu_auth_http_uri(_array const uint8_t *uri, size_t len)
  _requires(len <= uri._length)
  _ensures(return == (len > 7 && uri[0] == 104 && uri[1] == 116 && uri[2] == 116 && uri[3] == 112 &&
                      ((uri[4] == 58 && uri[5] == 47 && uri[6] == 47) ||
                       (len > 8 && uri[4] == 115 && uri[5] == 58 && uri[6] == 47 && uri[7] == 47))))
{
  if (len <= 7U || uri[0] != 104U || uri[1] != 116U || uri[2] != 116U || uri[3] != 112U) return false;
  if (uri[4] == 58U && uri[5] == 47U && uri[6] == 47U) return true;
  return len > 8U && uri[4] == 115U && uri[5] == 58U && uri[6] == 47U && uri[7] == 47U;
}

#define FEMU_AUTH_ALPHA(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90))
#define FEMU_AUTH_SCHEME_BYTE(c) (FEMU_AUTH_ALPHA(c) || FEMU_SVC_DIGIT(c) || (c) == 43 || (c) == 45 || (c) == 46)

/* The bytes from `lo` to `hi` may continue a URI scheme: letters, digits, `+`, `-` and `.`. */
static inline bool femu_auth_scheme_rest(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == _forall(size_t j, (lo <= j && j < hi) ==> FEMU_AUTH_SCHEME_BYTE(s[j])))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_AUTH_SCHEME_BYTE(s[j])))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    bool alpha = (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U);
    if (!alpha && (c < 48U || c > 57U) && c != 43U && c != 45U && c != 46U) return false;
    i++;
  }
  return true;
}

/* An absolute URI: the text before the first colon is a scheme, a letter then letters, digits, `+`, `-` or `.`. */
static inline bool femu_auth_uri_absolute(_array const uint8_t *uri, size_t len)
  _requires(len <= uri._length)
  _ensures(return == _exists(size_t colon, colon > 0 && colon < len && uri[colon] == 58 &&
                             _forall(size_t j, j < colon ==> uri[j] != 58) && FEMU_AUTH_ALPHA(uri[0]) &&
                             _forall(size_t j, (1 <= j && j < colon) ==> FEMU_AUTH_SCHEME_BYTE(uri[j]))))
{
  size_t colon = femu_svc_find(uri, 0U, len, 58U);
  if (colon == 0U || colon == len) return false;
  uint8_t first = uri[0];
  if (!((first >= 97U && first <= 122U) || (first >= 65U && first <= 90U))) return false;
  return femu_auth_scheme_rest(uri, 1U, colon);
}

/* A number in a refresh token: 1 to 20 decimal digits within u64 and no leading zero; `0` itself when `allow_zero`. */
static inline bool femu_auth_refresh_number(_array const uint8_t *text, size_t len, bool allow_zero, _out uint64_t *value)
  _requires(len <= text._length)
  _ensures(return == (len >= 1 && len <= 20 &&
                      ((text[0] == 48 && allow_zero && len == 1) ||
                       (text[0] != 48 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(text[j])) &&
                        FEMU_SVC_DECIMAL(text, 0, len) <= 18446744073709551615))))
  _ensures((_specint)*value == ((return && text[0] != 48) ? FEMU_SVC_DECIMAL(text, 0, len) : 0))
{
  *value = 0U;
  if (len == 0U || len > 20U) return false;
  if (text[0] == 48U) return allow_zero && len == 1U;
  return femu_svc_decimal_bounded(text, 0U, len, 18446744073709551615ULL, value);
}

/* A name of the query parameter at `at` (the start of the query or just after an `&`) is `key`. */
#define FEMU_AUTH_KEY_AT(q, len, at) \
  ((at) + 3 <= (len) && (q)[at] == 107 && (q)[(at) + 1] == 101 && (q)[(at) + 2] == 121 && \
   ((at) + 3 == (len) || (q)[(at) + 3] == 61 || (q)[(at) + 3] == 38))

/* The parameter at `at` is named `key`. */
static inline bool femu_auth_key_at(_array const uint8_t *query, size_t len, size_t at)
  _requires(at <= len && len <= query._length)
  _ensures(return == FEMU_AUTH_KEY_AT(query, len, at))
{
  if (len - at < 3U || query[at] != 107U || query[at + 1U] != 101U || query[at + 2U] != 121U) return false;
  return len - at == 3U || query[at + 3U] == 61U || query[at + 3U] == 38U;
}

/* A raw query string names the parameter `key`: at its start or just after an `&`. */
static inline bool femu_auth_query_has_key(_array const uint8_t *query, size_t len)
  _requires(len <= query._length)
  _ensures(return == ((len > 0 && FEMU_AUTH_KEY_AT(query, len, 0)) ||
                      _exists(size_t j, j + 1 < len && query[j] == 38 && FEMU_AUTH_KEY_AT(query, len, j + 1))))
{
  size_t at = 0U;
  size_t amp = 0U;
  while (at < len)
    _invariant(at <= len && len <= query._length && (at == 0 || (amp + 1 == at && query[amp] == 38)))
    _invariant(at > 0 ==> !FEMU_AUTH_KEY_AT(query, len, 0))
    _invariant(_forall(size_t j, (j + 1 < at && query[j] == 38) ==> !FEMU_AUTH_KEY_AT(query, len, j + 1)))
    _decreases(len - at)
  {
    if (femu_auth_key_at(query, len, at)) {
      _assert(at == 0 || (amp + 1 < len && query[amp] == 38 && FEMU_AUTH_KEY_AT(query, len, amp + 1)));
      return true;
    }
    amp = femu_svc_find(query, at, len, 38U);
    if (amp == len) return false;
    at = amp + 1U;
  }
  return false;
}

#endif
