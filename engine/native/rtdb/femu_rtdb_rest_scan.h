#ifndef FEMU_RTDB_REST_SCAN_H
#define FEMU_RTDB_REST_SCAN_H
/* The byte-level decisions of the REST layer (femu_rtdb_rest.c) on what a client sends: header names, the
 * `Accept` header, the parts of an ID token and an opaque `auth` token. Each is proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* An ASCII letter in lower case: what a header name is compared as. */
#define FEMU_RTDB_REST_FOLD(b) (((b) >= 65 && (b) <= 90) ? (b) + 32 : (b))

/* `b` with an ASCII capital letter lowered. */
static inline uint8_t femu_rtdb_rest_fold(uint8_t b)
  _ensures(return == FEMU_RTDB_REST_FOLD(b))
{
  return (b >= 65U && b <= 90U) ? (uint8_t)(b + 32U) : b;
}

/* Whether the name equals `lower` (written in lower case) with ASCII letters compared without case. */
static inline bool femu_rtdb_rest_name_is(_array const uint8_t *name, size_t name_len, _array const uint8_t *lower,
                                          size_t lower_len)
  _requires(name._length == name_len && lower._length == lower_len)
  _ensures(return == (name_len == lower_len && _forall(size_t j, j < name_len ==> FEMU_RTDB_REST_FOLD(name[j]) == lower[j])))
{
  if (name_len != lower_len) return false;
  size_t i = 0U;
  while (i < lower_len)
    _invariant(i <= lower_len && name_len == lower_len && name._length == name_len && lower._length == lower_len)
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_REST_FOLD(name[j]) == lower[j]))
    _decreases(lower_len - i)
  {
    if (femu_rtdb_rest_fold(name[i]) != lower[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* The byte `text[at + i]`, lowered when `fold`. */
#define FEMU_RTDB_REST_AT(text, at, i, fold) ((fold) ? FEMU_RTDB_REST_FOLD((text)[(at) + (i)]) : (text)[(at) + (i)])

/* Whether `needle` stands in `text` at `at`, ASCII capitals of the text lowered when `fold`. */
static inline bool femu_rtdb_rest_matches_at(_array const uint8_t *text, size_t at, _array const uint8_t *needle,
                                             size_t needle_len, bool fold)
  _requires(needle._length == needle_len && at + (_specint)needle_len <= text._length)
  _ensures(return == _forall(size_t i, i < needle_len ==> FEMU_RTDB_REST_AT(text, at, i, fold) == needle[i]))
{
  size_t i = 0U;
  while (i < needle_len)
    _invariant(i <= needle_len && needle._length == needle_len)
    _invariant(at + (_specint)needle_len <= text._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_REST_AT(text, at, j, fold) == needle[j]))
    _decreases(needle_len - i)
  {
    uint8_t b = fold ? femu_rtdb_rest_fold(text[at + i]) : text[at + i];
    if (b != needle[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether `needle` stands anywhere in `text`, ASCII capitals of the text lowered when `fold`. */
static inline bool femu_rtdb_rest_contains(_array const uint8_t *text, size_t text_len, _array const uint8_t *needle,
                                           size_t needle_len, bool fold)
  _requires(text._length == text_len && needle._length == needle_len)
  _ensures(return == _exists(size_t at, at + (_specint)needle_len <= text_len &&
                             _forall(size_t i, i < needle_len ==> FEMU_RTDB_REST_AT(text, at, i, fold) == needle[i])))
{
  if (needle_len > text_len) return false;
  size_t at = 0U;
  while (at <= text_len - needle_len)
    _invariant(text._length == text_len && needle._length == needle_len && needle_len <= text_len)
    _invariant(at <= text_len - needle_len + 1)
    _invariant(_forall(size_t p, p < at ==> !_forall(size_t i, i < needle_len ==> FEMU_RTDB_REST_AT(text, p, i, fold) == needle[i])))
    _decreases(text_len - needle_len + 1 - at)
  {
    if (femu_rtdb_rest_matches_at(text, at, needle, needle_len, fold)) return true;
    at = at + 1U;
  }
  return false;
}

/* What a byte of a token's base64 stands for, as the reference reads it: both alphabets (`-` and `+` 62, `_` and `/`
 * 63), FEMU_RTDB_REST_B64_PAD for the padding `=` it skips, FEMU_RTDB_REST_B64_INVALID for anything else. */
#define FEMU_RTDB_REST_B64_PAD 64U
#define FEMU_RTDB_REST_B64_INVALID 65U

static inline uint32_t femu_rtdb_rest_b64_value(uint8_t b)
  _ensures(b >= 65 && b <= 90 ==> return == b - 65)
  _ensures(b >= 97 && b <= 122 ==> return == b - 71)
  _ensures(b >= 48 && b <= 57 ==> return == b + 4)
  _ensures((b == 45 || b == 43) ==> return == 62)
  _ensures((b == 95 || b == 47) ==> return == 63)
  _ensures(b == 61 ==> return == 64)
  _ensures(!((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b == 45 || b == 43 || b == 95 ||
             b == 47 || b == 61) ==> return == 65)
{
  if (b == 61U) return FEMU_RTDB_REST_B64_PAD;
  if (b >= 65U && b <= 90U) return (uint32_t)b - 65U;
  if (b >= 97U && b <= 122U) return (uint32_t)b - 97U + 26U;
  if (b >= 48U && b <= 57U) return (uint32_t)b - 48U + 52U;
  if (b == 45U || b == 43U) return 62U;
  if (b == 95U || b == 47U) return 63U;
  return FEMU_RTDB_REST_B64_INVALID;
}

/* How many dots a token holds, as a function for the contract below. */
_include_pulse(RtdbRestDots,
  module S = FStar.Seq
  let rec dots (s: S.seq FStar.UInt8.t) (i acc: nat) : Tot nat (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then acc
    else dots s (i + 1) (acc + (if FStar.UInt8.v (S.index s i) = 46 then 1 else 0))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The dots of a token (an ID token is `header.claims.signature`): how many, and where the first two are. */
static inline size_t femu_rtdb_rest_token_dots(_array const uint8_t *token, size_t len, _out size_t *first,
                                               _out size_t *second)
  _requires(token._length == len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbRestDots.dots (reveal val_token) 0 0))
  _ensures(return >= 1 ==> (*first < len && token[*first] == 46 && _forall(size_t j, j < *first ==> token[j] != 46)))
  _ensures(return >= 2 ==> (*first < *second && *second < len && token[*second] == 46 &&
                            _forall(size_t j, (*first < j && j < *second) ==> token[j] != 46)))
  _ensures(return <= len)
{
  size_t dots = 0U;
  size_t at_first = 0U;
  size_t at_second = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && token._length == len && dots <= i)
    _invariant((_Bool)_inline_pulse(RtdbRestDots.dots (reveal val_token) 0 0 == RtdbRestDots.dots (reveal val_token) (SizeT.v $(i)) (SizeT.v $(dots))))
    _invariant(dots == 0 ==> _forall(size_t j, j < i ==> token[j] != 46))
    _invariant(dots >= 1 ==> (at_first < i && token[at_first] == 46 && _forall(size_t j, j < at_first ==> token[j] != 46)))
    _invariant(dots == 1 ==> _forall(size_t j, (at_first < j && j < i) ==> token[j] != 46))
    _invariant(dots >= 2 ==> (at_first < at_second && at_second < i && token[at_second] == 46 &&
                              _forall(size_t j, (at_first < j && j < at_second) ==> token[j] != 46)))
    _decreases(len - i)
  {
    bool dot = token[i] == 46U;
    at_first = (dot && dots == 0U) ? i : at_first;
    at_second = (dot && dots == 1U) ? i : at_second;
    dots = dots + (dot ? 1U : 0U);
    i = i + 1U;
  }
  *first = at_first;
  *second = at_second;
  return dots;
}

/* An ASCII letter or digit. */
#define FEMU_RTDB_REST_ALNUM(b) (((b) >= 48 && (b) <= 57) || ((b) >= 97 && (b) <= 122) || ((b) >= 65 && (b) <= 90))

/* Whether an `auth` parameter has the shape of an opaque token: 1 to 128 ASCII letters and digits. */
static inline bool femu_rtdb_rest_opaque_token_shape(_array const uint8_t *token, size_t len)
  _requires(token._length == len)
  _ensures(return == (len >= 1 && len <= 128 && _forall(size_t j, j < len ==> FEMU_RTDB_REST_ALNUM(token[j]))))
{
  if (len < 1U || len > 128U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= 128 && token._length == len)
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_REST_ALNUM(token[j])))
    _decreases(len - i)
  {
    uint8_t b = token[i];
    if (!((b >= 48U && b <= 57U) || (b >= 97U && b <= 122U) || (b >= 65U && b <= 90U))) return false;
    i = i + 1U;
  }
  return true;
}

/* The value of the decimal digits of a key from `lo` up to `hi`, as a function for the contracts below. */
_include_pulse(RtdbRestDecimal,
  let rec value (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat) : Tot int (decreases (if hi > lo then hi - lo else 0)) =
    if hi <= lo || hi > Seq.length s then 0
    else 10 * value s lo (hi - 1) + (FStar.UInt8.v (Seq.index s (hi - 1)) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_REST_DIGIT(b) ((b) >= 48 && (b) <= 57)
#define FEMU_RTDB_REST_KEY_VALUE(hi) (_specint)_inline_pulse(RtdbRestDecimal.value (reveal val_key) 0 (SizeT.v $(hi)))
#define FEMU_RTDB_REST_U64_MAX 18446744073709551615

/* `acc * 10 + digit` when that is at most 2^64 - 1; `*fits` says whether. */
static inline uint64_t femu_rtdb_rest_decimal_step(uint64_t acc, uint64_t digit, _out bool *fits)
  _requires(digit <= 9)
  _ensures(*fits == ((_specint)acc * 10 + digit <= FEMU_RTDB_REST_U64_MAX))
  _ensures(*fits ==> (_specint)return == (_specint)acc * 10 + digit)
{
  *fits = acc <= (UINT64_MAX - digit) / 10U;
  return *fits ? acc * 10U + digit : acc;
}

/* Whether a key is a canonical array index: digits without a leading zero (`0` itself is one), worth at most 2^64 - 1
 * at every prefix; then its value. */
static inline bool femu_rtdb_rest_index_key(_array const uint8_t *key, size_t len, _out uint64_t *value)
  _requires(key._length == len)
  _ensures(return == (len >= 1 && (len == 1 || key[0] != 48) && _forall(size_t j, j < len ==> FEMU_RTDB_REST_DIGIT(key[j])) &&
                      _forall(size_t k, k <= len ==> FEMU_RTDB_REST_KEY_VALUE(k) <= FEMU_RTDB_REST_U64_MAX)))
  _ensures(return ==> (_specint)*value == FEMU_RTDB_REST_KEY_VALUE(len))
{
  *value = 0U;
  if (len == 0U || (len > 1U && key[0] == 48U)) return false;
  uint64_t acc = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && key._length == len)
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_REST_DIGIT(key[j])))
    _invariant((_specint)acc == FEMU_RTDB_REST_KEY_VALUE(i))
    _invariant(_forall(size_t k, k <= i ==> FEMU_RTDB_REST_KEY_VALUE(k) <= FEMU_RTDB_REST_U64_MAX))
    _decreases(len - i)
  {
    uint8_t b = key[i];
    if (b < 48U || b > 57U) {
      _assert(!FEMU_RTDB_REST_DIGIT(key[i]));
      return false;
    }
    bool fits;
    uint64_t next = femu_rtdb_rest_decimal_step(acc, (uint64_t)(b - 48U), &fits);
    if (!fits) {
      _assert(_exists(size_t k, k == i + 1 && FEMU_RTDB_REST_KEY_VALUE(k) > FEMU_RTDB_REST_U64_MAX));
      return false;
    }
    acc = next;
    i = i + 1U;
  }
  *value = acc;
  return true;
}

/* The array length selected children render as: one past the largest index `max` of `count` children, when it is below
 * twice their number. */
static inline bool femu_rtdb_rest_array_length(uint64_t max, uint64_t count, _out uint64_t *length)
  _ensures(return == ((_specint)count * 2 <= FEMU_RTDB_REST_U64_MAX && (_specint)max < (_specint)count * 2))
  _ensures(return ==> (_specint)*length == (_specint)max + 1)
{
  *length = 0U;
  if (count > UINT64_MAX / 2U || max >= count * 2U) return false;
  *length = max + 1U;
  return true;
}

#define FEMU_RTDB_REST_FRAME_VALUE(hi) (_specint)_inline_pulse(RtdbRestDecimal.value (reveal val_frame) 0 (SizeT.v $(hi)))

/* Whether a WebSocket frame announces how many frames a message comes in: 1 to 6 ASCII digits; then that number. */
static inline bool femu_rtdb_ws_fragment_count(_array const uint8_t *frame, size_t len, _out uint32_t *count)
  _requires(frame._length == len)
  _ensures(return == (len >= 1 && len <= 6 && _forall(size_t j, j < len ==> FEMU_RTDB_REST_DIGIT(frame[j]))))
  _ensures(return ==> (_specint)*count == FEMU_RTDB_REST_FRAME_VALUE(len))
{
  *count = 0U;
  if (len < 1U || len > 6U) return false;
  uint32_t acc = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= 6 && frame._length == len)
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_REST_DIGIT(frame[j])))
    _invariant((_specint)acc == FEMU_RTDB_REST_FRAME_VALUE(i))
    _invariant(acc < 1000000 && (i == 0 ==> acc == 0) && (i == 1 ==> acc < 10) && (i == 2 ==> acc < 100) && (i == 3 ==> acc < 1000) && (i == 4 ==> acc < 10000) && (i == 5 ==> acc < 100000))
    _decreases(len - i)
  {
    uint8_t b = frame[i];
    if (b < 48U || b > 57U) {
      _assert(!FEMU_RTDB_REST_DIGIT(frame[i]));
      return false;
    }
    acc = acc * 10U + (uint32_t)(b - 48U);
    i = i + 1U;
  }
  *count = acc;
  return true;
}

/* Whether an Authorization value starts with the scheme `Bearer ` (case as sent, the space included); the token is
 * the rest, empty when the value is just the scheme. */
static inline bool femu_rtdb_rest_is_bearer(_array const uint8_t *value, size_t len)
  _requires(value._length == len)
  _ensures(return == (len >= 7 && value[0] == 66 && value[1] == 101 && value[2] == 97 && value[3] == 114 &&
                      value[4] == 101 && value[5] == 114 && value[6] == 32))
{
  return len >= 7U && value[0] == 'B' && value[1] == 'e' && value[2] == 'a' && value[3] == 'r' && value[4] == 'e' &&
         value[5] == 'r' && value[6] == ' ';
}


static inline size_t femu_rtdb_namespace_hints(bool matched, size_t loaded)
  _ensures(return == (matched ? 0 : loaded))
{
  return matched ? 0U : loaded;
}

#endif
