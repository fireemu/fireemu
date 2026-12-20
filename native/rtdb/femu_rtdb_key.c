#include "femu_rtdb_key.h"
#include "femu_rtdb_bytes.h"

#include "femu_slice.h"

/* --- C-with-PAL verified kernels --- */

bool femu_rtdb_key_byte_forbidden(uint8_t b)
  _ensures(return == FEMU_RTDB_KEY_FORBIDDEN_SPEC(b))
  _ensures(b >= 128 ==> !return)
{
  /* '.' 46, '$' 36, '#' 35, '[' 91, ']' 93, '/' 47, and the ASCII control characters. */
  return b < 32U || b == 127U || b == 46U || b == 36U || b == 35U || b == 91U || b == 93U || b == 47U;
}

size_t femu_rtdb_key_find_forbidden(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return <= len)
  _ensures(return < len ==> FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[return]))
  _ensures(_forall(size_t k, k < return ==> !FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[k])))
{
  size_t at = 0U;
  while (at < len)
    _invariant(at <= len)
    _invariant(_forall(size_t k, k < at ==> !FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[k])))
  {
    if (femu_rtdb_key_byte_forbidden(key[at])) {
      return at;
    }
    at = at + 1U;
  }
  return len;
}

bool femu_rtdb_key_int_value(_array const uint8_t *key, size_t len, _out int64_t *out_value)
  _requires(key._length == len)
  _ensures(return == (len >= 1 + FEMU_RTDB_KEY_SIGN_LEN(key, len) &&
                      _forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < len) ==> FEMU_RTDB_DIGIT_SPEC(key[k])) &&
                      _forall(size_t k, k <= len ==> FEMU_RTDB_KEY_VALUE(k) <= 9999999999)))
  _ensures(return ==> (_specint)*out_value == (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? -FEMU_RTDB_KEY_VALUE(len) : FEMU_RTDB_KEY_VALUE(len)))
  _ensures(return ==> FEMU_RTDB_KEY_VALUE(len) >= 0)
  _ensures(return ==> len >= 1)
  _ensures(return ==> *out_value >= -9999999999 && *out_value <= 9999999999)
  _ensures(return ==> _forall(size_t k, (k < len && !(k == 0 && key[0] == 45)) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
  _ensures(return && key[0] == 45 ==> len >= 2)
  _ensures(return && *out_value < 0 ==> key[0] == 45)
{
  *out_value = 0;
  size_t at = 0U;
  bool negative = false;
  if (len > 0U && key[0U] == 45U) {
    negative = true;
    at = 1U;
  }
  if (at >= len) {
    *out_value = 0;
    return false;
  }
  /* Leading zeros are free. */
  while (at < len && key[at] == 48U)
    _invariant(at <= len && key._length == len && (negative ==> (len >= 2 && key[0] == 45 && at >= 1)) && (!negative ==> (key[0] != 45 || len == 0)))
    _invariant(at >= FEMU_RTDB_KEY_SIGN_LEN(key, len))
    _invariant(_forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < at) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
    _invariant(_forall(size_t k, k <= at ==> FEMU_RTDB_KEY_VALUE(k) == 0))
    _decreases(len - at)
  {
    at = at + 1U;
  }
  /* After the zeros every digit is significant and the first is not 0, so the value has ten digits exactly when it
     exceeds 999999999: one more digit would be the eleventh. */
  int64_t value = 0;
  while (at < len)
    _invariant(at <= len && key._length == len && value >= 0 && value <= 9999999999)
    _invariant((negative ==> (len >= 2 && key[0] == 45 && at >= 1)) && (!negative ==> key[0] != 45))
    _invariant(at >= FEMU_RTDB_KEY_SIGN_LEN(key, len) && negative == (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1))
    _invariant(_forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < at) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
    _invariant((_specint)value == FEMU_RTDB_KEY_VALUE(at))
    _invariant(_forall(size_t k, k <= at ==> FEMU_RTDB_KEY_VALUE(k) <= 9999999999))
    _decreases(len - at)
  {
    uint8_t c = key[at];
    if (c < 48U || c > 57U) {
      _assert(!FEMU_RTDB_DIGIT_SPEC(key[at]));
      *out_value = 0;
      return false;
    }
    if (value > 999999999) {
      _assert(_exists(size_t k, k == at + 1 && FEMU_RTDB_KEY_VALUE(k) > 9999999999));
      *out_value = 0;
      return false;
    }
    value = value * 10 + (int64_t)(c - 48U);
    at = at + 1U;
  }
  *out_value = negative ? -value : value;
  return true;
}

int femu_rtdb_int_key_cmp(int64_t x, size_t x_len, int64_t y, size_t y_len)
  _ensures(x < y ==> return == -1)
  _ensures(x > y ==> return == 1)
  _ensures(x == y && x_len < y_len ==> return == -1)
  _ensures(x == y && x_len > y_len ==> return == 1)
  _ensures(x == y && x_len == y_len ==> return == 0)
{
  if (x != y) {
    return x < y ? -1 : 1;
  }
  if (x_len != y_len) {
    return x_len < y_len ? -1 : 1;
  }
  return 0;
}

uint32_t femu_rtdb_utf16_rank(uint32_t cp)
  _requires(cp <= 1114111)
  _ensures(cp < 55296 ==> return == cp)
  _ensures(cp >= 65536 ==> return == cp - 10240)
  _ensures(cp >= 55296 && cp < 65536 ==> return == cp + 1048576)
{
  if (cp < 55296U) {
    return cp;
  }
  if (cp >= 65536U) {
    /* The high surrogate 0xD800 + ((cp - 0x10000) >> 10) leads; the pair orders as the code point does. */
    return cp - 10240U;
  }
  return cp + 1048576U;
}

/* The code point that starts at `s[at]` and its width, or 0 when the bytes there are not UTF-8. */
static size_t decode_at(_array const uint8_t *s, size_t len, size_t at, _out uint32_t *cp)
  _requires(s._length == len && at < len)
  _ensures(return <= 4 && return <= len - at)
  _ensures((return == 1) == (s[at] < 128))
  _ensures(len - at >= 2 ==> ((return == 2) == FEMU_UTF8_IS2(s[at], s[at + 1])))
  _ensures(len - at >= 3 ==> ((return == 3) == FEMU_UTF8_IS3(s[at], s[at + 1], s[at + 2])))
  _ensures(len - at >= 4 ==> ((return == 4) == FEMU_UTF8_IS4(s[at], s[at + 1], s[at + 2], s[at + 3])))
  _ensures(return == 0 ==> *cp == 0)
  _ensures(return == 1 ==> *cp == s[at])
  _ensures(return == 2 ==> *cp == (s[at + 0] % 32) * 64 + (s[at + 1] % 64))
  _ensures(return == 3 ==> *cp == (s[at + 0] % 16) * 4096 + (s[at + 1] % 64) * 64 + (s[at + 2] % 64))
  _ensures(return == 4 ==> *cp == (s[at + 0] % 8) * 262144 + (s[at + 1] % 64) * 4096 + (s[at + 2] % 64) * 64 + (s[at + 3] % 64))
  _ensures(*cp <= 1114111)
  _ensures((_specint)_inline_pulse(RtdbUtf16Order.decoded (reveal val_s) (SizeT.v $(at))) == (return == 0 ? -1 : (_specint)*cp))
{
  *cp = 0U;
  size_t width = femu_utf8_step(s, len, at);
  uint8_t b0 = s[at];
  if (width == 1U) {
    *cp = b0;
    return width;
  }
  if (width == 2U) {
    uint8_t b1 = s[at + 1U];
    *cp = ((uint32_t)b0 % 32U) * 64U + ((uint32_t)b1 % 64U);
    return width;
  }
  if (width == 3U) {
    uint8_t b1 = s[at + 1U];
    uint8_t b2 = s[at + 2U];
    *cp = ((uint32_t)b0 % 16U) * 4096U + ((uint32_t)b1 % 64U) * 64U + ((uint32_t)b2 % 64U);
    return width;
  }
  if (width == 4U) {
    uint8_t b1 = s[at + 1U];
    uint8_t b2 = s[at + 2U];
    uint8_t b3 = s[at + 3U];
    *cp = ((uint32_t)b0 % 8U) * 262144U + ((uint32_t)b1 % 64U) * 4096U + ((uint32_t)b2 % 64U) * 64U + ((uint32_t)b3 % 64U);
    return width;
  }
  return width;
}

/* The 32-bit integer a key spells (`-?0*\d{1,10}` within the i32 range). */
bool femu_rtdb_key_int32(_array const uint8_t *key, size_t len, _out int32_t *out)
  _requires(key._length == len)
  _ensures(return == (len >= 1 + FEMU_RTDB_KEY_SIGN_LEN(key, len) &&
                      _forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < len) ==> FEMU_RTDB_DIGIT_SPEC(key[k])) &&
                      _forall(size_t k, k <= len ==> FEMU_RTDB_KEY_VALUE(k) <= 9999999999) &&
                      (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? FEMU_RTDB_KEY_VALUE(len) <= 2147483648 : FEMU_RTDB_KEY_VALUE(len) <= 2147483647)))
  _ensures(return ==> (_specint)*out == (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? -FEMU_RTDB_KEY_VALUE(len) : FEMU_RTDB_KEY_VALUE(len)))
{
  *out = 0;
  int64_t value = 0;
  if (!femu_rtdb_key_int_value(key, len, &value)) return false;
  if (value < -2147483648 || value > 2147483647) return false;
  *out = (int32_t)value;
  return true;
}

/* Where the character holding `s[at]` starts: back over continuation bytes, at most three. */
static size_t char_start(_array const uint8_t *s, size_t at)
  _requires(at < s._length)
  _ensures(return <= at && (_specint)return == (_specint)_inline_pulse(RtdbUtf16Order.char_start (reveal val_s) (SizeT.v $(at))))
{
  if (at == 0U || s[at] / 64U != 2U) return at;
  if (at == 1U || s[at - 1U] / 64U != 2U) return at - 1U;
  if (at == 2U || s[at - 2U] / 64U != 2U) return at - 2U;
  return at - 3U;
}

/* The order of two strings that first differ at `at`, by the characters holding that byte. */
static int order_at(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len, size_t at)
  _requires(a._length == a_len && b._length == b_len && at < a_len && at < b_len && a[at] != b[at])
  _ensures(return == -1 || return == 1)
  _ensures(a[at] < 128 && b[at] < 128 ==> ((return == -1) == (a[at] < b[at])))
  _ensures((_specint)return == FEMU_RTDB_UTF16_ORDER(at))
{
  uint8_t x = a[at], y = b[at];
  if (x < 128U && y < 128U) return x < y ? -1 : 1; /* (both characters start here) */
  /* Both strings share the bytes before `at`, so the character holding `at` starts at the same place in both: back up
     over continuation bytes. Equal code points precede it, so this one pair of code points decides. */
  size_t start = char_start(a, at);
  uint32_t ca = 0U, cb = 0U;
  if (decode_at(a, a_len, start, &ca) == 0U || decode_at(b, b_len, start, &cb) == 0U) {
    return x < y ? -1 : 1; /* not UTF-8 there: the bytes decide */
  }
  uint32_t ra = femu_rtdb_utf16_rank(ca);
  uint32_t rb = femu_rtdb_utf16_rank(cb);
  if (ra != rb) return ra < rb ? -1 : 1;
  /* The same character, then a stray continuation byte: the bytes decide, so the order stays antisymmetric. */
  return x < y ? -1 : 1;
}

int femu_rtdb_utf16_cmp(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len) {
  size_t common = a_len < b_len ? a_len : b_len;
  size_t at = 0U;
  while (at < common && a[at] == b[at])
    _invariant(at <= common && common <= a_len && common <= b_len && (common == a_len || common == b_len))
    _invariant(_forall(size_t k, k < at ==> a[k] == b[k]))
    _decreases(common - at)
  {
    at++;
  }
  if (at == common) {
    return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
  }
  _assert(_forall(size_t d, (d < a_len && d < b_len && a[d] != b[d] && _forall(size_t k, k < d ==> a[k] == b[k])) ==> d == at));
  return order_at(a, a_len, b, b_len, at);
}

femu_rtdb_err_t femu_rtdb_validate_key(_array const uint8_t *key, size_t len) {
  if (len == 0U) { /* (a NULL key comes with no length) */
    return FEMU_RTDB_ERR_INVALID_KEY;
  }
  if (femu_rtdb_key_find_forbidden(key, len) != len || !femu_utf8_validate(key, len)) {
    return FEMU_RTDB_ERR_INVALID_KEY;
  }
  return FEMU_RTDB_OK;
}

int femu_rtdb_name_compare(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len) {
  if (femu_rtdb_bytes_is(a, a_len, b, b_len)) {
    _ghost_stmt(RtdbKeySame.same_bytes $(a_len) (reveal val_a) (reveal val_b));
    return 0; /* (a fast path: a lookup ends on an equal key) */
  }
  int32_t x = 0, y = 0;
  bool a_int = femu_rtdb_key_int32(a, a_len, &x);
  bool b_int = femu_rtdb_key_int32(b, b_len, &y);
  if (a_int && b_int) {
    /* The SDK stops at the length, so `-0` and `00` tie there; the string order makes the order total. */
    int by_value = femu_rtdb_int_key_cmp(x, a_len, y, b_len);
    return by_value != 0 ? by_value : femu_rtdb_utf16_cmp(a, a_len, b, b_len);
  }
  if (a_int != b_int) {
    return a_int ? -1 : 1;
  }
  return femu_rtdb_utf16_cmp(a, a_len, b, b_len);
}

#ifndef C2PULSE

/* --- Key API --- */

bool femu_rtdb_key_as_int(const uint8_t *key, size_t len, int32_t *out) {
  int32_t value;
  if (key == NULL || !femu_rtdb_key_int32(key, len, &value)) return false;
  *out = value; /* `*out` stays as it was when the key is no integer */
  return true;
}

#endif
