#include "femu_rtdb_key.h"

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
    _invariant(at <= len && (negative ==> (len >= 2 && key[0] == 45 && at >= 1)) && (!negative ==> key[0] != 45))
    _invariant(_forall(size_t k, (k < at && !(k == 0 && negative)) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
  {
    at = at + 1U;
  }
  /* After the zeros every digit is significant and the first is not 0, so the value has ten digits exactly when it
     exceeds 999999999: one more digit would be the eleventh. */
  int64_t value = 0;
  while (at < len)
    _invariant(at <= len && value >= 0 && value <= 9999999999)
    _invariant((negative ==> (len >= 2 && key[0] == 45 && at >= 1)) && (!negative ==> key[0] != 45))
    _invariant(_forall(size_t k, (k < at && !(k == 0 && negative)) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
  {
    uint8_t c = key[at];
    if (c < 48U || c > 57U || value > 999999999) {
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

#ifndef C2PULSE

/* --- Key API --- */

femu_rtdb_err_t femu_rtdb_validate_key(const uint8_t *key, size_t len) {
  if (key == NULL || len == 0U) {
    return FEMU_RTDB_ERR_INVALID_KEY;
  }
  if (femu_rtdb_key_find_forbidden(key, len) != len || !femu_utf8_validate(key, len)) {
    return FEMU_RTDB_ERR_INVALID_KEY;
  }
  return FEMU_RTDB_OK;
}

bool femu_rtdb_key_as_int(const uint8_t *key, size_t len, int32_t *out) {
  int64_t value = 0;
  if (key == NULL || !femu_rtdb_key_int_value(key, len, &value)) {
    return false;
  }
  if (value < (int64_t)INT32_MIN || value > (int64_t)INT32_MAX) {
    return false;
  }
  *out = (int32_t)value;
  return true;
}

/* The code point that starts at `s[at]` and its width, or 0 when the bytes there are not UTF-8. */
static size_t decode_at(const uint8_t *s, size_t len, size_t at, uint32_t *cp) {
  size_t width = femu_utf8_step(s, len, at);
  uint8_t b0 = s[at];
  if (width == 1U) {
    *cp = b0;
  } else if (width == 2U) {
    *cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(s[at + 1U] & 0x3FU);
  } else if (width == 3U) {
    *cp = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s[at + 1U] & 0x3FU) << 6) | (uint32_t)(s[at + 2U] & 0x3FU);
  } else if (width == 4U) {
    *cp = ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(s[at + 1U] & 0x3FU) << 12) |
          ((uint32_t)(s[at + 2U] & 0x3FU) << 6) | (uint32_t)(s[at + 3U] & 0x3FU);
  }
  return width;
}

int femu_rtdb_utf16_cmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  size_t common = a_len < b_len ? a_len : b_len;
  size_t at = 0U;
  while (at < common && a[at] == b[at]) {
    at++;
  }
  if (at == common) {
    return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
  }
  /* Both strings share the bytes before `at`, so the character holding `at` starts at the same place in both: back up
     over continuation bytes. Equal code points precede it, so this one pair of code points decides. */
  size_t start = at;
  while (start > 0U && (a[start] & 0xC0U) == 0x80U && at - start < 3U) {
    start--;
  }
  uint32_t ca = 0U, cb = 0U;
  if (decode_at(a, a_len, start, &ca) == 0U || decode_at(b, b_len, start, &cb) == 0U) {
    return a[at] < b[at] ? -1 : 1;
  }
  uint32_t ra = femu_rtdb_utf16_rank(ca);
  uint32_t rb = femu_rtdb_utf16_rank(cb);
  return ra < rb ? -1 : 1;
}

int femu_rtdb_name_compare(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  if (a_len == b_len && (a_len == 0U || memcmp(a, b, a_len) == 0)) {
    return 0;
  }
  int32_t x = 0, y = 0;
  bool a_int = femu_rtdb_key_as_int(a, a_len, &x);
  bool b_int = femu_rtdb_key_as_int(b, b_len, &y);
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

#endif
