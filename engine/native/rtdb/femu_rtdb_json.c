#include "femu_dec2flt.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_text_cap.h"

#include "femu_rtdb_bytes.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_json.h"
#include "femu_rtdb_json_scan.h"
#include "femu_rtdb_key.h"
#include "femu_rtdb_put_scan.h"
#include "femu_rtdb_sorted.h"
#include "femu_simd_scan.h"
#include "femu_slice.h"

/* --- C-with-PAL verified kernels: the layout of Java's `Double.toString` --- */

bool femu_rtdb_java_double_is_plain(int32_t exponent)
  _ensures(return == (exponent >= -3 && exponent <= 6))
{
  return exponent >= -3 && exponent <= 6;
}

uint32_t femu_rtdb_java_double_length(uint32_t digit_count, int32_t exponent)
  _requires(digit_count >= 1 && digit_count <= 17 && exponent >= -400 && exponent <= 400)
  _ensures(return >= 3 && return <= 26)
{
  if (exponent >= 0 && exponent <= 6) {
    /* The digits up to the point (padded with zeros), the point, and at least one digit after it. */
    uint32_t whole = (uint32_t)exponent + 1U;
    if (digit_count > whole) {
      return digit_count + 1U;
    }
    return whole + 2U;
  }
  if (exponent >= -3 && exponent < 0) {
    /* `0.`, the zeros before the first digit, the digits. */
    uint32_t zeros = (uint32_t)(-exponent) - 1U;
    return 2U + zeros + digit_count;
  }
  /* `d.` and the other digits (or one zero), `E`, a sign, the exponent. */
  uint32_t fraction = 1U;
  if (digit_count > 1U) {
    fraction = digit_count - 1U;
  }
  uint32_t magnitude = (uint32_t)exponent;
  uint32_t sign = 0U;
  if (exponent < 0) {
    magnitude = (uint32_t)(-exponent);
    sign = 1U;
  }
  uint32_t exponent_digits = 1U;
  if (magnitude >= 100U) {
    exponent_digits = 3U;
  } else if (magnitude >= 10U) {
    exponent_digits = 2U;
  }
  return 2U + fraction + 1U + sign + exponent_digits;
}

/* Adjacent pairs write to the first half of the run. The odd tail survives unchanged. */
static inline size_t femu_rtdb_union_width(size_t width)
  _requires(width > 1)
  _ensures(return > 0 && return < width)
  _ensures(return == width / 2 + width % 2)
{
  return width / 2U + width % 2U;
}

/* --- Keys and integers, proved (the rest of the file uses them) --- */

/* The value of decimal digits, for the contracts below. */
_include_pulse(RtdbJsonDigits,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length s then 0
    else value s from (to - 1) * 10 + (FStar.UInt8.v (S.index s (to - 1)) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_JSON_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* The order of keys by their bytes, as the reference's map holds them: the first byte that differs, else the shorter
 * first. */
static int bytes_cmp(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len == a._length && b_len == b._length)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures((return == 0) == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
  _ensures((return == -1) == _exists(size_t k, k <= a_len && k <= b_len &&
                                     _forall(size_t j, j < k ==> a[j] == b[j]) &&
                                     ((k < a_len && k < b_len && a[k] < b[k]) || (k == a_len && k < b_len))))
{
  size_t shared = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (i < shared)
    _invariant(i <= shared && shared <= a_len && shared <= b_len && (shared == a_len || shared == b_len))
    _invariant(a_len == a._length && b_len == b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(shared - i)
  {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    i = i + 1U;
  }
  return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
}

/* The integer `text` (an optional `-` and digits) when it fits an i64. */
static bool integer_value(_array const uint8_t *text, size_t len, _out int64_t *out)
  _requires(len == text._length && len >= 1 && !(text[0] == 45 && len == 1))
  _requires(_forall(size_t j, (j < len && !(j == 0 && text[0] == 45)) ==> FEMU_RTDB_JSON_DIGIT(text[j])))
  _ensures(return ==> (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(len)) <= 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(len)) <= 9223372036854775807)))
  _ensures(!return ==> _exists(size_t k, k <= len &&
                                (text[0] == 45 ?
                                 (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                                 (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))))
  _ensures(return ==> (text[0] == 45 ?
                       (_Bool)_inline_pulse(Int64.v $(*out) == 0 - RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(len))) :
                       (_Bool)_inline_pulse(Int64.v $(*out) == RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(len)))))
{
  *out = 0;
  bool negative = text[0] == '-';
  size_t first = negative ? 1U : 0U;
  /* The value is gathered below zero, where the i64 range reaches one further. */
  int64_t value = 0;
  size_t i = first;
  while (i < len)
    _invariant(first <= i && i <= len && len == text._length && negative == (text[0] == 45) && first == (negative ? 1 : 0))
    _invariant(value <= 0)
    _invariant((_Bool)_inline_pulse(Int64.v $(value) == 0 - RtdbJsonDigits.value (reveal val_text) (SizeT.v $(first)) (SizeT.v $(i))))
    _decreases(len - i)
  {
    int64_t digit = text[i] - '0';
    if (value < INT64_MIN / 10) {
      _assert(_exists(size_t k = i + 1, k <= len &&
                      (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))));
      return false;
    }
    if (value * 10 < INT64_MIN + digit) {
      _assert(_exists(size_t k = i + 1, k <= len &&
                      (text[0] == 45 ?
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 1 (SizeT.v $(k)) > 9223372036854775808) :
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807))));
      return false;
    }
    value = value * 10 - digit;
    i = i + 1U;
  }
  if (!negative && value == INT64_MIN) {
    _assert(_exists(size_t k = len, k <= len &&
                    (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_text) 0 (SizeT.v $(k)) > 9223372036854775807)));
    return false;
  }
  *out = negative ? value : -value;
  return true;
}

/* The index a key stands for when it is a canonical array index (`0`, or digits without a leading zero) below
 * `limit`. */
static bool array_index(_array const uint8_t *key, size_t key_len, uint64_t limit, uint64_t *out)
  _requires(key_len == key._length && limit <= 1152921504606846976)
  _ensures(return ==> (key_len >= 1 && !(key[0] == 48 && key_len > 1) &&
                       _forall(size_t j, j < key_len ==> FEMU_RTDB_JSON_DIGIT(key[j])) &&
                       (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(key_len)) < UInt64.v $(limit))))
  _ensures((!return && key_len >= 1 && !(key[0] == 48 && key_len > 1) &&
            _forall(size_t j, j < key_len ==> FEMU_RTDB_JSON_DIGIT(key[j]))) ==>
           _exists(size_t k, k <= key_len &&
                   (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(k)) >= UInt64.v $(limit))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*out) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(key_len))))
{
  if (key_len == 0U || (key[0] == '0' && key_len > 1U)) {
    return false;
  }
  uint64_t value = 0U;
  size_t i = 0U;
  while (i < key_len)
    _invariant(i <= key_len && key_len == key._length && key_len >= 1 && !(key[0] == 48 && key_len > 1))
    _invariant(_forall(size_t j, j < i ==> FEMU_RTDB_JSON_DIGIT(key[j])))
    _invariant(i > 0 ==> value < limit)
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(i))))
    _decreases(key_len - i)
  {
    if (key[i] < '0' || key[i] > '9') {
      return false;
    }
    value = value * 10U + (uint64_t)(key[i] - '0');
    if (value >= limit) {
      _assert((_Bool)_inline_pulse(UInt64.v $(value) == RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(i) + 1)));
      _assert(_exists(size_t k = i + 1, k <= key_len &&
                      (_Bool)_inline_pulse(RtdbJsonDigits.value (reveal val_key) 0 (SizeT.v $(k)) >= UInt64.v $(limit))));
      return false;
    }
    i = i + 1U;
  }
  *out = value;
  return true;
}

static bool is_container(const femu_rtdb_json_t *json)
  _ensures(return == (json->kind == FEMU_RTDB_JSON_OBJECT || json->kind == FEMU_RTDB_JSON_ARRAY))
{
  return json->kind == FEMU_RTDB_JSON_OBJECT || json->kind == FEMU_RTDB_JSON_ARRAY;
}

/* The digit at `i`, a zero past the last one. */
static char digit_or_zero(_array const char *digits, size_t digit_count, size_t i)
  _requires(digits._length >= digit_count)
  _ensures(i < digit_count ==> return == digits[i])
  _ensures(i >= digit_count ==> return == 48)
{
  if (i < digit_count) return digits[i];
  return '0';
}

/* A digit string `digits[0..digit_count)` with the point after its first `whole` digits (zeros where it is shorter),
 * and at least one digit after the point: `12` with 1 is `1.2`, with 3 is `120.0`. Written at `at`; the end. */
static size_t layout_whole(_array const char *digits, size_t digit_count, size_t whole, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17)
  _requires(whole >= 1 && whole <= 7 && at <= 1 && out._length == 32)
  _ensures(out._length == 32 && return <= at + 19)
  _ensures(FEMU_RTDB_JD_WHOLE(out, digits, digit_count, (_specint)whole, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  for (size_t i = 0U; i < whole; i++)
    _invariant(i <= whole && whole >= 1 && whole <= 7 && at <= 1 && out._length == 32 && digits._length >= digit_count)
    _invariant(_forall(_specint j, (j >= (_specint)at && j < (_specint)at + (_specint)i && j < (_specint)at + (_specint)digit_count) ==> out[j] == digits[j - (_specint)at]))
    _invariant(_forall(_specint j, (j >= (_specint)at + (_specint)digit_count && j < (_specint)at + (_specint)i) ==> out[j] == 48))
    _invariant(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
  {
    femu_rtdb_put_char(out, at + i, digit_or_zero(digits, digit_count, i));
  }
  size_t point = at + whole;
  femu_rtdb_put_char(out, point, '.');
  if (digit_count <= whole) {
    femu_rtdb_put_char(out, point + 1U, '0');
    return point + 2U;
  }
  for (size_t t = whole; t < digit_count; t++)
    _invariant(whole <= t && t <= digit_count && digit_count <= 17 && whole >= 1 && whole <= 7 && at <= 1)
    _invariant(out._length == 32 && digits._length >= digit_count && point == at + whole && out[point] == 46)
    _invariant(_forall(_specint j, (j >= (_specint)at && j < (_specint)at + (_specint)whole) ==> out[j] == digits[j - (_specint)at]))
    _invariant(_forall(_specint j, (j >= (_specint)at + (_specint)whole + 1 && j <= (_specint)at + (_specint)t) ==> out[j] == digits[j - (_specint)at - 1]))
    _invariant(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
  {
    femu_rtdb_put_char(out, at + t + 1U, digits[t]);
  }
  return at + digit_count + 1U;
}

/* The digits written at `at`; every other character stays. */
static void put_digits(_array const char *digits, size_t digit_count, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count <= 17 && at <= 5 && out._length == 32)
  _ensures(out._length == 32)
  _ensures(_forall(_specint j, (j >= (_specint)at && j < (_specint)at + (_specint)digit_count) ==>
                               out[j] == digits[j - (_specint)at]))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  for (size_t i = 0U; i < digit_count; i++)
    _invariant(i <= digit_count && digit_count <= 17 && at <= 5 && out._length == 32 && digits._length >= digit_count)
    _invariant(_forall(_specint j, (j >= (_specint)at && j < (_specint)at + (_specint)i) ==>
                                   out[j] == digits[j - (_specint)at]))
    _invariant(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
  {
    femu_rtdb_put_char(out, at + i, digits[i]);
  }
}

/* `0.`, `zeros` zeros and the digits, written at `at`; the end. */
static size_t layout_fraction(_array const char *digits, size_t digit_count, size_t zeros, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17)
  _requires(zeros <= 2 && at <= 1 && out._length == 32)
  _ensures(out._length == 32 && return <= at + 21)
  _ensures(FEMU_RTDB_JD_FRACTION(out, digits, digit_count, (_specint)zeros, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  femu_rtdb_put_char(out, at, '0');
  femu_rtdb_put_char(out, at + 1U, '.');
  for (size_t z = 0U; z < zeros; z++)
    _invariant(z <= zeros && zeros <= 2 && at <= 1 && out._length == 32)
    _invariant(out[at] == 48 && out[at + 1] == 46)
    _invariant(_forall(_specint j, (j >= (_specint)at + 2 && j < (_specint)at + 2 + (_specint)z) ==> out[j] == 48))
    _invariant(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
  {
    femu_rtdb_put_char(out, at + 2U + z, '0');
  }
  put_digits(digits, digit_count, out, at + 2U + zeros);
  return at + 2U + zeros + digit_count;
}

/* `magnitude` in decimal without leading zeros (one to three digits), written at `at`; the end. */
static size_t layout_exponent(uint32_t magnitude, _array char *out, size_t at)
  _requires(magnitude <= 400 && at <= 21 && out._length == 32)
  _ensures(out._length == 32 && return <= at + 3)
  _ensures(FEMU_RTDB_JD_EXPONENT(out, (_specint)magnitude, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  char ones = (char)(48U + magnitude % 10U);
  if (magnitude >= 100U) {
    femu_rtdb_put_char(out, at, (char)(48U + magnitude / 100U));
    femu_rtdb_put_char(out, at + 1U, (char)(48U + magnitude / 10U % 10U));
    femu_rtdb_put_char(out, at + 2U, ones);
    return at + 3U;
  }
  if (magnitude >= 10U) {
    femu_rtdb_put_char(out, at, (char)(48U + magnitude / 10U));
    femu_rtdb_put_char(out, at + 1U, ones);
    return at + 2U;
  }
  femu_rtdb_put_char(out, at, ones);
  return at + 1U;
}

/* `E`, a `-` for a negative exponent and the magnitude, written at `e`; the end. */
static size_t layout_power(bool negative_exponent, uint32_t magnitude, _array char *out, size_t e)
  _requires(magnitude <= 400 && e <= 19 && out._length == 32)
  _ensures(out._length == 32 && return <= e + 5 && out[e] == 69)
  _ensures(negative_exponent ==>
           (out[e + 1] == 45 && FEMU_RTDB_JD_EXPONENT(out, (_specint)magnitude, (_specint)e + 2, return)))
  _ensures(!negative_exponent ==> FEMU_RTDB_JD_EXPONENT(out, (_specint)magnitude, (_specint)e + 1, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)e) ==> out[k] == _old(out[k])))
{
  femu_rtdb_put_char(out, e, 'E');
  if (negative_exponent) {
    femu_rtdb_put_char(out, e + 1U, '-');
    return layout_exponent(magnitude, out, e + 2U);
  }
  return layout_exponent(magnitude, out, e + 1U);
}

/* `d.ddd` (a zero after the point of a single digit), `E`, a `-` for a negative exponent and its magnitude, written
 * at `at`; the end. */
static size_t layout_scientific(_array const char *digits, size_t digit_count, bool negative_exponent,
                                uint32_t magnitude, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17)
  _requires(magnitude <= 400 && at <= 1 && out._length == 32)
  _ensures(out._length == 32 && return <= at + 24)
  _ensures(FEMU_RTDB_JD_SCIENTIFIC(out, digits, digit_count, negative_exponent, (_specint)magnitude, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  femu_rtdb_put_char(out, at, digits[0]);
  femu_rtdb_put_char(out, at + 1U, '.');
  if (digit_count == 1U) {
    femu_rtdb_put_char(out, at + 2U, '0');
    return layout_power(negative_exponent, magnitude, out, at + 3U);
  }
  for (size_t i = 1U; i < digit_count; i++)
    _invariant(1 <= i && i <= digit_count && digit_count <= 17 && at <= 1 && out._length == 32)
    _invariant(digits._length >= digit_count && out[at] == digits[0] && out[at + 1] == 46)
    _invariant(_forall(_specint j, (j >= (_specint)at + 2 && j <= (_specint)at + (_specint)i) ==> out[j] == digits[j - (_specint)at - 1]))
    _invariant(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
  {
    femu_rtdb_put_char(out, at + i + 1U, digits[i]);
  }
  return layout_power(negative_exponent, magnitude, out, at + digit_count + 1U);
}

/* layout_whole and its NUL; the end. */
static size_t end_whole(_array const char *digits, size_t digit_count, size_t whole, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17 && at <= 1 && out._length == 32 &&
            whole >= 1 && whole <= 7)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(FEMU_RTDB_JD_WHOLE(out, digits, digit_count, (_specint)whole, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  size_t n = layout_whole(digits, digit_count, whole, out, at);
  femu_rtdb_put_char(out, n, '\0');
  return n;
}

/* layout_fraction and its NUL; the end. */
static size_t end_fraction(_array const char *digits, size_t digit_count, size_t zeros, _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17 && at <= 1 && out._length == 32 && zeros <= 2)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(FEMU_RTDB_JD_FRACTION(out, digits, digit_count, (_specint)zeros, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  size_t n = layout_fraction(digits, digit_count, zeros, out, at);
  femu_rtdb_put_char(out, n, '\0');
  return n;
}

/* layout_scientific and its NUL; the end. */
static size_t end_scientific(_array const char *digits, size_t digit_count, bool negative_exponent, uint32_t magnitude,
                             _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17 && at <= 1 && out._length == 32 && magnitude <= 400)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(FEMU_RTDB_JD_SCIENTIFIC(out, digits, digit_count, negative_exponent, (_specint)magnitude, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  size_t n = layout_scientific(digits, digit_count, negative_exponent, magnitude, out, at);
  femu_rtdb_put_char(out, n, '\0');
  return n;
}

/* The exponent without its sign. */
static uint32_t exponent_magnitude(int32_t exponent)
  _requires(exponent >= -400 && exponent <= 400)
  _ensures(return <= 400 && (_specint)return == ((_specint)exponent < 0 ? -(_specint)exponent : (_specint)exponent))
{
  if (exponent < 0) return (uint32_t)(-exponent);
  return (uint32_t)exponent;
}

/* Plain notation for an exponent of -3 to 6, of magnitude `magnitude`, and its NUL; the end. */
static size_t layout_plain(_array const char *digits, size_t digit_count, bool negative_exponent, uint32_t magnitude,
                           _array char *out, size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17 && at <= 1 && out._length == 32)
  _requires(negative_exponent ==> (magnitude >= 1 && magnitude <= 3))
  _requires(!negative_exponent ==> magnitude <= 6)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(!negative_exponent ==> FEMU_RTDB_JD_WHOLE(out, digits, digit_count, ((_specint)magnitude + 1), (_specint)at, return))
  _ensures(negative_exponent ==> FEMU_RTDB_JD_FRACTION(out, digits, digit_count, ((_specint)magnitude - 1), (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  if (negative_exponent) {
    return end_fraction(digits, digit_count, magnitude - 1U, out, at);
  }
  return end_whole(digits, digit_count, magnitude + 1U, out, at);
}

/* The text Java writes for the digits and `exponent`, at `at`, and its NUL; the end. */
static size_t layout_unsigned(_array const char *digits, size_t digit_count, int32_t exponent, _array char *out,
                              size_t at)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17 && at <= 1)
  _requires(exponent >= -400 && exponent <= 400 && out._length == 32)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(FEMU_RTDB_JD_LAYOUT(out, digits, digit_count, (_specint)exponent, (_specint)at, return))
  _ensures(_forall(_specint k, (k >= 0 && k < (_specint)at) ==> out[k] == _old(out[k])))
{
  bool negative_exponent = exponent < 0;
  uint32_t magnitude = exponent_magnitude(exponent);
  if (exponent >= -3 && exponent <= 6) {
    return layout_plain(digits, digit_count, negative_exponent, magnitude, out, at);
  }
  return end_scientific(digits, digit_count, negative_exponent, magnitude, out, at);
}

size_t femu_rtdb_java_double_layout(bool negative, _array const char *digits, size_t digit_count, int32_t exponent,
                                    _array char *out)
  _requires(digits._length >= digit_count && digit_count >= 1 && digit_count <= 17)
  _requires(exponent >= -400 && exponent <= 400 && out._length == 32)
  _ensures(out._length == 32 && return < 32 && out[return] == 0)
  _ensures(negative ==> (out[0] == 45 && FEMU_RTDB_JD_LAYOUT(out, digits, digit_count, (_specint)exponent, 1, return)))
  _ensures(!negative ==> FEMU_RTDB_JD_LAYOUT(out, digits, digit_count, (_specint)exponent, 0, return))
{
  if (negative) {
    femu_rtdb_put_char(out, 0U, '-');
    return layout_unsigned(digits, digit_count, exponent, out, 1U);
  }
  return layout_unsigned(digits, digit_count, exponent, out, 0U);
}

/* Whether the byte at `at` of `text` (`len` bytes) is `byte`; false at the end. */
static bool peek_is(_array const uint8_t *text, size_t len, size_t at, uint8_t byte)
  _requires(text._length == len)
  _ensures(return == (at < len && text[at] == byte))
{
  return at < len && text[at] == byte;
}

#ifndef C2PULSE

#include "femu_rtbdata_reader.h"
#include "femu_rtbdata_position.h"
#include "femu_rtbdata_literal.h"
#include "femu_rtbdata_decimal.h"
#include "femu_rtbdata_integer.h"
#include "femu_rtbdata_members.h"
#include "femu_rtbdata_compact.h"
#include "femu_rtbdata_storage.h"
#include "femu_rtbdata_scalar.h"
#include "femu_rtbdata_answers.h"
#include "femu_rtbdata_tree_values.h"
#include "femu_rtbdata_render.h"
#include "femu_rtbdata_spacing.h"
#include "femu_rtbdata_walk.h"
#include "femu_rtbdata_union.h"

#define copy_text(out, text) (memcpy((out), "" text "", sizeof("" text "")), sizeof("" text "") - 1U)

size_t femu_rtdb_java_double(double value, char out[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES]) {
  if (isnan(value)) {
    return copy_text(out, "NaN");
  }
  if (isinf(value)) {
    return (value < 0.0 ? copy_text(out, "-Infinity") : copy_text(out, "Infinity"));
  }
  if (value == 0.0) {
    return (signbit(value) ? copy_text(out, "-0.0") : copy_text(out, "0.0"));
  }
  /* The shortest digits come from the serde_json writer, which lays them out its own way: plain digits with a point,
   * or digits and `e<exponent>`. They are read back as a digit string and the exponent of the first digit. */
  char text[FEMU_JSON_F64_MAX_BYTES];
  char flat[FEMU_JSON_F64_MAX_BYTES];
  _Static_assert(FEMU_JSON_F64_MAX_BYTES <= 40U, "The formatter bounds the decimal point and the leading zeros.");
  out[0] = '\0';
  size_t n = femu_json_format_f64(fabs(value), text);
  if (n == 0U || n >= sizeof(text)) return 0U;
  size_t point = rtbdata_digit_end(text, n, 0U);
  size_t end = point < n && text[point] == '.' ? rtbdata_digit_end(text, n, point + 1U) : point;
  size_t width = rtbdata_decimal_digits(text, point, end, flat);
  size_t leading;
  size_t count = rtbdata_decimal_trim(flat, width, &leading);
  int32_t written, exponent;
  if (!rtbdata_read_exponent(text, n, end, &written) ||
      !rtbdata_java_exponent(point, leading, count, written, &exponent)) return 0U;
  char *digits = flat + leading;
  if (count == 1U) {
    /* Java writes at least two digits, and of the two-digit decimals that read back it takes the nearest: the
     * smallest doubles are far enough apart for that not to be the single digit and a zero (4.9E-324, not 5.0E-324).
     * The reference writes the single digit there. */
    char two[32];
    char reread[32];
    int pair_len = snprintf(two, sizeof(two), "%.1e", fabs(value));
    int32_t two_exponent;
    if (pair_len < 6 || (size_t)pair_len >= sizeof(two) ||
        !rtbdata_read_exponent(two, (size_t)pair_len, 3U, &two_exponent)) return 0U;
    (void)snprintf(reread, sizeof(reread), "%c%ce%ld", two[0], two[2], two_exponent - 1L);
    double back = 0.0;
    if (two[2] != '0' && femu_parse_f64((const uint8_t *)reread, strlen(reread), &back) && back == fabs(value)) {
      digits[0] = two[0];
      digits[1] = two[2];
      count = 2U;
      exponent = (int32_t)two_exponent;
    }
  }
  return femu_rtdb_java_double_layout(value < 0.0, digits, count, exponent, out);
}

/* --- Shared helpers --- */

static const femu_rtdb_json_t JSON_NULL = {FEMU_RTDB_JSON_NULL, false, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};
static const femu_rtdb_json_t JSON_TRUE = {FEMU_RTDB_JSON_BOOL, true, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};
static const femu_rtdb_json_t JSON_FALSE = {FEMU_RTDB_JSON_BOOL, false, {false, 0, 0.0}, NULL, 0U, NULL, NULL, 0U};

#define key_is(key, key_len, name) femu_rtdb_bytes_is((key), (key_len), FEMU_RTDB_LIT(name))

static femu_rtdb_json_t *json_new(femu_arena_t *arena, femu_rtdb_json_kind_t kind) {
  femu_rtdb_json_t *json = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*json));
  if (json != NULL) {
    json->kind = kind;
  }
  return json;
}


const femu_rtdb_json_t *femu_rtdb_json_member(const femu_rtdb_json_t *json, const char *key) {
  if (json->kind != FEMU_RTDB_JSON_OBJECT || json->count == 0U) return NULL;
  size_t key_len = strlen(key);
  for (size_t i = 0U; i < json->count; i++) {
    if (femu_rtdb_bytes_is(json->members[i].key, json->members[i].key_len, (const uint8_t *)key, key_len)) {
      return json->members[i].value;
    }
  }
  return NULL;
}

bool femu_rtdb_json_writes_nothing(const femu_rtdb_json_t *json) {
  /* The walk keeps its own stack; a value nested deeper than the reader builds is taken to write something. */
  const femu_rtdb_json_t *stack[FEMU_RTDB_JSON_MAX_NESTING + 2U];
  size_t next[FEMU_RTDB_JSON_MAX_NESTING + 2U];
  size_t depth = 0U;
  stack[0] = json;
  next[0] = 0U;
  for (;;) {
    const femu_rtdb_json_t *top = stack[depth];
    if (top->kind != FEMU_RTDB_JSON_NULL && !is_container(top)) {
      return false;
    }
    size_t count = top->kind == FEMU_RTDB_JSON_NULL ? 0U : top->count;
    size_t at;
    rtbdata_walk_t step = rtbdata_walk_next(count, FEMU_RTDB_JSON_MAX_NESTING + 1U, &depth, &next[depth], &at);
    if (step == RTB_WALK_DONE) return true;
    if (step == RTB_WALK_LIMIT) return false;
    if (step == RTB_WALK_UP) continue;
    stack[depth] = top->kind == FEMU_RTDB_JSON_OBJECT ? top->members[at].value : top->items[at];
    next[depth] = 0U;
  }
}

/* --- Reading --- */

/* A value read and not yet placed in its array or object. */
typedef struct {
  const uint8_t *key;
  size_t key_len;
  const femu_rtdb_json_t *value;
  /* Whether the value writes nothing (femu_rtdb_json_writes_nothing), kept as the value is built. */
  bool nothing;
  /* The place among the members of its object, so that sorting by key keeps the order sent. */
  size_t seq;
} entry_t;

typedef struct {
  const uint8_t *text;
  size_t len;
  size_t at;
  femu_arena_t *arena;
  femu_rtdb_json_read_opts_t opts;
  bool oom;
  /* The values of the arrays and objects being read, innermost last. */
  entry_t *entries;
  size_t entry_count;
  size_t entry_cap;
  femu_rtdb_json_key_at_t *keys;
  size_t key_count;
  size_t key_cap;
  /* The last position computed: positions are asked for in increasing order. */
  size_t mark_at;
  uint64_t mark_line;
  uint64_t mark_column;
  /* The location needed to decode lone surrogates. Recursive calls save and restore the parent. */
  rtbdata_location_t location;
  bool replaced;
  bool irregular;
  bool mixed;
  /* What the last number read can be as an `iat`: -1 before one is read. */
  int last_number_is_iat;
  bool iat_is_number;
  /* Whether the value just read writes nothing. */
  bool nothing;
} parser_t;

static const femu_rtdb_json_t *read_value(parser_t *p, size_t depth);

static bool push_entry(parser_t *p, const entry_t *entry) {
  if (p->entry_count == p->entry_cap) {
    size_t cap = rtbdata_grow_array(p->entry_cap, 16U, SIZE_MAX / sizeof(*p->entries));
    entry_t *grown = cap == 0U ? NULL : (entry_t *)realloc(p->entries, cap * sizeof(*grown));
    if (grown == NULL) {
      p->oom = true;
      return false;
    }
    p->entries = grown;
    p->entry_cap = cap;
  }
  p->entries[p->entry_count++] = *entry;
  return true;
}

static bool push_key(parser_t *p, const femu_rtdb_json_key_at_t *key) {
  if (p->key_count == p->key_cap) {
    size_t cap = rtbdata_grow_array(p->key_cap, 16U, SIZE_MAX / sizeof(*p->keys));
    femu_rtdb_json_key_at_t *grown = cap == 0U ? NULL : (femu_rtdb_json_key_at_t *)realloc(p->keys, cap * sizeof(*grown));
    if (grown == NULL) {
      p->oom = true;
      return false;
    }
    p->keys = grown;
    p->key_cap = cap;
  }
  p->keys[p->key_count++] = *key;
  return true;
}

static void *parser_alloc(parser_t *p, size_t count, size_t size) {
  size_t slots = rtbdata_spare_slots(count, SIZE_MAX);
  void *memory = slots == 0U ? NULL : femu_arena_calloc(p->arena, slots, size);
  if (memory == NULL) {
    p->oom = true;
  }
  return memory;
}


/* Reads the string at the opening quote into the arena. */
static bool read_string(parser_t *p, bool key, const uint8_t **out, size_t *out_len) {
  /* The decoded text is never longer than the text between the quotes: an escape stands for fewer bytes than it
   * takes. The closing quote is the first one that no backslash precedes. */
  size_t end = femu_rtdb_json_string_end(p->text, p->len, p->at);
  if (end >= p->len) {
    return false;
  }
  size_t cap = end - p->at;
  uint8_t *bytes = (uint8_t *)parser_alloc(p, cap, 1U);
  if (bytes == NULL) {
    return false;
  }
  size_t n = 0U;
  p->at++;
  for (;;) {
    rtbdata_string_step_t step = rtbdata_string_step(p->text, p->len, &p->at);
    if (step == RTB_STRING_END) return false;
    if (step == RTB_STRING_CLOSE) {
      *out = bytes;
      *out_len = n;
      return true;
    }
    if (step == RTB_STRING_ESCAPE) {
      uint32_t decoded, cp;
      int kind = femu_rtdb_json_escape(p->text, p->len, p->at, &decoded, &p->at);
      if (!read_escape(kind, decoded, (uint32_t)p->opts.lone, key, p->location, p->opts.lone_with, &p->replaced, &cp)) {
        return false;
      }
      uint8_t encoded[4];
      size_t written = femu_rtdb_json_put_scalar(encoded, cp);
      if (!rtbdata_string_append(bytes, cap, &n, encoded, written)) return false;
      continue;
    }
    uint8_t c = p->text[p->at];
#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)
    if (p->at < end && end - p->at >= 16U && c >= 32U && c < 128U) {
      size_t next = p->at;
      while (end - next >= 16U && !femu_simd_any_json_ascii_special16(p->text + next)) next += 16U;
      while (next < end) {
        uint8_t b = p->text[next];
        if (b < 32U || b == '"' || b == '\\' || b >= 128U) break;
        next++;
      }
      size_t run = next - p->at;
      if (run != 0U) {
        if (run > cap - n) return false;
        memcpy(bytes + n, p->text + p->at, run);
        n += run;
        p->at = next;
        continue;
      }
    }
#endif
    size_t from = p->at, after;
    size_t width = femu_utf8_step(p->text, p->len, from);
    if (!rtbdata_json_raw_span(c, width, end, n, cap, &p->at, &after)) return false;
    memcpy(bytes + n, p->text + from, width);
    n = after;
  }
}

static const femu_rtdb_json_t *string_json(parser_t *p, const uint8_t *text, size_t len) {
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_STRING);
  if (json == NULL) {
    p->oom = true;
    return NULL;
  }
  json->text = text;
  json->text_len = len;
  return json;
}

static const femu_rtdb_json_t *read_number(parser_t *p) {
  size_t start = p->at;
  size_t end = 0U;
  bool integral = false;
  if (!femu_rtdb_json_number_scan(p->text, p->len, start, &end, &integral)) {
    return NULL;
  }
  p->at = end;
  int64_t integer = 0;
  double value = 0.0;
  bool is_integer = integral && integer_value(p->text + start, p->at - start, &integer);
  p->last_number_is_iat = is_integer || !integral ? 1 : 0;
  if (!is_integer) {
    /* Beyond the i64 range an integer is a double, as the server stores it. Beyond the double range the official
     * emulator stores the string "Infinity" or "-Infinity". */
    /* JSON's number syntax is a subset of Rust's float grammar: the parse reads it all, correctly rounded as the
     * reference's `text.parse()`. */
    if (!femu_parse_f64(p->text + start, p->at - start, &value)) {
      return NULL;
    }
    if (isinf(value)) {
      return value < 0.0 ? string_json(p, (const uint8_t *)"-Infinity", 9U)
                         : string_json(p, (const uint8_t *)"Infinity", 8U);
    }
  }
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_NUMBER);
  if (json == NULL) {
    p->oom = true;
    return NULL;
  }
  if (is_integer) {
    json->number = femu_rtdb_number_int(integer);
  } else {
    (void)femu_rtdb_number_from_f64(value, &json->number);
  }
  return json;
}

static const femu_rtdb_json_t *read_array(parser_t *p, size_t depth) {
  size_t base = p->entry_count;
  p->at++;
  p->at = femu_json_skip_ws(p->text, p->len, p->at);
  if (peek_is(p->text, p->len, p->at, ']')) {
    p->at++;
  } else {
    for (;;) {
      entry_t entry = {NULL, 0U, NULL, false, 0U};
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      rtbdata_location_t parent = p->location;
      p->location = enter(parent, RTB_LABEL_OTHER);
      entry.value = read_value(p, depth + 1U);
      p->location = parent;
      entry.nothing = p->nothing;
      if (entry.value == NULL || !push_entry(p, &entry)) {
        return NULL;
      }
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      int separator = rtbdata_json_separator(p->text, p->len, &p->at, ']');
      if (separator < 0) return NULL;
      if (separator == 0) break;
    }
  }
  size_t count = p->entry_count - base;
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_ARRAY);
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)parser_alloc(p, count, sizeof(*items));
  if (json == NULL || items == NULL) {
    p->oom = true;
    return NULL;
  }
  bool nothing = true;
  for (size_t i = 0U; i < count; i++) {
    items[i] = p->entries[base + i].value;
    nothing = nothing && p->entries[base + i].nothing;
  }
  p->entry_count = base;
  p->nothing = nothing;
  json->items = items;
  json->count = count;
  return json;
}

static int entry_cmp(const void *x, const void *y) {
  const entry_t *a = (const entry_t *)x;
  const entry_t *b = (const entry_t *)y;
  return femu_rtdb_sorted_then(bytes_cmp(a->key, a->key_len, b->key, b->key_len), a->seq, b->seq);
}

/* `Members::Last`: the last value of each key, in byte order of the keys; the count kept. Notes the bodies the
 * official reading can differ on. */
static size_t last_members(parser_t *p, entry_t *entries, size_t count) {
  size_t kept = 0U;
  bool repeated = false;
  bool value = false, null_value = false, server = false, priority = false;
  if (count > 1U) qsort(entries, count, sizeof(*entries), entry_cmp);
  for (size_t i = 0U; i < count; i++) {
    bool duplicate = i + 1U < count && bytes_cmp(entries[i].key, entries[i].key_len, entries[i + 1U].key, entries[i + 1U].key_len) == 0;
    size_t slot;
    if (!rtbdata_compact_last(count, i, duplicate, &kept, &slot)) {
      repeated = true;
      continue;
    }
    entries[slot] = entries[i];
    rtbdata_member_t name = rtbdata_member_name(entries[slot].key, entries[slot].key_len);
    bool is_null = name == RTB_MEMBER_VALUE && entries[slot].value->kind == FEMU_RTDB_JSON_NULL;
    rtbdata_compact_name(name, is_null, &value, &null_value, &server, &priority);
  }
  rtbdata_last_flags(kept, repeated, value, server, priority, null_value, &p->irregular, &p->mixed);
  return kept;
}

/* `OfficialObject`: the members as the official emulator's REST parser puts them together, read in the order sent.
 * False when it refuses the object. */
static bool official_members(entry_t *entries, size_t count, size_t *out_kept) {
  entry_t leaf = {NULL, 0U, NULL, false, 0U};
  entry_t priority = {NULL, 0U, NULL, false, 0U};
  bool written = false;
  size_t children = 0U;
  for (size_t i = 0U; i < count; i++) {
    const entry_t *entry = &entries[i];
    const femu_rtdb_json_t *value = entry->value;
    rtbdata_member_t name = rtbdata_member_name(entry->key, entry->key_len);
    /* Validate each priority and server value when encountered, even when another member replaces it later. */
    bool valid = true;
    if (name == RTB_MEMBER_PRIORITY) {
      bool server = value->kind == FEMU_RTDB_JSON_OBJECT && femu_rtdb_json_member(value, FEMU_RTDB_SERVER_VALUE_KEY) != NULL;
      valid = may_be_priority(value->kind, server);
    } else if (name == RTB_MEMBER_SERVER) {
      bool timestamp = value->kind == FEMU_RTDB_JSON_STRING && key_is(value->text, value->text_len, "timestamp");
      const femu_rtdb_json_t *delta = value->kind == FEMU_RTDB_JSON_OBJECT && value->count == 1U
                                        ? femu_rtdb_json_member(value, "increment") : NULL;
      valid = is_placeholder(value->kind, value->count, timestamp, delta != NULL && delta->kind == FEMU_RTDB_JSON_NUMBER);
    }
    switch (rtbdata_official_step(name, value->kind, valid, leaf.value != NULL, entry->nothing, &written)) {
      case RTB_OFFICIAL_REFUSE: return false;
      case RTB_OFFICIAL_PRIORITY: priority = *entry; break;
      case RTB_OFFICIAL_LEAF: leaf = *entry; break;
      case RTB_OFFICIAL_CHILD: entries[children++] = *entry; break;
    }
  }
  size_t kept = 0U;
  if (leaf.value != NULL) {
    entries[kept++] = leaf;
  } else {
    /* A child that writes nothing does not replace an earlier child of the same key; any other replaces it. */
    if (children > 1U) qsort(entries, children, sizeof(*entries), entry_cmp);
    for (size_t i = 0U; i < children; i++) {
      bool same = kept > 0U && bytes_cmp(entries[kept - 1U].key, entries[kept - 1U].key_len, entries[i].key, entries[i].key_len) == 0;
      size_t at;
      if (rtbdata_official_keep(i, children, same, entries[i].nothing, &kept, &at)) entries[at] = entries[i];
    }
  }
  if (priority.value != NULL) {
    entries[kept++] = priority;
  }
  if (kept > 1U) qsort(entries, kept, sizeof(*entries), entry_cmp);
  *out_kept = kept;
  return true;
}

static const femu_rtdb_json_t *json_union(parser_t *p, const femu_rtdb_json_t *earlier,
                                          const femu_rtdb_json_t *later);

static int member_cmp(const void *x, const void *y) {
  const femu_rtdb_member_t *a = (const femu_rtdb_member_t *)x;
  const femu_rtdb_member_t *b = (const femu_rtdb_member_t *)y;
  return bytes_cmp(a->key, a->key_len, b->key, b->key_len);
}

/* `indexed`: an array as the object of its indexes. */
static const femu_rtdb_json_t *indexed(parser_t *p, const femu_rtdb_json_t *array) {
  femu_rtdb_json_t *object = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)parser_alloc(p, array->count, sizeof(*members));
  if (object == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < array->count; i++) {
    uint8_t text[20] = {0};
    size_t n = tree_index_key((uint64_t)i, text);
    uint8_t *key = (uint8_t *)parser_alloc(p, n, 1U);
    if (key == NULL) {
      return NULL;
    }
    memcpy(key, text, n);
    members[i].key = key;
    members[i].key_len = n;
    members[i].value = array->items[i];
  }
  if (array->count > 1U) qsort(members, array->count, sizeof(*members), member_cmp);
  object->members = members;
  object->count = array->count;
  return object;
}

static const femu_rtdb_json_t *union_objects(parser_t *p, const femu_rtdb_json_t *earlier,
                                             const femu_rtdb_json_t *later) {
  femu_rtdb_json_t *object = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  size_t capacity;
  if (!rtbdata_union_capacity(earlier->count, later->count, SIZE_MAX / sizeof(femu_rtdb_member_t), &capacity)) {
    p->oom = true;
    return NULL;
  }
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)parser_alloc(p, capacity, sizeof(*members));
  if (object == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  size_t a = 0U, b = 0U, count = 0U;
  bool children = false;
  while (a < earlier->count || b < later->count) {
    size_t i = a, j = b;
    int order = i < earlier->count && j < later->count ? member_cmp(&earlier->members[i], &later->members[j]) : 0;
    rtbdata_take_t take = rtbdata_union_next(earlier->count, later->count, order, &a, &b);
    if (take == RTB_TAKE_SECOND) {
      members[count] = later->members[j];
    } else {
      members[count] = earlier->members[i];
      if (take == RTB_TAKE_BOTH) {
        members[count].value = json_union(p, earlier->members[i].value, later->members[j].value);
        if (members[count].value == NULL) return NULL;
      }
    }
    children = children || members[count].key_len == 0U || members[count].key[0] != '.';
    count++;
  }
  if (children) {
    /* A leaf beside children would hide the children from the limit: the children are measured. */
    size_t kept = 0U;
    for (size_t i = 0U; i < count; i++) {
      rtbdata_member_t name = rtbdata_member_name(members[i].key, members[i].key_len);
      if (name != RTB_MEMBER_VALUE && name != RTB_MEMBER_SERVER) {
        members[kept++] = members[i];
      }
    }
    count = kept;
  }
  object->members = members;
  object->count = count;
  return object;
}

static const femu_rtdb_json_t *union_arrays(parser_t *p, const femu_rtdb_json_t *earlier,
                                            const femu_rtdb_json_t *later) {
  size_t common;
  bool first;
  size_t count = rtbdata_union_span(earlier->count, later->count, &common, &first);
  femu_rtdb_json_t *array = json_new(p->arena, FEMU_RTDB_JSON_ARRAY);
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)parser_alloc(p, count, sizeof(*items));
  if (array == NULL || items == NULL) {
    p->oom = true;
    return NULL;
  }
  for (size_t i = 0U; i < common; i++) {
    items[i] = json_union(p, earlier->items[i], later->items[i]);
    if (items[i] == NULL) return NULL;
  }
  const femu_rtdb_json_t *tail = first ? earlier : later;
  for (size_t i = common; i < count; i++) items[i] = tail->items[i];
  array->items = items;
  array->count = count;
  return array;
}

/* `union`: both values a key was given. An object or an array is kept over a leaf; an object and an array are both
 * measured, the array as the object of its indexes. NULL when memory ran out. */
static const femu_rtdb_json_t *json_union(parser_t *p, const femu_rtdb_json_t *earlier,
                                          const femu_rtdb_json_t *later) {
  rtbdata_union_t plan = rtbdata_union_plan(is_container(earlier), is_container(later),
                                              earlier->kind == FEMU_RTDB_JSON_ARRAY, later->kind == FEMU_RTDB_JSON_ARRAY);
  if (plan == RTB_UNION_EARLIER) return earlier;
  if (plan == RTB_UNION_LATER) return later;
  if (plan == RTB_UNION_ARRAYS) return union_arrays(p, earlier, later);
  if (plan == RTB_UNION_INDEX_EARLIER) earlier = indexed(p, earlier);
  if (plan == RTB_UNION_INDEX_LATER) later = indexed(p, later);
  if (earlier == NULL || later == NULL) {
    return NULL;
  }
  return union_objects(p, earlier, later);
}

/* `Members::Union`: every value a key was given, merged in the order sent. False when memory ran out. */
static bool union_members(parser_t *p, entry_t *entries, size_t count, size_t *out_kept) {
  size_t kept = 0U;
  if (count > 1U) qsort(entries, count, sizeof(*entries), entry_cmp);
  for (size_t i = 0; i < count;) {
    size_t end = i + 1;
    while (end < count && bytes_cmp(entries[i].key, entries[i].key_len, entries[end].key, entries[end].key_len) == 0) ++end;
    /* Merge adjacent pairs in rounds. Each member is copied at most once per round instead of once per later occurrence. */
    size_t width = end - i;
    while (width > 1) {
      size_t next = femu_rtdb_union_width(width);
      for (size_t j = 0; j < next; ++j) {
        size_t left, right;
        bool pair = rtbdata_union_pair(width, j, &left, &right);
        const femu_rtdb_json_t *value = entries[i + left].value;
        if (pair) value = json_union(p, value, entries[i + right].value);
        if (!value) return false;
        entries[i + j].value = value;
      }
      width = next;
    }
    entries[kept++] = entries[i];
    i = end;
  }
  *out_kept = kept;
  return true;
}

static const femu_rtdb_json_t *read_object(parser_t *p, size_t depth) {
  size_t base = p->entry_count;
  p->at++;
  p->at = femu_json_skip_ws(p->text, p->len, p->at);
  if (peek_is(p->text, p->len, p->at, '}')) {
    p->at++;
  } else {
    for (;;) {
      entry_t entry = {NULL, 0U, NULL, false, p->entry_count - base};
      femu_rtdb_json_key_at_t key_at = {NULL, 0U, 0U, 0U, depth};
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      if (!peek_is(p->text, p->len, p->at, '"')) {
        return NULL;
      }
      if (p->opts.record_keys) {
        position(p->text, p->at, &p->mark_at, &p->mark_line, &p->mark_column);
        key_at.line = (size_t)p->mark_line;
        key_at.column = (size_t)p->mark_column;
      }
      if (!read_string(p, true, &entry.key, &entry.key_len)) {
        return NULL;
      }
      key_at.key = entry.key;
      key_at.key_len = entry.key_len;
      if (p->opts.record_keys && !push_key(p, &key_at)) {
        return NULL;
      }
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      if (!expect(p->text, p->len, &p->at, FEMU_RTDB_LIT(":"))) {
        return NULL;
      }
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      bool is_iat = depth == 0U && key_is(entry.key, entry.key_len, "iat");
      if (is_iat) {
        p->last_number_is_iat = -1;
      }
      rtbdata_location_t parent = p->location;
      if (parent != RTB_LOC_OTHER && parent != RTB_LOC_AUTHVAR) {
        p->location = enter(parent, rtbdata_frame_label(entry.key, entry.key_len));
      }
      entry.value = read_value(p, depth + 1U);
      p->location = parent;
      entry.nothing = p->nothing;
      if (entry.value == NULL || !push_entry(p, &entry)) {
        return NULL;
      }
      if (is_iat) {
        p->iat_is_number = rtbdata_json_iat(entry.value->kind, p->last_number_is_iat);
      }
      p->at = femu_json_skip_ws(p->text, p->len, p->at);
      int separator = rtbdata_json_separator(p->text, p->len, &p->at, '}');
      if (separator < 0) return NULL;
      if (separator == 0) break;
    }
  }
  entry_t *entries = base == 0U ? p->entries : p->entries + base;
  size_t count = p->entry_count - base;
  femu_rtdb_json_members_t policy = rtbdata_json_policy(p->opts.members, p->opts.official_from_depth, depth);
  if (policy == FEMU_RTDB_JSON_MEMBERS_OFFICIAL) {
    if (!official_members(entries, count, &count)) {
      return NULL;
    }
  } else if (policy == FEMU_RTDB_JSON_MEMBERS_UNION) {
    if (!union_members(p, entries, count, &count)) {
      return NULL;
    }
  } else {
    count = last_members(p, entries, count);
  }
  femu_rtdb_json_t *json = json_new(p->arena, FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)parser_alloc(p, count, sizeof(*members));
  if (json == NULL || members == NULL) {
    p->oom = true;
    return NULL;
  }
  bool nothing = true;
  for (size_t i = 0U; i < count; i++) {
    members[i].key = entries[i].key;
    members[i].key_len = entries[i].key_len;
    members[i].value = entries[i].value;
    nothing = nothing && entries[i].nothing;
  }
  p->entry_count = base;
  p->nothing = nothing;
  json->members = members;
  json->count = count;
  return json;
}

/* One value at `p->at`; NULL when the text is refused or memory ran out (`p->oom`). */
static const femu_rtdb_json_t *read_value(parser_t *p, size_t depth) {
  if (p->at >= p->len) return NULL;
  rtbdata_token_t token = rtbdata_json_token(p->text[p->at], depth);
  if (token == RTB_TOKEN_DEEP) return NULL;
  p->nothing = token == RTB_TOKEN_NULL;
  if (token == RTB_TOKEN_NULL) return expect(p->text, p->len, &p->at, FEMU_RTDB_LIT("null")) ? &JSON_NULL : NULL;
  if (token == RTB_TOKEN_TRUE) return expect(p->text, p->len, &p->at, FEMU_RTDB_LIT("true")) ? &JSON_TRUE : NULL;
  if (token == RTB_TOKEN_FALSE) return expect(p->text, p->len, &p->at, FEMU_RTDB_LIT("false")) ? &JSON_FALSE : NULL;
  if (token == RTB_TOKEN_STRING) {
    const uint8_t *text = NULL;
    size_t len = 0U;
    return read_string(p, false, &text, &len) ? string_json(p, text, len) : NULL;
  }
  if (token == RTB_TOKEN_ARRAY) return read_array(p, depth);
  if (token == RTB_TOKEN_OBJECT) return read_object(p, depth);
  return read_number(p);
}

femu_rtdb_json_read_err_t femu_rtdb_json_read(const uint8_t *text, size_t len, const femu_rtdb_json_read_opts_t *opts,
                                              femu_arena_t *arena, femu_rtdb_json_read_t *out) {
  parser_t p;
  memset(&p, 0, sizeof(p));
  memset(out, 0, sizeof(*out));
  p.text = text;
  p.len = len;
  p.arena = arena;
  if (opts != NULL) {
    p.opts = *opts;
  }
  p.mark_line = 1U;
  p.mark_column = 1U;
  p.last_number_is_iat = -1;
  p.location = p.opts.lone == FEMU_RTDB_JSON_LONE_FRAME ? RTB_LOC_ROOT : RTB_LOC_OTHER;
  p.at = femu_json_skip_ws(p.text, p.len, p.at);
  const femu_rtdb_json_t *json = read_value(&p, 0U);
  if (json != NULL && !p.opts.prefix) {
    p.at = femu_json_skip_ws(p.text, p.len, p.at);
  }
  femu_rtdb_json_key_at_t *keys = NULL;
  femu_rtdb_json_read_err_t status = rtbdata_json_status(p.oom, json != NULL, p.opts.prefix, p.at, p.len);
  if (status == FEMU_RTDB_JSON_READ_OK && p.key_count > 0U) {
    keys = (femu_rtdb_json_key_at_t *)parser_alloc(&p, p.key_count, sizeof(*keys));
    if (keys != NULL) {
      memcpy(keys, p.keys, p.key_count * sizeof(*keys));
    }
  }
  free(p.entries);
  free(p.keys);
  if (p.oom) return FEMU_RTDB_JSON_READ_OOM;
  if (status != FEMU_RTDB_JSON_READ_OK) return status;
  out->json = json;
  out->keys = keys;
  out->key_count = p.key_count;
  out->replaced = p.replaced;
  out->irregular = p.irregular;
  out->mixed = p.mixed;
  out->iat_is_number = p.iat_is_number;
  out->consumed = p.at;
  return FEMU_RTDB_JSON_READ_OK;
}

/* --- Rendering --- */

void femu_rtdb_text_free(femu_rtdb_text_t *text) {
  free(text->bytes);
  memset(text, 0, sizeof(*text));
}

_Static_assert(SIZE_MAX == UINT64_MAX, "the text capacity kernel counts in uint64_t");

bool femu_rtdb_text_append(femu_rtdb_text_t *text, const uint8_t *bytes, size_t len) {
  if (text->cap - text->len < len) {
    uint64_t cap = femu_rtdb_text_grown_cap(text->cap, text->len, len);
    if (cap == 0U) {
      return false;
    }
    uint8_t *grown = (uint8_t *)realloc(text->bytes, (size_t)cap);
    if (grown == NULL) {
      return false;
    }
    text->bytes = grown;
    text->cap = (size_t)cap;
  }
  if (len > 0U) {
    memcpy(text->bytes + text->len, bytes, len);
  }
  text->len += len;
  return true;
}

typedef struct {
  femu_rtdb_text_t *out;
  femu_rtdb_json_style_t style;
  /* The members of the objects being written, each object's in the order they are written, innermost last. */
  const femu_rtdb_member_t **sorted;
  size_t sorted_count;
  size_t sorted_cap;
  bool failed;
} renderer_t;

static void put(renderer_t *r, const char *bytes, size_t len) {
  if (!r->failed && !femu_rtdb_text_append(r->out, (const uint8_t *)bytes, len)) {
    r->failed = true;
  }
}

#define puts_text(r, text) put((r), "" text "", sizeof("" text "") - 1U)

static void put_indent(renderer_t *r, size_t levels) {
  static const char spaces[] = "                                                                ";
  while (levels != 0U && !r->failed) {
    size_t n = rtbdata_indent_chunk(r->out->cap - r->out->len, &levels);
    put(r, spaces, n);
  }
}

/* A string as Jackson (and serde_json) escapes it: the quote, the backslash and the control characters, as short
 * escapes where they exist and `\u00XX` otherwise. */
static void put_string(renderer_t *r, const uint8_t *text, size_t len) {
  size_t from = 0U;
  put(r, "\"", 1U);
  while (from < len) {
    size_t scan = from;
    while (len - scan >= 16U && !femu_simd_any_json_special16(text + scan)) {
      scan += 16U;
    }
    size_t i = rtbdata_escape_end(text, len, scan);
    if (i == len) break;
    char escape[6] = {0};
    size_t n = rtbdata_json_escape(text[i], escape);
    put(r, (const char *)text + from, i - from);
    put(r, escape, n);
    from = i + 1U;
  }
  put(r, (const char *)text + from, len - from);
  put(r, "\"", 1U);
}

static void put_number(renderer_t *r, femu_rtdb_number_t number) {
  char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  size_t n = 0U;
  if (number.is_double) {
    n = femu_rtdb_java_double(number.d, text);
    if (n == 0U) {
      r->failed = true;
    }
  } else {
    n = rtbdata_integer_text(number.i, (uint8_t *)text);
  }
  put(r, text, n);
}

/* What comes before the value of the member at `index`. */
static void member_open(renderer_t *r, size_t index, const uint8_t *key, size_t key_len, size_t objects_above) {
  bool pretty = r->style == FEMU_RTDB_JSON_PRETTY;
  char separator[2] = {0}, colon[3] = {0};
  size_t levels;
  size_t width = rtbdata_render_separator(true, pretty, index, separator);
  size_t suffix = rtbdata_member_colon(pretty, objects_above, &levels, colon);
  for (size_t i = 0U; i < width; i++) put(r, separator + i, 1U);
  put_indent(r, levels);
  put_string(r, key, key_len);
  put(r, colon, suffix);
}

static void object_close(renderer_t *r, size_t count, size_t objects_above) {
  bool newline;
  size_t levels;
  if (!rtbdata_object_tail(r->style != FEMU_RTDB_JSON_COMPACT, count, objects_above, &newline, &levels)) return;
  if (newline) put(r, "\n", 1U);
  put_indent(r, levels);
  put(r, "}", 1U);
}

static void write_json(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth);

static void write_array(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  bool pretty = r->style == FEMU_RTDB_JSON_PRETTY;
  /* Jackson keeps arrays on one line and does not indent for them. */
  char open[3] = {0};
  size_t width = rtbdata_render_open(false, pretty, json->count, open);
  put(r, open, width);
  if (json->count == 0U) return;
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    char separator[2] = {0};
    size_t n = rtbdata_render_separator(false, pretty, i, separator);
    if (n != 0U) put(r, separator, n);
    write_json(r, json->items[i], objects_above, depth + 1U);
  }
  (pretty ? puts_text(r, " ]") : puts_text(r, "]"));
}

/* The order members are written in: `.value` first, as the server writes a prioritized leaf, then the key order. */
static int written_order(const void *x, const void *y) {
  const femu_rtdb_member_t *a = *(const femu_rtdb_member_t *const *)x;
  const femu_rtdb_member_t *b = *(const femu_rtdb_member_t *const *)y;
  bool a_value = key_is(a->key, a->key_len, FEMU_RTDB_VALUE_KEY);
  bool b_value = key_is(b->key, b->key_len, FEMU_RTDB_VALUE_KEY);
  if (a_value != b_value) {
    return a_value ? -1 : 1;
  }
  return femu_rtdb_name_compare(a->key, a->key_len, b->key, b->key_len);
}

static void write_object(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  size_t base = r->sorted_count;
  size_t cap = rtbdata_render_capacity(base, json->count, r->sorted_cap, SIZE_MAX / sizeof(*r->sorted));
  if (json->count != 0U && cap == 0U) {
    r->failed = true;
    return;
  }
  if (cap != r->sorted_cap) {
    const femu_rtdb_member_t **grown = (const femu_rtdb_member_t **)realloc(r->sorted, cap * sizeof(*grown));
    if (grown == NULL) {
      r->failed = true;
      return;
    }
    r->sorted = grown;
    r->sorted_cap = cap;
  }
  for (size_t i = 0U; i < json->count; i++) {
    r->sorted[base + i] = &json->members[i];
  }
  r->sorted_count = base + json->count;
  if (json->count > 1U) {
    qsort(r->sorted + base, json->count, sizeof(*r->sorted), written_order);
  }
  char open[3] = {0};
  size_t width = rtbdata_render_open(true, r->style == FEMU_RTDB_JSON_PRETTY, json->count, open);
  put(r, open, width);
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    /* The inner objects may move `sorted`: the member is read again each time. */
    const femu_rtdb_member_t *member = r->sorted[base + i];
    member_open(r, i, member->key, member->key_len, objects_above);
    write_json(r, member->value, objects_above + 1U, depth + 1U);
  }
  object_close(r, json->count, objects_above);
  r->sorted_count = base;
}

static void write_json(renderer_t *r, const femu_rtdb_json_t *json, size_t objects_above, size_t depth) {
  if (depth > FEMU_RTDB_JSON_MAX_NESTING) {
    r->failed = true;
    return;
  }
  switch (json->kind) {
    case FEMU_RTDB_JSON_NULL:
    case FEMU_RTDB_JSON_BOOL: {
      char word[5] = {0};
      bool is_null = json->kind == FEMU_RTDB_JSON_NULL;
      size_t n = rtbdata_json_literal(is_null, !is_null && json->boolean, word);
      put(r, word, n);
      break;
    }
    case FEMU_RTDB_JSON_NUMBER: put_number(r, json->number); break;
    case FEMU_RTDB_JSON_STRING: put_string(r, json->text, json->text_len); break;
    case FEMU_RTDB_JSON_ARRAY: write_array(r, json, objects_above, depth); break;
    case FEMU_RTDB_JSON_OBJECT: write_object(r, json, objects_above, depth); break;
  }
}

static void write_ordered(renderer_t *r, const femu_rtdb_json_ordered_t *json, size_t objects_above, size_t depth) {
  if (json->value != NULL) {
    write_json(r, json->value, objects_above, depth);
    return;
  }
  if (depth > FEMU_RTDB_JSON_MAX_NESTING) {
    r->failed = true;
    return;
  }
  char open[3] = {0};
  size_t width = rtbdata_render_open(true, r->style == FEMU_RTDB_JSON_PRETTY, json->count, open);
  put(r, open, width);
  for (size_t i = 0U; i < json->count && !r->failed; i++) {
    member_open(r, i, json->members[i].key, json->members[i].key_len, objects_above);
    write_ordered(r, json->members[i].value, objects_above + 1U, depth + 1U);
  }
  object_close(r, json->count, objects_above);
}

bool femu_rtdb_json_render(const femu_rtdb_json_t *json, femu_rtdb_json_style_t style, femu_rtdb_text_t *out) {
  renderer_t r = {out, style, NULL, 0U, 0U, false};
  write_json(&r, json, 0U, 0U);
  free(r.sorted);
  return !r.failed;
}

bool femu_rtdb_json_render_ordered(const femu_rtdb_json_ordered_t *json, femu_rtdb_json_style_t style,
                                   femu_rtdb_text_t *out) {
  renderer_t r = {out, style, NULL, 0U, 0U, false};
  write_ordered(&r, json, 0U, 0U);
  free(r.sorted);
  return !r.failed;
}

/* --- Answers from the tree --- */

/* `array_length`: the length the children render as an array with, 0 when they stay an object: every key is a
 * canonical index and the largest is below twice the number of children (the rule of the SDK's `val()`). */
static size_t array_length(const femu_rtdb_member_t *members, size_t count, uint64_t bound) {
  if (bound == 0U) return 0U;
  uint64_t length = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint64_t index = 0U;
    if (!array_index(members[i].key, members[i].key_len, bound, &index)) return 0U;
    length = rtbdata_answer_extent(length, index, bound);
  }
  return (size_t)length;
}

/* The export form of a node as the adapters answer it: the priority of a leaf as a double, and, where `arrays`,
 * index-keyed children without a priority of their own as an array. NULL when memory ran out. */
static const femu_rtdb_json_t *answer_json(femu_arena_t *arena, const femu_rtdb_json_t *json, bool arrays) {
  if (json->kind != FEMU_RTDB_JSON_OBJECT) {
    return json;
  }
  bool leaf = femu_rtdb_json_member(json, FEMU_RTDB_VALUE_KEY) != NULL;
  bool prioritized = false;
  femu_rtdb_json_t *answer = json_new(arena, FEMU_RTDB_JSON_OBJECT);
  size_t slots = rtbdata_spare_slots(json->count, SIZE_MAX);
  if (slots == 0U) return NULL;
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_calloc(arena, slots, sizeof(*members));
  if (answer == NULL || members == NULL) {
    return NULL;
  }
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_json_t *value = json->members[i].value;
    members[i] = json->members[i];
    bool priority = key_is(members[i].key, members[i].key_len, FEMU_RTDB_PRIORITY_KEY);
    bool is_double = value->kind == FEMU_RTDB_JSON_NUMBER && value->number.is_double;
    rtbdata_answer_action_t action = rtbdata_answer_member(leaf, priority, value->kind, is_double, &prioritized);
    if (action == RTB_ANSWER_WIDEN) {
      femu_rtdb_json_t *widened = json_new(arena, FEMU_RTDB_JSON_NUMBER);
      if (widened == NULL) return NULL;
      widened->number = femu_rtdb_number_as_priority(value->number);
      members[i].value = widened;
    } else if (action == RTB_ANSWER_RECURSE) {
      members[i].value = answer_json(arena, value, arrays);
      if (members[i].value == NULL) {
        return NULL;
      }
    }
  }
  uint64_t bound = rtbdata_answer_bound(arrays, leaf, prioritized, json->count, UINT64_C(1) << 60);
  size_t length = array_length(members, json->count, bound);
  if (length == 0U) {
    answer->members = members;
    answer->count = json->count;
    return answer;
  }
  const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)femu_arena_calloc(arena, length, sizeof(*items));
  if (items == NULL) {
    return NULL;
  }
  for (size_t i = 0U; i < length; i++) {
    items[i] = &JSON_NULL;
  }
  for (size_t i = 0U; i < json->count; i++) {
    uint64_t index = 0U;
    (void)array_index(members[i].key, members[i].key_len, length, &index);
    items[index] = members[i].value;
  }
  answer->kind = FEMU_RTDB_JSON_ARRAY;
  answer->items = items;
  answer->count = length;
  return answer;
}

static femu_rtdb_err_t export_answer(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, bool arrays,
                                     femu_arena_t *arena, const femu_rtdb_json_t **out) {
  const femu_rtdb_json_t *stored = NULL;
  femu_rtdb_err_t err = femu_rtdb_tree_get_json(tree, path, FEMU_RTDB_FORMAT_EXPORT, arena, &stored);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  *out = answer_json(arena, stored, arrays);
  return *out != NULL ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
}

femu_rtdb_err_t femu_rtdb_json_output(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                      femu_rtdb_format_t format, femu_arena_t *arena, const femu_rtdb_json_t **out) {
  if (format == FEMU_RTDB_FORMAT_PLAIN) {
    return femu_rtdb_tree_get_json(tree, path, format, arena, out);
  }
  return export_answer(tree, path, true, arena, out);
}

femu_rtdb_err_t femu_rtdb_json_wire(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_arena_t *arena,
                                    const femu_rtdb_json_t **out) {
  return export_answer(tree, path, false, arena, out);
}

femu_rtdb_err_t femu_rtdb_json_written_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                                   femu_arena_t *arena, const femu_rtdb_json_t **out) {
  femu_rtdb_path_t parent;
  femu_rtdb_node_info_t info;
  femu_rtdb_path_root(&parent);
  (void)femu_rtdb_path_parent(path, &parent);
  *out = &JSON_NULL;
  femu_rtdb_leaf_t scalar;
  if (!femu_rtdb_tree_get(tree, &parent, &info) || !rtbdata_priority_leaf(&info.priority, &scalar)) {
    return FEMU_RTDB_OK;
  }
  femu_rtdb_json_t *json = json_new(arena, FEMU_RTDB_JSON_NULL);
  if (json == NULL) return FEMU_RTDB_ERR_OOM;
  rtbdata_leaf_json(&scalar, json);
  if (json->kind == FEMU_RTDB_JSON_STRING) {
    size_t size = rtbdata_spare_slots(json->text_len, SIZE_MAX);
    if (size == 0U) return FEMU_RTDB_ERR_OOM;
    uint8_t *text = (uint8_t *)femu_arena_alloc_aligned(arena, size, 1U);
    if (text == NULL) return FEMU_RTDB_ERR_OOM;
    if (json->text_len > 0U) memcpy(text, json->text, json->text_len);
    json->text = text;
  }
  *out = json;
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_json_priority_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                           femu_arena_t *arena, const femu_rtdb_json_t **out) {
  femu_rtdb_path_t parent;
  femu_rtdb_node_info_t info;
  femu_rtdb_err_t err = femu_rtdb_json_written_priority_at(tree, path, arena, out);
  femu_rtdb_path_root(&parent);
  (void)femu_rtdb_path_parent(path, &parent);
  if (err != FEMU_RTDB_OK || (*out)->kind != FEMU_RTDB_JSON_NUMBER || (*out)->number.is_double ||
      !femu_rtdb_tree_get(tree, &parent, &info) || info.has_children) {
    return err;
  }
  /* The priority of a leaf reads as a double. */
  femu_rtdb_json_t *widened = json_new(arena, FEMU_RTDB_JSON_NUMBER);
  if (widened == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  widened->number = femu_rtdb_number_as_priority((*out)->number);
  *out = widened;
  return FEMU_RTDB_OK;
}

femu_rtdb_err_t femu_rtdb_json_value_at(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                        femu_arena_t *arena, const femu_rtdb_json_t **out) {
  if (femu_rtdb_path_is_priority(path)) {
    return femu_rtdb_json_written_priority_at(tree, path, arena, out);
  }
  return femu_rtdb_json_wire(tree, path, arena, out);
}

#endif /* !C2PULSE */
