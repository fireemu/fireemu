#ifndef FEMU_TOML_VALUE_H
#define FEMU_TOML_VALUE_H
/* TOML values: integers in every radix, the shape of floats, and the escapes of basic strings, proved with
 * C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_toml_number.h"
#include "femu_toml_lex.h"

/* The value of a digit in any TOML radix, 16 for a byte that is no digit (femu_toml_digit). */
#define FEMU_TOML_DV(c) (((c) >= 48 && (c) <= 57) ? (c) - 48 : (((c) >= 65 && (c) <= 70) ? (c) - 55 : \
  (((c) >= 97 && (c) <= 102) ? (c) - 87 : 16)))
#define FEMU_TOML_HEX(c) (FEMU_TOML_DV(c) < 16)

/* Functions for the contracts below. `digits`: the integer a digit run spells; underscores are skipped, and once the
 * running value passes 2^64-1 it is kept as it is (so the result is above 2^64-1 exactly when some prefix is).
 * `lines` and `column`: the line and column of a position, from 0 (columns count characters, so UTF-8 continuation
 * bytes do not count). */
_include_pulse(TomlValue,
  module S = FStar.Seq
  let dv (b: int) : int = if 48 <= b && b <= 57 then b - 48 else if 65 <= b && b <= 70 then b - 55 else if 97 <= b && b <= 102 then b - 87 else 16
  let rec digits (s: S.seq FStar.UInt8.t) (i e: nat) (radix acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if acc > 18446744073709551615 || i >= e || i >= S.length s then acc
    else let b = FStar.UInt8.v (S.index s i) in
         digits s (i + 1) e radix (if b = 95 then acc else acc * radix + dv b)
  let rec frac9 (s: S.seq FStar.UInt8.t) (at len i: nat) (acc: int) : Tot int (decreases (if i < 9 then 9 - i else 0)) =
    if i >= 9 then acc
    else frac9 s at len (i + 1) (acc * 10 + (if i < len && at + i < S.length s then FStar.UInt8.v (S.index s (at + i)) - 48 else 0))
  let rec lines (s: S.seq FStar.UInt8.t) (i e: nat) (acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= S.length s then acc
    else lines s (i + 1) e (if FStar.UInt8.v (S.index s i) = 10 then acc + 1 else acc)
  let rec column (s: S.seq FStar.UInt8.t) (i e: nat) (acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= S.length s then acc
    else let b = FStar.UInt8.v (S.index s i) in
         column s (i + 1) e (if b = 10 then 0 else if b / 64 = 2 then acc else acc + 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The magnitude of the digits of an integer at `first..end` (underscores skipped), refused when it passes 2^64-1. */
static inline bool femu_toml_magnitude(_array const uint8_t *s, size_t first, size_t end, uint32_t radix,
                                       _out uint64_t *n)
  _requires(first <= end && end <= s._length && (radix == 2 || radix == 8 || radix == 10 || radix == 16))
  _requires(_forall(size_t j, (first <= j && j < end) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < radix)))
  _ensures((_Bool)_inline_pulse($(return) == (TomlValue.digits (reveal val_s) (SizeT.v $(first)) (SizeT.v $(end)) (UInt32.v $(radix)) 0 <= 18446744073709551615)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*n) == TomlValue.digits (reveal val_s) (SizeT.v $(first)) (SizeT.v $(end)) (UInt32.v $(radix)) 0))
{
  *n = 0U;
  uint64_t v = 0U;
  size_t i = first;
  while (i < end)
    _invariant(first <= i && i <= end && end <= s._length && (radix == 2 || radix == 8 || radix == 10 || radix == 16))
    _invariant(_forall(size_t j, (first <= j && j < end) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < radix)))
    _invariant((_Bool)_inline_pulse(TomlValue.digits (reveal val_s) (SizeT.v $(first)) (SizeT.v $(end)) (UInt32.v $(radix)) 0 == TomlValue.digits (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (UInt32.v $(radix)) (UInt64.v $(v))))
    _decreases(end - i)
  {
    if (s[i] != '_')
      _ensures((_Bool)_inline_pulse(TomlValue.digits (reveal val_s) (SizeT.v $(first)) (SizeT.v $(end)) (UInt32.v $(radix)) 0 == TomlValue.digits (reveal val_s) (SizeT.v $(i) + 1) (SizeT.v $(end)) (UInt32.v $(radix)) (UInt64.v $(v))))
    {
      uint64_t next = 0U;
      if (!femu_toml_append(v, radix, femu_toml_digit(s[i]), &next)) {
        *n = v;
        return false;
      }
      v = next;
    }
    i++;
  }
  *n = v;
  return true;
}

/* A signed TOML integer from its sign and magnitude: 0 with `*v` set when it fits an i64, 1 when a negative one is
 * below -2^63, 2 when a positive one is above 2^63-1 (the reference reads it as u64 and refuses it later). */
static inline uint8_t femu_toml_signed(bool negative, uint64_t n, _out int64_t *v)
  _ensures(return <= 2)
  _ensures((return == 1) == (negative && n > 9223372036854775808ULL))
  _ensures((return == 2) == (!negative && n > 9223372036854775807ULL))
  _ensures(return == 0 ==> (_specint)*v == (negative ? 0 - (_specint)n : (_specint)n))
  _ensures(return != 0 ==> *v == 0)
{
  *v = 0;
  if (negative) {
    if (n > 9223372036854775808ULL) return 1U;
    if (n == 0U) return 0U;
    *v = -(int64_t)(n - 1U) - 1;
    return 0U;
  }
  if (n > 9223372036854775807ULL) return 2U;
  *v = (int64_t)n;
  return 0U;
}

/* The column after byte `b` at column `col` (both counted from 0 here): 0 after a newline, the same after a UTF-8
 * continuation byte. */
static inline size_t femu_toml_next_column(uint8_t b, size_t col, size_t limit)
  _requires(col < limit)
  _ensures(return == (b == 10 ? 0 : (b / 64 == 2 ? col : col + 1)))
{
  if (b == 10U) return 0U;
  if (b / 64U == 2U || col >= limit) return col; /* `col < limit` always: the test only bounds the sum */
  return col + 1U;
}

/* The line of the byte at `at` (or of the end, when `at` is past it), counted from 0; `*column` is its column, also
 * from 0 and in characters. */
static inline size_t femu_toml_line_col(_array const uint8_t *s, size_t n, size_t at, _out size_t *column)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == TomlValue.lines (reveal val_s) 0 (if SizeT.v $(at) < SizeT.v $(n) then SizeT.v $(at) else SizeT.v $(n)) 0))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*column) == TomlValue.column (reveal val_s) 0 (if SizeT.v $(at) < SizeT.v $(n) then SizeT.v $(at) else SizeT.v $(n)) 0))
  _ensures(return <= n && *column <= n)
{
  size_t end = at < n ? at : n;
  size_t line = 0U;
  size_t col = 0U;
  size_t i = 0U;
  while (i < end)
    _invariant(i <= end && end <= n && n <= s._length && line <= i && col <= i)
    _invariant(end == (at < n ? at : n))
    _invariant((_Bool)_inline_pulse(TomlValue.lines (reveal val_s) 0 (SizeT.v $(end)) 0 == TomlValue.lines (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (SizeT.v $(line))))
    _invariant((_Bool)_inline_pulse(TomlValue.column (reveal val_s) 0 (SizeT.v $(end)) 0 == TomlValue.column (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (SizeT.v $(col))))
    _decreases(end - i)
  {
    uint8_t b = s[i];
    if (b == 10U) line = line + 1U;
    col = femu_toml_next_column(b, col, end);
    i++;
  }
  *column = col;
  return line;
}

/* The radix a number spells with `0x`, `0o` or `0b` (either case) at `first`, else 10. */
static inline uint32_t femu_toml_radix(_array const uint8_t *s, size_t first, size_t end)
  _requires(first < end && end <= s._length)
  _ensures(return == ((s[first] == 48 && end - first >= 2) ?
    ((s[first + 1] == 120 || s[first + 1] == 88) ? 16 : ((s[first + 1] == 111 || s[first + 1] == 79) ? 8 :
     ((s[first + 1] == 98 || s[first + 1] == 66) ? 2 : 10))) : 10))
{
  if (s[first] != '0' || end - first < 2U) return 10U;
  uint8_t next = s[first + 1U];
  if (next == 'x' || next == 'X') return 16U;
  if (next == 'o' || next == 'O') return 8U;
  if (next == 'b' || next == 'B') return 2U;
  return 10U;
}

/* The end of the decimal digits at `from`. */
static inline size_t femu_toml_decimal_end(_array const uint8_t *s, size_t from, size_t end)
  _requires(from <= end && end <= s._length)
  _ensures(from <= return && return <= end)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> FEMU_TOML_DV(s[j]) < 10))
  _ensures(return == end || FEMU_TOML_DV(s[return]) >= 10)
{
  size_t i = from;
  while (i < end)
    _invariant(from <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> FEMU_TOML_DV(s[j]) < 10))
    _decreases(end - i)
  {
    if (femu_toml_digit(s[i]) >= 10U) return i;
    i++;
  }
  return i;
}

#define FEMU_TOML_FLOAT_MARK(c) ((c) == 46 || (c) == 101 || (c) == 69)
/* The first `.`, `e` or `E` at or after `from`, or `end`: a decimal token holding one is a float. */
static inline size_t femu_toml_float_mark(_array const uint8_t *s, size_t from, size_t end)
  _requires(from <= end && end <= s._length)
  _ensures(from <= return && return <= end)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> !FEMU_TOML_FLOAT_MARK(s[j])))
  _ensures(return == end || FEMU_TOML_FLOAT_MARK(s[return]))
{
  size_t i = from;
  while (i < end)
    _invariant(from <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> !FEMU_TOML_FLOAT_MARK(s[j])))
    _decreases(end - i)
  {
    if (s[i] == '.' || s[i] == 'e' || s[i] == 'E') return i;
    i++;
  }
  return i;
}

/* The first byte at or after `from` that is neither `_` nor a digit of `radix`, or `end`. */
static inline size_t femu_toml_bad_digit(_array const uint8_t *s, size_t from, size_t end, uint32_t radix)
  _requires(from <= end && end <= s._length)
  _ensures(from <= return && return <= end)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < radix)))
  _ensures(return == end || (s[return] != 95 && FEMU_TOML_DV(s[return]) >= radix))
{
  size_t i = from;
  while (i < end)
    _invariant(from <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < radix)))
    _decreases(end - i)
  {
    if (s[i] != '_' && femu_toml_digit(s[i]) >= radix) return i;
    i++;
  }
  return i;
}

/* An underscore at `k` that does not stand between two digits below `limit` (`lo` is the first byte of the run). */
#define FEMU_TOML_BAD_SEP(s, lo, end, limit, k) (s[k] == 95 && (k == lo || k + 1 == end || \
  FEMU_TOML_DV(s[k - 1]) >= limit || FEMU_TOML_DV(s[k + 1]) >= limit))

/* The first misplaced underscore at or after `from`, or `end`. */
static inline size_t femu_toml_bad_separator(_array const uint8_t *s, size_t lo, size_t from, size_t end,
                                             uint32_t limit)
  _requires(lo <= from && from <= end && end <= s._length)
  _ensures(from <= return && return <= end)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> !FEMU_TOML_BAD_SEP(s, lo, end, limit, j)))
  _ensures(return == end || FEMU_TOML_BAD_SEP(s, lo, end, limit, return))
{
  size_t k = from;
  while (k < end)
    _invariant(lo <= from && from <= k && k <= end && end <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < k) ==> !FEMU_TOML_BAD_SEP(s, lo, end, limit, j)))
    _decreases(end - k)
  {
    if (s[k] == '_' && (k == lo || k + 1U == end || femu_toml_digit(s[k - 1U]) >= limit ||
                        femu_toml_digit(s[k + 1U]) >= limit)) return k;
    k++;
  }
  return k;
}

/* A group of float digits at `from`: decimal digits and underscores up to the returned position. `*first` is the
 * first digit of the group and `*second` the next one (each `end` when there is none), which is what the leading
 * zero and missing digit checks need. */
static inline size_t femu_toml_digit_group(_array const uint8_t *s, size_t from, size_t end, _out size_t *first,
                                           _out size_t *second)
  _requires(from <= end && end <= s._length)
  _ensures(from <= return && return <= end)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < 10)))
  _ensures(return == end || (s[return] != 95 && FEMU_TOML_DV(s[return]) >= 10))
  _ensures(*first == end || (from <= *first && *first < return && FEMU_TOML_DV(s[*first]) < 10))
  _ensures(_forall(size_t j, (from <= j && j < return && j < *first) ==> s[j] == 95))
  _ensures(*first == end ==> _forall(size_t j, (from <= j && j < return) ==> s[j] == 95))
  _ensures(*second == end || (*first < *second && *second < return && FEMU_TOML_DV(s[*second]) < 10))
  _ensures(*first < end ==> _forall(size_t j, (*first < j && j < return && j < *second) ==> s[j] == 95))
  _ensures(*first == end ==> *second == end)
{
  *first = end;
  *second = end;
  size_t a = end;
  size_t b = end;
  size_t i = from;
  while (i < end)
    _invariant(from <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> (s[j] == 95 || FEMU_TOML_DV(s[j]) < 10)))
    _invariant(a == end || (from <= a && a < i && FEMU_TOML_DV(s[a]) < 10))
    _invariant(_forall(size_t j, (from <= j && j < i && j < a) ==> s[j] == 95))
    _invariant(b == end || (a < b && b < i && FEMU_TOML_DV(s[b]) < 10))
    _invariant(a < end ==> _forall(size_t j, (a < j && j < i && j < b) ==> s[j] == 95))
    _invariant(a == end ==> b == end)
    _decreases(end - i)
  {
    uint8_t c = s[i];
    if (femu_toml_digit(c) >= 10U && c != '_') {
      *first = a;
      *second = b;
      return i;
    }
    if (femu_toml_digit(c) < 10U)
      _ensures(a == end || (from <= a && a <= i && FEMU_TOML_DV(s[a]) < 10))
      _ensures(_forall(size_t j, (from <= j && j <= i && j < a) ==> s[j] == 95))
      _ensures(b == end || (a < b && b <= i && FEMU_TOML_DV(s[b]) < 10))
      _ensures(a < end ==> _forall(size_t j, (a < j && j <= i && j < b) ==> s[j] == 95))
      _ensures(a == end ==> b == end)
    {
      if (a == end) {
        a = i;
      } else if (b == end) {
        b = i;
      }
    }
    i++;
  }
  *first = a;
  *second = b;
  return i;
}

/* The byte a simple escape of a basic string stands for (`\b \e \t \n \f \r \" \\`), or -1. */
static inline int femu_toml_simple_escape(int e)
  _ensures(return == (e == 98 ? 8 : (e == 101 ? 27 : (e == 116 ? 9 : (e == 110 ? 10 : (e == 102 ? 12 :
                      (e == 114 ? 13 : (e == 34 ? 34 : (e == 92 ? 92 : -1)))))))))
{
  if (e == 'b') return 8;
  if (e == 'e') return 27;
  if (e == 't') return 9;
  if (e == 'n') return 10;
  if (e == 'f') return 12;
  if (e == 'r') return 13;
  if (e == '"') return '"';
  if (e == '\\') return '\\';
  return -1;
}

/* The value of the `k` hexadecimal digits at `at` (Horner's rule written out, up to eight). */
#define FEMU_TOML_HV(s, k) ((_specint)FEMU_TOML_DV(s[k]))
#define FEMU_TOML_H1(s, z) FEMU_TOML_HV(s, z)
#define FEMU_TOML_H2(s, z) (FEMU_TOML_H1(s, z) * 16 + FEMU_TOML_HV(s, z + 1))
#define FEMU_TOML_H3(s, z) (FEMU_TOML_H2(s, z) * 16 + FEMU_TOML_HV(s, z + 2))
#define FEMU_TOML_H4(s, z) (FEMU_TOML_H3(s, z) * 16 + FEMU_TOML_HV(s, z + 3))
#define FEMU_TOML_H5(s, z) (FEMU_TOML_H4(s, z) * 16 + FEMU_TOML_HV(s, z + 4))
#define FEMU_TOML_H6(s, z) (FEMU_TOML_H5(s, z) * 16 + FEMU_TOML_HV(s, z + 5))
#define FEMU_TOML_H7(s, z) (FEMU_TOML_H6(s, z) * 16 + FEMU_TOML_HV(s, z + 6))
#define FEMU_TOML_H8(s, z) (FEMU_TOML_H7(s, z) * 16 + FEMU_TOML_HV(s, z + 7))
#define FEMU_TOML_HEXN(s, z, k) (k == 1 ? FEMU_TOML_H1(s, z) : k == 2 ? FEMU_TOML_H2(s, z) : k == 3 ? FEMU_TOML_H3(s, z) : \
  k == 4 ? FEMU_TOML_H4(s, z) : k == 5 ? FEMU_TOML_H5(s, z) : k == 6 ? FEMU_TOML_H6(s, z) : \
  k == 7 ? FEMU_TOML_H7(s, z) : FEMU_TOML_H8(s, z))

/* The `digits` hexadecimal digits of a `\x`, `\u` or `\U` escape at `at`, which must end before `end`. Returns the
 * position of the first byte that is not one (or is at `end`), or `at + digits` when all are; then `*cp` is their
 * value. */
static inline size_t femu_toml_unicode_digits(_array const uint8_t *s, size_t at, size_t end, size_t digits,
                                              _out uint32_t *cp)
  _requires(end <= s._length && at <= end && digits >= 1 && digits <= 8)
  _ensures(at <= return && (_specint)return <= (_specint)at + (_specint)digits && return <= end)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_TOML_HEX(s[j])))
  _ensures((_specint)return < (_specint)at + (_specint)digits ==> (return == end || !FEMU_TOML_HEX(s[return])))
  _ensures((_specint)return == (_specint)at + (_specint)digits ==> (_specint)*cp == FEMU_TOML_HEXN(s, at, digits))
{
  *cp = 0U;
  uint32_t v = 0U;
  size_t i = 0U;
  while (i < digits)
    _invariant(i <= digits && digits <= 8 && end <= s._length && at <= end && i <= end - at)
    _invariant(_forall(size_t j, (at <= j && j < at + i) ==> FEMU_TOML_HEX(s[j])))
    _invariant(i == 0 ==> v == 0)
    _invariant((_specint)v < (i == 0 ? 1 : (i == 1 ? 16 : (i == 2 ? 256 : (i == 3 ? 4096 : (i == 4 ? 65536 :
               (i == 5 ? 1048576 : (i == 6 ? 16777216 : (i == 7 ? 268435456 : 4294967296)))))))))
    _invariant(i > 0 ==> (_specint)v == FEMU_TOML_HEXN(s, at, i))
    _decreases(digits - i)
  {
    if (i == end - at) {
      *cp = v;
      return end;
    }
    uint32_t h = femu_toml_digit(s[at + i]);
    if (h >= 16U) {
      *cp = v;
      return at + i;
    }
    v = v * 16U + h;
    i++;
  }
  *cp = v;
  return at + i;
}

/* Whether an escaped code point is a Unicode scalar value: at most 0x10FFFF and no surrogate. */
static inline bool femu_toml_scalar_value(uint32_t cp)
  _ensures(return == (cp <= 1114111 && (cp < 55296 || cp > 57343)))
{
  return cp <= 0x10FFFFU && (cp < 0xD800U || cp > 0xDFFFU);
}

/* The UTF-8 bytes of a scalar value `cp` in `dst`; their count. */
static inline size_t femu_toml_utf8_put(_array uint8_t *dst, uint32_t cp)
  _requires(cp <= 1114111 && dst._length >= 4)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (cp <= 127 ? 1 : (cp <= 2047 ? 2 : (cp <= 65535 ? 3 : 4))))
  _ensures(return == 1 ==> dst[0] == cp)
  _ensures(return == 2 ==> (dst[0] == 192 + cp / 64 && dst[1] == 128 + cp % 64))
  _ensures(return == 3 ==> (dst[0] == 224 + cp / 4096 && dst[1] == 128 + cp / 64 % 64 && dst[2] == 128 + cp % 64))
  _ensures(return == 4 ==> (dst[0] == 240 + cp / 262144 && dst[1] == 128 + cp / 4096 % 64 &&
                            dst[2] == 128 + cp / 64 % 64 && dst[3] == 128 + cp % 64))
{
  if (cp <= 0x7FU) {
    dst[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 0x7FFU) {
    dst[0] = (uint8_t)(0xC0U + cp / 64U);
    dst[1] = (uint8_t)(0x80U + cp % 64U);
    return 2U;
  }
  if (cp <= 0xFFFFU) {
    dst[0] = (uint8_t)(0xE0U + cp / 4096U);
    dst[1] = (uint8_t)(0x80U + cp / 64U % 64U);
    dst[2] = (uint8_t)(0x80U + cp % 64U);
    return 3U;
  }
  dst[0] = (uint8_t)(0xF0U + cp / 262144U);
  dst[1] = (uint8_t)(0x80U + cp / 4096U % 64U);
  dst[2] = (uint8_t)(0x80U + cp / 64U % 64U);
  dst[3] = (uint8_t)(0x80U + cp % 64U);
  return 4U;
}

/* 10^k for k in 0..9, for the contracts below. */
#define FEMU_TOML_P10K(k) (k == 0 ? 1 : (k == 1 ? 10 : (k == 2 ? 100 : (k == 3 ? 1000 : (k == 4 ? 10000 : (k == 5 ? 100000 : (k == 6 ? 1000000 : (k == 7 ? 10000000 : (k == 8 ? 100000000 : 1000000000)))))))))

/* The nanoseconds a fraction of a second spells: its first nine digits, missing ones read as zero. */
static inline uint32_t femu_toml_fraction9(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= s._length && len <= s._length - at)
  _requires(_forall(size_t j, (at <= j && j < at + len) ==> FEMU_TOML_DIGIT(s[j])))
  _ensures(return <= 999999999)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == TomlValue.frac9 (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) 0 0))
{
  uint32_t nanos = 0U;
  size_t i = 0U;
  while (i < 9U)
    _invariant(i <= 9 && at <= s._length && len <= s._length - at && nanos < FEMU_TOML_P10K(i))
    _invariant(_forall(size_t j, (at <= j && j < at + len) ==> FEMU_TOML_DIGIT(s[j])))
    _invariant((_Bool)_inline_pulse(TomlValue.frac9 (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) (SizeT.v $(i)) (UInt32.v $(nanos)) ==
                                    TomlValue.frac9 (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) 0 0))
    _decreases(9 - i)
  {
    uint32_t digit = i < len ? (uint32_t)(s[at + i] - 48U) : 0U;
    nanos = nanos * 10U + digit;
    i++;
  }
  return nanos;
}

/* A time of day's range check: 0 valid, 1 hour above 23, 2 minute above 59, 3 second (when present) above 60. */
static inline uint32_t femu_toml_time_check(uint32_t hour, uint32_t minute, bool has_second, uint32_t second)
  _ensures(return == (hour > 23 ? 1 : (minute > 59 ? 2 : ((has_second && second > 60) ? 3 : 0))))
{
  if (hour > 23U) return 1U;
  if (minute > 59U) return 2U;
  if (has_second && second > 60U) return 3U;
  return 0U;
}

/* An offset's range check and its value: 0 valid with `*minutes` east of UTC (negative west), 1 hours above 23,
 * 2 minutes above 59. */
static inline uint32_t femu_toml_offset_value(uint32_t hours, uint32_t minutes, bool negative, _out int32_t *east)
  _requires(hours <= 99 && minutes <= 99)
  _ensures(return == (hours > 23 ? 1 : (minutes > 59 ? 2 : 0)))
  _ensures(return == 0 ==> *east == (negative ? -(60 * hours + minutes) : 60 * hours + minutes))
{
  *east = 0;
  if (hours > 23U) return 1U;
  if (minutes > 59U) return 2U;
  int32_t value = (int32_t)(60U * hours + minutes);
  *east = negative ? -value : value;
  return 0U;
}

/* A calendar date's range check against the month's last day: 0 valid, 1 month outside 1..12, 2 day outside 1..last. */
static inline uint32_t femu_toml_date_check(uint32_t month, uint32_t day, uint32_t last)
  _ensures(return == ((month < 1 || month > 12) ? 1 : ((day < 1 || day > last) ? 2 : 0)))
{
  if (month < 1U || month > 12U) return 1U;
  if (day < 1U || day > last) return 2U;
  return 0U;
}

/* Where a comment's text stops: the first byte a comment may not hold (a line break is one of them), or `n`. */
static inline size_t femu_toml_comment_stop(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] == 9 || (s[j] >= 32 && s[j] != 127))))
  _ensures(return < n ==> !(s[return] == 9 || (s[return] >= 32 && s[return] != 127)))
{
  size_t i = start;
  while (i < n && (s[i] == 9U || (s[i] >= 32U && s[i] != 127U)))
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] == 9 || (s[j] >= 32 && s[j] != 127))))
    _decreases(n - i)
  {
    i++;
  }
  return i;
}

/* The datetime token kind a byte starts: digits 0, `-` 1, `:` 2, `.` 3, `Tt` 4, space 5, `Zz` 6, `+` 7, else 8
 * (toml_dt_kind_t's order). */
#define FEMU_TOML_DT_KIND(c) (c == 45 ? 1 : (c == 58 ? 2 : (c == 46 ? 3 : ((c == 84 || c == 116) ? 4 : (c == 32 ? 5 : \
  ((c == 90 || c == 122) ? 6 : (c == 43 ? 7 : ((c >= 48 && c <= 57) ? 0 : 8))))))))

static inline uint32_t femu_toml_dt_kind(uint8_t c)
  _ensures(return == FEMU_TOML_DT_KIND(c))
{
  if (c == 45U) return 1U;
  if (c == 58U) return 2U;
  if (c == 46U) return 3U;
  if (c == 84U || c == 116U) return 4U;
  if (c == 32U) return 5U;
  if (c == 90U || c == 122U) return 6U;
  if (c == 43U) return 7U;
  if (c >= 48U && c <= 57U) return 0U;
  return 8U;
}

/* An snprintf result fits its buffer: not an error and shorter than the room left. */
static inline bool femu_toml_printed(int32_t n, uint64_t cap)
  _ensures(return == (n >= 0 && n < cap))
{
  return n >= 0 && (uint64_t)n < cap;
}

/* What adding a child does to the key index: 0 nothing (no index or given up), 1 buffer it among the first `from`,
 * 2 buffer it as the last of those and build the table, 3 insert it in the table. */
static inline uint32_t femu_toml_index_step(bool usable, uint64_t early_count, uint64_t from)
  _ensures(return == (!usable ? 0 : (early_count < from ? (early_count + 1 < from ? 1 : 2) : 3)))
{
  if (!usable) return 0U;
  if (early_count >= from) return 3U;
  return early_count + 1U < from ? 1U : 2U;
}

/* The capacity doubling from `c` reaches: the first of c, 2c, 4c, ... that holds `need`, or 0 when a doubling would
 * pass `limit` first. */
_include_pulse(TomlBufCap,
  let rec grow (c need limit: int) : Tot int (decreases (if c >= 1 && c < need then need - c else 0)) =
    if c < 1 || c >= need then c else if c > limit - c then 0 else grow (2 * c) need limit
)
#define FEMU_TOML_GROW(c, need, limit) \
  ((_specint)_inline_pulse(TomlBufCap.grow (UInt64.v $(c)) (UInt64.v $(need)) (UInt64.v $(limit))))
#define FEMU_TOML_GROW_FROM_CAP(cap, len, n, limit) \
  ((_specint)_inline_pulse(TomlBufCap.grow (if UInt64.v $(cap) = 0 then 256 else UInt64.v $(cap)) \
                                           (UInt64.v $(len) + UInt64.v $(n) + 1) (UInt64.v $(limit))))

/* The output buffer's next capacity for `n` more bytes after `len` and a terminator: `cap` when they fit, else 256 or
 * `cap` doubled until they fit; 0 when `len + n + 1` or a doubling would pass `limit` (the caller reports no memory). */
static inline uint64_t femu_toml_buf_capacity(uint64_t cap, uint64_t len, uint64_t n, uint64_t limit)
  _requires(limit >= 256 && cap <= limit)
  _ensures((_specint)len + n + 1 > limit ==> return == 0)
  _ensures((_specint)len + n + 1 <= limit && (_specint)len + n + 1 <= cap ==> return == cap)
  _ensures((_specint)len + n + 1 <= limit && (_specint)len + n + 1 > cap && 2 * ((_specint)len + n + 1) <= limit + 1 ==>
           return != 0)
  _ensures(return != 0 ==> (return <= limit && (_specint)return >= (_specint)len + n + 1))
  _ensures(return != 0 && (_specint)len + n + 1 > cap ==>
           (return == (cap == 0 ? 256 : cap) || 2 * ((_specint)return / 2) == return && (_specint)return / 2 < (_specint)len + n + 1))
  _ensures((_specint)len + n + 1 <= limit && (_specint)len + n + 1 > cap ==>
           (_specint)return == FEMU_TOML_GROW_FROM_CAP(cap, len, n, limit))
{
  if (len > limit - 1U || n > limit - 1U - len) return 0U;
  uint64_t need = len + n + 1U;
  if (need <= cap) return cap;
  uint64_t start = cap == 0U ? 256U : cap;
  uint64_t c = start;
  while (c < need)
    _invariant(c >= 1 && need <= limit && (c == start || (2 * ((_specint)c / 2) == c && (_specint)c / 2 < (_specint)need)))
    _invariant(c <= limit && (_specint)need == (_specint)len + n + 1 && need > cap && start == (cap == 0 ? 256 : cap))
    _invariant(FEMU_TOML_GROW(c, need, limit) == FEMU_TOML_GROW_FROM_CAP(cap, len, n, limit))
  {
    if (c > limit - c) return 0U;
    c = c * 2U;
  }
  return c;
}

/* How a byte goes into a JSON string: 0 as it is, 1 after a backslash (`"` and `\`), 2 as `\u00XX` (controls and
 * DEL). */
static inline uint32_t femu_toml_json_escape(uint8_t ch)
  _ensures(return == ((ch == 34 || ch == 92) ? 1 : ((ch < 32 || ch == 127) ? 2 : 0)))
{
  if (ch == 34U || ch == 92U) return 1U;
  if (ch < 32U || ch == 127U) return 2U;
  return 0U;
}

/* A lower-case hexadecimal digit. */
static inline uint8_t femu_toml_hex_lower(uint32_t v)
  _requires(v < 16)
  _ensures(return == (v < 10 ? 48 + v : 87 + v))
{
  if (v < 10U) return (uint8_t)(48U + v);
  return (uint8_t)(87U + v);
}

#endif
