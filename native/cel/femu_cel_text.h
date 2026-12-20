#ifndef FEMU_CEL_TEXT_H
#define FEMU_CEL_TEXT_H
/* CEL decisions over source and string bytes: trivia, integer literals, hexadecimal escapes, lone surrogates in
 * WTF-8 text, the cut halves of a surrogate pair, the day of a timestamp and the shape of a document path, proved
 * with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_cel_lex.h"

/* What starts at `pos`: 1 white space, 2 a line comment, 3 a block comment, 0 a token. */
static inline uint8_t femu_cel_trivia_at(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos < n && n <= s._length)
  _ensures(return == (FEMU_CEL_SPACE(s[pos]) ? 1 : ((s[pos] == 47 && pos + 1 < n && s[pos + 1] == 47) ? 2 :
                      ((s[pos] == 47 && pos + 1 < n && s[pos + 1] == 42) ? 3 : 0))))
{
  uint8_t b = s[pos];
  if (b == ' ' || b == '\t' || b == '\n' || b == '\r') return 1U;
  if (b != '/' || n - pos < 2U) return 0U;
  if (s[pos + 1U] == '/') return 2U;
  if (s[pos + 1U] == '*') return 3U;
  return 0U;
}

/* Where lexing resumes after a block comment opened at `start` whose `*` `/` is at `close` (`n` when unclosed). */
static inline size_t femu_cel_block_resume(size_t close, size_t n, size_t start)
  _requires(close <= n && start <= n && n - start >= 2 && (close == n || close + 2 <= n))
  _ensures(close < n ==> return == close + 2)
  _ensures(close == n ==> return == (n > start + 2 ? n - 1 : start + 2))
{
  if (close < n) return close + 2U;
  return n - start > 2U ? n - 1U : start + 2U;
}

/* The value of a decimal literal, as a function for the contract below: once it passes 2^63 it is kept. */
_include_pulse(CelDecimal,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (i e: nat) (acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if acc > 9223372036854775808 || i >= e || i >= S.length s then acc
    else value s (i + 1) e (acc * 10 + FStar.UInt8.v (S.index s i) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The digits `start..end` of an integer literal, refused when they pass 2^63 (the magnitude of i64's minimum). */
static inline bool femu_cel_decimal_value(_array const uint8_t *s, size_t start, size_t end, _out uint64_t *value)
  _requires(start <= end && end <= s._length && _forall(size_t j, (start <= j && j < end) ==> FEMU_CEL_DIGIT(s[j])))
  _ensures((_Bool)_inline_pulse($(return) == (CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0 <= 9223372036854775808)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*value) == CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0))
{
  *value = 0U;
  uint64_t acc = 0U;
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length && _forall(size_t j, (start <= j && j < end) ==> FEMU_CEL_DIGIT(s[j])))
    _invariant(acc <= 9223372036854775808ULL)
    _invariant((_Bool)_inline_pulse(CelDecimal.value (reveal val_s) (SizeT.v $(start)) (SizeT.v $(end)) 0 == CelDecimal.value (reveal val_s) (SizeT.v $(i)) (SizeT.v $(end)) (UInt64.v $(acc))))
    _decreases(end - i)
  {
    uint64_t next = 0U;
    if (!femu_cel_int_step(acc, (uint64_t)(s[i] - '0'), &next)) {
      *value = acc;
      return false;
    }
    acc = next;
    i++;
  }
  *value = acc;
  return true;
}

#define FEMU_CEL_HV(s, k) ((_specint)FEMU_CEL_HEX_VALUE(s[k]))
#define FEMU_CEL_H2(s, z) (FEMU_CEL_HV(s, z) * 16 + FEMU_CEL_HV(s, z + 1))
#define FEMU_CEL_H3(s, z) (FEMU_CEL_H2(s, z) * 16 + FEMU_CEL_HV(s, z + 2))
#define FEMU_CEL_H4(s, z) (FEMU_CEL_H3(s, z) * 16 + FEMU_CEL_HV(s, z + 3))
#define FEMU_CEL_H5(s, z) (FEMU_CEL_H4(s, z) * 16 + FEMU_CEL_HV(s, z + 4))
#define FEMU_CEL_H6(s, z) (FEMU_CEL_H5(s, z) * 16 + FEMU_CEL_HV(s, z + 5))
#define FEMU_CEL_H7(s, z) (FEMU_CEL_H6(s, z) * 16 + FEMU_CEL_HV(s, z + 6))
#define FEMU_CEL_H8(s, z) (FEMU_CEL_H7(s, z) * 16 + FEMU_CEL_HV(s, z + 7))
#define FEMU_CEL_HEXN(s, z, k) (k == 1 ? FEMU_CEL_HV(s, z) : k == 2 ? FEMU_CEL_H2(s, z) : k == 3 ? FEMU_CEL_H3(s, z) : \
  k == 4 ? FEMU_CEL_H4(s, z) : k == 5 ? FEMU_CEL_H5(s, z) : k == 6 ? FEMU_CEL_H6(s, z) : \
  k == 7 ? FEMU_CEL_H7(s, z) : FEMU_CEL_H8(s, z))

/* The `width` hexadecimal digits of a `\x`, `\u` or `\U` escape at `at`: returns where the first byte that is no
 * digit (or the end) is, or `at + width` when all are; then `*cp` is their value. */
static inline size_t femu_cel_hex_digits(_array const uint8_t *s, size_t at, size_t n, size_t width, _out uint32_t *cp)
  _requires(n <= s._length && at <= n && width >= 1 && width <= 8)
  _ensures(at <= return && (_specint)return <= (_specint)at + (_specint)width && return <= n)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_CEL_HEX(s[j])))
  _ensures((_specint)return < (_specint)at + (_specint)width ==> (return == n || !FEMU_CEL_HEX(s[return])))
  _ensures((_specint)return == (_specint)at + (_specint)width ==> (_specint)*cp == FEMU_CEL_HEXN(s, at, width))
{
  *cp = 0U;
  uint32_t v = 0U;
  size_t i = 0U;
  while (i < width)
    _invariant(i <= width && width <= 8 && n <= s._length && at <= n && i <= n - at)
    _invariant(_forall(size_t j, (at <= j && j < at + i) ==> FEMU_CEL_HEX(s[j])))
    _invariant(i == 0 ==> v == 0)
    _invariant((_specint)v < (i == 0 ? 1 : (i == 1 ? 16 : (i == 2 ? 256 : (i == 3 ? 4096 : (i == 4 ? 65536 :
               (i == 5 ? 1048576 : (i == 6 ? 16777216 : (i == 7 ? 268435456 : 4294967296)))))))))
    _invariant(i > 0 ==> (_specint)v == FEMU_CEL_HEXN(s, at, i))
    _decreases(width - i)
  {
    if (i == n - at) {
      *cp = v;
      return n;
    }
    uint32_t hv = 0U;
    if (!femu_cel_hex_val(s[at + i], &hv)) {
      *cp = v;
      return at + i;
    }
    v = femu_cel_hex_step(v, hv);
    i++;
  }
  *cp = v;
  return at + i;
}

#define FEMU_CEL_LONE(s, n, at) (at <= n && n - at >= 3 && s[at] == 237 && s[at + 1] >= 160 && s[at + 1] <= 191 && \
  s[at + 2] >= 128 && s[at + 2] <= 191)

/* The first lone surrogate (its WTF-8 form `ED A0..BF 80..BF`) in a text, or `n`. */
static inline size_t femu_cel_lone_unit_find(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> !FEMU_CEL_LONE(s, n, j)))
  _ensures(return < n ==> FEMU_CEL_LONE(s, n, return))
{
  size_t at = 0U;
  while (at < n)
    _invariant(at <= n && n <= s._length)
    _invariant(_forall(size_t j, j < at ==> !FEMU_CEL_LONE(s, n, j)))
    _decreases(n - at)
  {
    if (femu_cel_lone_unit_at(s, n, at)) return at;
    at++;
  }
  return n;
}

/* A high surrogate followed by a low one, both in WTF-8, at `at`: the pair a text must join into one character. */
#define FEMU_CEL_SPLIT_PAIR(s, n, at) (at <= n && n - at >= 6 && s[at] == 237 && s[at + 1] >= 160 && \
  s[at + 1] <= 175 && s[at + 2] >= 128 && s[at + 2] <= 191 && s[at + 3] == 237 && s[at + 4] >= 176 && \
  s[at + 4] <= 191 && s[at + 5] >= 128 && s[at + 5] <= 191)

/* Whether a split surrogate pair starts at `at`. */
static inline bool femu_cel_split_pair_at(_array const uint8_t *s, size_t n, size_t at)
  _requires(at < n && n <= s._length)
  _ensures(return == FEMU_CEL_SPLIT_PAIR(s, n, at))
{
  if (n - at < 6U) return false;
  return s[at] == 0xEDU && s[at + 1U] >= 0xA0U && s[at + 1U] <= 0xAFU && s[at + 2U] >= 0x80U && s[at + 2U] <= 0xBFU &&
         s[at + 3U] == 0xEDU && s[at + 4U] >= 0xB0U && s[at + 4U] <= 0xBFU && s[at + 5U] >= 0x80U && s[at + 5U] <= 0xBFU;
}

/* The first split surrogate pair in a text, or `n`. */
static inline size_t femu_cel_split_pair_find(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> !FEMU_CEL_SPLIT_PAIR(s, n, j)))
  _ensures(return < n ==> FEMU_CEL_SPLIT_PAIR(s, n, return))
{
  size_t at = 0U;
  while (at < n)
    _invariant(at <= n && n <= s._length)
    _invariant(_forall(size_t j, j < at ==> !FEMU_CEL_SPLIT_PAIR(s, n, j)))
    _decreases(n - at)
  {
    if (femu_cel_split_pair_at(s, n, at)) return at;
    at++;
  }
  return n;
}

/* The code point of a four-byte UTF-8 character at `at`. */
#define FEMU_CEL_CP4(s, at) ((s[at] % 8) * 262144 + (s[at + 1] % 64) * 4096 + (s[at + 2] % 64) * 64 + s[at + 3] % 64)

/* The UTF-16 unit a slice keeps of a supplementary character it cuts: the low surrogate when it starts inside the
 * character (`low`), else the high one. */
static inline uint16_t femu_cel_cut_unit(_array const uint8_t *s, size_t at, bool low)
  _requires(at <= s._length && s._length - at >= 4 && FEMU_CEL_CP4(s, at) >= 65536)
  _ensures(low ==> return == 56320 + (FEMU_CEL_CP4(s, at) - 65536) % 1024)
  _ensures(!low ==> return == 55296 + (FEMU_CEL_CP4(s, at) - 65536) / 1024)
{
  uint32_t cp = (uint32_t)(s[at] % 8U) * 262144U + (uint32_t)(s[at + 1U] % 64U) * 4096U +
                (uint32_t)(s[at + 2U] % 64U) * 64U + (uint32_t)(s[at + 3U] % 64U);
  uint32_t v = cp - 65536U;
  if (low) return (uint16_t)(56320U + v % 1024U);
  return (uint16_t)(55296U + v / 1024U);
}

/* The day of `secs` (seconds from the epoch), rounded down, and the seconds into it. */
static inline int64_t femu_cel_day_split(int64_t secs, _out int64_t *sod)
  _ensures((_specint)secs == (_specint)return * 86400 + (_specint)*sod)
  _ensures(*sod >= 0 && *sod < 86400)
{
  int64_t days = secs / 86400;
  int64_t rest = secs % 86400;
  if (rest < 0) {
    days = days - 1;
    rest = rest + 86400;
  }
  *sod = rest;
  return days;
}

/* Whether a path of `count` segments names a document under `databases/{db}/documents`: an odd count of at least 5. */
static inline bool femu_cel_document_path_count(size_t count)
  _ensures(return == (count >= 5 && (count - 3) % 2 == 0))
{
  return count >= 5U && (count - 3U) % 2U == 0U;
}

/* Whether appending the code point `cp` to the WTF-8 text `buf[0..len)` joins a surrogate pair: `cp` is a low
 * surrogate and the text ends with a high one. */
static inline bool femu_cel_joins_high(_array const uint8_t *buf, size_t len, uint32_t cp)
  _requires(len <= buf._length)
  _ensures(return == (cp >= 56320 && cp <= 57343 && len >= 3 && buf[len - 3] == 237 && buf[len - 2] >= 160 &&
                      buf[len - 2] <= 175 && buf[len - 1] >= 128 && buf[len - 1] <= 191))
{
  return cp >= 0xDC00U && cp <= 0xDFFFU && femu_cel_ends_with_high_unit(buf, len);
}

/* A value in four-valued Kleene logic: 0 false, 1 true, 2 a soft error or a value that is no boolean, 3 a hard
 * error. */
static inline uint8_t femu_cel_kleene4_of(bool hard, bool boolean, bool value)
  _ensures(return == (hard ? 3 : (boolean ? (value ? 1 : 0) : 2)))
{
  if (hard) return 3U;
  if (!boolean) return 2U;
  return value ? 1U : 0U;
}

/* The `is <type>` names (cel_is_type_t order: bool, bytes, duration, float, int, latlng, list, map, number, path, set,
 * string, timestamp). */
#define FEMU_CEL_TYPE_WORD_0(s, n) (n == 4 && s[0] == 98 && s[1] == 111 && s[2] == 111 && s[3] == 108)
#define FEMU_CEL_TYPE_WORD_1(s, n) (n == 5 && s[0] == 98 && s[1] == 121 && s[2] == 116 && s[3] == 101 && s[4] == 115)
#define FEMU_CEL_TYPE_WORD_2(s, n) (n == 8 && s[0] == 100 && s[1] == 117 && s[2] == 114 && s[3] == 97 && s[4] == 116 && s[5] == 105 && s[6] == 111 && s[7] == 110)
#define FEMU_CEL_TYPE_WORD_3(s, n) (n == 5 && s[0] == 102 && s[1] == 108 && s[2] == 111 && s[3] == 97 && s[4] == 116)
#define FEMU_CEL_TYPE_WORD_4(s, n) (n == 3 && s[0] == 105 && s[1] == 110 && s[2] == 116)
#define FEMU_CEL_TYPE_WORD_5(s, n) (n == 6 && s[0] == 108 && s[1] == 97 && s[2] == 116 && s[3] == 108 && s[4] == 110 && s[5] == 103)
#define FEMU_CEL_TYPE_WORD_6(s, n) (n == 4 && s[0] == 108 && s[1] == 105 && s[2] == 115 && s[3] == 116)
#define FEMU_CEL_TYPE_WORD_7(s, n) (n == 3 && s[0] == 109 && s[1] == 97 && s[2] == 112)
#define FEMU_CEL_TYPE_WORD_8(s, n) (n == 6 && s[0] == 110 && s[1] == 117 && s[2] == 109 && s[3] == 98 && s[4] == 101 && s[5] == 114)
#define FEMU_CEL_TYPE_WORD_9(s, n) (n == 4 && s[0] == 112 && s[1] == 97 && s[2] == 116 && s[3] == 104)
#define FEMU_CEL_TYPE_WORD_10(s, n) (n == 3 && s[0] == 115 && s[1] == 101 && s[2] == 116)
#define FEMU_CEL_TYPE_WORD_11(s, n) (n == 6 && s[0] == 115 && s[1] == 116 && s[2] == 114 && s[3] == 105 && s[4] == 110 && s[5] == 103)
#define FEMU_CEL_TYPE_WORD_12(s, n) (n == 9 && s[0] == 116 && s[1] == 105 && s[2] == 109 && s[3] == 101 && s[4] == 115 && s[5] == 116 && s[6] == 97 && s[7] == 109 && s[8] == 112)

/* Whether the name is `bool`. */
static inline bool femu_cel_type_word_0(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_0(s, n))
{
  return n == 4U && s[0] == 'b' && s[1] == 'o' && s[2] == 'o' && s[3] == 'l';
}

/* Whether the name is `bytes`. */
static inline bool femu_cel_type_word_1(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_1(s, n))
{
  return n == 5U && s[0] == 'b' && s[1] == 'y' && s[2] == 't' && s[3] == 'e' && s[4] == 's';
}

/* Whether the name is `duration`. */
static inline bool femu_cel_type_word_2(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_2(s, n))
{
  return n == 8U && s[0] == 'd' && s[1] == 'u' && s[2] == 'r' && s[3] == 'a' && s[4] == 't' && s[5] == 'i' && s[6] == 'o' && s[7] == 'n';
}

/* Whether the name is `float`. */
static inline bool femu_cel_type_word_3(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_3(s, n))
{
  return n == 5U && s[0] == 'f' && s[1] == 'l' && s[2] == 'o' && s[3] == 'a' && s[4] == 't';
}

/* Whether the name is `int`. */
static inline bool femu_cel_type_word_4(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_4(s, n))
{
  return n == 3U && s[0] == 'i' && s[1] == 'n' && s[2] == 't';
}

/* Whether the name is `latlng`. */
static inline bool femu_cel_type_word_5(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_5(s, n))
{
  return n == 6U && s[0] == 'l' && s[1] == 'a' && s[2] == 't' && s[3] == 'l' && s[4] == 'n' && s[5] == 'g';
}

/* Whether the name is `list`. */
static inline bool femu_cel_type_word_6(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_6(s, n))
{
  return n == 4U && s[0] == 'l' && s[1] == 'i' && s[2] == 's' && s[3] == 't';
}

/* Whether the name is `map`. */
static inline bool femu_cel_type_word_7(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_7(s, n))
{
  return n == 3U && s[0] == 'm' && s[1] == 'a' && s[2] == 'p';
}

/* Whether the name is `number`. */
static inline bool femu_cel_type_word_8(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_8(s, n))
{
  return n == 6U && s[0] == 'n' && s[1] == 'u' && s[2] == 'm' && s[3] == 'b' && s[4] == 'e' && s[5] == 'r';
}

/* Whether the name is `path`. */
static inline bool femu_cel_type_word_9(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_9(s, n))
{
  return n == 4U && s[0] == 'p' && s[1] == 'a' && s[2] == 't' && s[3] == 'h';
}

/* Whether the name is `set`. */
static inline bool femu_cel_type_word_10(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_10(s, n))
{
  return n == 3U && s[0] == 's' && s[1] == 'e' && s[2] == 't';
}

/* Whether the name is `string`. */
static inline bool femu_cel_type_word_11(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_11(s, n))
{
  return n == 6U && s[0] == 's' && s[1] == 't' && s[2] == 'r' && s[3] == 'i' && s[4] == 'n' && s[5] == 'g';
}

/* Whether the name is `timestamp`. */
static inline bool femu_cel_type_word_12(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == FEMU_CEL_TYPE_WORD_12(s, n))
{
  return n == 9U && s[0] == 't' && s[1] == 'i' && s[2] == 'm' && s[3] == 'e' && s[4] == 's' && s[5] == 't' && s[6] == 'a' && s[7] == 'm' && s[8] == 'p';
}

/* The cel_is_type_t of a type name, or 13 when it names none. */
static inline uint32_t femu_cel_is_type_code(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (FEMU_CEL_TYPE_WORD_0(s, n) ? 0 : (FEMU_CEL_TYPE_WORD_1(s, n) ? 1 : (FEMU_CEL_TYPE_WORD_2(s, n) ? 2 : (FEMU_CEL_TYPE_WORD_3(s, n) ? 3 : (FEMU_CEL_TYPE_WORD_4(s, n) ? 4 : (FEMU_CEL_TYPE_WORD_5(s, n) ? 5 : (FEMU_CEL_TYPE_WORD_6(s, n) ? 6 : (FEMU_CEL_TYPE_WORD_7(s, n) ? 7 : (FEMU_CEL_TYPE_WORD_8(s, n) ? 8 : (FEMU_CEL_TYPE_WORD_9(s, n) ? 9 : (FEMU_CEL_TYPE_WORD_10(s, n) ? 10 : (FEMU_CEL_TYPE_WORD_11(s, n) ? 11 : (FEMU_CEL_TYPE_WORD_12(s, n) ? 12 : (13)))))))))))))))
{
  if (femu_cel_type_word_0(s, n)) return 0U;
  if (femu_cel_type_word_1(s, n)) return 1U;
  if (femu_cel_type_word_2(s, n)) return 2U;
  if (femu_cel_type_word_3(s, n)) return 3U;
  if (femu_cel_type_word_4(s, n)) return 4U;
  if (femu_cel_type_word_5(s, n)) return 5U;
  if (femu_cel_type_word_6(s, n)) return 6U;
  if (femu_cel_type_word_7(s, n)) return 7U;
  if (femu_cel_type_word_8(s, n)) return 8U;
  if (femu_cel_type_word_9(s, n)) return 9U;
  if (femu_cel_type_word_10(s, n)) return 10U;
  if (femu_cel_type_word_11(s, n)) return 11U;
  if (femu_cel_type_word_12(s, n)) return 12U;
  return 13U;
}

/* The order class of two CEL values by kind: 1 numbers (int or float on both sides), 2 strings, 3 bytes, 4 timestamps
 * or durations of the same kind, 0 not ordered (other kinds, or different kinds). Kinds: int 2, float 3, string 4,
 * bytes 6, timestamp 7, duration 8. */
static inline uint32_t femu_cel_order_class(uint32_t ka, uint32_t kb)
  _ensures(return == (((ka == 2 || ka == 3) && (kb == 2 || kb == 3)) ? 1 :
                      (ka != kb ? 0 : (ka == 4 ? 2 : (ka == 6 ? 3 : ((ka == 7 || ka == 8) ? 4 : 0))))))
{
  if ((ka == 2U || ka == 3U) && (kb == 2U || kb == 3U)) return 1U;
  if (ka != kb) return 0U;
  if (ka == 4U) return 2U;
  if (ka == 6U) return 3U;
  if (ka == 7U || ka == 8U) return 4U;
  return 0U;
}

/* -1, 0 or 1 as `a` is below, equal to or above `b`. */
static inline int femu_cel_i64_order(int64_t a, int64_t b)
  _ensures(return == (a < b ? -1 : (a > b ? 1 : 0)))
{
  return a < b ? -1 : (a > b ? 1 : 0);
}

/* The sign of a comparison result: -1, 0 or 1. */
static inline int femu_cel_sign(int c)
  _ensures(return == (c < 0 ? -1 : (c > 0 ? 1 : 0)))
{
  return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

/* How a key differs between two maps (`MapDiff`): 0 in neither, 1 only on the left, 2 only on the right, 3 changed,
 * 4 unchanged. */
static inline int femu_cel_key_class(bool in_left, bool in_right, bool equal)
  _ensures(return == (!in_left && !in_right ? 0 : (!in_right ? 1 : (!in_left ? 2 : (equal ? 4 : 3)))))
{
  if (!in_left && !in_right) return 0;
  if (!in_right) return 1;
  if (!in_left) return 2;
  return equal ? 4 : 3;
}

/* Whether request path segment `idx` is the abstract position: any segment of an abstract path, but only the last one
 * for Cloud Storage. */
static inline bool femu_cel_abstract_pos(bool abstract, bool storage, size_t idx, size_t count)
  _requires(idx < count)
  _ensures(return == (abstract && (!storage || idx + 1 == count)))
{
  if (!abstract) return false;
  if (storage) return idx + 1U == count;
  return true;
}

/* The capacity a full statement list grows to: 8 at first, then twice the old one (in 32 bits). */
static inline uint32_t femu_cel_grown_cap(uint32_t cap)
  _ensures(return == (cap == 0 ? 8 : (cap * 2) % 4294967296))
{
  return cap == 0U ? 8U : cap * 2U;
}

/* --- The plain decimal text of a double (cel_format_float): digits laid out around the point, trailing zeros, ties --- */

#define FEMU_CEL_FLOAT_SIGN(neg) ((neg) ? 1 : 0)
/* Writes the plain decimal text of the significant digits `digits[0..digit_count)` scaled by 10^exp10 (the first digit
 * has weight 10^exp10) for exp10 < 0, `[-]0.` then -exp10-1 zeros then the digits, and returns its length. */
static inline uint32_t femu_cel_float_render_fraction(bool negative, _array const uint8_t *digits, uint32_t digit_count,
                                                      int32_t exp10, _array uint8_t *out)
  _requires(digit_count <= digits._length && out._length >= 352)
  _requires(1 <= digit_count && digit_count <= 20 && -330 <= exp10 && exp10 < 0)
  _ensures(out._length == _old(out._length))
  _ensures(return == FEMU_CEL_FLOAT_SIGN(negative) + 1 - (_specint)exp10 + digit_count && return <= 352)
  _ensures(negative ==> out[0] == 45)
  _ensures(out[FEMU_CEL_FLOAT_SIGN(negative)] == 48 && out[FEMU_CEL_FLOAT_SIGN(negative) + 1] == 46)
  _ensures(_forall(_specint j, FEMU_CEL_FLOAT_SIGN(negative) + 2 <= j && j < FEMU_CEL_FLOAT_SIGN(negative) + 1 - (_specint)exp10 ==> out[j] == 48))
  _ensures(_forall(_specint j, 0 <= j && j < digit_count ==> out[FEMU_CEL_FLOAT_SIGN(negative) + 1 - (_specint)exp10 + j] == digits[j]))
{
  uint32_t pos = 0U;
  if (negative) {
    out[0] = '-';
    pos = 1U;
  }
  uint32_t sign = pos;
  out[sign] = '0';
  out[sign + 1U] = '.';
  pos = sign + 2U;
  uint32_t zeros = (uint32_t)(-exp10) - 1U;
  for (uint32_t z = 0U; z < zeros; z++)
    _invariant(z <= zeros && zeros == -(_specint)exp10 - 1 && zeros <= 329 && pos == sign + 2 + z && out._length == _old(out._length) && out._length >= 352)
    _invariant(negative ==> out[0] == 45)
    _invariant(sign == FEMU_CEL_FLOAT_SIGN(negative))
    _invariant(out[sign] == 48 && out[sign + 1] == 46)
    _invariant(_forall(_specint j, sign + 2 <= j && j < pos ==> out[j] == 48))
  {
    out[pos] = '0';
    pos = pos + 1U;
  }
  for (uint32_t i = 0U; i < digit_count; i++)
    _invariant(i <= digit_count && pos == sign + 1 - (_specint)exp10 + i && out._length == _old(out._length) && out._length >= 352)
    _invariant(negative ==> out[0] == 45)
    _invariant(sign == FEMU_CEL_FLOAT_SIGN(negative))
    _invariant(out[sign] == 48 && out[sign + 1] == 46)
    _invariant(_forall(_specint j, sign + 2 <= j && j < sign + 1 - (_specint)exp10 ==> out[j] == 48))
    _invariant(_forall(_specint j, 0 <= j && j < i ==> out[sign + 1 - (_specint)exp10 + j] == digits[j]))
  {
    out[pos] = digits[i];
    pos = pos + 1U;
  }
  return pos;
}

/* The same text for 0 <= exp10 with no digit after the point (digit_count <= exp10 + 1): `[-]`, the digits, then
 * exp10 + 1 - digit_count zeros. Returns its length. */
static inline uint32_t femu_cel_float_render_integer(bool negative, _array const uint8_t *digits, uint32_t digit_count,
                                                     int32_t exp10, _array uint8_t *out)
  _requires(digit_count <= digits._length && out._length >= 352)
  _requires(1 <= digit_count && digit_count <= 20 && 0 <= exp10 && exp10 <= 310 && digit_count <= exp10 + 1)
  _ensures(out._length == _old(out._length))
  _ensures(return == FEMU_CEL_FLOAT_SIGN(negative) + (_specint)exp10 + 1 && return <= 352)
  _ensures(negative ==> out[0] == 45)
  _ensures(_forall(_specint j, 0 <= j && j < digit_count ==> out[FEMU_CEL_FLOAT_SIGN(negative) + j] == digits[j]))
  _ensures(_forall(_specint j, digit_count <= j && j <= exp10 ==> out[FEMU_CEL_FLOAT_SIGN(negative) + j] == 48))
{
  uint32_t pos = 0U;
  if (negative) {
    out[0] = '-';
    pos = 1U;
  }
  uint32_t sign = pos;
  for (uint32_t i = 0U; i < digit_count; i++)
    _invariant(i <= digit_count && pos == sign + i && out._length == _old(out._length) && out._length >= 352)
    _invariant(negative ==> out[0] == 45)
    _invariant(sign == FEMU_CEL_FLOAT_SIGN(negative))
    _invariant(_forall(_specint j, 0 <= j && j < i ==> out[sign + j] == digits[j]))
  {
    out[sign + i] = digits[i];
    pos = pos + 1U;
  }
  uint32_t whole = (uint32_t)exp10 + 1U;
  for (uint32_t z = digit_count; z < whole; z++)
    _invariant(digit_count <= z && z <= whole && whole == exp10 + 1 && pos == sign + z && out._length == _old(out._length) && out._length >= 352)
    _invariant(negative ==> out[0] == 45)
    _invariant(sign == FEMU_CEL_FLOAT_SIGN(negative))
    _invariant(_forall(_specint j, 0 <= j && j < digit_count ==> out[sign + j] == digits[j]))
    _invariant(_forall(_specint j, digit_count <= j && j < z ==> out[sign + j] == 48))
  {
    out[pos] = '0';
    pos = pos + 1U;
  }
  return pos;
}

/* The same text for 0 <= exp10 with digits after the point (exp10 + 1 < digit_count), without its sign: from `start`
 * (1 leaves room for a `-` the caller writes), the first exp10 + 1 digits, `.`, then the rest. Returns the end. */
static inline uint32_t femu_cel_float_render_point(uint32_t start, _array const uint8_t *digits, uint32_t digit_count,
                                                   int32_t exp10, _array uint8_t *out)
  _requires(digit_count <= digits._length && out._length >= 352)
  _requires(start <= 1 && digit_count <= 20 && 0 <= exp10 && exp10 + 1 < digit_count)
  _ensures(out._length == _old(out._length))
  _ensures(return == start + digit_count + 1 && return <= 352)
  _ensures(out[start + exp10 + 1] == 46)
  _ensures(_forall(_specint j, 0 <= j && j <= exp10 ==> out[start + j] == digits[j]))
  _ensures(_forall(_specint j, exp10 + 1 <= j && j < digit_count ==> out[start + j + 1] == digits[j]))
{
  uint32_t whole = (uint32_t)exp10 + 1U;
  out[start + whole] = '.';
  for (uint32_t i = 0U; i < whole; i++)
    _invariant(i <= whole && whole == exp10 + 1 && out._length == _old(out._length) && out._length >= 352)
    _invariant(out[start + exp10 + 1] == 46)
    _invariant(_forall(_specint j, 0 <= j && j < i ==> out[start + j] == digits[j]))
  {
    out[start + i] = digits[i];
  }
  for (uint32_t k = whole; k < digit_count; k++)
    _invariant(whole <= k && k <= digit_count && whole == exp10 + 1 && out._length == _old(out._length) && out._length >= 352)
    _invariant(out[start + exp10 + 1] == 46)
    _invariant(_forall(_specint j, 0 <= j && j <= exp10 ==> out[start + j] == digits[j]))
    _invariant(_forall(_specint j, exp10 + 1 <= j && j < k ==> out[start + j + 1] == digits[j]))
  {
    out[start + k + 1U] = digits[k];
  }
  return start + digit_count + 1U;
}

/* The significant digits left after dropping trailing zeros from `digits[0..count)`, keeping at least one. */
static inline uint32_t femu_cel_trim_zeros(_array const uint8_t *digits, uint32_t count)
  _requires(1 <= count && count <= digits._length)
  _ensures(1 <= return && return <= count)
  _ensures(return == 1 || digits[return - 1] != 48)
  _ensures(_forall(_specint j, return <= j && j < count ==> digits[j] == 48))
{
  uint32_t n = count;
  while (n > 1U)
    _invariant(1 <= n && n <= count)
    _invariant(_forall(_specint j, n <= j && j < count ==> digits[j] == 48))
    _decreases(n)
  {
    if (digits[n - 1U] != '0') return n;
    n = n - 1U;
  }
  return n;
}

/* Whether the last of `digit_count` digits at decimal exponent `exp10` may sit on an exact halfway tie that snprintf
 * rounded to even: the text has fractional digits (k = exp10 + 1 - digit_count < 0, at most 1074 of them) and the
 * last digit is 2. */
static inline bool femu_cel_float_tie_candidate(int32_t exp10, uint32_t digit_count, uint8_t last)
  _requires(1 <= digit_count && digit_count <= 20 && -330 <= exp10 && exp10 <= 310)
  _ensures(return == ((_specint)exp10 + 1 - (_specint)digit_count < 0 &&
                      (_specint)digit_count - (_specint)exp10 - 1 <= 1074 && last == 50))
{
  int32_t k = (exp10 + 1) - (int32_t)digit_count;
  return k < 0 && -k <= 1074 && last == '2';
}

/* `lines s i e l` / `cols s i e c`: the zero-based line and column at `e` when position `i` is at line `l`, column `c`.
 * A newline starts a line; every byte that does not continue a UTF-8 sequence is a column. */
_include_pulse(CelLineCol,
  module S = FStar.Seq
  let starts_col (b: FStar.UInt8.t) = FStar.UInt8.v b < 128 || FStar.UInt8.v b >= 192
  let rec lines (s: S.seq FStar.UInt8.t) (i e: nat) (l: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= S.length s then l
    else lines s (i + 1) e (if S.index s i = 10uy then l + 1 else l)
  let rec cols (s: S.seq FStar.UInt8.t) (i e: nat) (c: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= S.length s then c
    else cols s (i + 1) e (if S.index s i = 10uy then 0 else (if starts_col (S.index s i) then c + 1 else c))
)

/* The zero-based line and column at `to` of `s`, counted on from `from` at line `line`, column `col`: the parser asks
 * for positions in order, so each byte is counted once. */
static inline void femu_cel_line_col(_array const uint8_t *s, size_t from, size_t to, uint32_t line, uint32_t col,
                                     _out uint32_t *out_line, _out uint32_t *out_col)
  _requires(from <= to && to <= s._length)
  _requires((_specint)line + ((_specint)to - (_specint)from) <= 4294967295 &&
            (_specint)col + ((_specint)to - (_specint)from) <= 4294967295)
  _ensures((_specint)*out_line <= (_specint)line + ((_specint)to - (_specint)from) &&
           (_specint)*out_col <= (_specint)col + ((_specint)to - (_specint)from))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*out_line) == CelLineCol.lines (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt32.v $(line))))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*out_col) == CelLineCol.cols (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt32.v $(col))))
{
  uint32_t l = line;
  uint32_t c = col;
  for (size_t i = from; i < to; i++)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant((_specint)l <= (_specint)line + ((_specint)i - (_specint)from) &&
               (_specint)c <= (_specint)col + ((_specint)i - (_specint)from))
    _invariant((_Bool)_inline_pulse(CelLineCol.lines (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt32.v $(line)) ==
                                    CelLineCol.lines (reveal val_s) (SizeT.v $(i)) (SizeT.v $(to)) (UInt32.v $(l))))
    _invariant((_Bool)_inline_pulse(CelLineCol.cols (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt32.v $(col)) ==
                                    CelLineCol.cols (reveal val_s) (SizeT.v $(i)) (SizeT.v $(to)) (UInt32.v $(c))))
  {
    if (s[i] == 10U) {
      l = l + 1U;
      c = 0U;
    } else if (s[i] < 0x80U || s[i] >= 0xC0U) {
      c = c + 1U;
    }
  }
  *out_line = l;
  *out_col = c;
}

/* --- The compiled depth of one AST node, given its children's (the walk over the tree stays in femu_cel.c) --- */

#define FEMU_CEL_SAT32(x) ((x) > 4294967295 ? 4294967295 : (x))
/* Leaves (kinds 0..5) take one level; member, index and slice (6..8) none of their own; a call (9) the deeper of
 * its callee and one more than its arguments; the rest one more than their deepest child. Then the parentheses. */
#define FEMU_CEL_NODE_OWN(kind, children, callee) \
  ((kind) <= 5 ? 1 : ((kind) <= 8 ? (_specint)(children) : \
   ((kind) == 9 ? ((_specint)(callee) > FEMU_CEL_SAT32(1 + (_specint)(children)) ? (_specint)(callee) : FEMU_CEL_SAT32(1 + (_specint)(children))) : \
    FEMU_CEL_SAT32(1 + (_specint)(children)))))

/* The depth of a node of `kind` whose deepest child (the arguments, for a call) is `children` deep, whose callee is
 * `callee` deep, inside `parens` parentheses; saturating at 2^32 - 1. */
static inline uint32_t femu_cel_node_depth(uint32_t kind, uint32_t children, uint32_t callee, uint32_t parens)
  _ensures(return == FEMU_CEL_SAT32(FEMU_CEL_NODE_OWN(kind, children, callee) + (_specint)parens))
{
  uint32_t more = children == 4294967295U ? children : children + 1U;
  uint32_t own = more;
  if (kind <= 5U) own = 1U;
  else if (kind <= 8U) own = children;
  else if (kind == 9U) own = callee > more ? callee : more;
  return own > 4294967295U - parens ? 4294967295U : own + parens;
}

/* The deeper of two depths. */
static inline uint32_t femu_cel_deeper(uint32_t a, uint32_t b)
  _ensures(return == (a > b ? a : b))
{
  return a > b ? a : b;
}

/* --- The compiler's per-node decisions (the walk over the tree stays in femu_cel.c) --- */

/* The capacity a growing array of the compiler takes next: `first` while it has none, then twice `cap`; 0 when twice
 * would pass 2^32 - 1, which the caller refuses instead of wrapping to a smaller array. */
static inline uint32_t femu_cel_doubled_cap(uint32_t cap, uint32_t first)
  _ensures(cap == 0 ==> return == first)
  _ensures(cap != 0 ==> return == (2 * (_specint)cap <= 4294967295 ? 2 * (_specint)cap : 0))
{
  if (cap == 0U) return first;
  if (cap > 2147483647U) return 0U;
  return cap * 2U;
}

/* The steps a node charges when it runs: one for itself and one per pair of parentheses around it, saturating. */
static inline uint32_t femu_cel_node_charge(uint32_t parens)
  _ensures(return == FEMU_CEL_SAT32(1 + (_specint)parens))
{
  return parens == 4294967295U ? parens : parens + 1U;
}

/* A call passes more arguments than a rules function may declare (`RULES-FUNCTION-ARGUMENTS`, 7). */
static inline bool femu_cel_arity_over(uint32_t argc)
  _ensures(return == (argc > 7))
{
  return argc > 7U;
}

/* The bytecode array needs to grow before the next instruction. */
static inline bool femu_cel_code_full(uint32_t count, uint32_t cap)
  _ensures(return == (count >= cap))
{
  return count >= cap;
}

/* How a call is compiled from its callee: 0 a function by name (a bare identifier without parentheses), 1 a method
 * (a member access), 2 not callable. */
static inline uint32_t femu_cel_call_form(bool ident, bool member, uint32_t parens)
  _ensures(return == ((ident && parens == 0) ? 0 : (member ? 1 : 2)))
{
  if (ident && parens == 0U) return 0U;
  return member ? 1U : 2U;
}

/* The regex cache slot operand of a method call: the slot, or 2^32 - 1 for none. */
static inline uint32_t femu_cel_regex_operand(int32_t slot)
  _ensures(slot >= 0 ==> return == slot)
  _ensures(slot < 0 ==> return == 4294967295U)
{
  return slot >= 0 ? (uint32_t)slot : 4294967295U;
}

/* A user function was resolved (a negative id means none). */
static inline bool femu_cel_resolved(int32_t fn_id)
  _ensures(return == (fn_id >= 0))
{
  return fn_id >= 0;
}

#endif
