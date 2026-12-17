#ifndef FEMU_CEL_LEX_H
#define FEMU_CEL_LEX_H
/* The rules lexer's decisions over source bytes, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_CEL_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_CEL_LETTER(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))
#define FEMU_CEL_IDENT_START(c) (FEMU_CEL_LETTER(c) || (c) == 95)
#define FEMU_CEL_IDENT_BYTE(c) (FEMU_CEL_IDENT_START(c) || FEMU_CEL_DIGIT(c))
#define FEMU_CEL_SPACE(c) ((c) == 32 || (c) == 9 || (c) == 10 || (c) == 13)
#define FEMU_CEL_HEX(c) (FEMU_CEL_DIGIT(c) || ((c) >= 65 && (c) <= 70) || ((c) >= 97 && (c) <= 102))
#define FEMU_CEL_HEX_VALUE(c) (FEMU_CEL_DIGIT(c) ? c - 48 : (((c) >= 65 && (c) <= 70) ? c - 55 : c - 87))
#define FEMU_CEL_BLOCK_END(s, j) ((s)[j] == 42 && (s)[(j) + 1] == 47)
#define FEMU_CEL_PAIR(a, b) (((a) == 61 && (b) == 61) || ((a) == 33 && (b) == 61) || ((a) == 60 && (b) == 61) || \
  ((a) == 62 && (b) == 61) || ((a) == 38 && (b) == 38) || ((a) == 124 && (b) == 124) || ((a) == 36 && (b) == 40))
#define FEMU_CEL_SINGLE(a) ((a) == 123 || (a) == 125 || (a) == 40 || (a) == 41 || (a) == 91 || (a) == 93 || \
  (a) == 44 || (a) == 59 || (a) == 58 || (a) == 46 || (a) == 63 || (a) == 47 || (a) == 61 || (a) == 60 || \
  (a) == 62 || (a) == 33 || (a) == 43 || (a) == 45 || (a) == 42 || (a) == 37)

/* The value of a hexadecimal digit in `*out`; 0 there when `c` is not one. */
static inline bool femu_cel_hex_val(uint8_t c, _out uint32_t *out)
  _ensures(return == FEMU_CEL_HEX(c))
  _ensures(return ==> (_specint)*out == FEMU_CEL_HEX_VALUE(c))
  _ensures(!return ==> *out == 0)
{
  *out = 0U;
  if (c >= '0' && c <= '9') { *out = (uint32_t)(c - '0'); return true; }
  if (c >= 'A' && c <= 'F') { *out = (uint32_t)(c - 'A' + 10); return true; }
  if (c >= 'a' && c <= 'f') { *out = (uint32_t)(c - 'a' + 10); return true; }
  return false;
}

/* One hexadecimal digit appended to an escape's code point; an escape has at most eight digits. */
static inline uint32_t femu_cel_hex_step(uint32_t cp, uint32_t digit)
  _requires(cp < 268435456 && digit <= 15)
  _ensures(return == cp * 16 + digit)
{
  return cp * 16U + digit;
}

/* Digits a `\x`, `\u` or `\U` escape takes, or 0 for any other escape letter. */
static inline uint32_t femu_cel_escape_width(uint8_t e)
  _ensures(return == (e == 120 ? 2 : (e == 117 ? 4 : (e == 85 ? 8 : 0))))
{
  if (e == 'x') return 2U;
  if (e == 'u') return 4U;
  if (e == 'U') return 8U;
  return 0U;
}

/* The byte a one-letter escape stands for, or -1: `\n \t \r \0 \\ \' \" \/`. */
static inline int femu_cel_simple_escape(uint8_t e)
  _ensures(return == (e == 110 ? 10 : (e == 116 ? 9 : (e == 114 ? 13 : (e == 48 ? 0 :
                      ((e == 92 || e == 39 || e == 34 || e == 47) ? e : -1))))))
{
  if (e == 'n') return '\n';
  if (e == 't') return '\t';
  if (e == 'r') return '\r';
  if (e == '0') return 0;
  if (e == '\\' || e == '\'' || e == '"' || e == '/') return e;
  return -1;
}

/* The end of an identifier whose first byte is at `start`. */
static inline size_t femu_cel_ident_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start < n && n <= s._length)
  _ensures(start < return && return <= n)
  _ensures(return < n ==> !FEMU_CEL_IDENT_BYTE(s[return]))
  _ensures(_forall(size_t j, (start < j && j < return) ==> FEMU_CEL_IDENT_BYTE(s[j])))
{
  size_t i = start + 1U;
  while (i < n)
    _invariant(start < i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start < j && j < i) ==> FEMU_CEL_IDENT_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t d = s[i];
    if (!((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z') || (d >= '0' && d <= '9') || d == '_')) return i;
    i++;
  }
  return i;
}

/* The end of a run of decimal digits at `start`. */
static inline size_t femu_cel_digits_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_CEL_DIGIT(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_CEL_DIGIT(s[j])))
  _ensures((start < n && FEMU_CEL_DIGIT(s[start])) ==> return > start)
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_CEL_DIGIT(s[j])))
    _decreases(n - i)
  {
    if (s[i] < '0' || s[i] > '9') return i;
    i++;
  }
  return i;
}

/* Whether a decimal digit follows `at`. */
static inline bool femu_cel_digit_after(_array const uint8_t *s, size_t n, size_t at)
  _requires(at < n && n <= s._length)
  _ensures(return == (n - at > 1 && FEMU_CEL_DIGIT(s[at + 1])))
{
  if (n - at <= 1U) return false;
  return s[at + 1U] >= '0' && s[at + 1U] <= '9';
}

/* The end of a number literal at `start`: digits, and at most one `.` that has a digit after it. `*point` is where
 * that `.` is, or the end when there is none. */
static inline size_t femu_cel_number_end(_array const uint8_t *s, size_t n, size_t start, _out size_t *point)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n && start <= *point && *point <= return)
  _ensures(_forall(size_t j, (start <= j && j < return && j != *point) ==> FEMU_CEL_DIGIT(s[j])))
  _ensures(*point < return ==> (s[*point] == 46 && *point + 1 < return))
  _ensures(return < n ==> !FEMU_CEL_DIGIT(s[return]))
  _ensures((return < n && s[return] == 46 && *point == return) ==> !(n - return > 1 && FEMU_CEL_DIGIT(s[return + 1])))
{
  size_t whole = femu_cel_digits_end(s, n, start);
  *point = whole;
  if (whole == n || s[whole] != '.' || !femu_cel_digit_after(s, n, whole)) return whole;
  /* The `.`, then the fraction's digits; a second `.` is not taken. */
  return femu_cel_digits_end(s, n, whole + 1U);
}

/* One decimal digit appended to an integer literal, refused past `-(i64::MIN)`. */
static inline bool femu_cel_int_step(uint64_t acc, uint64_t digit, _out uint64_t *next)
  _requires(digit <= 9)
  _ensures(return == ((_specint)acc * 10 + (_specint)digit <= 9223372036854775808))
  _ensures((_specint)*next == (return ? (_specint)acc * 10 + (_specint)digit : (_specint)acc))
{
  *next = acc;
  if (acc > (9223372036854775808ULL - digit) / 10ULL) return false;
  *next = acc * 10ULL + digit;
  return true;
}

/* The end of a `//` comment's text: the next line feed, or `n`. */
static inline size_t femu_cel_line_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> s[return] == 10)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> s[j] != 10))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] != 10))
    _decreases(n - i)
  {
    if (s[i] == '\n') return i;
    i++;
  }
  return i;
}

/* Where the first `*` `/` at or after `start` begins, or `n` when the block comment is not closed. */
static inline size_t femu_cel_block_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(return == n || (start <= return && return + 1 < n && FEMU_CEL_BLOCK_END(s, return)))
  _ensures(_forall(size_t j, (start <= j && j + 1 < n && j < return) ==> !FEMU_CEL_BLOCK_END(s, j)))
{
  size_t i = start;
  while (n - i > 1U)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j + 1 < n && j < i) ==> !FEMU_CEL_BLOCK_END(s, j)))
    _decreases(n - i)
  {
    if (s[i] == '*' && s[i + 1U] == '/') return i;
    i++;
  }
  return n;
}

/* The length of the punctuation token at `start` (two-byte operators first), or 0. */
static inline size_t femu_cel_punct_len(_array const uint8_t *s, size_t n, size_t start)
  _requires(start < n && n <= s._length)
  _ensures(return == ((start + 1 < n && FEMU_CEL_PAIR(s[start], s[start + 1])) ? 2 : (FEMU_CEL_SINGLE(s[start]) ? 1 : 0)))
{
  uint8_t a = s[start];
  if (start + 1U < n) {
    uint8_t b = s[start + 1U];
    if ((a == '=' && b == '=') || (a == '!' && b == '=') || (a == '<' && b == '=') || (a == '>' && b == '=') ||
        (a == '&' && b == '&') || (a == '|' && b == '|') || (a == '$' && b == '(')) {
      return 2U;
    }
  }
  if (a == '{' || a == '}' || a == '(' || a == ')' || a == '[' || a == ']' || a == ',' || a == ';' || a == ':' ||
      a == '.' || a == '?' || a == '/' || a == '=' || a == '<' || a == '>' || a == '!' || a == '+' || a == '-' ||
      a == '*' || a == '%') {
    return 1U;
  }
  return 0U;
}

/* Whether `at` starts a lone surrogate unit in WTF-8 (`ED A0..BF 80..BF`). */
static inline bool femu_cel_lone_unit_at(_array const uint8_t *s, size_t n, size_t at)
  _requires(n <= s._length)
  _ensures(return == (at <= n && n - at >= 3 && s[at] == 237 && s[at + 1] >= 160 && s[at + 1] <= 191 &&
                      s[at + 2] >= 128 && s[at + 2] <= 191))
{
  if (at > n || n - at < 3U) return false;
  return s[at] == 0xEDU && s[at + 1U] >= 0xA0U && s[at + 1U] <= 0xBFU && s[at + 2U] >= 0x80U && s[at + 2U] <= 0xBFU;
}

/* The UTF-16 unit a lone surrogate at `at` encodes. */
static inline uint16_t femu_cel_lone_unit_value(_array const uint8_t *s, size_t at)
  _requires(at <= s._length && s._length - at >= 3 && s[at] == 237 && s[at + 1] >= 160 && s[at + 1] <= 191 &&
            s[at + 2] >= 128 && s[at + 2] <= 191)
  _ensures(return == 53248 + (s[at + 1] - 128) * 64 + (s[at + 2] - 128))
  _ensures(return >= 55296 && return <= 57343)
{
  return (uint16_t)(13U * 4096U + (uint32_t)(s[at + 1U] - 0x80U) * 64U + (uint32_t)(s[at + 2U] - 0x80U));
}

/* The UTF-8 bytes of `cp` (at most 0x10FFFF; a surrogate gives its WTF-8 form) in `dst`; their count. */
static inline size_t femu_cel_utf8_put(_array uint8_t *dst, uint32_t cp)
  _requires(cp <= 1114111 && dst._length >= (cp <= 127 ? 1 : (cp <= 2047 ? 2 : (cp <= 65535 ? 3 : 4))))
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

/* The supplementary code point a high surrogate `hi` and a low one `lo` pair into. */
static inline uint32_t femu_cel_surrogate_pair(uint32_t hi, uint32_t lo)
  _requires(hi >= 55296 && hi <= 56319 && lo >= 56320 && lo <= 57343)
  _ensures(return == 65536 + (hi - 55296) * 1024 + (lo - 56320))
  _ensures(return >= 65536 && return <= 1114111)
{
  return 0x10000U + (hi - 0xD800U) * 1024U + (lo - 0xDC00U);
}

/* Whether a high surrogate's WTF-8 bytes (`ED A0..AF 80..BF`) end `buf[0..len)`. */
static inline bool femu_cel_ends_with_high_unit(_array const uint8_t *buf, size_t len)
  _requires(len <= buf._length)
  _ensures(return == (len >= 3 && buf[len - 3] == 237 && buf[len - 2] >= 160 && buf[len - 2] <= 175 &&
                      buf[len - 1] >= 128 && buf[len - 1] <= 191))
{
  return len >= 3U && buf[len - 3U] == 0xEDU && buf[len - 2U] >= 0xA0U && buf[len - 2U] <= 0xAFU &&
         buf[len - 1U] >= 0x80U && buf[len - 1U] <= 0xBFU;
}

/* An access method word in any letter case as its mask: get 1, list 2, create 4, update 8, delete 16, read 3, write 28. */
#define FEMU_CEL_LOW(c) (((c) >= 65 && (c) <= 90) ? c + 32 : c)
#define FEMU_CEL_W3(s, a, b, c) (FEMU_CEL_LOW(s[0]) == a && FEMU_CEL_LOW(s[1]) == b && FEMU_CEL_LOW(s[2]) == c)
#define FEMU_CEL_W4(s, a, b, c, d) (FEMU_CEL_W3(s, a, b, c) && FEMU_CEL_LOW(s[3]) == d)
#define FEMU_CEL_W5(s, a, b, c, d, e) (FEMU_CEL_W4(s, a, b, c, d) && FEMU_CEL_LOW(s[4]) == e)
#define FEMU_CEL_W6(s, a, b, c, d, e, f) (FEMU_CEL_W5(s, a, b, c, d, e) && FEMU_CEL_LOW(s[5]) == f)

/* An ASCII letter in lower case; any other byte as it is. */
static inline uint8_t femu_cel_lower(uint8_t c)
  _ensures(return == FEMU_CEL_LOW(c))
{
  return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
}

static inline uint8_t femu_cel_method_mask(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == 0 || return == 1 || return == 2 || return == 3 || return == 4 || return == 8 || return == 16 || return == 28)
  _ensures((return == 1) == (n == 3 && FEMU_CEL_W3(s, 103, 101, 116)))
  _ensures((return == 2) == (n == 4 && FEMU_CEL_W4(s, 108, 105, 115, 116)))
  _ensures((return == 4) == (n == 6 && FEMU_CEL_W6(s, 99, 114, 101, 97, 116, 101)))
  _ensures((return == 8) == (n == 6 && FEMU_CEL_W6(s, 117, 112, 100, 97, 116, 101)))
  _ensures((return == 16) == (n == 6 && FEMU_CEL_W6(s, 100, 101, 108, 101, 116, 101)))
  _ensures((return == 3) == (n == 4 && FEMU_CEL_W4(s, 114, 101, 97, 100)))
  _ensures((return == 28) == (n == 5 && FEMU_CEL_W5(s, 119, 114, 105, 116, 101)))
{
  if (n < 3U || n > 6U) return 0U;
  uint8_t a = femu_cel_lower(s[0]);
  uint8_t b = femu_cel_lower(s[1]);
  uint8_t c = femu_cel_lower(s[2]);
  if (n == 3U) return (a == 'g' && b == 'e' && c == 't') ? 1U : 0U;
  uint8_t d = femu_cel_lower(s[3]);
  if (n == 4U) {
    if (a == 'l' && b == 'i' && c == 's' && d == 't') return 2U;
    if (a == 'r' && b == 'e' && c == 'a' && d == 'd') return 3U;
    return 0U;
  }
  uint8_t e = femu_cel_lower(s[4]);
  if (n == 5U) return (a == 'w' && b == 'r' && c == 'i' && d == 't' && e == 'e') ? 28U : 0U;
  uint8_t f = femu_cel_lower(s[5]);
  if (e != 't' || f != 'e') return 0U;
  if (a == 'c' && b == 'r' && c == 'e' && d == 'a') return 4U;
  if (a == 'u' && b == 'p' && c == 'd' && d == 'a') return 8U;
  if (a == 'd' && b == 'e' && c == 'l' && d == 'e') return 16U;
  return 0U;
}

/* A byte with bit 5 set (`c | 0x20`): an ASCII letter in lower case, and nothing else onto a lower-case letter. */
#define FEMU_CEL_BIT5(c) ((c) % 64 >= 32 ? c : c + 32)

/* Whether `s[at..n)` is the lower-case `word` with any letter case (`c | 0x20` compared). */
static inline bool femu_cel_word_tail(_array const uint8_t *s, size_t n, size_t at, _array const uint8_t *word, size_t wn)
  _requires(at <= n && n <= s._length && wn <= word._length)
  _ensures(return == (n - at == wn && _forall(size_t j, j < wn ==> FEMU_CEL_BIT5(s[at + j]) == word[j])))
{
  if (n - at != wn) return false;
  size_t i = 0U;
  while (i < wn)
    _invariant(i <= wn && n - at == wn && at <= n && n <= s._length && wn <= word._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_CEL_BIT5(s[at + j]) == word[j]))
    _decreases(wn - i)
  {
    uint8_t c = s[at + i];
    uint8_t low = (c % 64U >= 32U) ? c : (uint8_t)(c + 32U);
    if (low != word[i]) return false;
    i++;
  }
  return true;
}

/* `string_stop s i n q`: where a string literal's body from `i` stops: at the first `q`, CR or LF not escaped by a
 * backslash, or at `n`. A backslash skips the byte after it. */
_include_pulse(CelStringStop,
  module S = FStar.Seq
  let rec string_stop (s: S.seq FStar.UInt8.t) (i n: nat) (q: FStar.UInt8.t) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= S.length s then n
    else if S.index s i = 92uy then string_stop s (i + 2) n q
    else if S.index s i = q || S.index s i = 10uy || S.index s i = 13uy then i
    else string_stop s (i + 1) n q
)

/* Where the body of the string literal starting at `from` stops (see CelStringStop): the literal's bytes bound what
 * decoding it writes, so the decoder's buffer is sized by them and not by the rest of the source. */
static inline size_t femu_cel_string_stop(_array const uint8_t *s, size_t n, size_t from, uint8_t quote)
  _requires(from <= n && n <= s._length)
  _ensures(from <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == CelStringStop.string_stop (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) $(quote)))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(CelStringStop.string_stop (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) $(quote) ==
                                    CelStringStop.string_stop (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) $(quote)))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (c == 92U) {
      if (n - i < 2U) return n;
      i = i + 2U;
    } else if (c == quote || c == 10U || c == 13U) {
      return i;
    } else {
      i = i + 1U;
    }
  }
  return n;
}

#endif
