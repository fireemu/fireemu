#ifndef FEMU_RTDB_RULES_LEXER_SCAN_H
#define FEMU_RTDB_RULES_LEXER_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A token can reserve one byte or the maximum UTF-8 width at once. The pool length must remain in the lower half of uint32_t even when size_t is wider. */
static inline size_t femu_rtdb_lexer_pool_need(size_t used, size_t extra, size_t limit)
  _requires(extra > 0)
  _ensures((return == 0) == ((_specint)used + (_specint)extra > limit || (_specint)used + (_specint)extra > 2147483647))
  _ensures(return != 0 ==> ((_specint)return == (_specint)used + (_specint)extra && return <= limit && return <= 2147483647))
{
  if (used >= limit || extra > limit - used) return 0U;
  size_t total = used + extra;
  if (total > UINT32_MAX / 2U) return 0U;
  return total;
}

/* Write one code point, including the three-byte WTF-8 representation of a lone surrogate. The rest of the four-byte reservation is untouched. */
static inline uint32_t femu_rtdb_lexer_utf8(uint32_t cp, _array uint8_t *out)
  _requires(out._length == 4)
  _ensures(out._length == 4)
  _ensures(return == (cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4))
  _ensures(return == 1 ==> out[0] == cp)
  _ensures(return == 2 ==> (out[0] == 192 + cp / 64 && out[1] == 128 + cp % 64))
  _ensures(return == 3 ==> (out[0] == 224 + cp / 4096 && out[1] == 128 + (cp / 64) % 64 && out[2] == 128 + cp % 64))
  _ensures(return == 4 ==> (out[0] == 240 + (cp / 262144) % 16 && out[1] == 128 + (cp / 4096) % 64 &&
                            out[2] == 128 + (cp / 64) % 64 && out[3] == 128 + cp % 64))
  _ensures(_forall(size_t j, return <= j && j < 4 ==> out[j] == _old(out[j])))
{
  if (cp < 0x80U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 0x800U) {
    out[0] = (uint8_t)(192U + cp / 64U);
    out[1] = (uint8_t)(128U + cp % 64U);
    return 2U;
  }
  if (cp < 0x10000U) {
    out[0] = (uint8_t)(224U + cp / 4096U);
    out[1] = (uint8_t)(128U + cp / 64U % 64U);
    out[2] = (uint8_t)(128U + cp % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(240U + cp / 262144U % 16U);
  out[1] = (uint8_t)(128U + cp / 4096U % 64U);
  out[2] = (uint8_t)(128U + cp / 64U % 64U);
  out[3] = (uint8_t)(128U + cp % 64U);
  return 4U;
}

/* The first and optional second UTF-16 code units in the string-literal scratch buffer. */
static inline bool femu_rtdb_lexer_split(uint32_t cp, _out uint32_t *first, _out uint32_t *last)
  _ensures(return == (cp >= 65536))
  _ensures(!return ==> (*first == cp && *last == 0))
  _ensures(return ==> (*first == 55296 + (cp - 65536) / 1024 && *last == 56320 + (cp - 65536) % 1024))
  _ensures(return && cp <= 1114111 ==> (55296 <= *first && *first <= 56319 && 56320 <= *last && *last <= 57343))
{
  if (cp < 0x10000U) {
    *first = cp;
    *last = 0U;
    return false;
  }
  uint32_t value = cp - 0x10000U;
  *first = 0xD800U + value / 1024U;
  *last = 0xDC00U + value % 1024U;
  return true;
}

#define FEMU_RTDB_LEX_SCALAR 0U
#define FEMU_RTDB_LEX_LONE 1U
#define FEMU_RTDB_LEX_PAIR 2U

/* Pair only an adjacent high and low surrogate. A final high surrogate is necessarily lone. */
static inline uint8_t femu_rtdb_lexer_units(_array const uint16_t *s, size_t n, size_t i)
  _requires(s._length == n && i < n)
  _ensures(return == (s[i] < 55296 || s[i] > 57343 ? 0 :
                      (s[i] < 56320 && i + 1 < n && s[i + 1] >= 56320 && s[i + 1] <= 57343 ? 2 : 1)))
{
  uint16_t first = s[i];
  if (first < 0xD800U || first > 0xDFFFU) return FEMU_RTDB_LEX_SCALAR;
  if (first < 0xDC00U && i + 1U < n) {
    uint16_t second = s[i + 1U];
    if (second >= 0xDC00U && second <= 0xDFFFU) return FEMU_RTDB_LEX_PAIR;
  }
  return FEMU_RTDB_LEX_LONE;
}

/* The legacy octal reader scans decimal digits before rejecting the first eight or nine. */
static inline size_t femu_rtdb_lexer_bad_octal(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return <= n && (return == n || s[return] == 56 || s[return] == 57))
  _ensures(_forall(size_t j, j < return ==> (s[j] != 56 && s[j] != 57)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && s._length == n)
    _invariant(_forall(size_t j, j < i ==> (s[j] != 56 && s[j] != 57)))
    _decreases(n - i)
  {
    if (s[i] == '8' || s[i] == '9') return i;
    i++;
  }
  return n;
}

/* Octal escapes use up to three digits and cannot exceed 0377. Take the next digit only if both constraints hold. */
static inline bool femu_rtdb_lexer_octal_step(uint32_t c, size_t taken, uint32_t *value)
  _ensures(return == (48 <= c && c <= 55 && taken < 3 && _old(*value) <= 31))
  _ensures(!return ==> *value == _old(*value))
  _ensures(return ==> (*value == 8 * _old(*value) + c - 48 && *value <= 255))
{
  if (taken >= 3U || *value > 31U || c < '0' || c > '7') return false;
  *value = *value * 8U + (c - '0');
  return true;
}

#define FEMU_RTDB_LEX_ORDINARY 0U
#define FEMU_RTDB_LEX_CLOSER 1U
#define FEMU_RTDB_LEX_NEWLINE 2U
#define FEMU_RTDB_LEX_ESCAPE 3U

/* A physical line break ends a literal even where the following character would close it. */
static inline uint8_t femu_rtdb_lexer_string_step(uint32_t c, uint32_t quote)
  _ensures(return == (c == quote ? 1 : c == 10 || c == 13 || c == 8232 || c == 8233 ? 2 : c == 92 ? 3 : 0))
{
  if (c == quote) return FEMU_RTDB_LEX_CLOSER;
  if (c == '\n' || c == '\r' || c == 0x2028U || c == 0x2029U) return FEMU_RTDB_LEX_NEWLINE;
  return c == '\\' ? FEMU_RTDB_LEX_ESCAPE : FEMU_RTDB_LEX_ORDINARY;
}

#define FEMU_RTDB_LEX_OTHER 0U
#define FEMU_RTDB_LEX_NUMBER 1U
#define FEMU_RTDB_LEX_STRING 2U
#define FEMU_RTDB_LEX_REGEX 3U
#define FEMU_RTDB_LEX_ESCAPED_NAME 4U

/* An operand slash starts a regex. Only a decimal digit after a dot can start a leading-point number. */
static inline uint8_t femu_rtdb_lexer_token(uint32_t c, bool operand, bool digit_after)
  _ensures(return == ((48 <= c && c <= 57) || (c == 46 && digit_after) ? 1 :
                      c == 39 || c == 34 ? 2 : c == 47 && operand ? 3 : c == 92 ? 4 : 0))
{
  if ((c >= '0' && c <= '9') || (c == '.' && digit_after)) return FEMU_RTDB_LEX_NUMBER;
  if (c == '\'' || c == '"') return FEMU_RTDB_LEX_STRING;
  if (c == '/' && operand) return FEMU_RTDB_LEX_REGEX;
  return c == '\\' ? FEMU_RTDB_LEX_ESCAPED_NAME : FEMU_RTDB_LEX_OTHER;
}

#define FEMU_RTDB_NAME_END 0U
#define FEMU_RTDB_NAME_SKIP 1U
#define FEMU_RTDB_NAME_ESCAPE 2U
#define FEMU_RTDB_NAME_KEEP 3U

/* Rhino treats the byte-order mark as white space even though Java admits it inside an identifier. */
static inline uint8_t femu_rtdb_lexer_name_step(uint32_t c, bool format, bool part)
  _ensures(return == (format ? 1 : c == 92 ? 2 : part && c != 65279 ? 3 : 0))
{
  if (format) return FEMU_RTDB_NAME_SKIP;
  if (c == '\\') return FEMU_RTDB_NAME_ESCAPE;
  if (c == 0xFEFFU || !part) return FEMU_RTDB_NAME_END;
  return FEMU_RTDB_NAME_KEEP;
}

/* The starting characters of JavaScript punctuators. Other ASCII symbols and non-ASCII input are illegal here. */
static inline bool femu_rtdb_lexer_punct(uint32_t c)
  _ensures(return == (c == 33 || c == 37 || c == 38 || (40 <= c && c <= 47) || (58 <= c && c <= 64) ||
                      c == 91 || c == 93 || c == 94 || (123 <= c && c <= 126)))
{
  if (c == '!' || c == '%' || c == '&') return true;
  if (c >= '(' && c <= '/') return true;
  if (c >= ':' && c <= '@') return true;
  if (c == '[' || c == ']' || c == '^') return true;
  return c >= '{' && c <= '~';
}

/* Accumulate four hexadecimal digits of a name. A lone surrogate becomes the replacement character when the last digit arrives. */
static inline bool femu_rtdb_lexer_name_hex(uint32_t digit, bool last, uint32_t *value)
  _requires(*value < 4096)
  _ensures(return == (digit < 16))
  _ensures(!return ==> *value == _old(*value))
  _ensures(return ==> (*value <= 65535 && *value == (last && 3456 <= _old(*value) && _old(*value) <= 3583 ?
                                                       65533 : 16 * _old(*value) + digit)))
{
  if (digit >= 16U) return false;
  uint32_t cp = *value * 16U + digit;
  *value = last && cp >= 0xD800U && cp <= 0xDFFFU ? 0xFFFDU : cp;
  return true;
}

#endif
