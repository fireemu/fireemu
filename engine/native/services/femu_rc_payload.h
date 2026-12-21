#ifndef FEMU_RC_PAYLOAD_H
#define FEMU_RC_PAYLOAD_H

#include "femu_rc_scan.h"
#include "femu_fs_admin_scalar.h"

/* A quote inside a single-quoted string must be escaped even when it arrived without a backslash. */
enum { RC_STRING_COPY, RC_STRING_QUOTE, RC_STRING_END, RC_STRING_ESCAPE };
static inline uint32_t femu_rc_string_byte(uint8_t quote, uint8_t c, bool more)
  _ensures(return == (quote == c ? 2 : c == 92 && more ? 3 : c == 34 ? 1 : 0))
{
  if (quote == c) return 2U;
  if (c == 92U && more) return 3U;
  return c == 34U ? 1U : 0U;
}

#define FEMU_RC_JSON_ESCAPE(c) ((c) == 34 || (c) == 92 || (c) == 98 || (c) == 102 || (c) == 110 || (c) == 114 || (c) == 116 || (c) == 117)
enum { RC_ESCAPE_INVALID, RC_ESCAPE_LINE, RC_ESCAPE_HEX, RC_ESCAPE_UNICODE, RC_ESCAPE_STANDARD, RC_ESCAPE_IDENTITY };
static inline uint32_t femu_rc_escape(uint8_t c, uint8_t next, bool hex)
  _ensures(return == (c == 13 || c == 10 ? 1 : c == 120 ? (hex ? 2 : 0) :
                     c == 118 || (c == 48 && !FEMU_RC_DIGIT(next)) ? 3 : c == 0 || FEMU_RC_DIGIT(c) ? 0 :
                     FEMU_RC_JSON_ESCAPE(c) ? 4 : 5))
{
  if (c == 13U || c == 10U) return 1U;
  if (c == 120U) return hex ? 2U : 0U;
  if (c == 118U || (c == 48U && !FEMU_RC_DIGIT(next))) return 3U;
  if (c == 0U || FEMU_RC_DIGIT(c)) return 0U;
  return FEMU_RC_JSON_ESCAPE(c) ? 4U : 5U;
}

/* Ignore delimiters inside strings. The production JSON parser checks matching delimiter types. */
static inline bool femu_rc_nest(uint32_t depth, uint8_t c, _out uint32_t *next)
  _requires(depth <= 32)
  _ensures(return == (c != 0 && c != 47 && (depth < 32 || (c != 123 && c != 91)) && (depth > 0 || (c != 125 && c != 93))))
  _ensures(*next <= 32 && (!return ==> *next == depth))
  _ensures(return ==> (_specint)*next == (c == 123 || c == 91 ? (_specint)depth + 1 : c == 125 || c == 93 ? (_specint)depth - 1 : depth))
{
  *next = depth;
  if (c == 0U || c == 47U) return false;
  if (c == 123U || c == 91U) {
    if (depth == 32U) return false;
    *next = depth + 1U;
  } else if (c == 125U || c == 93U) {
    if (depth == 0U) return false;
    *next = depth - 1U;
  }
  return true;
}

/* A trailing comma is removed only immediately before a closing bracket or brace. */
enum { RC_COMMA_INVALID, RC_COMMA_DROP, RC_COMMA_KEEP };
static inline uint32_t femu_rc_comma(uint8_t previous, uint8_t next)
  _ensures(return == (previous == 44 || previous == 123 || previous == 91 ? 0 : next == 125 || next == 93 ? 1 : 2))
{
  if (previous == 44U || previous == 123U || previous == 91U) return 0U;
  return next == 125U || next == 93U ? 1U : 2U;
}

#define FEMU_RC_NAME_START(c) (FEMU_RC_LETTER(c) || (c) == 36 || (c) >= 128 || (c) == 92)
#define FEMU_RC_NUMBER_START(c) (FEMU_RC_DIGIT(c) || (c) == 43 || (c) == 45 || (c) == 46 || (c) == 78 || (c) == 73)
/* After a comma, unquoted identifiers take priority over NaN and Infinity. */
enum { RC_PAYLOAD_BYTE, RC_PAYLOAD_QUOTE, RC_PAYLOAD_COMMA, RC_PAYLOAD_WORD, RC_PAYLOAD_NUMBER };
static inline uint32_t femu_rc_payload_token(uint8_t previous, uint8_t c)
  _ensures(return == (c == 39 || c == 34 ? 1 : c == 44 ? 2 :
                      (previous == 123 || previous == 44) && FEMU_RC_NAME_START(c) ? 3 :
                      (previous == 0 || previous == 58 || previous == 91 || previous == 44) && FEMU_RC_NUMBER_START(c) ? 4 : 0))
{
  if (c == 39U || c == 34U) return 1U;
  if (c == 44U) return 2U;
  if ((previous == 123U || previous == 44U) && FEMU_RC_NAME_START(c)) return 3U;
  if (previous != 0U && previous != 58U && previous != 91U && previous != 44U) return 0U;
  return FEMU_RC_NUMBER_START(c) ? 4U : 0U;
}

/* A backslash must start a complete six-byte Unicode escape before the caller may read four digits. */
enum { RC_IDENT_END, RC_IDENT_BYTE, RC_IDENT_ESCAPE, RC_IDENT_UTF8 };
static inline uint32_t femu_rc_identifier(uint8_t c, bool first, size_t remaining, uint8_t next)
  _ensures(return == (FEMU_RC_LETTER(c) || c == 36 || (!first && FEMU_RC_DIGIT(c)) ? 1 :
                      c == 92 && remaining >= 6 && next == 117 ? 2 : c >= 128 ? 3 : 0))
  _ensures(return == 2 ==> remaining >= 6)
{
  if (FEMU_RC_LETTER(c) || c == 36U || (!first && FEMU_RC_DIGIT(c))) return 1U;
  if (c == 92U && remaining >= 6U && next == 117U) return 2U;
  return c >= 128U ? 3U : 0U;
}

/* The native JSON5 conversion accepts the signed 128-bit minimum, preserves negative zero and promotes wide numbers. */
enum { RC_HEX_INVALID, RC_HEX_DOUBLE, RC_HEX_MINUS_ZERO, RC_HEX_INTEGER };
static inline uint32_t femu_rc_hex_kind(bool negative, uint64_t high, uint64_t low)
  _ensures(return == (negative && (high > 9223372036854775808 || (high == 9223372036854775808 && low > 0)) ? 0 :
                      high > 0 || (negative && low > 9223372036854775808) ? 1 : negative && low == 0 ? 2 : 3))
{
  if (negative && (high > 9223372036854775808ULL || (high == 9223372036854775808ULL && low > 0ULL))) return 0U;
  if (high > 0ULL || (negative && low > 9223372036854775808ULL)) return 1U;
  return negative && low == 0ULL ? 2U : 3U;
}

/* Return the first byte past the decimal prefix. A leading point absorbs the following digits, and a trailing point may need a zero. */
static inline size_t femu_rc_mantissa(_array const uint8_t *s, size_t len, size_t start, _out bool *pad)
  _requires(start < len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures((return == start) == (!FEMU_RC_DIGIT(s[start]) && (s[start] != 46 || start + 1 == len || !FEMU_RC_DIGIT(s[start + 1]))))
  _ensures(return > start && s[start] == 46 ==> (return > start + 1 && (return == len || !FEMU_RC_DIGIT(s[return]))))
  _ensures(return > start && s[start] == 46 ==> _forall(size_t j, (start < j && j < return) ==> FEMU_RC_DIGIT(s[j])))
  _ensures(return > start && s[start] != 46 ==> _forall(size_t j, (start <= j && j + 1 < return) ==> FEMU_RC_DIGIT(s[j])))
  _ensures(return > start && s[start] != 46 ==> (s[return - 1] == 46 || (FEMU_RC_DIGIT(s[return - 1]) && (return == len || (!FEMU_RC_DIGIT(s[return]) && s[return] != 46)))))
  _ensures(*pad == (return > start && s[return - 1] == 46 && (return == len || !FEMU_RC_DIGIT(s[return]))))
{
  *pad = false;
  if (s[start] == 46U) {
    size_t tail = femu_fs_digits_end(s, start + 1U, len);
    return tail == start + 1U ? start : tail;
  }
  size_t i = femu_fs_digits_end(s, start, len);
  if (i == start) return start;
  if (i < len && s[i] == 46U) {
    i++;
    *pad = i == len || !FEMU_RC_DIGIT(s[i]);
  }
  return i;
}

/* A gzip header with a plaintext body is accepted only for a web app using legacy field names. */
enum { RC_BODY_INVALID, RC_BODY_JSON, RC_BODY_GZIP, RC_BODY_WEB };
static inline uint32_t femu_rc_body_kind(size_t count, bool gzip, bool identity, bool magic)
  _ensures(return == (count == 0 ? 1 : count != 1 ? 0 : gzip ? (magic ? 2 : 3) : identity ? 1 : 0))
{
  if (count == 0U) return 1U;
  if (count != 1U) return 0U;
  if (gzip) return magic ? 2U : 3U;
  return identity ? 1U : 0U;
}

static inline uint16_t femu_rc_inflate_status(uint32_t available, bool finished, _out uint32_t *length)
  _requires(available <= 262145)
  _ensures(*length == 262145 - available)
  _ensures(return == (available == 0 ? 413 : finished ? 200 : 400))
  _ensures(return == 200 ==> *length <= 262144)
{
  *length = 262145U - available;
  if (available == 0U) return 413U;
  return finished ? 200U : 400U;
}

static inline bool femu_rc_web_payload(bool web, bool camel, size_t sdk, size_t instance)
  _ensures(return == (web && !camel && sdk != 0 && instance != 0))
{
  return web && !camel && sdk != 0U && instance != 0U;
}

#endif
