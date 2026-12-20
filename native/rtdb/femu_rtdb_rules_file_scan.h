#ifndef FEMU_RTDB_RULES_FILE_SCAN_H
#define FEMU_RTDB_RULES_FILE_SCAN_H

#include "femu_rtdb_rules.h"

#define FEMU_RTDB_FILE_STOP 0U
#define FEMU_RTDB_FILE_SPACE 1U
#define FEMU_RTDB_FILE_LINE 2U
#define FEMU_RTDB_FILE_BLOCK 3U
#define FEMU_RTDB_FILE_BAD_SLASH 4U

/* Before a token, a slash must introduce a comment. An incomplete opener consumes the slash for the error location. */
static inline uint8_t femu_rtdb_file_trivia(_array const uint32_t *s, size_t n, size_t i, bool space)
  _requires(s._length == n && i < n)
  _ensures(return == (space ? 1 : s[i] != 47 ? 0 : i + 1 == n ? 4 : s[i + 1] == 47 ? 2 : s[i + 1] == 42 ? 3 : 4))
{
  if (space) return FEMU_RTDB_FILE_SPACE;
  if (s[i] != '/') return FEMU_RTDB_FILE_STOP;
  if (i + 1U == n) return FEMU_RTDB_FILE_BAD_SLASH;
  if (s[i + 1U] == '/') return FEMU_RTDB_FILE_LINE;
  if (s[i + 1U] == '*') return FEMU_RTDB_FILE_BLOCK;
  return FEMU_RTDB_FILE_BAD_SLASH;
}

#define FEMU_RTDB_COMMENT_STOP(s, n, i, block) ((block) ? ((s)[i] == 42 && i + 1 < (n) && (s)[i + 1] == 47) : (s)[i] == 10)

/* The first line feed or closing delimiter, without consuming it. EOF is legal only in a line comment. */
static inline size_t femu_rtdb_file_comment_end(_array const uint32_t *s, size_t n, size_t start, bool block)
  _requires(s._length == n && start <= n)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> FEMU_RTDB_COMMENT_STOP(s, n, return, block))
  _ensures(_forall(size_t j, start <= j && j < return ==> !FEMU_RTDB_COMMENT_STOP(s, n, j, block)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && s._length == n)
    _invariant(_forall(size_t j, start <= j && j < i ==> !FEMU_RTDB_COMMENT_STOP(s, n, j, block)))
    _decreases(n - i)
  {
    if (FEMU_RTDB_COMMENT_STOP(s, n, i, block)) return i;
    i++;
  }
  return i;
}

/* The first code point selects true, false or null. Zero is the end of the selected word or an unsupported initial. */
#define FEMU_RTDB_LITERAL_BYTE(c, i) \
  ((c) == 116 ? ((i) == 0 ? 116 : (i) == 1 ? 114 : (i) == 2 ? 117 : (i) == 3 ? 101 : 0) : \
   (c) == 102 ? ((i) == 0 ? 102 : (i) == 1 ? 97 : (i) == 2 ? 108 : (i) == 3 ? 115 : (i) == 4 ? 101 : 0) : \
   (c) == 110 ? ((i) == 0 ? 110 : (i) == 1 ? 117 : (i) == 2 || (i) == 3 ? 108 : 0) : 0)

static inline uint32_t femu_rtdb_file_literal_byte(uint32_t first, size_t i)
  _ensures(return == FEMU_RTDB_LITERAL_BYTE(first, i))
{
  if (first == 't') return i == 0U ? 't' : i == 1U ? 'r' : i == 2U ? 'u' : i == 3U ? 'e' : 0;
  if (first == 'f') return i == 0U ? 'f' : i == 1U ? 'a' : i == 2U ? 'l' : i == 3U ? 's' : i == 4U ? 'e' : 0;
  if (first == 'n') return i == 0U ? 'n' : i == 1U ? 'u' : i == 2U || i == 3U ? 'l' : 0;
  return 0U;
}

#define FEMU_RTDB_LITERAL_MATCH(s, start, i) \
  (FEMU_RTDB_LITERAL_BYTE((s)[start], i - start) != 0 && (s)[i] == FEMU_RTDB_LITERAL_BYTE((s)[start], i - start))

/* Offset of a mismatch, an early EOF or the first code point beyond the literal. A valid prefix does not consume the next token. */
static inline size_t femu_rtdb_file_literal_end(_array const uint32_t *s, size_t n, size_t start)
  _requires(s._length == n && start < n)
  _ensures(start <= return && return <= n && return - start <= 5)
  _ensures(return < n ==> !FEMU_RTDB_LITERAL_MATCH(s, start, return))
  _ensures(_forall(size_t j, start <= j && j < return ==> FEMU_RTDB_LITERAL_MATCH(s, start, j)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && i - start <= 5 && s._length == n)
    _invariant(_forall(size_t j, start <= j && j < i ==> FEMU_RTDB_LITERAL_MATCH(s, start, j)))
    _decreases(n - i)
  {
    uint32_t expected = femu_rtdb_file_literal_byte(s[start], i - start);
    if (expected == 0U || s[i] != expected) return i;
    i++;
  }
  return i;
}

#define FEMU_RTDB_FILE_WORD_OK 0U
#define FEMU_RTDB_FILE_WORD_PARSE 1U
#define FEMU_RTDB_FILE_WORD_EOF 2U
#define FEMU_RTDB_FILE_WORD_MISSING 3U
#define FEMU_RTDB_FILE_WORD_INVALID 4U

/* An unrecognised letter outside the top-level object is a parse error. Inside a rule, a complete null is invalid and a comma or closing brace means that the value is missing. */
static inline uint8_t femu_rtdb_file_word_status(uint32_t first, size_t matched, bool eof, bool rule)
  _ensures(return == (first == 116 || first == 102 || first == 110 ?
                         (matched != (first == 102 ? 5 : 4) ? (eof ? 2 : 1) : (rule && first == 110 ? 4 : 0)) :
                      rule ? (first == 125 || first == 44 ? 3 : 4) :
                      (65 <= first && first <= 90) || (97 <= first && first <= 122) ? 1 : 0))
{
  if (first == 't' || first == 'f' || first == 'n') {
    if (matched != (first == 'f' ? 5U : 4U)) return eof ? FEMU_RTDB_FILE_WORD_EOF : FEMU_RTDB_FILE_WORD_PARSE;
    return rule && first == 'n' ? FEMU_RTDB_FILE_WORD_INVALID : FEMU_RTDB_FILE_WORD_OK;
  }
  if (rule) return first == '}' || first == ',' ? FEMU_RTDB_FILE_WORD_MISSING : FEMU_RTDB_FILE_WORD_INVALID;
  if ((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) return FEMU_RTDB_FILE_WORD_PARSE;
  return FEMU_RTDB_FILE_WORD_OK;
}

/* The file reader accepts unknown single-character escapes literally. Unicode escapes go through the separate unit reader. */
static inline uint32_t femu_rtdb_file_escape(uint32_t c)
  _ensures(return == (c == 110 ? 10 : c == 116 ? 9 : c == 114 ? 13 : c == 98 ? 8 : c == 102 ? 12 : c))
{
  if (c == 'n') return '\n';
  if (c == 't') return '\t';
  if (c == 'r') return '\r';
  if (c == 'b') return 8U;
  if (c == 'f') return 12U;
  return c;
}

/* A second escape starts at the backslash and is tentatively consumed only for a possible surrogate pair. */
static inline bool femu_rtdb_file_unit_prefix(_array const uint32_t *s, size_t n, size_t i)
  _requires(s._length == n && i <= n)
  _ensures(return == (i + 1 < n && s[i] == 92 && s[i + 1] == 117))
{
  return n - i >= 2U && s[i] == '\\' && s[i + 1U] == 'u';
}

#define FEMU_RTDB_FILE_SCALAR 0U
#define FEMU_RTDB_FILE_HIGH 1U
#define FEMU_RTDB_FILE_LOW 2U

static inline uint8_t femu_rtdb_file_unit_kind(uint32_t cp)
  _ensures(return == (55296 <= cp && cp <= 56319 ? 1 : 56320 <= cp && cp <= 57343 ? 2 : 0))
{
  if (cp < 0xD800U || cp > 0xDFFFU) return FEMU_RTDB_FILE_SCALAR;
  return cp <= 0xDBFFU ? FEMU_RTDB_FILE_HIGH : FEMU_RTDB_FILE_LOW;
}

/* A string is located on its opening line. Count UTF-16 units including any raw line terminators, then clamp to a stored column. */
static inline uint32_t femu_rtdb_file_flat_column(size_t column, size_t initial, size_t current)
  _requires(initial <= current)
  _ensures((_specint)return == ((_specint)column + (_specint)current - (_specint)initial > 4294967295 ?
                                4294967295 : (_specint)column + (_specint)current - (_specint)initial))
{
  size_t delta = current - initial;
  if (column > UINT32_MAX || delta > UINT32_MAX - (uint32_t)column) return UINT32_MAX;
  return (uint32_t)column + (uint32_t)delta;
}

/* Missing second-unit locations use the default column after the first unit. Return count if no explicit location exists. */
static inline uint32_t femu_rtdb_file_find_second(_array const femu_rtdb_rules_second_unit_t *units, uint32_t count, uint32_t at)
  _requires(units._length == count)
  _ensures(return <= count && (return == count || units[return].index == at))
  _ensures(_forall(uint32_t j, j < return ==> units[j].index != at))
{
  uint32_t i = 0U;
  while (i < count)
    _invariant(i <= count && units._length == count)
    _invariant(_forall(uint32_t j, j < i ==> units[j].index != at))
    _decreases(count - i)
  {
    if (units[i].index == at) return i;
    i++;
  }
  return count;
}

/* The only top-level property a rules file accepts, after unescaping its name. */
static inline bool femu_rtdb_file_root_key(_array const uint32_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return == (len == 5 && key[0] == 114 && key[1] == 117 && key[2] == 108 && key[3] == 101 && key[4] == 115))
{
  return len == 5U && key[0] == 'r' && key[1] == 'u' && key[2] == 'l' && key[3] == 'e' && key[4] == 's';
}

#define FEMU_RTDB_FILE_CHILD 0U
#define FEMU_RTDB_FILE_READ 1U
#define FEMU_RTDB_FILE_WRITE 2U
#define FEMU_RTDB_FILE_VALIDATE 3U
#define FEMU_RTDB_FILE_INDEX 4U

/* Only the four exact spellings are level metadata. All other strings are checked as child keys. */
static inline uint8_t femu_rtdb_file_key_kind(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(n == 5 ==> return == (s[0] == 46 && s[1] == 114 && s[2] == 101 && s[3] == 97 && s[4] == 100 ? 1 : 0))
  _ensures(n == 6 ==> return == (s[0] == 46 && s[1] == 119 && s[2] == 114 && s[3] == 105 && s[4] == 116 && s[5] == 101 ? 2 : 0))
  _ensures(n == 9 ==> return == (s[0] == 46 && s[1] == 118 && s[2] == 97 && s[3] == 108 && s[4] == 105 && s[5] == 100 && s[6] == 97 && s[7] == 116 && s[8] == 101 ? 3 : 0))
  _ensures(n == 8 ==> return == (s[0] == 46 && s[1] == 105 && s[2] == 110 && s[3] == 100 && s[4] == 101 && s[5] == 120 && s[6] == 79 && s[7] == 110 ? 4 : 0))
  _ensures(n != 5 && n != 6 && n != 8 && n != 9 ==> return == 0)
{
  if (n == 5U && s[0] == '.' && s[1] == 'r' && s[2] == 'e' && s[3] == 'a' && s[4] == 'd') return FEMU_RTDB_FILE_READ;
  if (n == 6U && s[0] == '.' && s[1] == 'w' && s[2] == 'r' && s[3] == 'i' && s[4] == 't' && s[5] == 'e') return FEMU_RTDB_FILE_WRITE;
  if (n == 9U && s[0] == '.' && s[1] == 'v' && s[2] == 'a' && s[3] == 'l' && s[4] == 'i' && s[5] == 'd' && s[6] == 'a' && s[7] == 't' && s[8] == 'e') return FEMU_RTDB_FILE_VALIDATE;
  if (n == 8U && s[0] == '.' && s[1] == 'i' && s[2] == 'n' && s[3] == 'd' && s[4] == 'e' && s[5] == 'x' && s[6] == 'O' && s[7] == 'n') return FEMU_RTDB_FILE_INDEX;
  return FEMU_RTDB_FILE_CHILD;
}

#endif
