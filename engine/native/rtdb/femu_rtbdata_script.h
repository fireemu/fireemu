#ifndef FEMU_RTBDATA_SCRIPT_H
#define FEMU_RTBDATA_SCRIPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Preserve a spare terminator and the existing doubling policy. A zero result means that no allocation is safe. */
static inline size_t rtbdata_script_capacity(size_t used, size_t add, size_t cap, size_t maximum)
  _requires(used <= cap && cap <= maximum)
  _ensures((_specint)used + (_specint)add < (_specint)cap ==> return == cap)
  _ensures((_specint)used + (_specint)add >= (_specint)cap ==>
           (_specint)return == (2 * ((_specint)used + (_specint)add + 1) <= (_specint)maximum ?
                                2 * ((_specint)used + (_specint)add + 1) : 0))
  _ensures(return == 0 || ((_specint)used + (_specint)add < (_specint)return && return <= maximum))
{
  if (add < cap - used) return cap;
  if (add >= maximum - used) return 0U;
  size_t need = used + add + 1U;
  if (need > maximum / 2U) return 0U;
  return need * 2U;
}

/* Paths are a parsed text or a sequence of literal keys. No payload address is formed on an invalid prefix. */
typedef enum {
  RTBDATA_PATH_INVALID,
  RTBDATA_PATH_TEXT,
  RTBDATA_PATH_KEY_LIST
} rtbdata_script_path_t;

static inline rtbdata_script_path_t rtbdata_script_path_kind(char tag, char separator)
  _ensures(return == (separator != 58 ? RTBDATA_PATH_INVALID :
                      (tag == 112 ? RTBDATA_PATH_TEXT : (tag == 107 ? RTBDATA_PATH_KEY_LIST : RTBDATA_PATH_INVALID))))
{
  if (separator != ':') return RTBDATA_PATH_INVALID;
  if (tag == 'p') return RTBDATA_PATH_TEXT;
  if (tag == 'k') return RTBDATA_PATH_KEY_LIST;
  return RTBDATA_PATH_INVALID;
}

/* The tree checks the path before the operation-specific arity, including for a malformed write. */
static inline bool rtbdata_script_tree_header(char op, char next, size_t columns, _out bool *path)
  _ensures(*path == (op == 87 || op == 67 || op == 85 || op == 71 || op == 72 || op == 73 || op == 75 ||
                     op == 66 || op == 90 || op == 70 || op == 86))
  _ensures(return == (op != 0 && next == 0 && (!*path || columns >= 2)))
{
  *path = op == 'W' || op == 'C' || op == 'U' || op == 'G' || op == 'H' || op == 'I' || op == 'K' ||
          op == 'B' || op == 'Z' || op == 'F' || op == 'V';
  return op != 0 && next == 0 && (!*path || columns >= 2U);
}

/* Each update has a relative path followed by its value, after the operation and base path. */
static inline bool rtbdata_script_update_pairs(size_t columns, _out size_t *pairs)
  _ensures(return == (columns >= 2 && columns % 2 == 0))
  _ensures(return ==> 2 * (_specint)*pairs + 2 == (_specint)columns)
  _ensures(!return ==> *pairs == 0)
{
  if (columns < 2U || columns % 2U != 0U) {
    *pairs = 0U;
    return false;
  }
  *pairs = (columns - 2U) / 2U;
  return true;
}

/* Quote and backslash have two-byte escapes. All other non-printable bytes use a four-byte hex escape. */
static inline size_t rtbdata_script_escape_width(uint8_t c)
  _ensures(return == (c == 34 || c == 92 ? 2 : (c < 32 || c > 126 ? 4 : 1)))
{
  if (c == '"' || c == '\\') return 2U;
  return c < 0x20U || c > 0x7EU ? 4U : 1U;
}

/* Only a complete hexadecimal escape consumes four bytes. A trailing backslash remains a literal. */
static inline uint8_t rtbdata_script_decode(uint8_t first, uint8_t second, int high, int low, _out size_t *width)
  _ensures(*width == (first != 92 || second == 0 ? 1 :
                      (second == 120 && high >= 0 && high < 16 && low >= 0 && low < 16 ? 4 : 2)))
  _ensures(return == (*width == 1 ? first : (*width == 2 ? second : high * 16 + low)))
{
  if (first != '\\' || second == 0U) {
    *width = 1U;
    return first;
  }
  if (second == 'x' && high >= 0 && high < 16 && low >= 0 && low < 16) {
    *width = 4U;
    return (uint8_t)(high * 16 + low);
  }
  *width = 2U;
  return second;
}

/* Render a byte using precisely two lowercase hexadecimal digits, with no terminator. */
static inline void rtbdata_script_hex_pair(uint8_t byte, _out char *high, _out char *low)
  _ensures(*high == (byte / 16 < 10 ? byte / 16 + 48 : byte / 16 + 87))
  _ensures(*low == (byte % 16 < 10 ? byte % 16 + 48 : byte % 16 + 87))
{
  unsigned h = byte / 16U;
  unsigned l = byte % 16U;
  *high = (char)(h < 10U ? h + 48U : h + 87U);
  *low = (char)(l < 10U ? l + 48U : l + 87U);
}

/* Decode a hex column. Invalid or incomplete pairs do not yield a partial byte. */
static inline bool rtbdata_script_hex_byte(int high, int low, _out uint8_t *byte)
  _ensures(return == (0 <= high && high <= 15 && 0 <= low && low <= 15))
  _ensures(*byte == (return ? high * 16 + low : 0))
{
  if (high < 0 || high > 15 || low < 0 || low > 15) {
    *byte = 0U;
    return false;
  }
  *byte = (uint8_t)(high * 16 + low);
  return true;
}

/* Pair a relative path column with exactly its following value. Both are below the column count. */
static inline size_t rtbdata_script_pair_at(size_t columns, size_t index, _out size_t *value)
  _ensures((columns < 2 || index >= (columns - 2) / 2) ==> (return == columns && *value == columns))
  _ensures((columns >= 2 && index < (columns - 2) / 2) ==>
           (return == 2 + 2 * (_specint)index && *value == return + 1 && *value < columns))
{
  if (columns < 2U || index >= (columns - 2U) / 2U) {
    *value = columns;
    return columns;
  }
  size_t path = 2U + 2U * index;
  *value = path + 1U;
  return path;
}

#endif
