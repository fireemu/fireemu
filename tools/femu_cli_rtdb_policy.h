#ifndef FEMU_CLI_RTDB_POLICY_H
#define FEMU_CLI_RTDB_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_rtdb_server_value.h"

/* The oracle strips every trailing CR and LF, including repeated line endings. */
static inline size_t rtdb_line_end(_array const uint8_t *line, size_t len)
  _requires(len <= line._length)
  _ensures(return <= len)
  _ensures(return == 0 || (line[return - 1] != 10 && line[return - 1] != 13))
  _ensures(_forall(size_t j, return <= j && j < len ==> line[j] == 10 || line[j] == 13))
{
  size_t pos = len;
  while (pos > 0)
    _invariant(pos <= len && len <= line._length)
    _invariant(_forall(size_t j, pos <= j && j < len ==> line[j] == 10 || line[j] == 13))
    _decreases(pos)
  {
    uint8_t byte = line[pos - 1];
    if (byte != '\n' && byte != '\r') return pos;
    --pos;
  }
  return 0;
}

/* An operation is exactly one byte. D has a column per path, bounded by the 63 path slots. */
static inline uint8_t rtdb_oracle_operation(uint8_t op, size_t width, size_t columns)
  _ensures(return == ((width == 1 && ((op == 80 && columns == 2) ||
                       ((op == 75 || op == 74 || op == 78 || op == 82) && columns == 3) ||
                       ((op == 71 || op == 83) && columns == 5) ||
                       (op == 68 && columns >= 2 && columns <= 64))) ? op : 0))
  _ensures(return == 68 ==> columns >= 2 && columns - 1 <= 63)
{
  if (width != 1) return 0;
  if (op == 'P' && columns == 2) return op;
  if ((op == 'K' || op == 'J' || op == 'N' || op == 'R') && columns == 3) return op;
  if ((op == 'G' || op == 'S') && columns == 5) return op;
  if (op == 'D' && columns >= 2 && columns <= 64) return op;
  return 0;
}

/* The default also covers the explicit number tag 'v'. */
static inline femu_rtdb_json_kind_t rtdb_kind_letter(uint8_t c)
  _ensures(return == (c == 110 ? 0 : (c == 98 ? 1 : (c == 116 ? 3 : (c == 97 ? 4 : (c == 111 ? 5 : 2))))))
{
  if (c == 'n') return FEMU_RTDB_JSON_NULL;
  if (c == 'b') return FEMU_RTDB_JSON_BOOL;
  if (c == 't') return FEMU_RTDB_JSON_STRING;
  if (c == 'a') return FEMU_RTDB_JSON_ARRAY;
  if (c == 'o') return FEMU_RTDB_JSON_OBJECT;
  return FEMU_RTDB_JSON_NUMBER;
}

/* An integer uses decimal digits. A double uses its raw bits in hexadecimal. */
static inline uint32_t rtdb_number_radix(uint8_t tag, uint8_t separator)
  _ensures(return == (separator != 58 ? 0 : (tag == 105 ? 10 : (tag == 100 ? 16 : 0))))
{
  if (separator != ':') return 0;
  if (tag == 'i') return 10;
  if (tag == 'd') return 16;
  return 0;
}

/* After the member count a colon is required. '-' means absent, 'v' carries a number, and all other letters name a kind. */
static inline uint32_t rtdb_increment_form(uint8_t separator, uint8_t tag)
  _ensures(return == (separator != 58 ? 0 : (tag == 45 ? 1 : (tag == 118 ? 3 : 2))))
{
  if (separator != ':') return 0;
  if (tag == '-') return 1;
  return tag == 'v' ? 3 : 2;
}

/* Keep one spare byte even for empty input. The decoder rejects odd lengths. */
static inline size_t rtdb_hex_capacity(size_t digits)
  _ensures(return == digits / 2 + 1)
  _ensures(return > 0 && (return - 1) * 2 <= digits && digits < return * 2)
{
  return digits / 2U + 1U;
}

/* -1 rejects malformed flags. Only the one-byte string "1" enables case folding. */
static inline int32_t rtdb_case_option(_array const uint8_t *flag, size_t len)
  _requires(len <= flag._length)
  _ensures(return == (len != 1 ? -1 : (flag[0] == 48 ? 0 : (flag[0] == 49 ? 1 : -1))))
{
  if (len != 1) return -1;
  if (flag[0] == '0') return 0;
  return flag[0] == '1' ? 1 : -1;
}

/* Distinguish loader failure (0) from acceptance (1) and a diagnostic that must be rendered (2). */
static inline uint32_t rtdb_rules_result(bool loaded, bool valid)
  _ensures(return == (!loaded ? 0 : (valid ? 1 : 2)))
{
  if (!loaded) return 0;
  return valid ? 1 : 2;
}

/* snprintf returns the length it wanted to write. Only a complete prefix is readable. */
static inline size_t rtdb_rules_prefix_len(int32_t reported, size_t capacity)
  _ensures(return == (reported > 0 && reported < capacity ? reported : 0))
  _ensures(return == 0 || return < capacity)
{
  uint64_t room = (uint64_t)capacity;
  if (reported <= 0 || (uint64_t)reported >= room) return 0;
  return (size_t)reported;
}
#endif
