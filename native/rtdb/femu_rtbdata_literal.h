#ifndef FEMU_RTBDATA_LITERAL_H
#define FEMU_RTBDATA_LITERAL_H

#include <string.h>
#include "femu_rtbdata_reader.h"
#include "femu_rtdb_json_scan.h"

/* Match exactly one literal at the current position. A partial match consumes no bytes. */
static inline bool expect(_array const uint8_t *text, size_t len, size_t *cursor,
                          _array const uint8_t *literal, size_t n)
  _requires(text._length == len && *cursor <= len && literal._length == n)
  _ensures(return == ((_specint)_old(*cursor) + n <= len &&
                      _forall(size_t j, j < n ==> text[_old(*cursor) + j] == literal[j])))
  _ensures(*cursor == (return ? (_specint)_old(*cursor) + n : _old(*cursor)) && *cursor <= len)
{
  size_t at = *cursor;
  if (n > len - at) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && literal._length == n && text._length == len && at == _old(*cursor) && *cursor == at)
    _invariant((_specint)at + n <= len)
    _invariant(_forall(size_t j, j < i ==> text[at + j] == literal[j]))
    _decreases(n - i)
  {
    if (text[at + i] != literal[i]) return false;
    i++;
  }
  *cursor = at + n;
  return true;
}

typedef enum {
  RTB_STRING_END,
  RTB_STRING_CLOSE,
  RTB_STRING_ESCAPE,
  RTB_STRING_RAW
} rtbdata_string_step_t;

/* Only the closing quote and a backslash advance here. The UTF-8 decoder needs the leading byte untouched. */
static inline rtbdata_string_step_t rtbdata_string_step(_array const uint8_t *text, size_t len, size_t *cursor)
  _requires(text._length == len && *cursor <= len)
  _ensures(return == (_old(*cursor) == len ? RTB_STRING_END :
                      (text[_old(*cursor)] == 34 ? RTB_STRING_CLOSE :
                       (text[_old(*cursor)] == 92 ? RTB_STRING_ESCAPE : RTB_STRING_RAW))))
  _ensures(*cursor <= len && *cursor == (_specint)_old(*cursor) +
           ((return == RTB_STRING_CLOSE || return == RTB_STRING_ESCAPE) ? 1 : 0))
  _ensures(return == RTB_STRING_RAW ==> *cursor < len)
{
  size_t pos = *cursor;
  if (pos == len) return RTB_STRING_END;
  uint8_t c = text[pos];
  if (c != 34U && c != 92U) return RTB_STRING_RAW;
  *cursor = pos + 1U;
  return c == 34U ? RTB_STRING_CLOSE : RTB_STRING_ESCAPE;
}

/* Resolve the scanner result and update the replacement flag only for an accepted lone surrogate. */
static inline bool read_escape(int kind, uint32_t decoded, uint32_t policy, bool key, rtbdata_location_t location,
                               uint32_t substitute, bool *replaced, _out uint32_t *cp)
  _requires(policy <= 3)
  _ensures(return == (kind == 1 || (kind == 2 && policy != 0 && !(policy == 1 && key) &&
                                   !(policy == 3 && location == RTB_LOC_AUTHVAR))))
  _ensures(*replaced == (_old(*replaced) || (return && kind == 2)))
  _ensures(!return ==> *cp == 0)
  _ensures(kind == 1 ==> *cp == decoded)
  _ensures(return && kind == 2 ==> *cp == (policy == 3 ? ((key || location == RTB_LOC_PATH) ? 0 : 63) : substitute))
{
  *cp = 0U;
  if (kind == FEMU_RTDB_JSON_ESCAPE_CHAR) {
    *cp = decoded;
    return true;
  }
  if (kind != FEMU_RTDB_JSON_ESCAPE_LONE) return false;
  if (!femu_rtdb_json_lone_action(policy, key, location == RTB_LOC_AUTHVAR, location == RTB_LOC_PATH, substitute, cp)) {
    return false;
  }
  *replaced = true;
  return true;
}

/* Append the complete encoded scalar or leave the string and its position unchanged. */
static inline bool rtbdata_string_append(_array uint8_t *bytes, size_t cap, size_t *used,
                                         _array const uint8_t *encoded, size_t width)
  _requires(bytes._length == cap && *used <= cap && width <= encoded._length)
  _ensures(return == ((_specint)_old(*used) + width <= cap))
  _ensures(bytes._length == cap && *used <= cap && *used == (_specint)_old(*used) + (return ? width : 0))
  _ensures(return ==> _forall(size_t j, j < width ==> bytes[_old(*used) + j] == encoded[j]))
  _ensures(_forall(size_t j, ((j < _old(*used) || *used <= j) && j < cap) ==> bytes[j] == _old(bytes[j])))
{
  size_t start = *used;
  if (width > cap - start) return false;
  for (size_t i = 0U; i < width; i++)
    _invariant(i <= width && start == _old(*used) && *used == start && start <= cap && width <= cap - start && bytes._length == cap && width <= encoded._length)
    _invariant(_forall(size_t j, j < i ==> bytes[start + j] == encoded[j]))
    _invariant(_forall(size_t j, ((j < start || start + i <= j) && j < cap) ==> bytes[j] == _old(bytes[j])))
    _decreases(width - i)
  {
    bytes[start + i] = encoded[i];
  }
  *used = start + width;
  return true;
}

#endif
