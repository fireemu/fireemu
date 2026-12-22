#ifndef FEMU_RTBDATA_RENDER_H
#define FEMU_RTBDATA_RENDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Write the entire JSON literal, with no trailing terminator in the byte stream. */
static inline size_t rtbdata_json_literal(bool is_null, bool value, _array char *word)
  _requires(word._length == 5)
  _ensures(return == (is_null || value ? 4 : 5))
  _ensures(is_null ==> (word[0] == 110 && word[1] == 117 && word[2] == 108 && word[3] == 108))
  _ensures(!is_null && value ==> (word[0] == 116 && word[1] == 114 && word[2] == 117 && word[3] == 101))
  _ensures(!is_null && !value ==> (word[0] == 102 && word[1] == 97 && word[2] == 108 &&
                                  word[3] == 115 && word[4] == 101))
{
  if (is_null) {
    word[0] = 'n';
    word[1] = 'u';
    word[2] = 'l';
    word[3] = 'l';
    return 4U;
  }
  if (value) {
    word[0] = 't';
    word[1] = 'r';
    word[2] = 'u';
    word[3] = 'e';
    return 4U;
  }
  word[0] = 'f';
  word[1] = 'a';
  word[2] = 'l';
  word[3] = 's';
  word[4] = 'e';
  return 5U;
}

/* Zero means that this byte stays in the current unescaped span. */
static inline size_t rtbdata_json_escape(uint8_t c, _array char *escape)
  _requires(escape._length == 6)
  _ensures(return == ((c == 34 || c == 92 || c == 8 || c == 12 || c == 10 || c == 13 || c == 9) ? 2 :
                      (c < 32 ? 6 : 0)))
  _ensures(return > 0 ==> escape[0] == 92)
  _ensures(return == 2 ==> escape[1] == (c == 8 ? 98 : (c == 12 ? 102 : (c == 10 ? 110 :
                                            (c == 13 ? 114 : (c == 9 ? 116 : c))))))
  _ensures(return == 6 ==> (escape[1] == 117 && escape[2] == 48 && escape[3] == 48 &&
                             escape[4] == c / 16 + 48 &&
                             escape[5] == (c % 16 < 10 ? c % 16 + 48 : c % 16 + 87)))
{
  if (c >= 32U && c != '"' && c != '\\') return 0U;
  escape[0] = '\\';
  if (c == '"' || c == '\\') escape[1] = (char)c;
  else if (c == 8U) escape[1] = 'b';
  else if (c == 12U) escape[1] = 'f';
  else if (c == 10U) escape[1] = 'n';
  else if (c == 13U) escape[1] = 'r';
  else if (c == 9U) escape[1] = 't';
  else {
    escape[1] = 'u';
    escape[2] = '0';
    escape[3] = '0';
    escape[4] = (char)(c / 16U + 48U);
    unsigned low = c % 16U;
    escape[5] = (char)(low < 10U ? low + 48U : low + 87U);
    return 6U;
  }
  return 2U;
}

/* The opener emits an entire empty array or empty pretty object. A compact object always closes separately. */
static inline size_t rtbdata_render_open(bool object, bool pretty, size_t count, _array char *out)
  _requires(out._length == 3)
  _ensures(out[0] == (object ? 123 : 91))
  _ensures(return == (count == 0 && (!object || pretty) ? (pretty ? 3 : 2) : (!object && pretty ? 2 : 1)))
  _ensures(return >= 2 ==> out[1] == (pretty ? 32 : (object ? 125 : 93)))
  _ensures(return == 3 ==> out[2] == (object ? 125 : 93))
{
  out[0] = object ? '{' : '[';
  if (count == 0U && (!object || pretty)) {
    char close = object ? '}' : ']';
    if (!pretty) {
      out[1] = close;
      return 2U;
    }
    out[1] = ' ';
    out[2] = close;
    return 3U;
  }
  if (!object && pretty) {
    out[1] = ' ';
    return 2U;
  }
  return 1U;
}

/* A pretty object starts every member on a new line. Array elements stay on one line. */
static inline size_t rtbdata_render_separator(bool object, bool pretty, size_t index, _array char *out)
  _requires(out._length == 2)
  _ensures(return == (index > 0 ? (pretty ? 2 : 1) : (object && pretty ? 1 : 0)))
  _ensures(index > 0 ==> out[0] == 44)
  _ensures(index == 0 && object && pretty ==> out[0] == 10)
  _ensures(return == 2 ==> out[1] == (object ? 10 : 32))
{
  if (index == 0U) {
    if (!object || !pretty) return 0U;
    out[0] = '\n';
    return 1U;
  }
  out[0] = ',';
  if (!pretty) return 1U;
  out[1] = object ? '\n' : ' ';
  return 2U;
}

/* Grow the stack only when another object's members would exhaust it. Zero on growth failure. */
static inline size_t rtbdata_render_capacity(size_t used, size_t count, size_t cap, size_t maximum)
  _requires(used <= cap && cap <= maximum)
  _ensures((_specint)used + (_specint)count <= (_specint)cap ==> return == cap)
  _ensures((_specint)used + (_specint)count > (_specint)cap ==>
           (_specint)return == (2 * ((_specint)used + (_specint)count) <= (_specint)maximum ?
                                2 * ((_specint)used + (_specint)count) : 0))
  _ensures(return == 0 || ((_specint)used + (_specint)count <= (_specint)return && return <= maximum))
{
  if (count <= cap - used) return cap;
  if (count > maximum - used) return 0U;
  size_t needed = used + count;
  if (needed > maximum / 2U) return 0U;
  return 2U * needed;
}

#endif
