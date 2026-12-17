#ifndef FEMU_GSON_SCAN_H
#define FEMU_GSON_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The scans of Gson's lenient reader (`femu_gson_reader.h`), each proved to stay in the text and to stop at the first
 * character that ends it. */

/* A character that may be part of a word without quotes: none of / \ ; # = { } [ ] : , space, tab, LF, FF and CR. */
#define FEMU_GSON_LITERAL(c) \
  ((c) != 47 && (c) != 92 && (c) != 59 && (c) != 35 && (c) != 61 && (c) != 123 && (c) != 125 && (c) != 91 && \
   (c) != 93 && (c) != 58 && (c) != 44 && (c) != 32 && (c) != 9 && (c) != 10 && (c) != 12 && (c) != 13)
#define FEMU_GSON_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* 16 stands for a character that is no hexadecimal digit. */
static inline uint32_t femu_gson_hex(uint8_t c)
  _ensures(return <= 16)
  _ensures((return == 16) == !((c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70)))
{
  if (c >= 48U && c <= 57U) return (uint32_t)c - 48U;
  if (c >= 97U && c <= 102U) return (uint32_t)c - 87U;
  if (c >= 65U && c <= 70U) return (uint32_t)c - 55U;
  return 16U;
}

static inline bool femu_gson_literal(uint8_t c)
  _ensures(return == FEMU_GSON_LITERAL(c))
{
  if (c == 47U || c == 92U || c == 59U || c == 35U || c == 61U) return false;
  if (c == 123U || c == 125U || c == 91U || c == 93U || c == 58U || c == 44U) return false;
  if (c == 32U || c == 9U || c == 10U) return false;
  return c != 12U && c != 13U;
}

static inline size_t femu_gson_word_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(_forall(size_t k, at <= k && k < return ==> FEMU_GSON_LITERAL(text[k])))
  _ensures(return < len ==> !FEMU_GSON_LITERAL(text[return]))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> FEMU_GSON_LITERAL(text[k])))
    _decreases(len - i)
  {
    bool literal = femu_gson_literal(text[i]);
    if (!literal) return i;
    i = i + 1U;
  }
  return len;
}

static inline size_t femu_gson_digits_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(_forall(size_t k, at <= k && k < return ==> FEMU_GSON_DIGIT(text[k])))
  _ensures(return < len ==> !FEMU_GSON_DIGIT(text[return]))
  _ensures(return > at ==> FEMU_GSON_DIGIT(text[at]) && FEMU_GSON_DIGIT(text[return - 1]))
{
  size_t i = at;
  while (i < len && FEMU_GSON_DIGIT(text[i]))
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> FEMU_GSON_DIGIT(text[k])))
    _invariant(i > at ==> FEMU_GSON_DIGIT(text[at]) && FEMU_GSON_DIGIT(text[i - 1]))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

/* The position of the first end of a block comment at or after `at`, or `len` when there is none. */
static inline size_t femu_gson_comment_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return == len || (return >= at && return + 1 < len && text[return] == 42 && text[return + 1] == 47))
  _ensures(_forall(size_t k, at <= k && k < return && k + 1 < len ==> !(text[k] == 42 && text[k + 1] == 47)))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i && k + 1 < len ==> !(text[k] == 42 && text[k + 1] == 47)))
    _decreases(len - i)
  {
    if (len - i > 1U && text[i] == 42U && text[i + 1U] == 47U) return i;
    i = i + 1U;
  }
  return len;
}

/* After the first LF or CR at or after `at`, or `len`. */
static inline size_t femu_gson_line_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(at < len ==> return > at)
  _ensures(_forall(size_t k, at <= k && k + 1 < return ==> text[k] != 10 && text[k] != 13))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> text[k] != 10 && text[k] != 13))
    _decreases(len - i)
  {
    if (text[i] == 10U || text[i] == 13U) return i + 1U;
    i = i + 1U;
  }
  return len;
}

/* Where the line that holds `to` begins, looking back no further than `from`. */
static inline size_t femu_gson_line_start(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length)
  _ensures(return >= from && return <= to)
  _ensures(return == from || text[return - 1] == 10)
  _ensures(_forall(size_t k, return <= k && k < to ==> text[k] != 10))
{
  size_t i = to;
  while (i > from)
    _invariant(i >= from && i <= to && to <= text._length)
    _invariant(_forall(size_t k, i <= k && k < to ==> text[k] != 10))
    _decreases(i)
  {
    if (text[i - 1U] == 10U) return i;
    i = i - 1U;
  }
  return from;
}

static inline size_t femu_gson_newlines(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length)
  _ensures(return <= to - from)
  _ensures(return == 0 ==> _forall(size_t k, from <= k && k < to ==> text[k] != 10))
{
  size_t count = 0U;
  size_t i = from;
  while (i < to)
    _invariant(i >= from && i <= to && count <= i - from && to <= text._length)
    _invariant(count == 0 ==> _forall(size_t k, from <= k && k < i ==> text[k] != 10))
    _decreases(to - i)
  {
    if (text[i] == 10U) count = count + 1U;
    i = i + 1U;
  }
  return count;
}

/* Java counts UTF-16 units: one for each character, and two outside the basic plane. */
static inline size_t femu_gson_units(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length && to <= 2048)
  _ensures(return <= 2 * (to - from))
  _ensures(_forall(size_t k, from <= k && k < to ==> text[k] < 128) ==> return == to - from)
{
  size_t units = 0U;
  size_t i = from;
  while (i < to)
    _invariant(i >= from && i <= to && units <= 2 * (i - from) && to <= text._length && to <= 2048)
    _invariant(_forall(size_t k, from <= k && k < i ==> text[k] < 128) ==> units == i - from)
    _decreases(to - i)
  {
    if (text[i] < 128U || text[i] >= 192U) units = units + (text[i] >= 240U ? 2U : 1U);
    i = i + 1U;
  }
  return units;
}

/* Bytes of the UTF-8 character at `at`. A character that the text cuts off ends with it. */
static inline size_t femu_gson_width(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at < len)
  _ensures(return >= 1 && return <= 4 && return <= len - at)
  _ensures(text[at] < 128 ==> return == 1)
{
  uint8_t c = text[at];
  size_t width = c < 128U ? 1U : c < 224U ? 2U : c < 240U ? 3U : 4U;
  return width < len - at ? width : len - at;
}

/* The letter after the backslash that Gson writes for a character, or 0 when it has none. */
static inline uint8_t femu_gson_short_escape(uint8_t c)
  _ensures((return == 0) == (c != 8 && c != 9 && c != 10 && c != 12 && c != 13 && c != 34 && c != 92))
  _ensures((c == 34 || c == 92) ==> return == c)
{
  if (c == 8U) return 98U;
  if (c == 9U) return 116U;
  if (c == 10U) return 110U;
  if (c == 12U) return 102U;
  if (c == 13U) return 114U;
  return c == 34U || c == 92U ? c : 0U;
}

/* What an escape other than \u stands for: `c` follows the backslash. 0 when there is no such escape. */
static inline uint8_t femu_gson_unescape(uint8_t c)
  _ensures((c == 10 || c == 34 || c == 39 || c == 47 || c == 92) ==> return == c)
  _ensures((c == 98 ==> return == 8) && (c == 102 ==> return == 12) && (c == 110 ==> return == 10))
  _ensures((c == 114 ==> return == 13) && (c == 116 ==> return == 9))
  _ensures((c != 10 && c != 34 && c != 39 && c != 47 && c != 92 && c != 98 && c != 102 && c != 110 && c != 114 && c != 116) ==> return == 0)
{
  if (c == 98U) return 8U;
  if (c == 102U) return 12U;
  if (c == 110U) return 10U;
  if (c == 114U) return 13U;
  if (c == 116U) return 9U;
  return c == 10U || c == 34U || c == 39U || c == 47U || c == 92U ? c : 0U;
}

/* Writes a character as UTF-8. A surrogate takes three bytes: the reader refuses one that stays alone. */
static inline size_t femu_gson_encode(uint32_t code, _array uint8_t *out)
  _requires(code <= 0x10FFFF && out._length == 4)
  _preserves_value(out._length)
  _ensures(return == (code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4))
  _ensures(code < 0x80 ==> out[0] == code)
{
  if (code < 0x80U) {
    out[0] = (uint8_t)code;
    return 1U;
  }
  if (code < 0x800U) {
    out[0] = (uint8_t)(0xC0U + code / 64U);
    out[1] = (uint8_t)(0x80U + code % 64U);
    return 2U;
  }
  if (code < 0x10000U) {
    out[0] = (uint8_t)(0xE0U + code / 4096U);
    out[1] = (uint8_t)(0x80U + code / 64U % 64U);
    out[2] = (uint8_t)(0x80U + code % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + code / 262144U);
  out[1] = (uint8_t)(0x80U + code / 4096U % 64U);
  out[2] = (uint8_t)(0x80U + code / 64U % 64U);
  out[3] = (uint8_t)(0x80U + code % 64U);
  return 4U;
}

/* Whether `c` is the lower-case `letter`, in either case. */
#define FEMU_GSON_LETTER(c, letter) ((c) == (letter) || (c) == (letter) - 32)

/* 1 for true, 2 for false and 3 for null, in any case. 0 for any other word. */
static inline uint32_t femu_gson_keyword(_array const uint8_t *word, size_t len)
  _requires(word._length == len)
  _ensures((return == 1) == (len == 4 && FEMU_GSON_LETTER(word[0], 116) && FEMU_GSON_LETTER(word[1], 114) &&
                             FEMU_GSON_LETTER(word[2], 117) && FEMU_GSON_LETTER(word[3], 101)))
  _ensures((return == 2) == (len == 5 && FEMU_GSON_LETTER(word[0], 102) && FEMU_GSON_LETTER(word[1], 97) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 115) && FEMU_GSON_LETTER(word[4], 101)))
  _ensures((return == 3) == (len == 4 && FEMU_GSON_LETTER(word[0], 110) && FEMU_GSON_LETTER(word[1], 117) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 108)))
  _ensures(return <= 3)
{
  if (len == 5U) {
    if (FEMU_GSON_LETTER(word[0], 102U) && FEMU_GSON_LETTER(word[1], 97U) && FEMU_GSON_LETTER(word[2], 108U) &&
        FEMU_GSON_LETTER(word[3], 115U) && FEMU_GSON_LETTER(word[4], 101U)) return 2U;
    return 0U;
  }
  if (len != 4U) return 0U;
  if (FEMU_GSON_LETTER(word[0], 116U) && FEMU_GSON_LETTER(word[1], 114U) && FEMU_GSON_LETTER(word[2], 117U) &&
      FEMU_GSON_LETTER(word[3], 101U)) return 1U;
  if (FEMU_GSON_LETTER(word[0], 110U) && FEMU_GSON_LETTER(word[1], 117U) && FEMU_GSON_LETTER(word[2], 108U) &&
      FEMU_GSON_LETTER(word[3], 108U)) return 3U;
  return 0U;
}

/* DEL, the C0 controls other than tab, LF and CR, and the first byte of a C1 control: not for a message or a log. */
#define FEMU_GSON_CONTROL(c) (((c) < 32 && (c) != 9 && (c) != 10 && (c) != 13) || (c) == 127)
#define FEMU_GSON_C1(first, second) ((first) == 194 && (second) >= 128 && (second) < 160)

static inline bool femu_gson_control(uint8_t c)
  _ensures(return == FEMU_GSON_CONTROL(c))
{
  if (c == 127U) return true;
  return c < 32U && c != 9U && c != 10U && c != 13U;
}

/* The first control character, or `len`. */
static inline size_t femu_gson_control_at(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures(_forall(size_t k, k < return ==> !FEMU_GSON_CONTROL(text[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && text._length == len)
    _invariant(_forall(size_t k, k < i ==> !FEMU_GSON_CONTROL(text[k])))
    _decreases(len - i)
  {
    bool control = femu_gson_control(text[i]);
    if (control) return i;
    i = i + 1U;
  }
  return len;
}

/* The first C1 control character, or `len`. */
static inline size_t femu_gson_c1_at(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures(_forall(size_t k, k < return && k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && text._length == len)
    _invariant(_forall(size_t k, k < i && k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
    _decreases(len - i)
  {
    if (len - i > 1U && text[i] == 194U && text[i + 1U] >= 128U && text[i + 1U] < 160U) return i;
    i = i + 1U;
  }
  return len;
}

static inline bool femu_gson_printable(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return ==> _forall(size_t k, k < len ==> !FEMU_GSON_CONTROL(text[k])))
  _ensures(return ==> _forall(size_t k, k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
{
  size_t control = femu_gson_control_at(text, len);
  size_t c1 = femu_gson_c1_at(text, len);
  return control == len && c1 == len;
}

/* Whether the whole word is a JSON number. */
static inline bool femu_gson_number(_array const uint8_t *word, size_t len)
  _requires(word._length == len)
  _ensures(return ==> len > 0 && FEMU_GSON_DIGIT(word[len - 1]))
  _ensures(return ==> word[0] == 45 || FEMU_GSON_DIGIT(word[0]))
  _ensures(return && len > 1 && word[0] == 48 ==> !FEMU_GSON_DIGIT(word[1]))
{
  if (len == 0U) return false;
  size_t whole = word[0] == 45U ? 1U : 0U;
  size_t whole_end = femu_gson_digits_end(word, len, whole);
  if (whole_end == whole) return false;
  if (word[whole] == 48U && whole_end - whole > 1U) return false;
  if (whole_end == len) return true;
  size_t exponent = whole_end;
  if (word[whole_end] == 46U) {
    size_t fraction = whole_end + 1U;
    size_t fraction_end = femu_gson_digits_end(word, len, fraction);
    if (fraction_end == fraction) return false;
    if (fraction_end == len) return true;
    exponent = fraction_end;
  }
  if (word[exponent] != 69U && word[exponent] != 101U) return false;
  size_t power = exponent + 1U;
  if (power == len) return false;
  if (word[power] == 43U || word[power] == 45U) power = power + 1U;
  size_t power_end = femu_gson_digits_end(word, len, power);
  return power_end != power && power_end == len;
}

#endif
