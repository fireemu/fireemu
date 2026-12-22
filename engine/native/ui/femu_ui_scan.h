#ifndef FEMU_UI_SCAN_H
#define FEMU_UI_SCAN_H

#include "femu_ui_bytes.h"

/* The first delimiter, or the full length of the remaining input. */
static inline size_t femu_ui_find_byte(_array const uint8_t *s, size_t len, uint8_t delimiter)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> s[return] == delimiter)
  _ensures(_forall(size_t j, j < return ==> s[j] != delimiter))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != delimiter))
    _decreases(len - i)
  {
    if (s[i] == delimiter) return i;
    i++;
  }
  return i;
}

#define FEMU_UI_SEP(c) ((c) == 32 || (c) == 9 || (c) == 44)
#define FEMU_UI_OWS(c) ((c) == 32 || (c) == 9)

/* A Connection field can contain empty list elements. */
static inline size_t femu_ui_token_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> !FEMU_UI_SEP(s[return]))
  _ensures(_forall(size_t j, j < return ==> FEMU_UI_SEP(s[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_UI_SEP(s[j])))
    _decreases(len - i)
  {
    if (s[i] != ' ' && s[i] != '\t' && s[i] != ',') return i;
    i++;
  }
  return i;
}

static inline size_t femu_ui_trim_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> !FEMU_UI_OWS(s[return - 1]))
  _ensures(_forall(size_t j, return <= j && j < len ==> FEMU_UI_OWS(s[j])))
{
  size_t end = len;
  while (end > 0U)
    _invariant(end <= len && len <= s._length)
    _invariant(_forall(size_t j, end <= j && j < len ==> FEMU_UI_OWS(s[j])))
    _decreases(end)
  {
    if (s[end - 1U] != ' ' && s[end - 1U] != '\t') return end;
    end--;
  }
  return end;
}

#define FEMU_UI_HOST_BYTE(c) ((c) > 32 && (c) != 127 && (c) != 47 && (c) != 63 && (c) != 35)

/* This only checks the authority syntax needed before constructing the origin. */
static inline bool femu_ui_host_bytes(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= 261 && _forall(size_t j, j < len ==> FEMU_UI_HOST_BYTE(s[j]))))
{
  if (len == 0U || len > 253U + 8U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_UI_HOST_BYTE(s[j])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == '/' || c == '?' || c == '#' || c <= 0x20U || c == 0x7FU) return false;
    i++;
  }
  return true;
}

#define FEMU_UI_NIBBLE(c) (((c) >= 48 && (c) <= 57) ? (c) - 48 : (((c) >= 97 && (c) <= 102) ? (c) - 87 : (((c) >= 65 && (c) <= 70) ? (c) - 55 : -1)))
#define FEMU_UI_ESCAPED(s, n) ((n) >= 3 && s[0] == 37 && FEMU_UI_NIBBLE(s[1]) >= 0 && FEMU_UI_NIBBLE(s[2]) >= 0)

/* Both paths and query values preserve a literal plus and malformed percent sequences. */
static inline uint8_t femu_ui_decode_byte(_array const uint8_t *s, size_t len, _out size_t *width)
  _requires(len > 0 && len <= s._length)
  _ensures(*width <= len)
  _ensures(*width == (FEMU_UI_ESCAPED(s, len) ? 3 : 1))
  _ensures(*width == 1 ==> return == s[0])
  _ensures(*width == 3 ==> return == FEMU_UI_NIBBLE(s[1]) * 16 + FEMU_UI_NIBBLE(s[2]))
{
  if (s[0] == '%' && len >= 3U) {
    int high = femu_ui_hex_value(s[1]);
    int low = femu_ui_hex_value(s[2]);
    if (high >= 0 && low >= 0) {
      *width = 3U;
      return (uint8_t)(high * 16 + low);
    }
  }
  *width = 1U;
  return s[0];
}

#undef FEMU_UI_ESCAPED
#undef FEMU_UI_NIBBLE
#undef FEMU_UI_HOST_BYTE
#undef FEMU_UI_OWS
#undef FEMU_UI_SEP

#endif
