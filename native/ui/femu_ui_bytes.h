#ifndef FEMU_UI_BYTES_H
#define FEMU_UI_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_ui_console.h"
#include "femu_rtdb_rest.h"

#define FEMU_UI_ALNUM(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))
#define FEMU_UI_TOKEN(c) (FEMU_UI_ALNUM(c) || (c) == 33 || ((c) >= 35 && (c) <= 39) || (c) == 42 || (c) == 43 || \
                          (c) == 45 || (c) == 46 || ((c) >= 94 && (c) <= 96) || (c) == 124 || (c) == 126)
#define FEMU_UI_ID(c) (FEMU_UI_ALNUM(c) || (c) == 45 || (c) == 95 || (c) == 46 || (c) == 126 || (c) == 43 || (c) == 37)
#define FEMU_UI_CONTROL(c) ((c) < 32 || (c) == 127)

static inline int femu_ui_hex_value(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static inline bool femu_ui_alnum(uint8_t c)
  _ensures(return == FEMU_UI_ALNUM(c))
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static inline bool femu_ui_has_control_byte(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t j, j < len && FEMU_UI_CONTROL(s[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_UI_CONTROL(s[j])))
    _decreases(len - i)
  {
    if (s[i] < 0x20U || s[i] == 0x7FU) return true;
    i++;
  }
  return false;
}

static inline bool femu_ui_token_valid(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && _forall(size_t j, j < len ==> FEMU_UI_TOKEN(s[j]))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_UI_TOKEN(s[j])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!femu_ui_alnum(c) && c != '!' && c != '#' && c != '$' && c != '%' && c != '&' && c != 39U &&
        c != '*' && c != '+' && c != '-' && c != '.' && c != '^' && c != '_' && c != 96U && c != '|' && c != '~') return false;
    i++;
  }
  return true;
}

static inline bool femu_ui_ps_id(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= 255 && !(len == 1 && s[0] == 46) && !(len == 2 && s[0] == 46 && s[1] == 46) &&
                      _forall(size_t j, j < len ==> FEMU_UI_ID(s[j]))))
{
  if (len == 0U || len > 255U) return false;
  if (len == 1U && s[0] == '.') return false;
  if (len == 2U && s[0] == '.' && s[1] == '.') return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_UI_ID(s[j])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!femu_ui_alnum(c) && c != '-' && c != '_' && c != '.' && c != '~' && c != '+' && c != '%') return false;
    i++;
  }
  return true;
}

static inline bool femu_ui_header_value(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (_forall(size_t j, j < len ==> (s[j] == 9 || (s[j] >= 32 && s[j] <= 126)))))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] == 9 || (s[j] >= 32 && s[j] <= 126))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c != 9U && (c < 32U || c > 126U)) return false;
    i++;
  }
  return true;
}

static inline bool femu_ui_target_safe(_array const uint8_t *s, size_t len, bool query)
  _requires(len <= s._length)
  _ensures(return == (_forall(size_t j, j < len ==> (s[j] > 32 && s[j] != 127 && s[j] != 35 && (query || s[j] != 63)))))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] > 32 && s[j] != 127 && s[j] != 35 && (query || s[j] != 63))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!femu_ui_target_byte(c, query)) return false;
    i++;
  }
  return true;
}

static inline bool femu_ui_db_name(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && _forall(size_t j, j < len ==> ((s[j] >= 48 && s[j] <= 57) || (s[j] >= 97 && s[j] <= 122) || (j != 0 && s[j] == 45)))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> ((s[j] >= 48 && s[j] <= 57) || (s[j] >= 97 && s[j] <= 122) || (j != 0 && s[j] == 45))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!femu_rtdb_namespace_byte_ok(c, i == 0U) || (c >= 'A' && c <= 'Z')) return false;
    i++;
  }
  return true;
}

#undef FEMU_UI_CONTROL
#undef FEMU_UI_ID
#undef FEMU_UI_TOKEN
#undef FEMU_UI_ALNUM

#endif
