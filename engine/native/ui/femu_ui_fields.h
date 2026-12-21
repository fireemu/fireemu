#ifndef FEMU_UI_FIELDS_H
#define FEMU_UI_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define UI_ALERT_TEXT(s,j,n) (s[j] >= 32 && s[j] <= 126)

static inline bool femu_ui_alert_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_ALERT_TEXT(s,j,n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> UI_ALERT_TEXT(s,j,n)))
    _decreases(n - i)
  {
    if (!UI_ALERT_TEXT(s,i,n)) return false;
    i++;
  }
  return true;
}

#undef UI_ALERT_TEXT

#define UI_BEARER_TEXT(s,j,n) (s[j] == 9 || (s[j] >= 32 && s[j] <= 126))

static inline bool femu_ui_bearer_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_BEARER_TEXT(s,j,n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> UI_BEARER_TEXT(s,j,n)))
    _decreases(n - i)
  {
    if (!UI_BEARER_TEXT(s,i,n)) return false;
    i++;
  }
  return true;
}

#undef UI_BEARER_TEXT

#define UI_DATABASE_PATH(s,j,n) (s[j] != 46 && s[j] != 35 && s[j] != 36 && s[j] != 91 && s[j] != 93 && (j == 0 || !((s[j] == 47 && s[j-1] == 47) || (s[j-1] == 194 && s[j] >= 128 && s[j] <= 159))))

static inline bool femu_ui_database_path(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_DATABASE_PATH(s,j,n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> UI_DATABASE_PATH(s,j,n)))
    _decreases(n - i)
  {
    if (!UI_DATABASE_PATH(s,i,n)) return false;
    i++;
  }
  return true;
}

#undef UI_DATABASE_PATH

#define UI_HEX(x) (((x) >= 48 && (x) <= 57) || ((x) >= 65 && (x) <= 70) || ((x) >= 97 && (x) <= 102))
#define UI_ESCAPES_VALID(s,j,n) (s[j] != 37 || (n - j >= 3 && UI_HEX(s[j+1]) && UI_HEX(s[j+2])))

static inline bool femu_ui_escapes_valid(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_ESCAPES_VALID(s,j,n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> UI_ESCAPES_VALID(s,j,n)))
    _decreases(n - i)
  {
    if (!UI_ESCAPES_VALID(s,i,n)) return false;
    i++;
  }
  return true;
}

#undef UI_ESCAPES_VALID

#undef UI_HEX

#define UI_REASON_TEXT(s,j,n) (s[j] >= 32 && s[j] != 127)

static inline bool femu_ui_reason_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> UI_REASON_TEXT(s,j,n)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> UI_REASON_TEXT(s,j,n)))
    _decreases(n - i)
  {
    if (!UI_REASON_TEXT(s,i,n)) return false;
    i++;
  }
  return true;
}

#undef UI_REASON_TEXT

#endif
