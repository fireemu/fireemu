#ifndef FEMU_AUTH_KEY_SCAN_H
#define FEMU_AUTH_KEY_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_AUTH_KEY_SPACE(c) ((c) == 32 || (c) == 9 || (c) == 10 || (c) == 13)

/* Secure Token skips exactly the four JSON whitespace bytes. */
static inline size_t femu_auth_key_skip(_array const uint8_t *text, size_t length)
  _requires(length <= text._length)
  _ensures(return <= length && (return < length ==> !FEMU_AUTH_KEY_SPACE(text[return])))
  _ensures(_forall(size_t j, j < return ==> FEMU_AUTH_KEY_SPACE(text[j])))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= text._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_AUTH_KEY_SPACE(text[j])))
    _decreases(length - i)
  {
    uint8_t byte = text[i];
    if (byte != 32U && byte != 9U && byte != 10U && byte != 13U) break;
    i++;
  }
  return i;
}

#define FEMU_AUTH_REFRESH_MARKER(s, n, i) \
  ((i) + 14 <= (n) && (s)[i] == 114 && (s)[(i) + 1] == 101 && (s)[(i) + 2] == 102 && (s)[(i) + 3] == 114 && \
   (s)[(i) + 4] == 101 && (s)[(i) + 5] == 115 && (s)[(i) + 6] == 104 && (s)[(i) + 7] == 95 && \
   (s)[(i) + 8] == 116 && (s)[(i) + 9] == 111 && (s)[(i) + 10] == 107 && (s)[(i) + 11] == 101 && \
   (s)[(i) + 12] == 110 && (s)[(i) + 13] == 61)

/* Match the raw form marker at the current byte, including a match ending exactly at the body limit. */
static inline bool femu_auth_key_marker(_array const uint8_t *s, size_t length, size_t i)
  _requires(i <= length && length <= s._length)
  _ensures(return == FEMU_AUTH_REFRESH_MARKER(s, length, i))
{
  if (length - i < 14U) return false;
  if (s[i] != 'r' || s[i + 1U] != 'e' || s[i + 2U] != 'f' || s[i + 3U] != 'r') return false;
  if (s[i + 4U] != 'e' || s[i + 5U] != 's' || s[i + 6U] != 'h' || s[i + 7U] != '_') return false;
  if (s[i + 8U] != 't' || s[i + 9U] != 'o' || s[i + 10U] != 'k' || s[i + 11U] != 'e') return false;
  return s[i + 12U] == 'n' && s[i + 13U] == '=';
}

/* The preflight selector deliberately searches the entire raw body for "refresh_token=". */
static inline bool femu_auth_key_refresh(_array const uint8_t *s, size_t length)
  _requires(length <= s._length)
  _ensures(return == _exists(size_t j, j < length && FEMU_AUTH_REFRESH_MARKER(s, length, j)))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_AUTH_REFRESH_MARKER(s, length, j)))
    _decreases(length - i)
  {
    if (femu_auth_key_marker(s, length, i)) return true;
    i++;
  }
  return false;
}

#undef FEMU_AUTH_REFRESH_MARKER
#undef FEMU_AUTH_KEY_SPACE
#endif
