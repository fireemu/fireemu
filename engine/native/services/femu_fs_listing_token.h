#ifndef FEMU_FS_LISTING_TOKEN_H
#define FEMU_FS_LISTING_TOKEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A listing token is the base64url encoding of an identity, a document or collection name, and optionally a second base64url string carrying a protobuf cursor. */
static inline bool femu_fs_listing_token_size(size_t length)
  _ensures(return == (length > 0 && length <= 16384))
{
  return length != 0U && length <= 16384U;
}

/* The encoded limit is only a pre-check. The decoded cursor must fit in 1536 bytes. */
static inline bool femu_fs_listing_cursor_size(bool allowed, bool encoded, size_t length)
  _ensures(return == (allowed && length > 0 && length <= (encoded ? 3072 : 1536)))
{
  if (!allowed || length == 0U) return false;
  return encoded ? length <= 3072U : length <= 1536U;
}

#define FEMU_FS_LIST_HEX(c) (((c) >= 48 && (c) <= 57) || ((c) >= 97 && (c) <= 102))

/* A plausible token from another listing still gets the foreign-token diagnostic. Its name and order values do not participate in this test. */
static inline bool femu_fs_listing_token_frame(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 17 && s[16] == 10 && _forall(size_t j, j < 16 ==> FEMU_FS_LIST_HEX(s[j]))))
{
  if (n <= 17U || s[16] != 10U) return false;
  size_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && n > 17 && n <= s._length && s[16] == 10)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_LIST_HEX(s[j])))
    _decreases(16 - i)
  {
    uint8_t ch = s[i];
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    i++;
  }
  return true;
}

#define FEMU_FS_LIST_TEXT(c) ((c) >= 32 && (c) != 127)

/* Stop at the first control byte, including the optional newline between name and cursor. */
static inline size_t femu_fs_listing_text_end(_array const uint8_t *s, size_t start, size_t n)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_FS_LIST_TEXT(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_FS_LIST_TEXT(s[j])))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_FS_LIST_TEXT(s[j])))
    _decreases(n - i)
  {
    if (s[i] < 32U || s[i] == 127U) return i;
    i++;
  }
  return n;
}

/* A valid body has a nonempty name, and all bytes but at most one separating newline are printable. An empty cursor is rejected by the cursor-size check after the name is returned to the caller. */
static inline bool femu_fs_listing_token_body(_array const uint8_t *s, size_t start, size_t n, _out size_t *end)
  _requires(start <= n && n <= s._length)
  _ensures(start <= *end && *end <= n)
  _ensures(*end < n ==> !FEMU_FS_LIST_TEXT(s[*end]))
  _ensures(_forall(size_t j, (start <= j && j < *end) ==> FEMU_FS_LIST_TEXT(s[j])))
  _ensures(return == (start < *end && (*end == n || s[*end] == 10) && _forall(size_t j, (*end < j && j < n) ==> FEMU_FS_LIST_TEXT(s[j]))))
{
  size_t stop = femu_fs_listing_text_end(s, start, n);
  *end = stop;
  if (stop == start) return false;
  if (stop == n) return true;
  if (s[stop] != 10U) return false;
  return femu_fs_listing_text_end(s, stop + 1U, n) == n;
}

#undef FEMU_FS_LIST_HEX
#undef FEMU_FS_LIST_TEXT

#endif
