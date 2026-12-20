#ifndef FEMU_PIPELINE_TEXT_DECISIONS_H
#define FEMU_PIPELINE_TEXT_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Match a delimiter at a given input position, including the empty delimiter at the end. */
static inline bool femu_text_match(_array const uint8_t *input, size_t n, size_t pos, _array const uint8_t *needle, size_t count)
  _requires(pos <= n && n <= input._length && count <= needle._length)
  _ensures(return == (count <= n - pos && _forall(size_t j, j < count ==> input[pos + j] == needle[j])))
{
  if (count > n - pos) return false;
  size_t i = 0;
  while (i < count)
    _invariant(i <= count && count <= n - pos && pos <= n && n <= input._length && count <= needle._length)
    _invariant(_forall(size_t j, j < i ==> input[pos + j] == needle[j]))
    _decreases(count - i)
  {
    if (input[pos + i] != needle[i]) return false;
    ++i;
  }
  return true;
}

/* With an empty delimiter, consume one byte or one character and its continuation bytes. */
static inline size_t femu_text_next(_array const uint8_t *s, size_t len, size_t pos, bool utf8)
  _requires(pos < len && len <= s._length)
  _ensures(pos < return && return <= len)
  _ensures(!utf8 ==> return == pos + 1)
  _ensures(utf8 && return < len ==> s[return] < 128 || s[return] >= 192)
  _ensures(_forall(size_t i, (pos < i && i < return) ==> (s[i] >= 128 && s[i] < 192)))
{
  size_t next = pos + 1U;
  if (!utf8) return next;
  while (next < len && s[next] >= 128U && s[next] < 192U)
    _invariant(pos < next && next <= len && len <= s._length)
    _invariant(_forall(size_t i, (pos < i && i < next) ==> (s[i] >= 128 && s[i] < 192)))
    _decreases(len - next)
  {
    ++next;
  }
  return next;
}

/* Byte trimming omits vertical tab. String trimming follows the Unicode white space property. */
static inline bool femu_text_default(int32_t ch, bool bytes, bool whitespace)
  _ensures(return == (bytes ? ch == 32 || ch == 9 || ch == 10 || ch == 12 || ch == 13 : whitespace))
{
  if (!bytes) return whitespace;
  return ch == 32 || (ch >= 9 && ch <= 13 && ch != 11);
}

static inline bool femu_text_trim(bool bytes, bool text, bool set, bool same, uint64_t len, uint64_t count)
  _ensures(return == ((bytes || text) && (!set || same) && len <= 2147483647 && (!set || count <= 2147483647)))
{
  if ((!bytes && !text) || (set && !same)) return false;
  return len <= 2147483647ULL && (!set || count <= 2147483647ULL);
}

/* The suffix includes its zero terminator. The colon and space add two more bytes. */
static inline size_t femu_text_size(size_t name, size_t reason, size_t suffix, size_t capacity)
  _ensures((_specint)name + (_specint)reason + (_specint)suffix + 2 <= (_specint)capacity ==> return == name + reason + suffix + 2)
  _ensures((_specint)name + (_specint)reason + (_specint)suffix + 2 > (_specint)capacity ==> return == 0)
  _ensures(return <= capacity)
{
  if (capacity < 2U || suffix > capacity - 2U) return 0U;
  size_t size = suffix + 2U;
  if (name > capacity - size) return 0U;
  size += name;
  if (reason > capacity - size) return 0U;
  return size + reason;
}

#endif
