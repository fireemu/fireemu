#ifndef FEMU_PRETTY_SCAN_H
#define FEMU_PRETTY_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A formatted segment includes space for the trailing NUL even though it is never sent. */
static inline bool femu_pretty_fits(int written, size_t size)
  _ensures(return == (written >= 0 && (_specint)written < (_specint)size))
{
  return written >= 0 && (uint64_t)written < (uint64_t)size;
}

/* JSON is escaped again only for server-side strings and never for whole containers. */
enum { PRETTY_SCALAR, PRETTY_OBJECT, PRETTY_ARRAY, PRETTY_QUOTED };
static inline uint32_t femu_pretty_kind(uint32_t kind, bool verbatim)
  _ensures(return == (kind == 6 ? 1 : kind == 5 ? 2 : kind == 4 && !verbatim ? 3 : 0))
{
  if (kind == 6U) return 1U;
  if (kind == 5U) return 2U;
  if (kind == 4U && !verbatim) return 3U;
  return 0U;
}

#define FEMU_PRETTY_ESC(c, amp) ((c) == 60 || (c) == 62 || ((amp) && (c) == 38))

/* Rules HTML and embedded script data must also escape ampersands. */
static inline size_t femu_pretty_escape_at(_array const uint8_t *s, size_t start, size_t len, bool amp)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> FEMU_PRETTY_ESC(s[return], amp))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> !FEMU_PRETTY_ESC(s[j], amp)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> !FEMU_PRETTY_ESC(s[j], amp)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 60U || c == 62U || (amp && c == 38U)) return i;
    i++;
  }
  return len;
}

/* Indent by two spaces per level using at most one 64-byte block per append. */
static inline size_t femu_pretty_indent_chunk(uint32_t level, _out uint32_t *rest)
  _ensures(return <= 64 && (return == 0) == (level == 0))
  _ensures((_specint)return == (level <= 32 ? (_specint)level * 2 : 64))
  _ensures((_specint)*rest * 2 + return == (_specint)level * 2)
  _ensures(level > 0 ==> *rest < level)
{
  if (level > 32U) {
    *rest = level - 32U;
    return 64U;
  }
  *rest = 0U;
  return (size_t)(level * 2U);
}

#endif
