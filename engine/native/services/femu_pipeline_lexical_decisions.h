#ifndef FEMU_PIPELINE_LEXICAL_DECISIONS_H
#define FEMU_PIPELINE_LEXICAL_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_LEXICAL_IDEOGRAPH(c) (((c) >= 13312 && (c) <= 19903) || ((c) >= 19968 && (c) <= 40959) || ((c) >= 63744 && (c) <= 64255) || ((c) >= 131072 && (c) <= 205743))

/* A token is split before and after each ideograph. Combining marks stay in the following run. */
static inline size_t femu_lexical_ideograph(_array const uint32_t *s, size_t start, size_t end)
  _requires(start <= end && end <= s._length)
  _ensures(start <= return && return <= end)
  _ensures(return < end ==> FEMU_LEXICAL_IDEOGRAPH(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> !FEMU_LEXICAL_IDEOGRAPH(s[j])))
{
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> !FEMU_LEXICAL_IDEOGRAPH(s[j])))
    _decreases(end - i)
  {
    uint32_t c = s[i];
    if ((c >= 0x3400U && c <= 0x4dbfU) || (c >= 0x4e00U && c <= 0x9fffU) ||
        (c >= 0xf900U && c <= 0xfaffU) || (c >= 0x20000U && c <= 0x323afU)) return i;
    ++i;
  }
  return i;
}

#undef FEMU_LEXICAL_IDEOGRAPH

#define FEMU_LEXICAL_BAD(b) ((b) == 40 || (b) == 41 || (b) == 124 || (b) == 42 || (b) == 92 || (b) == 58)
#define FEMU_LEXICAL_RESERVED(s, n) ((n) == 3 && (((s)[0] == 65 && (s)[1] == 78 && (s)[2] == 68) || ((s)[0] == 78 && (s)[1] == 79 && (s)[2] == 84)))

/* Invalid syntax, an unquoted OR connector in either case, or a searchable word. */
static inline uint32_t femu_query_word(_array const uint8_t *s, size_t n, bool quoted)
  _requires(n <= s._length)
  _ensures((return == 1) == (n == 0 || (!quoted && FEMU_LEXICAL_RESERVED(s, n)) || _exists(size_t j, j < n && FEMU_LEXICAL_BAD(s[j]))))
  _ensures((return == 2) == (!quoted && n == 2 && (s[0] == 79 || s[0] == 111) && (s[1] == 82 || s[1] == 114)))
  _ensures(return <= 2)
{
  if (!n || (!quoted && FEMU_LEXICAL_RESERVED(s, n))) return 1U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_LEXICAL_BAD(s[j])))
    _decreases(n - i)
  {
    if (FEMU_LEXICAL_BAD(s[i])) return 1U;
    ++i;
  }
  if (!quoted && n == 2U && (s[0] == 'O' || s[0] == 'o') && (s[1] == 'R' || s[1] == 'r')) return 2U;
  return 0U;
}

#undef FEMU_LEXICAL_BAD
#undef FEMU_LEXICAL_RESERVED

/* Empty aliases are invalid. Nested or reserved aliases are unsupported. */
static inline uint32_t femu_query_alias(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= 2)
  _ensures((return == 1) == (n == 0))
  _ensures((return == 2) == ((n >= 2 && s[0] == 95 && s[1] == 95) || _exists(size_t j, j < n && s[j] == 46)))
{
  if (!n) return 1U;
  if (n >= 2U && s[0] == '_' && s[1] == '_') return 2U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 46))
    _decreases(n - i)
  {
    if (s[i] == '.') return 2U;
    ++i;
  }
  return 0U;
}

#endif
