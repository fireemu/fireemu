#ifndef FEMU_RTBDATA_SPACING_H
#define FEMU_RTBDATA_SPACING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A literal span ends at the next escape, including in the middle of a longer string. */
static inline size_t rtbdata_escape_end(_array const uint8_t *text, size_t len, size_t start)
  _requires(text._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> (text[return] < 32 || text[return] == 34 || text[return] == 92))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (text[j] >= 32 && text[j] != 34 && text[j] != 92)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && text._length == len)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (text[j] >= 32 && text[j] != 34 && text[j] != 92)))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    if (c < 32U || c == 34U || c == 92U) return i;
    i++;
  }
  return i;
}

/* Group complete two-space levels without crossing a growth boundary. A full buffer still requests one level. */
static inline size_t rtbdata_indent_chunk(size_t available, size_t *levels)
  _requires(*levels > 0)
  _ensures(*levels < _old(*levels) && return == 2 * (_specint)(_old(*levels) - *levels))
  _ensures(return >= 2 && return <= 64)
  _ensures(available < 2 ==> return == 2)
  _ensures(available >= 2 ==> return <= available)
  _ensures(*levels > 0 ==> (return == 64 || return + 2 > available))
{
  size_t take = available / 2U;
  if (take == 0U) take = 1U;
  if (take > 32U) take = 32U;
  size_t left = *levels;
  if (take > left) take = left;
  *levels = left - take;
  return 2U * take;
}

/* Arrays stay on one line. Only enclosing objects add levels to the indentation. */
static inline size_t rtbdata_member_colon(bool pretty, size_t objects_above, _out size_t *levels, _array char *out)
  _requires(objects_above <= 512 && out._length == 3)
  _ensures(*levels == (pretty ? objects_above + 1 : 0))
  _ensures(return == (pretty ? 3 : 1))
  _ensures(pretty ==> (out[0] == 32 && out[1] == 58 && out[2] == 32))
  _ensures(!pretty ==> (out[0] == 58 && out[1] == _old(out[1]) && out[2] == _old(out[2])))
{
  *levels = pretty ? objects_above + 1U : 0U;
  if (!pretty) {
    out[0] = ':';
    return 1U;
  }
  out[0] = ' ';
  out[1] = ':';
  out[2] = ' ';
  return 3U;
}

/* The pretty opener already includes the closing brace of an empty object. */
static inline bool rtbdata_object_tail(bool pretty, size_t count, size_t objects_above, _out bool *newline,
                                       _out size_t *levels)
  _ensures(return == (!pretty || count != 0))
  _ensures(*newline == (pretty && count != 0))
  _ensures(*levels == (pretty && count != 0 ? objects_above : 0))
{
  bool line = pretty && count != 0U;
  *newline = line;
  *levels = line ? objects_above : 0U;
  return !pretty || line;
}

#endif
