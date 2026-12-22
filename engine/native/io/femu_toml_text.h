#ifndef FEMU_TOML_TEXT_H
#define FEMU_TOML_TEXT_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* At most two quotes in a closing run belong to the value. */
static inline size_t femu_toml_quote_content(size_t run)
  _ensures(return <= 2)
  _ensures(run < 3 ==> return == run)
  _ensures(run >= 3 && run <= 5 ==> return == run - 3)
  _ensures(run > 5 ==> return == 2)
{
  if (run < 3U) return run;
  return run > 5U ? 2U : run - 3U;
}

/* The markers x, u and U introduce fixed-width hexadecimal escapes. */
static inline size_t femu_toml_escape_digits(uint8_t marker)
  _ensures(marker == 120 ==> return == 2)
  _ensures(marker == 117 ==> return == 4)
  _ensures(marker == 85 ==> return == 8)
  _ensures(marker != 120 && marker != 117 && marker != 85 ==> return == 0)
{
  if (marker == 'x') return 2U;
  if (marker == 'u') return 4U;
  return marker == 'U' ? 8U : 0U;
}

/* The document is UTF-8. Line endings are consumed separately from the comment body. */
static inline bool femu_toml_comment_byte(uint8_t byte)
  _ensures(return == (byte == 9 || (byte >= 32 && byte != 127)))
{
  return byte == '\t' || (byte >= 32U && byte != 127U);
}

/* A lone carriage return cannot separate entries in an array or inline table. */
static inline size_t femu_toml_break_width(uint8_t first, uint8_t second)
  _ensures(first == 10 ==> return == 1)
  _ensures(first == 13 && second == 10 ==> return == 2)
  _ensures(first != 10 && (first != 13 || second != 10) ==> return == 0)
{
  if (first == '\n') return 1U;
  return first == '\r' && second == '\n' ? 2U : 0U;
}

/* The run of `quote` bytes at the start of `s[0..length)`, counted up to 5. */
static inline size_t femu_toml_quotes(_array const uint8_t *s, size_t length, uint8_t quote)
  _requires(length <= s._length)
  _ensures(return <= 5 && return <= length)
  _ensures(_forall(size_t j, j < return ==> s[j] == quote))
  _ensures((return < 5 && return < length) ==> s[return] != quote)
{
  size_t run = 0U;
  while (run < length && run < 5U)
    _invariant(run <= 5 && run <= length && length <= s._length)
    _invariant(_forall(size_t j, j < run ==> s[j] == quote))
    _decreases(5 - run)
  {
    if (s[run] != quote) return run;
    run++;
  }
  return run;
}
#endif
