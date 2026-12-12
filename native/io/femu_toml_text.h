#ifndef FEMU_TOML_TEXT_H
#define FEMU_TOML_TEXT_H

#include <stddef.h>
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

#ifndef C2PULSE
static inline size_t femu_toml_quotes(const uint8_t *s, size_t length, uint8_t quote) {
  size_t run = 0U;
  while (run < length && run < 5U && s[run] == quote) run++;
  return run;
}
#endif
#endif
