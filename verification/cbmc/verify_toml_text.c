#include <assert.h>
#include "../../native/io/femu_toml_text.h"

void proof_toml_text(size_t length, uint8_t quote, uint8_t next) {
  assert(femu_toml_comment_byte(quote) == (quote == '\t' || (quote > 31U && quote != 127U)));
  size_t digits = femu_toml_escape_digits(quote);
  assert((digits == 2U) == (quote == 'x'));
  assert((digits == 4U) == (quote == 'u'));
  assert((digits == 8U) == (quote == 'U'));
  assert(digits == 0U || digits == 2U || digits == 4U || digits == 8U);
  size_t width = femu_toml_break_width(quote, next);
  assert(width <= 2U);
  assert((width == 1U) == (quote == '\n'));
  assert((width == 2U) == (quote == '\r' && next == '\n'));
  assert(femu_toml_quote_content(length) <= 2U);
  uint8_t text[7];
  __CPROVER_assume(length <= sizeof(text));
  size_t run = femu_toml_quotes(text, length, quote);
  assert(run <= length && run <= 5U);
  for (size_t i = 0; i < run; i++) assert(text[i] == quote);
  assert(run == length || run == 5U || text[run] != quote);
  size_t content = femu_toml_quote_content(run);
  assert(content <= 2U);
  assert(run == content + (run >= 3U ? 3U : 0U));
}
