#include <assert.h>
#include "../../native/io/femu_toml_text.h"

void proof_toml_text(size_t length, uint8_t quote) {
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
