#include <assert.h>

#include "../../native/cel/femu_cel.h"

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_fs_rules_compile_diagnostic(void) {
  const uint8_t punct[] = {nondet_byte(), nondet_byte()};
  const size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(punct));
  assert(femu_cel_primary_is_semicolon(punct, length) == (length == 1U && punct[0] == ';'));
  assert(!femu_cel_primary_is_semicolon(NULL, 0U));
}
