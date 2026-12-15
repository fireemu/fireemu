#include <assert.h>
#include "../../native/rtdb/femu_rtdb_root.h"

size_t nondet_length(void);
uint32_t nondet_limit(void);

void proof_rtdb_root(void) {
  size_t n = nondet_length();
  uint32_t limit = nondet_limit();
  assert(femu_rtdb_root_key_fits(n, limit) == (n != SIZE_MAX && n + 1U <= limit));
}
