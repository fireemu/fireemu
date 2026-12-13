#include "../../native/rtdb/femu_rtdb_rules_eval.c"
#include <assert.h>

extern uint32_t nondet_uint(void);
void proof_rtdb_coverage(void) {
  uint32_t n = nondet_uint(), used = nondet_uint(), add = nondet_uint();
  assert(femu_rtdb_coverage_fits(n, used, add) == (n < 64U && (uint64_t)used + add <= 65536U));
}
