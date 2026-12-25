#include <assert.h>
#include "femu_rtdb_lp.h"

extern uint32_t nondet_uint32_t(void);
void proof_rtdb_lp_limit(void) {
  uint32_t held = nondet_uint32_t(), incoming = nondet_uint32_t(), count = nondet_uint32_t();
  assert(femu_rtdb_lp_fits(held, incoming, count) ==
         (count < 65536U && (uint64_t)held + incoming <= ((16777216U + 2U) / 3U) * 4U));
}
