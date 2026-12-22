#include <assert.h>
#include "femu_rtdb_ws.h"

extern uint32_t nondet_uint32_t(void);
void proof_rtdb_ws_limit(void) {
  uint32_t held = nondet_uint32_t(), incoming = nondet_uint32_t();
  assert(femu_rtdb_ws_fits(held, incoming) == ((uint64_t)held + incoming <= FEMU_RTDB_WS_LIMIT));
}
