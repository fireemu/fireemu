#include <assert.h>

#include "../../native/services/femu_fs_webchannel_policy.h"

bool nondet_bool(void);
uint64_t nondet_u64(void);

void proof_wc_backchannel_cursor(void) {
  bool admitted = nondet_bool();
  uint64_t requested = nondet_u64();
  uint64_t cursor = femu_wc_backchannel_cursor(admitted, requested);
  assert(admitted ? cursor == requested : cursor == 0U);
  bool streaming = nondet_bool(), ended = nondet_bool();
  uint64_t terminal = nondet_u64();
  bool keep = femu_wc_continue(streaming, ended, cursor, terminal);
  assert(keep == (streaming && !(ended && cursor >= terminal)));
}
