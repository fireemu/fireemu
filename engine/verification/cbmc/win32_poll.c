#include <assert.h>
#include "../../native/os/femu_win32_poll_policy.h"

extern bool nondet_bool(void);
void proof_win32_poll(void) {
  bool pipe = nondet_bool(), rd = nondet_bool(), wr = nondet_bool();
  bool data = nondet_bool(), closed = nondet_bool();
  uint32_t events = femu_win_pipe_events(pipe, rd, wr, data, closed);
  assert((events == 2) == (pipe && wr));
  assert((events == 4) == (pipe && !wr && rd && closed));
  assert((events == 1) == (pipe && !wr && rd && !closed && data));
  assert(events == 0 || events == 1 || events == 2 || events == 4);
}
