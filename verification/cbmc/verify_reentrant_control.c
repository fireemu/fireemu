#include <assert.h>
#include "femu_http_drain_policy.h"

_Bool nondet_bool(void);

void proof_reentrant_control(void) {
  bool nested = nondet_bool(), startup = nondet_bool(), auth = nondet_bool();
  bool hold = femu_defer_control_request(nested, startup, auth);
  assert(!nested ? !hold : hold == (startup || !auth));
  assert(!hold || !femu_defer_control_request(false, startup, auth));
  assert(!nested || hold || (auth && !startup));
}
