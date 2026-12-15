#include <assert.h>
#include "../../tools/femu_cli_banner_policy.h"

_Bool nondet_bool(void);

void proof_cli_up_banner(void) {
  bool pinned = nondet_bool(), frozen = nondet_bool(), configured = nondet_bool();
  bool mfa = nondet_bool(), file = nondet_bool(), has = nondet_bool(), on = nondet_bool();
  bool note = banner_totp_note(pinned, frozen, configured, mfa, file, has, on);
  if (!pinned && !frozen) assert(!note);
  else if (configured) assert(note);
  else if (!file) assert(note == mfa);
  else assert(note == (mfa && has && on));

  bool served = nondet_bool(), appcheck = nondet_bool(), functions = nondet_bool();
  assert(!banner_appcheck_note(served, appcheck, functions) == (!served || appcheck || functions));
}
