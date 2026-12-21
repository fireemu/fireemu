#include <assert.h>
#include "femu_hub_policy.h"

bool nondet_bool(void);

void proof_hub_policy(void) {
  bool cli = nondet_bool(), daemon = nondet_bool(), firebase = nondet_bool();
  assert(femu_hub_best_effort(cli, daemon, firebase) == (!cli && !daemon && !firebase));
  assert(femu_hub_trusted_directory(cli, daemon, firebase) == (cli && (!daemon || firebase)));
  bool stage = nondet_bool(), deny = nondet_bool(), allow = nondet_bool(), user = nondet_bool();
  assert(femu_hub_acl_entry_allowed(stage, deny, allow, user) == (!stage && (deny || (allow && user))));
  bool browser = nondet_bool(), toggle = nondet_bool();
  assert(femu_hub_requires_token(true, toggle, browser));
  assert(femu_hub_requires_token(false, true, browser) == browser);
  assert(!femu_hub_requires_token(false, false, browser));
}
