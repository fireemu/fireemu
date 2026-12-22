#include "femu_fs_override_policy.h"
#include <assert.h>
extern bool nondet_bool(void);

void proof_fs_override(void) {
  bool deploy = nondet_bool(), order = nondet_bool(), array = nondet_bool();
  assert(femu_fs_override_missing_mode(deploy, order, array) == (deploy && (int)order + (int)array != 1));
}
