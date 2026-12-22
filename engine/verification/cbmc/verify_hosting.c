#include "femu_hosting_policy.h"
#include <assert.h>
extern int nondet_int(void);
extern bool nondet_bool(void);
void proof_hosting(void) {
  bool failed = nondet_bool(), copied = nondet_bool(), valid = nondet_bool();
  assert(femu_hosting_copy_failed(failed, copied, valid) == (failed && valid && !copied));
  int slash = nondet_int(), kind = nondet_int();
  __CPROVER_assume(slash >= -1 && slash <= 1 && kind >= 0 && kind <= 2);
  bool clean = nondet_bool(), trailing = nondet_bool();
  int action = femu_hosting_redirect(clean, slash, trailing, kind);
  if (kind == 0) assert(action == (clean ? 2 : 0));
  else if (slash < 0) assert(action == (kind == 1 && !clean && !trailing ? 1 : 0));
  else assert(action == slash - (int)trailing);
}
