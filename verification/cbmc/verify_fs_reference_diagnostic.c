#include <assert.h>

#include "../../native/services/femu_fs_reference_diagnostic.h"

bool nondet_bool(void);

void proof_fs_reference_diagnostic(void) {
  const bool partial = nondet_bool();
  const bool bad_arity = nondet_bool();
  const bool separator = nondet_bool();
  const unsigned kind = femu_fs_reference_error_kind(partial, bad_arity, separator);
  assert(kind <= 2U);
  assert((kind == 0U) == (!partial && !bad_arity));
  assert((kind == 2U) == (!partial && bad_arity && separator));
  assert((kind != 0U) == (partial || bad_arity));
}
