#include <assert.h>
#include "femu_storage_glob_cursor.h"

bool nondet_bool(void);

void proof_storage_glob_cursor(void) {
  const bool versions = nondet_bool(), token = nondet_bool(), glob = nondet_bool(), in_prefix = nondet_bool();
  bool by_name;
  const bool resume = femu_storage_glob_cursor(versions, token, glob, in_prefix, &by_name);
  assert(by_name == (!versions && token && glob));
  assert((resume && !by_name) == (!versions && token && !glob && in_prefix));
  assert(!by_name || resume);
}
