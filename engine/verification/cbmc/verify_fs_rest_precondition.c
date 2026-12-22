#include <assert.h>

#include "../../native/services/femu_fs_rest_precondition.h"

bool nondet_bool(void);

void proof_fs_rest_precondition(void) {
  const bool exists = nondet_bool();
  const bool missing = nondet_bool();
  const bool stale = nondet_bool();
  const bool document_route = nondet_bool();
  const unsigned kind = femu_fs_rest_precondition_kind(exists, missing, stale, document_route);
  const unsigned expected = exists ? 1U : missing ? (document_route ? 3U : 2U) : stale ? 4U : 0U;
  assert(kind == expected);
  assert(kind <= 4U);
  assert(femu_fs_rest_precondition_kind(exists, missing, stale, !document_route) == kind || (!exists && missing));
}
