/* The shared named snapshot budget includes the Pub/Sub charge and excludes the overwritten snapshot. */
#include <assert.h>

#include "../../native/services/femu_session_scope.c"

uint64_t nondet_u64(void);

void proof_pubsub_named_control_budget(void) {
  const uint64_t retained = nondet_u64();
  const uint64_t previous = nondet_u64();
  const uint64_t trees = nondet_u64();
  const uint64_t pubsub = nondet_u64();
  __CPROVER_assume(previous <= retained && retained <= FEMU_SESSION_SNAPSHOT_BYTES_MAX);

  const uint64_t combined = snapshot_bytes_add(trees, pubsub);
  const uint64_t projected = snapshot_bytes_add(retained - previous, combined);
  const unsigned __int128 precise = (unsigned __int128)(retained - previous) + trees + pubsub;
  assert(projected == (precise > UINT64_MAX ? UINT64_MAX : (uint64_t)precise));
  assert((projected <= FEMU_SESSION_SNAPSHOT_BYTES_MAX) == (precise <= FEMU_SESSION_SNAPSHOT_BYTES_MAX));
}
