#include <assert.h>
#include "femu_session_scope.c"

size_t nondet_size(void);
uint64_t nondet_bytes(void);
femu_appcheck_project_snapshot_t *nondet_appcheck(void);

/* All four accessors operate on the production record and return its own metadata, without copying its arrays. */
void proof_misc_session_views(void) {
  femu_session_snap_t snap;
  snap.name_len = nondet_size();
  snap.bytes = nondet_bytes();
  snap.appcheck = nondet_appcheck();
  femu_slice_t name = femu_session_snap_name(&snap);
  assert(name.ptr == (const uint8_t *)snap.name && name.len == snap.name_len);
  assert(femu_session_snap_clock(&snap) == snap.clock);
  assert(femu_session_snap_bytes(&snap) == snap.bytes);
  assert(femu_session_snap_has_appcheck(&snap) == (snap.appcheck != NULL));
}

/* A 128-bit reference holds the sum even when every one of the sixteen charges is UINT64_MAX. */
void proof_misc_session_charges(void) {
  femu_session_snap_t items[FEMU_SESSION_SNAPSHOTS_MAX];
  femu_session_snapshots_t snapshots;
  snapshots.count = nondet_size();
  __CPROVER_assume(snapshots.count <= FEMU_SESSION_SNAPSHOTS_MAX);
  __uint128_t sum = 0U;
  for (size_t i = 0U; i < snapshots.count; i++) {
    items[i].bytes = nondet_bytes();
    snapshots.items[i] = &items[i];
    sum += items[i].bytes;
  }
  uint64_t total = femu_session_snapshots_bytes(&snapshots);
  assert(total == (sum > UINT64_MAX ? UINT64_MAX : (uint64_t)sum));
}
