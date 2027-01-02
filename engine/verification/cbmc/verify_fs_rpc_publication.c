#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_SNAPSHOTS 2U
#include <assert.h>
#include "../../native/store/femu_cow_btree.c"
#include "../../native/io/femu_clock.c"
#include "../../native/services/femu_services.c"

_Bool nondet_bool(void);

typedef struct {
  const femu_services_t *services;
  const femu_cow_btree_t *staged;
  unsigned commits;
  unsigned aborts;
} batch_observer_t;

static void observe_managed_commit(void *ctx) {
  batch_observer_t *state = ctx;
  assert(state->staged->commit_version == 0U);
  assert(state->services->firestore_store->commit_version == 8U && state->services->mutation_seq == 12U);
  state->commits++;
}

static void observe_managed_abort(void *ctx) {
  batch_observer_t *state = ctx;
  assert(state->staged->commit_version == 0U);
  assert(state->services->firestore_store->commit_version == 7U && state->services->mutation_seq == 11U);
  state->aborts++;
}

/* Include the real tree operations. The fixture has empty roots, two snapshot slots and at most one timeline with a free history slot. */
void proof_fs_rpc_publication(void) {
  femu_services_t svc = {0};
  femu_cow_btree_t tree = {.commit_version = 7U};
  femu_cow_btree_t staged;
  femu_btree_fork_view(&tree, &staged);
  svc.firestore_store = &tree;
  svc.mutation_seq = 11U;
  femu_slice_t project = femu_slice_from_cstr("p"), database = femu_slice_from_cstr("d");
  femu_tx_history_entry_t history = {0};
  femu_fs_timeline_t timeline = {.project = project, .database = database, .history_cap = 1U, .history = &history};
  bool tracked = nondet_bool(), notify = nondet_bool(), publish = nondet_bool();
  if (tracked) svc.fs_timelines = &timeline;
  batch_observer_t observed = {.services = &svc, .staged = &staged};
  svc.trigger_ctx = &observed;
  if (notify) {
    svc.on_trigger_batch_commit = observe_managed_commit;
    svc.on_trigger_batch_abort = observe_managed_abort;
  }
  if (publish) {
    femu_i128_t now = {0, 123U};
    femu_fs_managed_commit_delete(&svc, project, database, &staged, now);
    assert(svc.mutation_seq == 12U && tree.commit_version == 8U);
    assert(observed.commits == (unsigned)notify && observed.aborts == 0U);
    assert(timeline.has_commit == tracked && timeline.history_count == (size_t)tracked);
    if (tracked) {
      assert(timeline.wc_version == 12U && timeline.commit_ns.lo == 123U);
      assert(history.valid && history.commit_ns.lo == 123U && history.commit_version == 8U);
    }
  } else {
    bool attached = nondet_bool();
    femu_fs_managed_abort_delete(attached ? &svc : NULL, &staged);
    assert(svc.mutation_seq == 11U && tree.commit_version == 7U);
    assert(observed.commits == 0U && observed.aborts == (unsigned)(notify && attached));
    assert(!timeline.has_commit && timeline.history_count == 0U);
  }
  assert(staged.commit_version == 0U);
}
