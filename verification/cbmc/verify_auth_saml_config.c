#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 4U

#include <assert.h>

#include "../../native/store/femu_cow_btree.c"
#include "../../native/services/femu_auth_saml_store.h"

static femu_cow_btree_t store;

void proof_auth_saml_config_atomic_create(void) {
  const femu_slice_t key = femu_slice_from_cstr("saml/saml.a");
  const femu_slice_t stamp_key = femu_slice_from_cstr(kSamlSequence);
  const femu_slice_t payload = femu_slice_from_cstr("verified-management-row");
  femu_btree_init(&store);
  bool stored = saml_commit(&store, key, payload, true, 1ULL);
  if (stored) {
    femu_slice_t value, stamp;
    assert(store.entry_count == 2U);
    assert(femu_btree_get(&store, key, &value));
    assert(femu_slice_eq(value, payload));
    assert(femu_btree_get(&store, stamp_key, &stamp));
    assert(stamp.len == 8U && femu_tx_unpack_u64_be(stamp.ptr) == 1ULL);
  } else {
    assert(store.root == NULL);
    assert(store.commit_version == 0ULL);
    assert(store.entry_count == 0U);
    assert(!femu_btree_get(&store, key, NULL));
    assert(!femu_btree_get(&store, stamp_key, NULL));
  }
  femu_btree_destroy(&store);
}
