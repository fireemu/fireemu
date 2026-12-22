#ifndef FEMU_AUTH_SAML_STORE_H
#define FEMU_AUTH_SAML_STORE_H

#include "femu_cow_btree.h"
#include "femu_tx_pal.h"
#include "femu_auth_provider_scan.h"

static const char kSamlSequence[] = "samlseq";

/* Publish the provider and its creation sequence together or discard the staged tree. */
static bool saml_commit(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, bool creating, uint64_t sequence) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(store, &staged);
  bool ok;
  if (value.ptr == NULL) {
    ok = femu_btree_remove(&staged, key, NULL) == FEMU_STORE_OK;
  } else {
    ok = femu_btree_upsert(&staged, key, value, NULL) == FEMU_STORE_OK;
    if (femu_idp_write_sequence(ok, creating)) {
      uint8_t stamp[8];
      femu_tx_pack_u64_be(stamp, sequence);
      ok = femu_btree_upsert(&staged, femu_slice_from_cstr(kSamlSequence), femu_slice_from_bytes(stamp, sizeof(stamp)), NULL) == FEMU_STORE_OK;
    }
  }
  if (ok) femu_btree_adopt_fork(store, &staged);
  else femu_btree_destroy(&staged);
  return ok;
}

#endif
