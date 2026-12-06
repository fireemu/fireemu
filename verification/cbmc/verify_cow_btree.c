#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 4U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/store/femu_cow_btree.c"

uint8_t nondet_u8(void);

/* Harness 1: Symbolic 3-key leaf split -> height-2 internal root -> get -> OOM atomicity -> destroy */
void proof_cow_btree_split_and_get(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);

  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  uint8_t k2 = nondet_u8();
  __CPROVER_assume(k0 < k1 && k1 < k2);

  uint8_t keys[3] = {k0, k1, k2};
  uint8_t vals[3] = {11U, 22U, 33U};

  for (uint32_t i = 0U; i < 3U; i++) {
    size_t prev_cnt = tree.entry_count;
    bool changed = false;
    femu_store_err_t e = femu_btree_upsert(
        &tree, femu_slice_from_bytes(&keys[i], 1U), femu_slice_from_bytes(&vals[i], 1U), &changed);
    if (e != FEMU_STORE_OK) {
      assert(e == FEMU_STORE_ERR_OOM);
      assert(tree.entry_count == prev_cnt);
      femu_btree_destroy(&tree);
      return;
    }
    assert(changed);
    assert(tree.entry_count == prev_cnt + 1U);
  }

  assert(tree.root != NULL && !tree.root->is_leaf && tree.root->height == 2U);
  for (uint32_t i = 0U; i < 3U; i++) {
    femu_slice_t got;
    assert(femu_btree_get(&tree, femu_slice_from_bytes(&keys[i], 1U), &got));
    assert(got.len == 1U && got.ptr[0U] == vals[i]);
  }

  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 2: O(1) snapshot checkpoint -> CoW overwrite + CoW remove -> restore isolation -> destroy */
void proof_cow_btree_snapshot_isolation(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);

  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  __CPROVER_assume(k0 < k1);

  uint8_t v0 = 10U;
  uint8_t v1 = 20U;
  uint8_t v_new = 99U;

  if (femu_btree_upsert(&tree, femu_slice_from_bytes(&k0, 1U), femu_slice_from_bytes(&v0, 1U), NULL) !=
      FEMU_STORE_OK) {
    femu_btree_destroy(&tree);
    return;
  }
  if (femu_btree_upsert(&tree, femu_slice_from_bytes(&k1, 1U), femu_slice_from_bytes(&v1, 1U), NULL) !=
      FEMU_STORE_OK) {
    femu_btree_destroy(&tree);
    return;
  }

  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s1")) == FEMU_STORE_OK);

  bool chg = false;
  if (femu_btree_upsert(
          &tree, femu_slice_from_bytes(&k0, 1U), femu_slice_from_bytes(&v_new, 1U), &chg) ==
      FEMU_STORE_OK) {
    femu_slice_t got;
    assert(femu_btree_get(&tree, femu_slice_from_bytes(&k0, 1U), &got));
    assert(got.len == 1U && got.ptr[0U] == v_new);
  }

  bool rem = false;
  if (femu_btree_remove(&tree, femu_slice_from_bytes(&k1, 1U), &rem) == FEMU_STORE_OK) {
    assert(rem);
    assert(!femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), NULL));
  }

  /* Restore `"s1"`: original snapshot keys and values MUST be untouched by CoW mutations */
  assert(femu_btree_restore(&tree, femu_slice_from_cstr("s1")) == FEMU_STORE_OK);
  assert(tree.entry_count == 2U);
  femu_slice_t snap_v;
  assert(femu_btree_get(&tree, femu_slice_from_bytes(&k0, 1U), &snap_v) && snap_v.ptr[0U] == v0);
  assert(femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), &snap_v) && snap_v.ptr[0U] == v1);

  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}
