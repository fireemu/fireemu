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

/* Harness 1: Symbolic 3-key leaf split -> height-2 internal root -> get -> full OOM preservation -> destroy */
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
    uint64_t prev_ver = tree.commit_version;
    bool changed = false;
    femu_store_err_t e = femu_btree_upsert(
        &tree, femu_slice_from_bytes(&keys[i], 1U), femu_slice_from_bytes(&vals[i], 1U), &changed);
    if (e != FEMU_STORE_OK) {
      assert(e == FEMU_STORE_ERR_OOM);
      assert(!changed);
      assert(tree.entry_count == prev_cnt);
      assert(tree.commit_version == prev_ver);
      for (uint32_t j = 0U; j < i; j++) {
        femu_slice_t pres;
        assert(femu_btree_get(&tree, femu_slice_from_bytes(&keys[j], 1U), &pres));
        assert(pres.len == 1U && pres.ptr[0U] == vals[j]);
      }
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

/* Harness 2: Snapshot name capacity guard (`MAX_SNAP_NAME_LEN=4`), CoW overwrite/remove, & restore isolation */
void proof_cow_btree_snapshot_isolation(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);

  /* Overlong snapshot name (`len == 5 > FEMU_BTREE_MAX_SNAP_NAME_LEN`) MUST fail closed */
  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s1234")) ==
         FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);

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

  /* Exact `FEMU_BTREE_MAX_SNAP_NAME_LEN` (`4` bytes) MUST succeed */
  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);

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

  /* Restore `"s123"`: original snapshot keys and values MUST be untouched by CoW mutations */
  assert(femu_btree_restore(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);
  assert(tree.entry_count == 2U);
  femu_slice_t snap_v;
  assert(femu_btree_get(&tree, femu_slice_from_bytes(&k0, 1U), &snap_v) && snap_v.ptr[0U] == v0);
  assert(femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), &snap_v) && snap_v.ptr[0U] == v1);

  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 3: Height-2 internal remove -> underfull leaf sibling borrow & merge/collapse -> OOM preservation */
void proof_cow_btree_remove_rebalance(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  uint8_t k2 = nondet_u8();
  __CPROVER_assume(k0 < k1 && k1 < k2);
  bool has_third = (nondet_u8() & 1U) != 0U;

  uint8_t v0 = 11U, v1 = 22U, v2 = 33U;
  femu_btree_kv_t *kv0 = kv_alloc(femu_slice_from_bytes(&k0, 1U), femu_slice_from_bytes(&v0, 1U));
  femu_btree_kv_t *kv1 = kv_alloc(femu_slice_from_bytes(&k1, 1U), femu_slice_from_bytes(&v1, 1U));
  femu_btree_kv_t *kv2 =
      has_third ? kv_alloc(femu_slice_from_bytes(&k2, 1U), femu_slice_from_bytes(&v2, 1U)) : NULL;
  femu_btree_node_t *left = node_alloc(true, 1U);
  femu_btree_node_t *right = node_alloc(true, 1U);
  femu_btree_node_t *root = node_alloc(false, 2U);
  if (kv0 == NULL || kv1 == NULL || (has_third && kv2 == NULL) || left == NULL || right == NULL ||
      root == NULL) {
    kv_release(kv0);
    kv_release(kv1);
    kv_release(kv2);
    node_release(left);
    node_release(right);
    node_release(root);
    return;
  }

  left->count = 1U;
  left->prefixes[0U] = kv0->key_prefix_be;
  left->keys[0U] = kv0;

  right->count = has_third ? 2U : 1U;
  right->prefixes[0U] = kv1->key_prefix_be;
  right->keys[0U] = kv1;
  if (has_third) {
    right->prefixes[1U] = kv2->key_prefix_be;
    right->keys[1U] = kv2;
  }

  root->count = 1U;
  root->prefixes[0U] = kv1->key_prefix_be;
  root->keys[0U] = kv_retain(kv1);
  root->children[0U] = left;
  root->children[1U] = right;

  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  tree.root = root;
  tree.entry_count = has_third ? 3U : 2U;
  tree.commit_version = 1ULL;

  /* Single `femu_btree_remove(k0)` under `--malloc-may-fail`:
     - `has_third == true`: right leaf has 2 keys (> MIN_KEYS=1) -> right-sibling borrow (`height == 2`).
     - `has_third == false`: right leaf has 1 key (== MIN_KEYS=1) -> sibling merge + root collapse (`height == 1`). */
  size_t expect_before = has_third ? 3U : 2U;
  bool rem = false;
  femu_store_err_t e = femu_btree_remove(&tree, femu_slice_from_bytes(&k0, 1U), &rem);
  if (e != FEMU_STORE_OK) {
    assert(e == FEMU_STORE_ERR_OOM && !rem && tree.entry_count == expect_before &&
           tree.commit_version == 1ULL);
    femu_slice_t g;
    assert(femu_btree_get(&tree, femu_slice_from_bytes(&k0, 1U), &g) && g.ptr[0U] == v0);
    assert(femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), &g) && g.ptr[0U] == v1);
    if (has_third) {
      assert(femu_btree_get(&tree, femu_slice_from_bytes(&k2, 1U), &g) && g.ptr[0U] == v2);
    }
  } else {
    assert(rem && tree.entry_count == expect_before - 1U && tree.commit_version == 2ULL);
    assert(!femu_btree_get(&tree, femu_slice_from_bytes(&k0, 1U), NULL));
    femu_slice_t g;
    assert(femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), &g) && g.ptr[0U] == v1);
    if (has_third) {
      assert(!tree.root->is_leaf && tree.root->height == 2U && tree.root->count == 1U);
      assert(tree.root->children[0U]->count == 1U && tree.root->children[1U]->count == 1U);
      assert(kv_key_slice(tree.root->keys[0U]).ptr[0U] == k2);
      assert(femu_btree_get(&tree, femu_slice_from_bytes(&k2, 1U), &g) && g.ptr[0U] == v2);
    } else {
      assert(tree.root->is_leaf && tree.root->height == 1U && tree.root->count == 1U);
    }
  }
  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}
