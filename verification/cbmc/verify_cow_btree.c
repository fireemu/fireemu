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

/* Harnesses 1x / 2x are inductive: each performs ONE mutating operation (under `--malloc-may-fail`) on a tree
 * that the harness builds directly from `node_alloc` / `kv_alloc`, the way harness 3 does.
 *
 * Chaining several upserts in one harness makes CBMC merge the success and OOM paths after every call, so each
 * later call is unwound over a union of tree shapes: the former 3-upsert harness produced 18M variables /
 * 68M clauses (160 s) and the 5-operation snapshot harness 10M / 40M (131 s). One operation per harness from
 * a concrete shape covers the same transitions (empty -> leaf -> full leaf -> split; CoW after checkpoint) with
 * a symbolic insert position, which the ascending-only chain did not have. */
static femu_btree_node_t *harness_leaf(const uint8_t *k0, const uint8_t *v0, const uint8_t *k1, const uint8_t *v1) {
  femu_btree_node_t *leaf = node_alloc(true, 1U);
  __CPROVER_assume(leaf != NULL);
  femu_btree_kv_t *kv0 = kv_alloc(femu_slice_from_bytes(k0, 1U), femu_slice_from_bytes(v0, 1U), NULL);
  __CPROVER_assume(kv0 != NULL);
  leaf->count = 1U;
  leaf->prefixes[0U] = kv0->key_prefix_be;
  leaf->keys[0U] = kv0;
  if (k1 != NULL) {
    femu_btree_kv_t *kv1 = kv_alloc(femu_slice_from_bytes(k1, 1U), femu_slice_from_bytes(v1, 1U), NULL);
    __CPROVER_assume(kv1 != NULL);
    leaf->count = 2U;
    leaf->prefixes[1U] = kv1->key_prefix_be;
    leaf->keys[1U] = kv1;
  }
  return leaf;
}

static void harness_tree(femu_cow_btree_t *tree, femu_btree_node_t *root, size_t entries) {
  femu_btree_init(tree);
  tree->root = root;
  tree->entry_count = entries;
  tree->commit_version = 1ULL;
}

static void harness_expect(femu_cow_btree_t *tree, const uint8_t *key, uint8_t val) {
  femu_slice_t got;
  assert(femu_btree_get(tree, femu_slice_from_bytes(key, 1U), &got));
  assert(got.len == 1U && got.ptr[0U] == val);
}

/* Harness 1a: upsert into an empty tree, then into the resulting 1-key leaf is covered by 1b. */
void proof_cow_btree_upsert_empty(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  uint8_t k = nondet_u8();
  uint8_t v = 11U;
  bool changed = false;
  femu_store_err_t e = femu_btree_upsert(&tree, femu_slice_from_bytes(&k, 1U), femu_slice_from_bytes(&v, 1U), &changed);
  if (e != FEMU_STORE_OK) {
    assert(e == FEMU_STORE_ERR_OOM && !changed);
    assert(tree.entry_count == 0U && tree.commit_version == 0ULL);
    assert(!femu_btree_get(&tree, femu_slice_from_bytes(&k, 1U), NULL));
  } else {
    assert(changed && tree.entry_count == 1U);
    assert(tree.root != NULL && tree.root->is_leaf && tree.root->height == 1U && tree.root->count == 1U);
    harness_expect(&tree, &k, v);
  }
  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 1b: upsert a symbolic key into a 1-key leaf: before / after the existing key, or overwriting it. */
void proof_cow_btree_upsert_leaf(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k = nondet_u8();
  uint8_t v0 = 11U, v = 22U;
  femu_cow_btree_t tree;
  harness_tree(&tree, harness_leaf(&k0, &v0, NULL, NULL), 1U);

  bool changed = false;
  femu_store_err_t e = femu_btree_upsert(&tree, femu_slice_from_bytes(&k, 1U), femu_slice_from_bytes(&v, 1U), &changed);
  if (e != FEMU_STORE_OK) {
    assert(e == FEMU_STORE_ERR_OOM && !changed);
    assert(tree.entry_count == 1U && tree.commit_version == 1ULL);
    harness_expect(&tree, &k0, v0);
  } else {
    assert(changed);
    assert(tree.entry_count == (k == k0 ? 1U : 2U));
    assert(tree.root->is_leaf && tree.root->height == 1U);
    harness_expect(&tree, &k, v);
    if (k != k0) harness_expect(&tree, &k0, v0);
  }
  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 1c: upsert a symbolic third key into a FULL leaf (`MAX_KEYS == 2`): the leaf splits into a height-2
 * internal root whichever of the three positions the new key lands in; OOM at any allocation preserves the tree. */
void proof_cow_btree_upsert_split(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  uint8_t k = nondet_u8();
  __CPROVER_assume(k0 < k1 && k != k0 && k != k1);
  uint8_t v0 = 11U, v1 = 22U, v = 33U;
  femu_cow_btree_t tree;
  harness_tree(&tree, harness_leaf(&k0, &v0, &k1, &v1), 2U);

  bool changed = false;
  femu_store_err_t e = femu_btree_upsert(&tree, femu_slice_from_bytes(&k, 1U), femu_slice_from_bytes(&v, 1U), &changed);
  if (e != FEMU_STORE_OK) {
    assert(e == FEMU_STORE_ERR_OOM && !changed);
    assert(tree.entry_count == 2U && tree.commit_version == 1ULL);
    assert(tree.root->is_leaf && tree.root->count == 2U);
    assert(!femu_btree_get(&tree, femu_slice_from_bytes(&k, 1U), NULL));
  } else {
    assert(changed && tree.entry_count == 3U);
    assert(tree.root != NULL && !tree.root->is_leaf && tree.root->height == 2U);
    harness_expect(&tree, &k, v);
  }
  harness_expect(&tree, &k0, v0);
  harness_expect(&tree, &k1, v1);
  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 2a: snapshot name capacity guard (`MAX_SNAP_NAME_LEN == 4`), then CoW overwrite after a checkpoint
 * and restore: the snapshot keeps the original value whether the overwrite succeeded or hit OOM. */
void proof_cow_btree_snapshot_overwrite(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  __CPROVER_assume(k0 < k1);
  uint8_t v0 = 10U, v1 = 20U, v_new = 99U;
  femu_cow_btree_t tree;
  harness_tree(&tree, harness_leaf(&k0, &v0, &k1, &v1), 2U);

  /* Overlong snapshot name (`len == 5 > FEMU_BTREE_MAX_SNAP_NAME_LEN`) MUST fail closed */
  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s1234")) == FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME);
  /* Exact `FEMU_BTREE_MAX_SNAP_NAME_LEN` (`4` bytes) MUST succeed */
  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);

  bool chg = false;
  if (femu_btree_upsert(&tree, femu_slice_from_bytes(&k0, 1U), femu_slice_from_bytes(&v_new, 1U), &chg) ==
      FEMU_STORE_OK) {
    harness_expect(&tree, &k0, v_new);
  } else {
    harness_expect(&tree, &k0, v0);
  }
  harness_expect(&tree, &k1, v1);

  /* Restore `"s123"`: original snapshot keys and values MUST be untouched by the CoW mutation */
  assert(femu_btree_restore(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);
  assert(tree.entry_count == 2U);
  harness_expect(&tree, &k0, v0);
  harness_expect(&tree, &k1, v1);

  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Harness 2b: CoW remove after a checkpoint, then restore. */
void proof_cow_btree_snapshot_remove(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  __CPROVER_assume(k0 < k1);
  uint8_t v0 = 10U, v1 = 20U;
  femu_cow_btree_t tree;
  harness_tree(&tree, harness_leaf(&k0, &v0, &k1, &v1), 2U);
  assert(femu_btree_checkpoint(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);

  bool rem = false;
  if (femu_btree_remove(&tree, femu_slice_from_bytes(&k1, 1U), &rem) == FEMU_STORE_OK) {
    assert(rem && tree.entry_count == 1U);
    assert(!femu_btree_get(&tree, femu_slice_from_bytes(&k1, 1U), NULL));
  } else {
    assert(!rem && tree.entry_count == 2U);
    harness_expect(&tree, &k1, v1);
  }
  harness_expect(&tree, &k0, v0);

  assert(femu_btree_restore(&tree, femu_slice_from_cstr("s123")) == FEMU_STORE_OK);
  assert(tree.entry_count == 2U);
  harness_expect(&tree, &k0, v0);
  harness_expect(&tree, &k1, v1);

  femu_btree_destroy(&tree);
  assert(tree.root == NULL);
}

/* Saving a filtered view replaces the old checkpoint, leaving the live tree and its revision untouched. */
void proof_cow_btree_snapshot_view(void) {
  uint8_t a = 1U, b = 2U, av = nondet_u8(), bv = nondet_u8();
  femu_cow_btree_t live, view;
  harness_tree(&live, harness_leaf(&a, &av, &b, &bv), 2U);
  harness_tree(&view, harness_leaf(&a, &av, NULL, NULL), 1U);
  view.commit_version = 8ULL;
  femu_slice_t name = femu_slice_from_cstr("d");
  femu_btree_node_t *original = live.root;
  uint64_t epoch = live.epoch;
  assert(femu_btree_checkpoint(&live, name) == FEMU_STORE_OK);
  assert(femu_btree_checkpoint_view(&live, name, NULL) == FEMU_STORE_ERR_INVALID_INPUT);
  assert(live.snapshots[0].root == original);
  assert(femu_btree_checkpoint_view(&live, name, &view) == FEMU_STORE_OK);
  assert(live.root == original && live.entry_count == 2U && live.commit_version == 1ULL && live.epoch == epoch);
  assert(live.snapshots[0].root == view.root && live.snapshots[0].commit_version == 8ULL);
  femu_btree_destroy(&view);
  harness_expect(&live, &b, bv);
  assert(femu_btree_restore(&live, name) == FEMU_STORE_OK);
  assert(live.entry_count == 1U && live.commit_version == 8ULL);
  harness_expect(&live, &a, av);
  assert(!femu_btree_get(&live, femu_slice_from_bytes(&b, 1U), NULL));
  femu_btree_destroy(&live);
}

/* Harness 3: Height-2 internal remove -> underfull leaf sibling borrow & merge/collapse -> OOM preservation */
void proof_cow_btree_remove_rebalance(void) {
  uint8_t k0 = nondet_u8();
  uint8_t k1 = nondet_u8();
  uint8_t k2 = nondet_u8();
  __CPROVER_assume(k0 < k1 && k1 < k2);
  bool has_third = (nondet_u8() & 1U) != 0U;

  uint8_t v0 = 11U, v1 = 22U, v2 = 33U;
  femu_btree_kv_t *kv0 = kv_alloc(femu_slice_from_bytes(&k0, 1U), femu_slice_from_bytes(&v0, 1U), NULL);
  femu_btree_kv_t *kv1 = kv_alloc(femu_slice_from_bytes(&k1, 1U), femu_slice_from_bytes(&v1, 1U), NULL);
  femu_btree_kv_t *kv2 =
      has_third ? kv_alloc(femu_slice_from_bytes(&k2, 1U), femu_slice_from_bytes(&v2, 1U), NULL) : NULL;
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

void proof_cow_btree_checkpoint_admission(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  uint8_t occupied = nondet_u8() & 3U;
  static const uint8_t names[] = {'a', 'b', 'c', '!'};
  for (size_t slot = 0U; slot < FEMU_BTREE_MAX_SNAPSHOTS; slot++) {
    if ((occupied & (1U << slot)) != 0U) {
      tree.snapshots[slot].valid = true;
      tree.snapshots[slot].name_len = 1U;
      tree.snapshots[slot].name[0] = (char)names[slot];
    }
  }
  femu_cow_btree_t before;
  memcpy(&before, &tree, sizeof(tree));
  uint8_t name = nondet_u8() & 3U;
  femu_store_err_t expected = FEMU_STORE_OK;
  if (name == 3U) expected = FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME;
  else if (name == 2U && occupied == 3U) expected = FEMU_STORE_ERR_SNAPSHOT_LIMIT;
  assert(femu_btree_check_checkpoint(&tree, femu_slice_from_bytes(&names[name], 1U)) == expected);
  assert(memcmp(&tree, &before, sizeof(tree)) == 0);
}

typedef struct {
  femu_btree_attachment_t attachment;
  unsigned refs;
} harness_attachment_t;

static void harness_attachment_retain(femu_btree_attachment_t *attachment) {
  ((harness_attachment_t *)attachment)->refs++;
}

static void harness_attachment_release(femu_btree_attachment_t *attachment) {
  harness_attachment_t *owner = (harness_attachment_t *)attachment;
  assert(owner->refs > 0U);
  owner->refs--;
}

/* A shared leaf owns the value until its last tree is released. Allocation failure owns nothing. */
void proof_cow_btree_attached_value(void) {
  femu_cow_btree_t live, snapshot;
  harness_attachment_t owner = {{harness_attachment_retain, harness_attachment_release, 1U}, 1U};
  femu_slice_t key = femu_slice_from_cstr("k");
  femu_slice_t value = femu_slice_from_cstr("v");
  femu_btree_node_t *leaf = node_alloc(true, 1U);
  __CPROVER_assume(leaf != NULL);
  femu_btree_kv_t *kv = kv_alloc(key, value, &owner.attachment);
  if (kv == NULL) {
    assert(owner.refs == 1U);
    node_release(leaf);
    return;
  }
  leaf->keys[0] = kv;
  leaf->prefixes[0] = kv->key_prefix_be;
  leaf->count = 1U;
  harness_tree(&live, leaf, 1U);
  harness_attachment_release(&owner.attachment);
  assert(owner.refs == 1U);
  femu_btree_fork_view(&live, &snapshot);
  femu_btree_destroy(&live);
  assert(owner.refs == 1U);
  femu_btree_destroy(&snapshot);
  assert(owner.refs == 0U);
}

/* The separator factory copies the key but cannot retain the attached data. */
void proof_cow_btree_attached_separator(void) {
  harness_attachment_t owner = {{harness_attachment_retain, harness_attachment_release, 1U}, 1U};
  femu_slice_t key = femu_slice_from_cstr("k"), val = femu_slice_from_cstr("v");
  femu_btree_kv_t *value = kv_alloc(key, val, &owner.attachment);
  __CPROVER_assume(value != NULL);
  femu_btree_kv_t *separator = kv_separator(value);
  assert(owner.refs == 2U);
  kv_release(value);
  assert(owner.refs == 1U);
  if (separator != NULL) {
    assert(femu_slice_eq(kv_key_slice(separator), key));
    assert(separator->attachment == NULL && separator->val_len == 0U);
    kv_release(separator);
  }
  assert(owner.refs == 1U);
  harness_attachment_release(&owner.attachment);
}
