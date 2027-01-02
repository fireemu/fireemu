#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U

#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

/* Single-threaded fixture: model the reference operations even on Darwin, where CBMC lacks __c11_atomic_* bodies. */
#include "rules_atomic.h"
#undef atomic_init
#undef atomic_fetch_sub_explicit
#define atomic_init(p, value) (*(p) = (value))
#define atomic_fetch_sub_explicit(p, value, order) ((*(p) -= (value)) + (value))

#undef memcpy
#undef memmove
#undef memset

static bool capture_oom;

static void *capture_malloc(size_t size) {
  void *p = malloc(size);
  if (p == NULL) capture_oom = true;
  return p;
}

#define malloc capture_malloc
#include "../../native/store/femu_cow_btree.c"
#undef malloc
#include "../../native/io/femu_session_lookup.inc"
#include "../../native/services/femu_session_scope.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);

static void expect_key_bytes(const femu_btree_kv_t *record, femu_slice_t expected) {
  const femu_slice_t key = kv_key_slice(record);
  assert(key.len == expected.len);
  const uint8_t byte = nondet_u8();
  __CPROVER_assume(byte < expected.len);
  assert(key.ptr[byte] == expected.ptr[byte]);
}

/* Construct the assumed live leaf directly. Its records are dynamic so the production release path must still free them. */
static femu_btree_kv_t *fixture_record(femu_slice_t key, femu_slice_t value) {
  femu_btree_kv_t *record = __CPROVER_allocate(sizeof(*record), 0);
  uint8_t *bytes = __CPROVER_allocate(key.len + value.len, 0);
  memcpy(bytes, key.ptr, key.len);
  memcpy(bytes + key.len, value.ptr, value.len);
  record->bytes = bytes;
  femu_ref_init(&record->refs, 1U);
  record->key_len = (uint32_t)key.len;
  record->val_len = (uint32_t)value.len;
  record->attachment = NULL;
  record->key_prefix_be = femu_btree_key_prefix_be64(key.ptr, key.len);
  return record;
}

static void check_capture_membership(femu_slice_t named_key) {
  static femu_services_t services;
  static femu_session_registry_t registry;
  char *claimed_buckets[] = {"named"};
  memcpy(registry.default_project, "daemon", sizeof("daemon"));
  memcpy(registry.rows[0].project, "daemon", sizeof("daemon"));
  memcpy(registry.rows[1].project, "other", sizeof("other"));
  registry.rows[1].buckets = claimed_buckets;
  registry.rows[1].bucket_count = 1U;
  registry.rows[1].serial = 1U;
  const bool registered = nondet_bool();
  registry.count = registered ? 2U : 1U;
  services.profile.auth_sessions = &registry;

  static const uint8_t default_config[] = "bkt/daemon";
  static const uint8_t content[] = "value";
  const femu_slice_t default_key = femu_slice_from_bytes(default_config, sizeof(default_config) - 1U);
  const femu_slice_t value = femu_slice_from_bytes(content, sizeof(content) - 1U);
  femu_btree_node_t *root = __CPROVER_allocate(sizeof(*root), 1);
  femu_ref_init(&root->refs, 1U);
  root->height = 1U;
  root->is_leaf = true;
  femu_btree_kv_t *default_record = fixture_record(default_key, value);
  femu_btree_kv_t *named_record = fixture_record(named_key, value);
  root->count = 2U;
  root->keys[0] = default_record;
  root->keys[1] = named_record;
  root->prefixes[0] = default_record->key_prefix_be;
  root->prefixes[1] = named_record->key_prefix_be;
  services.storage_store.root = root;
  services.storage_store.entry_count = 2U;

  femu_cow_btree_t staged;
  const bool ok = femu_session_scope_stage_default(&services, FEMU_SESSION_TREE_STORAGE, &services.storage_store, &staged);
  assert(ok == !capture_oom);
  assert(services.storage_store.root == root && services.storage_store.entry_count == 2U);
  assert(root->is_leaf && root->count == 2U);
  assert(root->keys[0] == default_record && root->keys[1] == named_record);
  expect_key_bytes(default_record, default_key);
  expect_key_bytes(named_record, named_key);
  if (!registered) assert(ok);
  if (ok) {
    const size_t expected_count = registered ? 1U : 2U;
    assert(staged.entry_count == expected_count);
    assert(staged.root != NULL && staged.root->is_leaf && staged.root->count == expected_count);
    assert(staged.root->keys[0] == default_record);
    if (registered) {
      assert(staged.root != root && femu_ref_load_relaxed(&default_record->refs) == 2U && femu_ref_load_relaxed(&named_record->refs) == 1U);
    } else {
      assert(staged.root == root && staged.root->keys[1] == named_record && femu_ref_load_relaxed(&root->refs) == 2U);
    }
    femu_btree_destroy(&staged);
  } else {
    assert(staged.root == NULL && staged.entry_count == 0U);
  }
  assert(femu_ref_load_relaxed(&root->refs) == 1U && femu_ref_load_relaxed(&default_record->refs) == 1U && femu_ref_load_relaxed(&named_record->refs) == 1U);
  femu_btree_destroy(&services.storage_store);
}

void proof_storage_default_capture_config(void) {
  static const uint8_t key[] = "bkt/named";
  check_capture_membership(femu_slice_from_bytes(key, sizeof(key) - 1U));
}

void proof_storage_default_capture_object(void) {
  static const uint8_t key[] = "obj/named/item";
  check_capture_membership(femu_slice_from_bytes(key, sizeof(key) - 1U));
}

void proof_storage_default_capture_version(void) {
  static const uint8_t key[] = "ver/named/item\0" "00000000000000000001";
  check_capture_membership(femu_slice_from_bytes(key, sizeof(key) - 1U));
}
