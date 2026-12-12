#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U

#include <assert.h>

#include "../../native/base/femu_arena.c"
#include "../../native/store/femu_cow_btree.c"
#include "../../native/io/femu_control_sessions.c"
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
  femu_btree_node_t *root = node_alloc(true, 1U);
  __CPROVER_assume(root != NULL);
  femu_btree_kv_t *default_record = kv_alloc(default_key, value, NULL);
  __CPROVER_assume(default_record != NULL);
  femu_btree_kv_t *named_record = kv_alloc(named_key, value, NULL);
  __CPROVER_assume(named_record != NULL);
  root->count = 2U;
  root->keys[0] = default_record;
  root->keys[1] = named_record;
  root->prefixes[0] = default_record->key_prefix_be;
  root->prefixes[1] = named_record->key_prefix_be;
  services.storage_store.root = root;
  services.storage_store.entry_count = 2U;

  femu_cow_btree_t staged;
  const bool ok = femu_session_scope_stage_default_storage(&services, &staged);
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
      assert(staged.root != root && default_record->refcount == 2U && named_record->refcount == 1U);
    } else {
      assert(staged.root == root && staged.root->keys[1] == named_record && root->refcount == 2U);
    }
    femu_btree_destroy(&staged);
  } else {
    assert(staged.root == NULL && staged.entry_count == 0U);
  }
  assert(root->refcount == 1U && default_record->refcount == 1U && named_record->refcount == 1U);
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
