/* Exercise the production snapshot path with each allocation failing in turn. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef NDEBUG
#error "The capture test requires assertions"
#endif

#define FEMU_SCALAR_SCANS 1
#define FEMU_TEST_ALLOC_COUNTERS 1

static size_t attempts, fail_at, scans;

static void *try_malloc(size_t size) {
  if (++attempts == fail_at) return NULL;
  return malloc(size);
}

#define malloc try_malloc
#include "../native/store/femu_cow_btree.c"
#include "../native/io/femu_control_sessions.c"

static size_t probe_scan(const femu_cow_btree_t *tree, femu_range_bound_t start, femu_range_bound_t end,
                         bool desc, size_t offset, size_t limit, femu_btree_visit_fn visit, void *ctx) {
  ++scans;
  return femu_btree_range_scan(tree, start, end, desc, offset, limit, visit, ctx);
}

#define femu_btree_range_scan probe_scan
#include "../native/services/femu_session_scope.c"
#undef femu_btree_range_scan
#undef malloc

static size_t refs;
static void add_ref(femu_btree_attachment_t *p) {
  (void)p;
  ++refs;
}

static void drop_ref(femu_btree_attachment_t *p) {
  (void)p;
  assert(refs > 0U);
  --refs;
}

static femu_btree_attachment_t owner = {add_ref, drop_ref, 400U};

static bool named_key(const char *distribution, size_t i) {
  if (strcmp(distribution, "Default") == 0) return false;
  if (strcmp(distribution, "Named") == 0) return true;
  if (strcmp(distribution, "Alternate") == 0) return i % 2U != 0U;
  assert(strcmp(distribution, "EveryThird") == 0);
  return i % 3U == 0U;
}

/* A valid tree cannot lose an entry during a scan. Check that a broken count or a missing selected key prevents publication. */
static void check_inconsistent_view(femu_services_t *svc, femu_session_registry_t *reg) {
  femu_cow_btree_t empty;
  assert(femu_session_scope_stage_default(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &empty));
  assert(empty.root == NULL && scans == 0U);
  femu_btree_destroy(&empty);
  svc->profile.auth_sessions = reg;
  reg->count = 2U;
  svc->storage_store.entry_count = 1U;
  assert(!femu_session_scope_stage_default(svc, FEMU_SESSION_TREE_STORAGE, &svc->storage_store, &empty));
  assert(empty.root == NULL && empty.entry_count == 0U);
  svc->storage_store.entry_count = 0U;
  default_capture_t missing = {{FEMU_SESSION_TREE_STORAGE, reg, {NULL, 0U}}, &empty, false};
  assert(!exclude_named_key(femu_slice_from_cstr("bkt/other"), femu_slice_from_cstr("ignored"), &missing));
  assert(missing.failed);
}

static size_t check_capture(femu_services_t *svc, femu_session_tree_t kind, bool registered, const char *distribution, size_t count) {
  static const char *const families[] = {"bkt", "obj", "ver"};
  char keys[129][64];
  bool named[129];
  assert(count <= sizeof(named) / sizeof(named[0]));
  femu_cow_btree_t firestore;
  femu_cow_btree_t *tree = kind == FEMU_SESSION_TREE_FIRESTORE ? &firestore : &svc->storage_store;
  femu_btree_init(tree);
  fail_at = 0U;
  size_t keep = 0U;
  for (size_t i = 0U; i < count; ++i) {
    named[i] = named_key(distribution, i);
    if (!registered || !named[i]) ++keep;
    int n = kind == FEMU_SESSION_TREE_FIRESTORE
        ? snprintf(keys[i], sizeof(keys[i]), "projects/%s/databases/(default)/documents/c/%03zu", named[i] ? "named" : "daemon", i)
        : snprintf(keys[i], sizeof(keys[i]), "%s/%s/%03zu", families[i % 3U], named[i] ? "other" : "daemon", i);
    assert(n > 0 && (size_t)n < sizeof(keys[i]));
    assert(femu_btree_upsert_attached(tree, femu_slice_from_cstr(keys[i]), femu_slice_from_cstr("test"),
                                     &owner, NULL) == FEMU_STORE_OK);
  }
  assert(refs == count);
  const size_t nodes = femu_btree_debug_live_nodes(), kvs = femu_btree_debug_live_kvs();
  const femu_btree_node_t *root = tree->root;
  const uint64_t version = tree->commit_version;
  size_t calls = 0U;
  for (size_t fault = 0U; fault <= calls; ++fault) {
    attempts = scans = 0U;
    fail_at = fault;
    femu_cow_btree_t staged;
    bool ok = femu_session_scope_stage_default(svc, kind, tree, &staged);
    assert(scans == (registered ? 1U : 0U));
    if (fault == 0U) calls = attempts;
    assert(ok == (fault == 0U));
    assert(tree->root == root && tree->commit_version == version && tree->entry_count == count && refs == count);
    if (!ok) {
      assert(staged.root == NULL && staged.entry_count == 0U);
    } else {
      assert(staged.entry_count == keep && staged.commit_version == version);
      assert((staged.root == root) == (keep == count));
      if (keep == count) assert(calls == 0U);
      for (size_t i = 0U; i < count; ++i) {
        femu_btree_attachment_t *p = NULL;
        bool found = femu_btree_get_attached(&staged, femu_slice_from_cstr(keys[i]), NULL, &p);
        assert(found == (!registered || !named[i]));
        if (found) assert(p == &owner);
      }
      femu_btree_destroy(&staged);
    }
    assert(femu_btree_debug_live_nodes() == nodes && femu_btree_debug_live_kvs() == kvs && refs == count);
    if (root != NULL) assert(root->refcount == 1U);
  }
  femu_btree_destroy(tree);
  assert(refs == 0U && femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
  return calls;
}

int main(void) {
  static femu_session_registry_t registry;
  static femu_services_t services;
  char *buckets[] = {"other"};
  strcpy(registry.default_project, "daemon");
  strcpy(registry.rows[0].project, "daemon");
  strcpy(registry.rows[1].project, "named");
  registry.rows[1].buckets = buckets;
  registry.rows[1].bucket_count = 1U;
  registry.rows[1].serial = 1U;
  check_inconsistent_view(&services, &registry);

  FILE *table = fopen("verification/pict/storage-capture-faults.tsv", "r");
  assert(table != NULL);
  char line[128], distribution[32];
  assert(fgets(line, sizeof(line), table) != NULL);
  assert(strcmp(line, "NamedSession\tDistribution\tEntries\n") == 0);
  size_t rows = 0U, failures = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    unsigned registered;
    size_t count;
    assert(sscanf(line, "%u %31s %zu", &registered, distribution, &count) == 3 && registered <= 1U);
    registry.count = registered + 1U;
    failures += check_capture(&services, FEMU_SESSION_TREE_STORAGE, registered != 0U, distribution, count);
    failures += check_capture(&services, FEMU_SESSION_TREE_FIRESTORE, registered != 0U, distribution, count);
    ++rows;
  }
  assert(feof(table) && !ferror(table) && rows == 72U && failures > 0U);
  assert(fclose(table) == 0);
  printf("Storage and Firestore capture: %zu cases, %zu allocation failures checked.\n", rows * 2U, failures);
  return 0;
}
