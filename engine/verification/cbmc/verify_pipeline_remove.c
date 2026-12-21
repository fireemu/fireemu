#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#include <assert.h>
#undef memcpy
#undef memmove
#undef memset
#include <string.h>
/* CBMC 6.11 has no body for memchr on this platform; the C standard's. An arbitrary answer sends a plain path into the branch for escaped ones. */
void *memchr(const void *bytes, int value, size_t count) {
  const unsigned char *at = bytes;
  for (size_t i = 0U; i < count; ++i)
    if (at[i] == (unsigned char)value) return (void *)(at + i);
  return NULL;
}
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/json/femu_json.c"
#ifdef FEMU_PROVE_MISSING_CHILD
#include "../../native/services/femu_services.h"
/* CBMC loses the key bytes when dereferencing a pointer loaded through the value union.
 * Prove that the comparison reads the fixture key before evaluating it through its original address. */
static femu_map_entry_t fixture_entry;
static bool compared;
static bool checked_key(const femu_slice_t *key, femu_slice_t expected) {
  assert(key == &fixture_entry.key);
  assert(!compared);
  compared = true;
  return femu_slice_eq(fixture_entry.key, expected);
}
#define femu_slice_from_bytes(...) ((femu_slice_t[]){(femu_slice_from_bytes)(__VA_ARGS__)})[0]
#define femu_slice_eq(lhs, rhs) checked_key(&(lhs), (rhs))
/* The first allocation is itself a violation, regardless of allocator behavior. */
static void *unexpected_allocation(femu_arena_t *arena, size_t bytes) {
  (void)arena;
  (void)bytes;
  assert(0 && "missing child deletion must not allocate");
  return NULL;
}
#define femu_arena_alloc unexpected_allocation
#endif
#include "../../native/services/femu_services.c"
#ifdef FEMU_PROVE_MISSING_CHILD
#undef femu_arena_alloc
#undef femu_slice_from_bytes
#undef femu_slice_eq
#endif

/* Called once per constant path, so the number of segments is known and no loop for a deep path is encoded. */
static void check_remove(const char *path, bool name) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  /* CBMC 6.11 loses entry pointers through the value union. Public comparisons exercise populated maps. */
  femu_fs_doc_t doc = {.name = femu_slice_from_cstr("a"), .create_time.seconds = 7, .update_time.seconds = 8,
                       .fields_map = {.kind = FEMU_VAL_MAP}};
  assert(fs_pipeline_remove_field(&doc, femu_slice_from_cstr(path), &arena));
  assert(doc.create_time.seconds == 7 && doc.update_time.seconds == 8);
  assert(doc.name.len == (name ? 0U : 1U));
  assert(doc.fields_map.u.map_val.count == 0U);
  femu_arena_destroy(&arena);
}

void proof_pipeline_remove(bool nested, bool name, size_t depth, size_t stage, size_t sort) {
  femu_json_val_t literal = {.kind = FEMU_JSON_BOOL, .u.bool_val = nested};
  femu_json_val_t quoted = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(name ? "true" : "false")};
  assert(!fs_pipeline_commit_enabled(NULL));
  assert(fs_pipeline_commit_enabled(&literal) == nested);
  assert(fs_pipeline_commit_enabled(&quoted) == name);
  assert(femu_pipeline_empty_map(nested, name, stage) == (nested || (name && stage == 0U)));
  bool ready = stage != 0U;
  uint32_t stream = femu_pipeline_stream_action(nested, name, ready);
  assert(stream == (nested && !name ? (ready ? 2U : 1U) : 0U));
  uint32_t action = femu_pipeline_transaction_action(nested, name, ready);
  assert((action == 1U) == (nested && !name && ready));
  assert((action == 2U) == (name && ready));
  assert((action == 3U) == (nested && !ready));
  assert((action == 0U) == (!nested && !(name && ready)));
  assert(femu_pipeline_option_spelling(nested, name) == (name ? 2U : nested ? 1U : 0U));
  assert(femu_pipeline_option_error(nested, name, stage != 0U) == (!nested ? 1U : name ? 2U : stage ? 3U : 0U));
  assert(femu_pipeline_envelope_status(nested, name) == ((!nested || name) ? 400U : 501U));
  assert(femu_pipeline_source_status(stage, false) == (stage ? 0U : 400U));
  assert(femu_pipeline_source_status(stage, true) == (stage ? 0U : 501U));
  bool before = femu_pipeline_remove_due(stage, sort, true);
  bool after = femu_pipeline_remove_due(stage, sort, false);
  assert(before == (stage < sort));
  assert(after == (stage > sort));
  assert((before != after) == (stage != sort));
  assert(!before || !after);
  uint32_t target = femu_pipeline_remove_target(depth, name);
  assert(target == ((depth < 1U || depth > 31U) ? 0U : (name && depth == 1U) ? 2U : 1U));
  if (name) check_remove("__name__", true);
  else if (nested) check_remove("v.x", false);
  else check_remove("v", false);
}

#ifdef FEMU_PROVE_MISSING_CHILD
void proof_pipeline_missing_child(bool populated) {
  femu_arena_t arena = {0};
  femu_value_t sibling = {.kind = FEMU_VAL_MAP};
  fixture_entry = (femu_map_entry_t){.key = femu_slice_from_cstr("y"), .value = &sibling};
  femu_value_t child = {.kind = FEMU_VAL_MAP,
                        .u.map_val = {.entries = populated ? &fixture_entry : NULL, .count = populated ? 1U : 0U}};
  /* Start after the parent lookup. CBMC 6.11 loses entry pointers across the value union. */
  femu_map_entry_t parent = {.key = femu_slice_from_cstr("v"), .value = &child};
  femu_value_t root = {.kind = FEMU_VAL_MAP, .u.map_val = {.entries = &parent, .count = 1U}};
  femu_slice_t path[] = {femu_slice_from_cstr("v"), femu_slice_from_cstr("x")};
  size_t used = arena.total_used;
  assert(map_set_child(&root, path, 2U, NULL, &arena, child));
  assert(compared == populated);
  assert(root.u.map_val.count == 1U && root.u.map_val.entries == &parent);
  assert(parent.value == &child);
  assert(child.u.map_val.count == (populated ? 1U : 0U));
  assert(arena.total_used == used);
  assert(fixture_entry.value == &sibling);
  assert(fixture_entry.key.len == 1U && fixture_entry.key.ptr[0] == 'y');
}
#endif
