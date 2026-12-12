#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#include <assert.h>
#undef memcpy
#undef memmove
#undef memset
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_services.c"

void proof_pipeline_remove(bool nested, bool name, size_t depth, size_t stage, size_t sort) {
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
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  /* CBMC 6.11 loses entry pointers through the value union. Public comparisons exercise populated maps. */
  femu_fs_doc_t doc = {.name = femu_slice_from_cstr("a"), .create_time.seconds = 7, .update_time.seconds = 8,
                       .fields_map = {.kind = FEMU_VAL_MAP}};
  bool ok;
  if (name) ok = fs_pipeline_remove_field(&doc, femu_slice_from_cstr("__name__"), &arena);
  else ok = fs_pipeline_remove_field(&doc, femu_slice_from_cstr(nested ? "v.x" : "v"), &arena);
  assert(doc.create_time.seconds == 7 && doc.update_time.seconds == 8);
  assert(doc.name.len == (name ? 0U : 1U));
  assert(ok);
  assert(doc.fields_map.u.map_val.count == 0U);
  femu_arena_destroy(&arena);
}
