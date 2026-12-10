#include "femu_rtdb_update.h"

femu_rtdb_patch_err_t femu_rtdb_patch_entries(const femu_rtdb_json_t *body, const femu_rtdb_json_key_at_t *order,
                                              size_t order_count, const femu_rtdb_limits_t *limits,
                                              femu_arena_t *arena, femu_rtdb_patch_entry_t **out, size_t *count) {
  (void)body; (void)order; (void)order_count; (void)limits; (void)arena; (void)out; (void)count;
  return FEMU_RTDB_PATCH_REFUSED;
}

bool femu_rtdb_write_tree(const femu_slice_t *raw, const femu_slice_t *const *keys, const size_t *depths, size_t count,
                          femu_arena_t *arena, femu_rtdb_write_node_t *root) {
  (void)raw; (void)keys; (void)depths; (void)count; (void)arena; (void)root;
  return false;
}

size_t femu_rtdb_write_order(const femu_rtdb_write_node_t *root, size_t *order, size_t cap) {
  (void)root; (void)order; (void)cap;
  return 0U;
}
