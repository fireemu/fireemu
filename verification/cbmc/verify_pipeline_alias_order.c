#include <assert.h>
#include "../../native/services/femu_services.c"

/* Model two alias paths sharing an optional parent. Individual keys have up to three arbitrary bytes. */
void proof_pipeline_alias_order(uint8_t a, uint8_t b, uint8_t c, uint8_t x, uint8_t y, uint8_t z, uint8_t m, uint8_t n,
                                bool parent, bool leaf, bool has_token, size_t index, size_t count, bool emitted) {
  const uint8_t left[] = {a, b, c}, right[] = {x, y, z};
  femu_slice_t first = {left, m % 4U}, second = {right, n % 4U};
  const femu_json_member_t fa = {.key = first}, fb = {.key = second};
  femu_slice_t prefix = femu_slice_from_cstr("p");
  femu_slice_t path_a[2] = {parent ? prefix : first, first}, path_b[2] = {parent ? prefix : second, second};
  fs_alias_t aa = {.key = first, .path = path_a, .depth = parent && leaf ? 2U : 1U};
  fs_alias_t ab = {.key = second, .path = path_b, .depth = parent ? 2U : 1U};
  uint32_t key = 0, other = 0;
  for (size_t i = 0; i < 3U; ++i) {
    key = key * 257U + (i < first.len ? 1U + left[i] : 0U);
    other = other * 257U + (i < second.len ? 1U + right[i] : 0U);
  }
  int order = (key > other) - (key < other);
  int member = fs_member_key_cmp(&fa, &fb);
  int alias = fs_alias_key_cmp(&aa, &ab);
  int path = fs_alias_path_cmp(&aa, &ab);
  assert((member > 0) - (member < 0) == order);
  assert((alias > 0) - (alias < 0) == order);
  assert((path > 0) - (path < 0) == (parent && !leaf ? -1 : order));
  assert(fs_alias_overlaps(&aa, &ab) == ((parent && !leaf) || order == 0));
  assert(fs_alias_overlaps(&ab, &aa) == ((parent && !leaf) || order == 0));

  const char *const recording[] = {has_token ? "add" : NULL, NULL};
  fs_shape_cursor_t cursor = {.next = recording};
  bool consumed = has_token && first.len == 3U && a == 'a' && b == 'd' && c == 'd';
  assert(fs_shape_take(&cursor, first) == consumed);
  assert(cursor.next == recording + (consumed ? 1 : 0));

  const femu_grpc_producer_t stream = {.emitted = emitted, .index = index, .count = count};
  assert(femu_grpc_producer_done(&stream) == (emitted && index == count));
}
