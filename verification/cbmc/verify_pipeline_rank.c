#include <assert.h>
#include "../../native/services/femu_fs_pipeline.c"

/* Exercise the qsort adapters and aliased map lookup using arbitrary times, three-byte paths and at most two map entries. */
void proof_pipeline_rank(int64_t seconds, int64_t other_seconds, uint32_t nanos, uint32_t other_nanos,
                         uint8_t a, uint8_t b, uint8_t c, uint8_t x, uint8_t y, uint8_t z, uint8_t m, uint8_t n, uint8_t count) {
  const uint8_t left[] = {a, b, c}, right[] = {x, y, z};
  const femu_slice_t first = {left, m % 4U}, second = {right, n % 4U};
  const femu_map_entry_t entries[] = {{.key = first}, {.key = second}};
  size_t used = count % 3U;
  const Value map = {.kind = FEMU_VAL_MAP, .u.map_val = {entries, used}};
  bool same = first.len == second.len && (first.len < 1 || a == x) && (first.len < 2 || b == y) && (first.len < 3 || c == z);
  assert(has_key(&map, first) == (used > 0));
  assert(has_key(&map, second) == (used == 2 || (used == 1 && same)));

  /* Zero encodes the end of the name, one the separator. Comparing base-258 integers then gives exact path order. */
  uint32_t key = 0, other_key = 0;
  for (size_t i = 0; i < 3; ++i) {
    key = 258U * key + (i >= first.len ? 0U : left[i] == '/' ? 1U : 2U + left[i]);
    other_key = 258U * other_key + (i >= second.len ? 0U : right[i] == '/' ? 1U : 2U + right[i]);
  }
  int order = (key > other_key) - (key < other_key);
  assert(femu_pipeline_name_cmp(first, second) == order);
  const Ranked lhs = {.row = {.name = first, .create_time = {seconds, nanos}}};
  const Ranked rhs = {.row = {.name = second, .create_time = {other_seconds, other_nanos}}};
  if (nanos != other_nanos) order = nanos > other_nanos ? -1 : 1;
  if (seconds != other_seconds) order = seconds > other_seconds ? -1 : 1;
  assert(newest_first(&lhs.row, &rhs.row) == order);
  assert(recent_cmp(&lhs, &rhs) == order);
  assert(recent_cmp(&rhs, &lhs) == -order);
}
