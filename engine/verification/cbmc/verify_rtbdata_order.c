/* RTDB write trees: exercise the concrete pointer stores around the proved merge and slot decisions. */
#include <assert.h>

#include "../../native/rtdb/femu_rtdb_update.c"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
size_t nondet_size(void);

/* A leaf at any node is optional. A grandchild must come after its own parent and before the other branch. */
void proof_rtbdata_visit(void) {
  size_t cap = nondet_size();
  __CPROVER_assume(cap <= 4U);
  size_t written[4] = {10U, 11U, 12U, 13U};
  size_t expected[4] = {10U, 11U, 12U, 13U};
  femu_rtdb_write_node_t root = {0}, children[2] = {0}, grandchild = {0};
  root.children = children;
  root.count = 2U;
  children[0].children = &grandchild;
  children[0].count = 1U;
  root.leaf = nondet_bool() ? 1U : FEMU_RTDB_WRITE_NO_LEAF;
  children[0].leaf = nondet_bool() ? 0U : FEMU_RTDB_WRITE_NO_LEAF;
  grandchild.leaf = nondet_bool() ? 3U : FEMU_RTDB_WRITE_NO_LEAF;
  children[1].leaf = nondet_bool() ? 2U : FEMU_RTDB_WRITE_NO_LEAF;
  size_t n = 0U;
  if (root.leaf == 1U && n < cap) expected[n++] = 1U;
  if (children[0].leaf == 0U && n < cap) expected[n++] = 0U;
  if (grandchild.leaf == 3U && n < cap) expected[n++] = 3U;
  if (children[1].leaf == 2U && n < cap) expected[n++] = 2U;
  size_t got = femu_rtdb_write_order(&root, written, cap);
  assert(got == n);
  for (size_t i = 0U; i < 4U; i++) assert(written[i] == expected[i]);
}

/* Two keys with zero to two segments. A differing segment has priority over depth. */
void proof_rtbdata_group_order(void) {
  uint8_t p[4] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
  femu_slice_t left[2] = {{&p[0], 1U}, {&p[1], 1U}};
  femu_slice_t right[2] = {{&p[2], 1U}, {&p[3], 1U}};
  const femu_slice_t *keys[2] = {left, right};
  size_t depths[2] = {nondet_size(), nondet_size()};
  __CPROVER_assume(depths[0] <= 2U && depths[1] <= 2U);
  gather_t g = {keys, depths, NULL, NULL};
  int want = depths[0] < depths[1] ? -1 : (depths[0] == depths[1] ? 0 : 1);
  if (depths[0] == 2U && depths[1] == 2U && p[1] != p[3]) want = p[1] < p[3] ? -1 : 1;
  if (depths[0] > 0U && depths[1] > 0U && p[0] != p[2]) want = p[0] < p[2] ? -1 : 1;
  assert(entry_cmp(&g, 0U, 1U) == want);
  assert(sort_le(SORT_ENTRIES, &g, 0U, 1U) == (want <= 0));
  assert(sort_le(SORT_ENTRIES, &g, 1U, 0U) == (want >= 0));
}

/* Seek an arbitrary byte, including one outside the stored range, then project the corresponding borrowed value. */
void proof_rtbdata_member_index(void) {
  uint8_t keys[3] = {'a', 'k', 'z'};
  femu_rtdb_json_t values[3] = {0};
  femu_rtdb_member_t entries[3] = {{&keys[0], 1U, &values[0]}, {&keys[1], 1U, &values[1]}, {&keys[2], 1U, &values[2]}};
  femu_rtdb_json_t object = {.kind = FEMU_RTDB_JSON_OBJECT, .members = entries, .count = 3U};
  uint8_t key = nondet_byte();
  size_t want = key == 'a' ? 0U : (key == 'k' ? 1U : (key == 'z' ? 2U : 3U));
  size_t at = member_index(&object, femu_slice_from_bytes(&key, 1U));
  assert(at == want);
  char name[2] = {(char)key, 0};
  const femu_rtdb_json_t *value = find(&object, name);
  assert(value == (want == 3U ? NULL : &values[want]));
}

void proof_rtbdata_permutation(void) {
  size_t order[3] = {nondet_size(), nondet_size(), nondet_size()};
  __CPROVER_assume(order[0] < 3U && order[1] < 3U && order[2] < 3U);
  __CPROVER_assume(order[0] != order[1] && order[1] != order[2] && order[2] != order[0]);
  uint64_t rank[3] = {4U, 4U, 4U};
  rtbdata_merge_rank(order, rank, 3U);
  for (size_t i = 0U; i < 3U; i++) {
    assert(rank[order[i]] == i);
    assert(rank[i] < 3U && order[rank[i]] == i);
  }
}
