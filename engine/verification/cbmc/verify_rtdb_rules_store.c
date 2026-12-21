/* Namespace and observation storage. The same loader outlives all returned views. */
#include <assert.h>

#include "../../native/rtdb/femu_rtdb_rules_store.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);

/* Two arbitrary entries, with zero to two bytes of namespace. Equal names select the first entry. */
void proof_rtdb_rules_store_lookup(void) {
  uint8_t keys[2][2], source[2][2] = {{1U, 0U}, {2U, 3U}}, request[2] = {nondet_u8(), nondet_u8()};
  femu_rtdb_rules_t rules[2] = {0};
  loaded_t records[2] = {0};
  femu_rtdb_rules_store_t store = {.items = records, .count = nondet_u8(), .cap = 2U};
  size_t len = nondet_u8();
  __CPROVER_assume(len <= 2U && store.count <= 2U);
  size_t first = 2U;
  for (size_t i = 0U; i < 2U; ++i) {
    keys[i][0] = nondet_u8();
    keys[i][1] = nondet_u8();
    records[i].ns = keys[i];
    records[i].ns_len = nondet_u8();
    __CPROVER_assume(records[i].ns_len <= 2U);
    records[i].text = source[i];
    records[i].text_len = i + 1U;
    records[i].rules = &rules[i];
    if (first == 2U && i < store.count && records[i].ns_len == len &&
        (len == 0U || keys[i][0] == request[0]) && (len < 2U || keys[i][1] == request[1])) first = i;
  }
  femu_slice_t key = femu_slice_from_bytes(request, len);
  femu_slice_t output = key;
  assert(femu_rtdb_rules_store_get(NULL, key, &output) == NULL && output.ptr == key.ptr && output.len == len);
  const femu_rtdb_rules_t *got = femu_rtdb_rules_store_get(&store, key, &output);
  assert(got == femu_rtdb_rules_store_get(&store, key, NULL));
  if (first == 2U) {
    assert(got == NULL && output.ptr == key.ptr && output.len == len);
  } else {
    assert(got == &rules[first] && output.ptr == source[first] && output.len == first + 1U);
  }
}

/* The parent has one rule in an arbitrary slot. Its child may have no expression nodes. Allocation failure can leave either level incomplete. */
void proof_rtdb_rules_observations(void) {
  femu_rtdb_rules_rule_t parent = {.node_count = 1U}, child = {.node_count = nondet_bool() ? 1U : 0U};
  femu_rtdb_rules_level_t nested = {.validate = &child};
  femu_rtdb_rules_child_t edge = {.level = &nested};
  femu_rtdb_rules_level_t top = {.children = &edge, .child_count = 1U};
  if (nondet_bool()) top.read = &parent;
  else if (nondet_bool()) top.write = &parent;
  else top.validate = &parent;
  assert(observations_complete(NULL) && !observations_complete(&top));
  observations(&top, true);
  assert(observations_complete(&top) == (parent.observations != NULL && (child.node_count == 0U || child.observations != NULL)));
  observation_t *previous = parent.observations;
  if (previous != NULL) {
    assert(previous->result.first == NULL && previous->name.first == NULL && previous->prefix.first == NULL);
    previous->result.first = calloc(1U, sizeof(coverage_entry_t));
  }
  observations(&top, true);
  if (previous != NULL) assert(parent.observations == previous);
  assert(observations_complete(&top) == (parent.observations != NULL && (child.node_count == 0U || child.observations != NULL)));
  observations(&top, false);
  assert(parent.observations == NULL && child.observations == NULL && !observations_complete(&top));
  observations(&top, false);
  assert(parent.observations == NULL && child.observations == NULL);
}
