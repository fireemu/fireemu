/* Every record shape, with arbitrary number bits and up to four bytes per string. */
#include <assert.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_tree.c"

bool nondet_bool(void);
uint8_t nondet_byte(void);
int64_t nondet_i64(void);
double nondet_double(void);

void proof_rtbdata_record(void) {
  uint8_t node_kind = nondet_byte();
  uint8_t priority_kind = nondet_byte();
  size_t value_len = nondet_byte(), priority_len = nondet_byte();
  __CPROVER_assume(node_kind <= 3U && priority_kind <= 2U);
  __CPROVER_assume(value_len <= 4U && priority_len <= 4U);
  uint8_t value_text[4], priority_text[4];
  for (size_t i = 0U; i < 4U; ++i) {
    value_text[i] = nondet_byte();
    priority_text[i] = nondet_byte();
  }
  femu_rtdb_priority_t priority = {0};
  priority.kind = (femu_rtdb_priority_kind_t)priority_kind;
  priority.number.is_double = nondet_bool();
  priority.number.i = nondet_i64();
  priority.number.d = nondet_double();
  priority.text = priority_text;
  priority.text_len = priority_len;

  femu_rtdb_leaf_t value = {0};
  value.kind = node_kind == 0U ? FEMU_RTDB_LEAF_BOOL : (femu_rtdb_leaf_kind_t)node_kind;
  value.boolean = nondet_bool();
  value.number.is_double = nondet_bool();
  value.number.i = nondet_i64();
  value.number.d = nondet_double();
  value.text = value_text;
  value.text_len = value_len;

  const femu_rtdb_leaf_t *leaf = node_kind == 0U ? NULL : &value;
  size_t at = 2U + (priority_kind == 1U ? 8U : (priority_kind == 2U ? 4U + priority_len : 0U));
  size_t size = rec_size(leaf, &priority);
  assert(size == at + (node_kind == 2U ? 8U : (node_kind == 3U ? value_len : 0U)));
  assert(size >= 2U && size <= 18U);
  uint8_t bytes[19];
  memset(bytes, 0xa5, sizeof(bytes));
  rec_write(bytes, leaf, &priority);
  assert(bytes[0] == (node_kind == 0U ? 0U : node_kind == 1U ? (value.boolean ? 2U : 1U)
                                           : node_kind == 2U ? (value.number.is_double ? 4U : 3U) : 5U));
  assert(bytes[1] == (priority_kind == 0U ? 0U : priority_kind == 1U ? (priority.number.is_double ? 2U : 1U) : 3U));
  size_t untouched = nondet_byte();
  __CPROVER_assume(untouched >= size && untouched < sizeof(bytes));
  assert(bytes[untouched] == 0xa5U);

  femu_rtdb_node_info_t back;
  rec_read(femu_slice_from_bytes(bytes, size), &back);
  assert(back.exists && back.has_children == (node_kind == 0U));
  assert(back.priority.kind == priority.kind);
  if (priority_kind == 1U) {
    assert(back.priority.number.is_double == priority.number.is_double);
    if (priority.number.is_double) {
      assert(memcmp(&back.priority.number.d, &priority.number.d, sizeof(double)) == 0);
    } else {
      assert(back.priority.number.i == priority.number.i);
    }
  } else if (priority_kind == 2U) {
    assert(bytes[2] == priority_len && bytes[3] == 0U && bytes[4] == 0U && bytes[5] == 0U);
    assert(back.priority.text_len == priority_len && back.priority.text == bytes + 6U);
    for (size_t i = 0U; i < priority_len; ++i) assert(back.priority.text[i] == priority_text[i]);
  }

  if (node_kind != 0U) assert(back.leaf.kind == value.kind);
  if (node_kind == 1U) {
    assert(back.leaf.boolean == value.boolean);
  } else if (node_kind == 2U) {
    assert(back.leaf.number.is_double == value.number.is_double);
    if (value.number.is_double) {
      assert(memcmp(&back.leaf.number.d, &value.number.d, sizeof(double)) == 0);
    } else {
      assert(back.leaf.number.i == value.number.i);
    }
  } else if (node_kind == 3U) {
    assert(back.leaf.text_len == value_len && back.leaf.text == bytes + at);
    for (size_t i = 0U; i < value_len; ++i) assert(back.leaf.text[i] == value_text[i]);
  }
}

/* A stable sort followed by duplicate compaction keeps the final occurrence of each input key. */
void proof_rtbdata_member_sort(void) {
  uint8_t keys[3];
  femu_rtdb_json_t values[3] = {0};
  femu_rtdb_member_t members[3];
  size_t n = nondet_byte();
  __CPROVER_assume(n <= 3U);
  for (size_t i = 0U; i < 3U; ++i) {
    keys[i] = nondet_byte();
    members[i].key = &keys[i];
    members[i].key_len = 1U;
    members[i].value = &values[i];
  }
  size_t kept = femu_rtdb_json_sort_members(members, n);
  assert(kept <= n);
  size_t distinct = 0U;
  for (size_t i = 0U; i < n; ++i) {
    bool last = true;
    for (size_t j = i + 1U; j < n; ++j) {
      if (keys[i] == keys[j]) last = false;
    }
    if (last) {
      ++distinct;
      bool present = false;
      for (size_t j = 0U; j < kept; ++j) {
        if (members[j].key == &keys[i] && members[j].value == &values[i]) present = true;
      }
      assert(present);
    }
  }
  assert(kept == distinct);
  for (size_t i = 0U; i < kept; ++i) {
    assert(members[i].key_len == 1U);
    if (i != 0U) assert(*members[i - 1U].key < *members[i].key);
  }
}

/* At most three children can only project to an array via one-byte decimal indices below six. */
void proof_rtbdata_projection_size(void) {
  uint8_t keys[3][2];
  femu_rtdb_member_t members[3] = {0};
  size_t n = nondet_byte();
  __CPROVER_assume(n <= 3U);
  bool dense = true;
  size_t expected = 0U;
  for (size_t i = 0U; i < n; ++i) {
    keys[i][0] = nondet_byte();
    keys[i][1] = nondet_byte();
    members[i].key = keys[i];
    members[i].key_len = nondet_byte();
    __CPROVER_assume(members[i].key_len <= 2U);
    if (members[i].key_len != 1U || keys[i][0] < '0' || keys[i][0] >= '0' + 2U * n) {
      dense = false;
    } else {
      size_t length = keys[i][0] - '0' + 1U;
      if (length > expected) expected = length;
    }
  }
  assert(array_length(members, n, 2U * n) == (dense ? expected : 0U));
}
