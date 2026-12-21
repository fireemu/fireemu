/* The RTDB query stores borrowed pointers. Check the fields on the real C aggregates, including inactive and missing inputs. */
#include <assert.h>
#include "../../native/rtdb/femu_rtdb_path.c"
#include "../../native/rtdb/femu_rtdb_query.c"

_Bool nondet_bool(void);
unsigned nondet_uint(void);
int64_t nondet_i64(void);
size_t nondet_size(void);

void proof_rtbdata_query_setup(void) {
  femu_rtdb_query_t query;
  femu_rtdb_path_t path = {1U, 1U, {'x'}};
  femu_rtdb_order_t order = (femu_rtdb_order_t)nondet_uint();
  __CPROVER_assume(order >= FEMU_RTDB_ORDER_PRIORITY && order <= FEMU_RTDB_ORDER_CHILD);
  bool has_path = nondet_bool();
  femu_rtdb_query_init(&query, order, has_path ? &path : NULL);
  assert(query.order == order && !query.start.present && !query.end.present);
  assert(query.limit_kind == FEMU_RTDB_LIMIT_NONE && query.limit == 0U);
  if (has_path && order == FEMU_RTDB_ORDER_CHILD) {
    assert(query.child.depth == 1U && query.child.len == 1U && query.child.text[0] == 'x');
  } else {
    assert(query.child.depth == 0U && query.child.len == 0U);
  }
  femu_rtdb_json_t value = {0};
  const uint8_t key[] = {'x', 0, 'y'};
  bool named = nondet_bool();
  bool inclusive = nondet_bool();
  bool present = nondet_bool();
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(key));
  femu_rtdb_bound_key_t fallback = nondet_bool() ? FEMU_RTDB_BOUND_KEY_MIN : FEMU_RTDB_BOUND_KEY_MAX;
  set_bound(&query.start, present ? &value : NULL, named ? key : NULL, length, fallback, inclusive);
  assert(query.start.present && query.start.inclusive == inclusive && !query.end.present);
  assert(query.start.value == (present ? &value : NULL));
  assert(query.start.key == (named ? key : NULL));
  assert(query.start.key_kind == (named ? FEMU_RTDB_BOUND_KEY_NAME : fallback));
  assert(query.start.key_len == (named ? length : 0U));
}

void proof_rtbdata_query_projection(void) {
  const uint8_t text[] = {'x', 0, 'y'};
  femu_rtdb_json_t value = {0};
  value.kind = (femu_rtdb_json_kind_t)nondet_uint();
  __CPROVER_assume(value.kind >= FEMU_RTDB_JSON_NULL && value.kind <= FEMU_RTDB_JSON_OBJECT);
  value.number = (femu_rtdb_number_t){nondet_bool(), nondet_i64(), 0.5};
  value.boolean = nondet_bool();
  value.text = text;
  value.text_len = nondet_size();
  __CPROVER_assume(value.text_len <= sizeof(text));
  femu_rtdb_index_t out;
  bool present = nondet_bool();
  index_of_bound(present ? &value : NULL, &out);
  if (!present || value.kind == FEMU_RTDB_JSON_NULL || value.kind >= FEMU_RTDB_JSON_ARRAY) {
    assert(out.kind == FEMU_RTDB_INDEX_ABSENT && out.text == NULL && out.text_len == 0U);
  } else if (value.kind == FEMU_RTDB_JSON_BOOL) {
    assert(out.kind == FEMU_RTDB_INDEX_BOOL && out.boolean == value.boolean);
  } else if (value.kind == FEMU_RTDB_JSON_NUMBER) {
    assert(out.kind == FEMU_RTDB_INDEX_NUMBER && out.number.is_double == value.number.is_double);
    assert(out.number.i == value.number.i && out.number.d == value.number.d);
  } else {
    assert(out.kind == FEMU_RTDB_INDEX_STRING && out.text == text && out.text_len == value.text_len);
  }

  femu_rtdb_node_info_t info = {0};
  info.exists = nondet_bool();
  info.has_children = nondet_bool();
  info.leaf.kind = (femu_rtdb_leaf_kind_t)nondet_uint();
  __CPROVER_assume(info.leaf.kind >= FEMU_RTDB_LEAF_BOOL && info.leaf.kind <= FEMU_RTDB_LEAF_STRING);
  info.leaf.boolean = value.boolean;
  info.leaf.number = value.number;
  info.leaf.text = text;
  info.leaf.text_len = value.text_len;
  index_of_node(&info, &out);
  if (!info.exists || info.has_children) {
    assert(out.kind == (info.exists ? FEMU_RTDB_INDEX_CHILDREN : FEMU_RTDB_INDEX_ABSENT));
    assert(!out.boolean && out.text == NULL && out.text_len == 0U);
  } else if (info.leaf.kind == FEMU_RTDB_LEAF_BOOL) {
    assert(out.kind == FEMU_RTDB_INDEX_BOOL && out.boolean == value.boolean);
  } else if (info.leaf.kind == FEMU_RTDB_LEAF_NUMBER) {
    assert(out.kind == FEMU_RTDB_INDEX_NUMBER && out.number.is_double == value.number.is_double);
    assert(out.number.i == value.number.i && out.number.d == value.number.d);
  } else {
    assert(out.kind == FEMU_RTDB_INDEX_STRING && out.text == text && out.text_len == value.text_len);
  }

  info.priority.kind = (femu_rtdb_priority_kind_t)nondet_uint();
  __CPROVER_assume(info.priority.kind >= FEMU_RTDB_PRIORITY_NONE && info.priority.kind <= FEMU_RTDB_PRIORITY_STRING);
  info.priority.number = value.number;
  info.priority.text = text;
  info.priority.text_len = value.text_len;
  index_of_priority(&info.priority, &out);
  if (info.priority.kind == FEMU_RTDB_PRIORITY_NONE) {
    assert(out.kind == FEMU_RTDB_INDEX_ABSENT && out.text == NULL && !out.boolean && out.text_len == 0U);
  } else if (info.priority.kind == FEMU_RTDB_PRIORITY_NUMBER) {
    assert(out.kind == FEMU_RTDB_INDEX_NUMBER && out.number.is_double == value.number.is_double);
    assert(out.number.i == value.number.i && out.number.d == value.number.d);
  } else {
    assert(out.kind == FEMU_RTDB_INDEX_STRING && out.text == text && out.text_len == value.text_len);
  }
}
