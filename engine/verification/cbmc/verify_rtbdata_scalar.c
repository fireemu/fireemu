/* The tree and JSON writers borrow a leaf's active payload before any arena copy. Check both projections, including exact double bits. */
#include <assert.h>
#include <string.h>

#include "../../native/rtdb/femu_rtbdata_scalar.h"

extern unsigned int nondet_uint(void);
extern int64_t nondet_i64(void);
extern uint64_t nondet_u64(void);
extern bool nondet_bool(void);

void proof_rtbdata_scalar(void) {
  const uint8_t text[] = {'x', 0U, 'y'};
  uint64_t bits = nondet_u64();
  femu_rtdb_number_t number = {nondet_bool(), nondet_i64(), 0.0};
  memcpy(&number.d, &bits, sizeof(bits));
  size_t len = nondet_uint();
  __CPROVER_assume(len <= sizeof(text));
  femu_rtdb_priority_kind_t kind = (femu_rtdb_priority_kind_t)nondet_uint();
  __CPROVER_assume(kind >= FEMU_RTDB_PRIORITY_NONE && kind <= FEMU_RTDB_PRIORITY_STRING);
  femu_rtdb_priority_t priority = {kind, number, text, len};
  femu_rtdb_leaf_t leaf;
  bool present = rtbdata_priority_leaf(&priority, &leaf);
  assert(present == (kind != FEMU_RTDB_PRIORITY_NONE));
  bool numeric = kind == FEMU_RTDB_PRIORITY_NUMBER;
  bool string = kind == FEMU_RTDB_PRIORITY_STRING;
  assert(leaf.kind == (numeric ? FEMU_RTDB_LEAF_NUMBER : (string ? FEMU_RTDB_LEAF_STRING : FEMU_RTDB_LEAF_BOOL)));
  assert(!leaf.boolean && leaf.number.is_double == (numeric && number.is_double));
  assert(leaf.number.i == (numeric ? number.i : 0));
  uint64_t actual;
  memcpy(&actual, &leaf.number.d, sizeof(actual));
  assert(actual == (numeric ? bits : 0U));
  assert(leaf.text == (string ? text : NULL) && leaf.text_len == (string ? len : 0U));

  /* A boolean can also be projected directly. All inactive input fields may be populated. */
  bool boolean = nondet_bool();
  leaf.boolean = boolean;
  leaf.number = number;
  leaf.text = text;
  leaf.text_len = len;
  femu_rtdb_json_t json;
  rtbdata_leaf_json(&leaf, &json);
  assert(json.kind == (numeric ? FEMU_RTDB_JSON_NUMBER : (string ? FEMU_RTDB_JSON_STRING : FEMU_RTDB_JSON_BOOL)));
  assert(json.boolean == (!present && boolean));
  assert(json.number.is_double == (numeric && number.is_double) && json.number.i == (numeric ? number.i : 0));
  memcpy(&actual, &json.number.d, sizeof(actual));
  assert(actual == (numeric ? bits : 0U));
  assert(json.text == (string ? text : NULL) && json.text_len == (string ? len : 0U));
  assert(json.count == 0U && json.members == NULL && json.items == NULL);
}
