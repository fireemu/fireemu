/* Compare production expression values and the two JSON consumers with independent scalar and elementwise specifications. */
#include <assert.h>
#include <stdint.h>
#include "cbmc_finite.h"

#include "../../native/rtdb/femu_rtdb_number.c"
#include "../../native/rtdb/femu_rtdb_rules_eval.c"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
int32_t nondet_i32(void);
int64_t nondet_i64(void);
double nondet_double(void);
bool nondet_bool(void);

/* Every tag, including opaque and null-like values. A text value contains at most two arbitrary bytes or UTF-16 units. */
void proof_rtdb_rules_expression_equality(void) {
  uint16_t x[2] = {nondet_u16(), nondet_u16()}, y[2] = {nondet_u16(), nondet_u16()};
  uint8_t s[2] = {(uint8_t)x[0], (uint8_t)x[1]}, t[2] = {(uint8_t)y[0], (uint8_t)y[1]};
  val_t a = v_of(V_NULL), b = v_of(V_NULL);
  a.kind = nondet_u8();
  b.kind = nondet_u8();
  __CPROVER_assume(a.kind <= V_ARRAY && b.kind <= V_ARRAY);
  a.len = nondet_u8();
  b.len = nondet_u8();
  __CPROVER_assume(a.len <= 2U && b.len <= 2U);
  a.version = nondet_u8();
  b.version = nondet_u8();
  a.text = s;
  b.text = t;
  a.units = x;
  b.units = y;
  a.b = nondet_bool();
  b.b = nondet_bool();
  a.l = nondet_i64();
  b.l = nondet_i64();
  a.num = nondet_double();
  b.num = nondet_double();

  bool bytes = a.len == b.len && (a.len == 0U || s[0] == t[0]) && (a.len < 2U || s[1] == t[1]);
  bool units = a.len == b.len && (a.len == 0U || x[0] == y[0]) && (a.len < 2U || x[1] == y[1]);
  bool same_kind = a.kind == b.kind;
  bool want = (a.kind == V_NULL || a.kind == V_AUTH_EMPTY) && (b.kind == V_NULL || b.kind == V_AUTH_EMPTY);
  want |= same_kind && (a.kind == V_AUTH || a.kind == V_QUERY || a.kind == V_HTTP);
  want |= same_kind && a.kind == V_BOOL && a.b == b.b;
  want |= same_kind && a.kind == V_NUM && a.num == b.num;
  want |= same_kind && a.kind == V_LONG && a.l == b.l;
  want |= a.kind == V_NUM && b.kind == V_LONG && a.num == (double)b.l;
  want |= b.kind == V_NUM && a.kind == V_LONG && b.num == (double)a.l;
  want |= same_kind && a.kind == V_UNITS && units;
  want |= same_kind && (a.kind == V_STR || a.kind == V_ORDERING) && bytes;
  want |= same_kind && a.kind == V_SNAP && a.version == b.version && bytes;
  assert(equal(&a, &b) == want);
  assert(equal(&b, &a) == want);
}

/* Primitive histogram samples compare by value. Objects and arrays inside auth only compare equal to themselves. The chosen integer domain is exactly representable as a double. */
void proof_rtdb_rules_json_equality(void) {
  uint8_t x[2] = {nondet_u8(), nondet_u8()}, y[2] = {nondet_u8(), nondet_u8()};
  femu_rtdb_json_t a = {0}, b = {0};
  a.kind = (femu_rtdb_json_kind_t)nondet_u8();
  b.kind = (femu_rtdb_json_kind_t)nondet_u8();
  __CPROVER_assume(a.kind <= FEMU_RTDB_JSON_OBJECT && b.kind <= FEMU_RTDB_JSON_OBJECT);
  a.boolean = a.kind == FEMU_RTDB_JSON_BOOL && nondet_bool();
  b.boolean = b.kind == FEMU_RTDB_JSON_BOOL && nondet_bool();
  a.number.is_double = nondet_bool();
  b.number.is_double = nondet_bool();
  a.number.i = nondet_i32();
  b.number.i = nondet_i32();
  a.number.d = nondet_double();
  b.number.d = nondet_double();
  __CPROVER_assume(isfinite(a.number.d) && isfinite(b.number.d));
  double u = a.number.is_double ? a.number.d : (double)a.number.i;
  double v = b.number.is_double ? b.number.d : (double)b.number.i;
  a.text = x;
  b.text = y;
  a.text_len = nondet_u8();
  b.text_len = nondet_u8();
  __CPROVER_assume(a.text_len <= 2U && b.text_len <= 2U);
  bool bytes = a.text_len == b.text_len && (a.text_len == 0U || x[0] == y[0]) && (a.text_len < 2U || x[1] == y[1]);
  bool want = a.kind == b.kind && (a.kind == FEMU_RTDB_JSON_NULL || (a.kind == FEMU_RTDB_JSON_BOOL && a.boolean == b.boolean) ||
                                  (a.kind == FEMU_RTDB_JSON_NUMBER && u == v) || (a.kind == FEMU_RTDB_JSON_STRING && bytes));
  assert(json_equal(&a, &a));
  assert(json_equal(&a, &b) == want);
  if (a.kind <= FEMU_RTDB_JSON_STRING && b.kind <= FEMU_RTDB_JSON_STRING) assert(same_result(&a, &b) == want);
}

/* The evaluator borrows JSON and leaf strings without copying. Primitive values share their representation across both inputs. */
void proof_rtdb_rules_projection(void) {
  uint8_t bytes[2] = {nondet_u8(), nondet_u8()};
  femu_rtdb_json_t a = {0};
  a.kind = (femu_rtdb_json_kind_t)nondet_u8();
  __CPROVER_assume(a.kind <= FEMU_RTDB_JSON_OBJECT);
  a.boolean = nondet_bool();
  a.number.is_double = nondet_bool();
  a.number.i = nondet_i64();
  a.number.d = nondet_double();
  __CPROVER_assume(isfinite(a.number.d));
  a.text = bytes;
  a.text_len = nondet_u8();
  __CPROVER_assume(a.text_len <= 2U);
  double number = a.number.is_double ? a.number.d : (double)a.number.i;
  val_t v = from_json_uncharged(&a);
  if (a.kind == FEMU_RTDB_JSON_NULL) {
    assert(v.kind == V_NULL);
  } else if (a.kind == FEMU_RTDB_JSON_ARRAY || a.kind == FEMU_RTDB_JSON_OBJECT) {
    assert(v.kind == V_JSON && v.json == &a);
  } else {
    femu_rtdb_leaf_t leaf = {.boolean = a.boolean, .number = a.number, .text = bytes, .text_len = a.text_len};
    if (a.kind == FEMU_RTDB_JSON_BOOL) leaf.kind = FEMU_RTDB_LEAF_BOOL;
    else if (a.kind == FEMU_RTDB_JSON_NUMBER) leaf.kind = FEMU_RTDB_LEAF_NUMBER;
    else leaf.kind = FEMU_RTDB_LEAF_STRING;
    val_t w = leaf_value(&leaf);
    assert(w.kind == v.kind);
    if (a.kind == FEMU_RTDB_JSON_BOOL) assert(v.kind == V_BOOL && v.b == a.boolean && w.b == a.boolean);
    if (a.kind == FEMU_RTDB_JSON_NUMBER) assert(v.kind == V_NUM && v.num == number && w.num == number);
    if (a.kind == FEMU_RTDB_JSON_STRING) {
      assert(v.kind == V_STR && v.text == bytes && w.text == bytes);
      assert(v.len == a.text_len && w.len == a.text_len);
    }
  }
}
