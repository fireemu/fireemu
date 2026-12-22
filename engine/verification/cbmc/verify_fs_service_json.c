#include <assert.h>
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_services.c"

bool nondet_bool(void);
uint8_t nondet_uint8(void);
int64_t nondet_int64(void);

void proof_fs_service_json(void) {
  /* The same leaf is used under an integer claim and a query count wrapper. */
  uint8_t kind = nondet_uint8() % 4U;
  int64_t integer = nondet_int64();
  uint8_t text = nondet_uint8();
  bool nonempty = nondet_bool();
  femu_json_val_t leaf = {.kind = FEMU_JSON_NULL};
  if (kind == 1U) {
    leaf.kind = FEMU_JSON_BOOL;
    leaf.u.bool_val = nondet_bool();
  } else if (kind == 2U) {
    leaf.kind = FEMU_JSON_INT64;
    leaf.u.int64_val = integer;
  } else if (kind == 3U) {
    leaf.kind = FEMU_JSON_STRING;
    leaf.u.str_val = femu_slice_from_bytes(&text, nonempty ? 1U : 0U);
  }

  /* The sorted object can have a missing member on either lookup. */
  femu_json_val_t other = {.kind = FEMU_JSON_BOOL};
  femu_json_member_t fields[] = {
      {femu_slice_from_cstr("exp"), &leaf},
      {femu_slice_from_cstr("value"), &leaf},
      {femu_slice_from_cstr("z"), &other}};
  size_t n = nondet_uint8() % 4U;
  femu_json_val_t object = {.kind = FEMU_JSON_OBJECT};
  object.u.object_val.members = fields;
  object.u.object_val.count = n;
  bool supplied = nondet_bool();
  const femu_json_val_t *claims = supplied ? &object : NULL;
  int64_t original = nondet_int64();
  int64_t claim = original;
  bool valid = supplied && n > 0U && kind == 2U;
  assert(fs_claim_i64(claims, "exp", &claim) == valid);
  assert(claim == (valid ? integer : original));
  assert(fs_json_nonnull_field(claims, "value") == (supplied && n >= 2U && kind != 0U ? &leaf : NULL));

  femu_json_member_t wrapped = {femu_slice_from_cstr("value"), &object};
  femu_json_val_t outer = {.kind = FEMU_JSON_OBJECT};
  outer.u.object_val.members = &wrapped;
  outer.u.object_val.count = 1U;
  uint8_t route = nondet_uint8() % 4U;
  const femu_json_val_t *root = route == 0U ? NULL : route == 1U ? &leaf : route == 2U ? &object : &outer;
  bool expected = route != 0U && (route == 1U || n >= 2U) && kind != 0U;
  bool digit = kind == 3U && nonempty && text >= '0' && text <= '9';
  int64_t number = original;
  bool present = nondet_bool();
  bool accepted = fs_json_query_count(root, &present, &number);
  assert(accepted == (!expected || kind == 2U || digit));
  assert(present == expected);
  assert(number == (!expected ? 0 : kind == 2U ? integer : digit ? (int64_t)text - '0' : 0));
}
