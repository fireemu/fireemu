#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_byte(void);
bool nondet_bool(void);

/* The two parsed factors have non-empty defaulted IDs. Abstract only the object lookups. */
static femu_json_val_t items[2], ids[2], names[2];

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  assert(obj == &items[0] || obj == &items[1]);
  if (femu_slice_eq(key, femu_slice_from_cstr("mfaEnrollmentId"))) return obj == &items[0] ? &ids[0] : &ids[1];
  assert(femu_slice_eq(key, femu_slice_from_cstr("displayName")));
  const femu_json_val_t *name = obj == &items[0] ? &names[0] : &names[1];
  return name->kind == FEMU_JSON_STRING ? name : NULL;
}

/* Compare against Unicode Cc on one arbitrary scalar from U+0000 through U+00FF. */
static bool setup_name(size_t index, uint8_t *bytes) {
  uint8_t scalar = nondet_byte();
  bytes[0] = 'A';
  bytes[1] = scalar < 128U ? scalar : (uint8_t)(192U + scalar / 64U);
  bytes[2] = (uint8_t)(128U + scalar % 64U);
  bool present = nondet_bool();
  names[index].kind = present ? FEMU_JSON_STRING : FEMU_JSON_NULL;
  names[index].u.str_val = femu_slice_from_bytes(bytes, scalar < 128U ? 2U : 3U);
  return present && (scalar < 32U || (scalar > 126U && scalar < 160U));
}

void proof_auth_mfa_batch(void) {
  uint8_t first[3], second[3];
  bool first_bad = setup_name(0U, first);
  bool second_bad = setup_name(1U, second);
  bool conflict = nondet_bool();
  items[0].kind = items[1].kind = FEMU_JSON_OBJECT;
  ids[0].kind = ids[1].kind = FEMU_JSON_STRING;
  ids[0].u.str_val = femu_slice_from_cstr("a");
  ids[1].u.str_val = femu_slice_from_cstr(conflict ? "a" : "b");
  size_t count = nondet_byte();
  __CPROVER_assume(count <= 2U);
  const char *error = auth_batch_stored_factor_refusal(items, count);
  if (count == 2U && conflict) {
    assert(error != NULL && strcmp(error, "an imported second factor has an empty enrollment id, or two share one") == 0);
  } else if ((count >= 1U && first_bad) || (count == 2U && second_bad)) {
    assert(error != NULL && strcmp(error, "an imported second factor has a display name with a control character") == 0);
  } else {
    assert(error == NULL);
  }
}
