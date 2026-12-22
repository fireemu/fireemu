#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

unsigned nondet_uint(void);
bool nondet_bool(void);

/* Model the four independent lookup results. CBMC 6.11 loses the key pointers when reading
 * the indexed members of the JSON union. Native and differential tests exercise the real DOM. */
static femu_json_val_t item, values[4];
static const femu_json_val_t *fields[4];

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  assert(obj == &item);
  if (femu_slice_eq(key, femu_slice_from_cstr("displayName"))) return fields[0];
  if (femu_slice_eq(key, femu_slice_from_cstr("enrolledAt"))) return fields[1];
  if (femu_slice_eq(key, femu_slice_from_cstr("mfaEnrollmentId"))) return fields[2];
  assert(femu_slice_eq(key, femu_slice_from_cstr("phoneInfo")));
  return fields[3];
}

static bool field(size_t i, const char *data) {
  unsigned kind = nondet_uint();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  values[i].kind = (femu_json_kind_t)kind;
  values[i].u.str_val = nondet_bool() ? femu_slice_from_cstr(data) : femu_slice_from_bytes(NULL, 0U);
  fields[i] = nondet_bool() ? &values[i] : NULL;
  return fields[i] == NULL || kind == FEMU_JSON_NULL || kind == FEMU_JSON_STRING;
}

void proof_auth_mfa_import_display(void) {
  bool valid[4];
  valid[0] = field(0U, "x");
  valid[1] = field(1U, "yy");
  valid[2] = field(2U, "zzz");
  valid[3] = field(3U, "ffff");
  item.kind = FEMU_JSON_OBJECT;
  femu_slice_t out[4];
  const char *error = auth_batch_factor_fields(&item, &out[2], &out[0], &out[1], &out[3]);
  const char *expected = !valid[2] ? "INVALID_ARGUMENT : mfaEnrollmentId must be a string" :
                         !valid[0] ? "INVALID_ARGUMENT : displayName must be a string" :
                         !valid[1] ? "INVALID_ARGUMENT : enrolledAt must be a string" :
                         !valid[3] ? "INVALID_ARGUMENT : phoneInfo must be a string" : NULL;
  assert((error == NULL) == (expected == NULL));
  if (error != NULL) {
    assert(strcmp(error, expected) == 0);
    return;
  }
  for (size_t i = 0U; i < 4U; i++) {
    if (fields[i] != NULL && values[i].kind == FEMU_JSON_STRING) {
      assert(out[i].ptr != NULL);
      assert(out[i].len == values[i].u.str_val.len);
      if (out[i].len != 0U) assert(out[i].ptr == values[i].u.str_val.ptr);
    } else {
      assert(out[i].ptr == NULL && out[i].len == 0U);
    }
  }
}
