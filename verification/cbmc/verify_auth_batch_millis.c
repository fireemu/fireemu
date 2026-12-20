#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_byte(void);
bool nondet_bool(void);

/* As in the MFA display harness, model the lookup at the JSON union boundary.
 * CBMC 6.11 loses pointer provenance when indexing the object's member array. */
static femu_json_val_t row, number;
static bool supplied, looked_up;

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  assert(obj == &row && femu_slice_eq(key, femu_slice_from_cstr("t")));
  looked_up = true;
  return supplied ? &number : NULL;
}

void proof_auth_batch_millis(void) {
  bool batch = nondet_bool(), parsed = nondet_bool(), object = nondet_bool();
  uint32_t issue = femu_auth_account_json_issue(batch, parsed, object);
  assert(issue == (parsed && (batch || object) ? 0U : (batch ? 2U : 1U)));
  bool strict = nondet_bool();
  assert(femu_auth_batch_byte_count(strict) == (strict ? 2U : 0U));

  uint8_t text[3] = {nondet_byte(), nondet_byte(), nondet_byte()};
  uint8_t count = nondet_byte();
  __CPROVER_assume(count <= 3U);
  /* Compare the actual timestamp parser with the grammar of all zero to three byte strings. */
  bool sign = count > 0U && (text[0] == '-' || text[0] == '+');
  bool valid = count > (sign ? 1U : 0U);
  int64_t expected = 0;
  for (size_t i = sign ? 1U : 0U; i < count; i++) {
    if ('0' <= text[i] && text[i] <= '9') expected = expected * 10 + (text[i] - '0');
    else valid = false;
  }
  if (sign && text[0] == '-') expected = -expected;
  int64_t result = -1234;
  bool accepted = femu_svc_decimal_i64(text, 0U, count, &result);
  assert(accepted == valid);
  assert(result == (valid ? expected : 0));

  /* The same field can be a JSON integer, decimal string, null or another JSON kind. */
  uint8_t kind = nondet_byte();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  number.kind = (femu_json_kind_t)kind;
  if (kind == FEMU_JSON_STRING) number.u.str_val = femu_slice_from_bytes(text, count);
  if (kind == FEMU_JSON_INT64) number.u.int64_val = -123;
  if (kind == FEMU_JSON_UINT64) number.u.uint64_val = UINT64_MAX;
  if (kind == FEMU_JSON_DOUBLE) number.u.double_val = -0.0;
  supplied = nondet_bool();
  row.kind = FEMU_JSON_OBJECT;
  bool present;
  result = 42;
  accepted = auth_batch_millis(&row, "t", &present, &result);
  assert(looked_up);
  assert(present == (supplied && kind != FEMU_JSON_NULL));
  assert(accepted == (!present || kind == FEMU_JSON_INT64 || (kind == FEMU_JSON_STRING && valid)));
  /* A refused text leaves 0, any other refused kind nothing; no caller reads either. */
  assert(result == (!present || (!accepted && kind != FEMU_JSON_STRING) ? 42 :
                    (kind == FEMU_JSON_INT64 ? -123 : (valid ? expected : 0))));
}
