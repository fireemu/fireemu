#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_byte(void);
bool nondet_bool(void);

static femu_json_kind_t any_kind(void) {
  uint8_t tag = nondet_byte();
  __CPROVER_assume(tag <= FEMU_JSON_UINT64);
  return (femu_json_kind_t)tag;
}

void proof_auth_mfa_shapes(void) {
  bool provider = nondet_bool();
  size_t count = nondet_byte();
  __CPROVER_assume(count <= 2U);
  /* CBMC can lose the element pointer when projecting the JSON union. Supply the parsed array directly. */
  femu_json_val_t items[2] = {0};
  femu_json_kind_t kind = any_kind();
  items[0].kind = any_kind();
  items[1].kind = any_kind();
  if (kind != FEMU_JSON_ARRAY) count = 0U;
  const char *error = auth_batch_shape_refusal(provider, kind, count ? items : NULL, count);
  if (kind == FEMU_JSON_NULL) {
    assert(error == NULL);
  } else if (kind != FEMU_JSON_ARRAY) {
    const char *expected = provider ? "INVALID_ARGUMENT : providerUserInfo must be an array" :
                                      "INVALID_ARGUMENT : mfaInfo must be an array";
    assert(error != NULL && strcmp(error, expected) == 0);
  } else if ((count > 0U && items[0].kind != FEMU_JSON_OBJECT) || (count > 1U && items[1].kind != FEMU_JSON_OBJECT)) {
    const char *expected = provider ? "INVALID_ARGUMENT : providerUserInfo entries must be objects" :
                                      "INVALID_ARGUMENT : mfaInfo entries must be objects";
    assert(error != NULL && strcmp(error, expected) == 0);
  } else {
    assert(error == NULL);
  }
}
