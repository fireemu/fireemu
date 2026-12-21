#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

unsigned nondet_unsigned(void);
_Bool nondet_bool(void);

void proof_auth_lookup_string_selectors(void) {
  femu_json_val_t source = {0}, singleton;
  unsigned kind = nondet_unsigned();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  source.kind = kind;
  const femu_json_val_t *input = nondet_bool() ? &source : NULL;
  const femu_json_val_t *result = auth_selector_list(input, &singleton);
  if (input != NULL && input->kind == FEMU_JSON_STRING) {
    assert(result == &singleton);
    assert(result->kind == FEMU_JSON_ARRAY);
    assert(result->u.array_val.count == 1);
    assert(result->u.array_val.items == input);
  } else {
    assert(result == input);
  }
}
