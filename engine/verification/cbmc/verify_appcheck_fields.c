#include <assert.h>
#include "femu_appcheck_fields.h"

bool nondet_bool(void);
unsigned nondet_kind(void);

void proof_appcheck_fields(void) {
  femu_json_val_t values[4];
  const femu_json_val_t *fields[4];
  for (size_t i = 0U; i < 4U; ++i) {
    unsigned kind = nondet_kind();
    __CPROVER_assume(kind <= FEMU_JSON_UINT64);
    values[i].kind = (femu_json_kind_t)kind;
    fields[i] = nondet_bool() ? &values[i] : NULL;
  }
  uint32_t problem = femu_appcheck_row_problem(fields[0], fields[1], fields[2], fields[3]);
  uint32_t expected = 0U;
  for (size_t i = 1U; i < 4U; ++i) {
    if (fields[i] == NULL || fields[i]->kind != FEMU_JSON_STRING) {
      expected = (uint32_t)i + 1U;
      break;
    }
  }
  if (fields[0] && fields[0]->kind != FEMU_JSON_BOOL) expected = 1U;
  assert(problem <= 4U);
  assert(problem == expected);
}
