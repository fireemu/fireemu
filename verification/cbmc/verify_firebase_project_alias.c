#include <assert.h>
#include "femu_project_selection.h"

bool nondet_bool(void);
size_t nondet_size(void);

void proof_firebase_project_alias(void) {
  bool configured = nondet_bool(), requested = nondet_bool(), matched = nondet_bool();
  uint32_t source = femu_project_source(configured, requested, matched);
  assert((source == FEMU_PROJECT_ALIAS) == matched);
  assert((source == FEMU_PROJECT_LITERAL) == (!matched && requested));
  assert((source == FEMU_PROJECT_CONFIG) == (!matched && !requested && configured));
  assert((source == FEMU_PROJECT_DEFAULT) == (!matched && !requested && !configured));

  size_t length = nondet_size(), capacity = nondet_size();
  bool fits = femu_project_fits(length, capacity);
  assert(fits == (length >= 1U && length <= 63U && capacity > length));
  if (fits) assert(length + 1U <= capacity);
  assert(femu_project_fits(63U, 64U));
  assert(!femu_project_fits(64U, 65U));
  assert(!femu_project_fits(63U, 63U));
}
