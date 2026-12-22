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

  bool regular = nondet_bool(), discovered = nondet_bool(), inspected = nondet_bool();
  bool directory_writable = nondet_bool(), file_writable = nondet_bool();
  uint32_t action = femu_project_file_action(regular, discovered, inspected, directory_writable, file_writable);
  assert((action == FEMU_PROJECT_FILE_ABSENT) == !regular);
  assert((action == FEMU_PROJECT_FILE_READ) == (regular && (!discovered || (inspected && !directory_writable && !file_writable))));
  assert((action == FEMU_PROJECT_DIRECTORY_UNKNOWN) == (regular && discovered && !inspected));
  assert((action == FEMU_PROJECT_DIRECTORY_WRITABLE) == (regular && discovered && inspected && directory_writable));
  assert((action == FEMU_PROJECT_FILE_WRITABLE) == (regular && discovered && inspected && !directory_writable && file_writable));

  size_t length = nondet_size(), capacity = nondet_size();
  bool fits = femu_project_fits(length, capacity);
  assert(fits == (length >= 1U && length <= 63U && capacity > length));
  if (fits) assert(length + 1U <= capacity);
  assert(femu_project_fits(63U, 64U));
  assert(!femu_project_fits(64U, 65U));
  assert(!femu_project_fits(63U, 63U));
}
