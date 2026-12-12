#include <assert.h>
#include "femu_source_display.h"

bool nondet_bool(void);

void proof_source_display(void) {
  bool inspection = nondet_bool();
  bool text = nondet_bool();
  bool check_path = !femu_source_from_document(inspection, text);
  assert(check_path == (!inspection || !text));
}
