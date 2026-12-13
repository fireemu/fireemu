#include <assert.h>
#include "femu_source_display.h"

bool nondet_bool(void);

void proof_source_display(void) {
  bool requested = nondet_bool(), custom = nondet_bool();
  bool isolated = femu_function_workers(requested, custom);
  if (custom) assert(!isolated);
  else assert(isolated == requested);
  bool inspection = nondet_bool();
  bool text = nondet_bool();
  bool check_path = !femu_source_from_document(inspection, text);
  assert(check_path == (!inspection || !text));
}
