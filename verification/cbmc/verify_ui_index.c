#include <assert.h>
#include "femu_ui_index.h"

bool nondet_bool(void);

void proof_ui_index(void) {
  bool configured = nondet_bool();
  bool has_default_file = nondet_bool();
  bool use_config = femu_ui_use_config_index(configured, has_default_file);
  assert(!(use_config && has_default_file));
  assert((use_config || has_default_file) == (configured || has_default_file));
}
