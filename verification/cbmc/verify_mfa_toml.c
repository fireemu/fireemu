#include <assert.h>
#include "../../native/io/femu_toml_tables.h"

void proof_mfa_toml(bool array, bool child, bool populated) {
  bool visit = femu_toml_visit_row(array, child, populated);
  if (!child || !array || !populated) assert(!visit);
  else assert(visit);
}
