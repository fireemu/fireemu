#include "../../tools/femu_cli_init.h"
#include <assert.h>

void proof_cli_init(bool reference, bool profile, bool firebase, bool toml, bool json) {
  bool only = femu_init_reference_only(reference, profile, firebase, toml, json);
  assert(only == (reference && !(profile || firebase) && (toml || json)));
}
