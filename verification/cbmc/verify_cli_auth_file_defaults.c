#include <assert.h>
#include "femu_auth_artifact_defaults.h"

int64_t nondet_i64(void);
_Bool nondet_bool(void);

void proof_cli_auth_file_defaults(void) {
  bool supplied = nondet_bool();
  int64_t creation = nondet_i64(), explicit_seconds = nondet_i64();
  int64_t since = femu_auth_artifact_since(supplied, explicit_seconds, creation);
  if (supplied) {
    assert(since == explicit_seconds);
  } else {
    assert(since == creation / 1000LL);
    assert((creation >= 0 && since >= 0) || (creation < 0 && since <= 0));
  }
}
