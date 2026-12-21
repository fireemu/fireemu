#include <assert.h>
#include "femu_storage_version_target.h"
void proof_storage_version_target(bool strict, bool selected, bool found) {
  bool retry = femu_storage_retry_live(strict, selected, found);
  assert(!retry == (strict || !selected || found));
}
