#include <assert.h>
#include "femu_storage_shared_put.h"

void proof_storage_shared_put(bool gcs_object, size_t length, bool put) {
  bool metadata = femu_storage_shared_put(gcs_object, length, put);
  if (!put || !gcs_object || length == 0U) assert(!metadata);
  else assert(metadata);
}
