#include <assert.h>
#include "femu_storage_copy_empty.h"

void proof_storage_copy_empty(bool copy, bool preserve, bool text, size_t length) {
  bool stored = femu_storage_empty_header(copy, preserve, text, length);
  if (!text || length != 0U) assert(!stored);
  else if (copy) assert(stored);
  else assert(stored == preserve);
}
