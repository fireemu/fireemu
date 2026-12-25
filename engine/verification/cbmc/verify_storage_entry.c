#include <assert.h>
#include "femu_storage_entry.h"

void proof_storage_entry(size_t size, bool prefix, bool slash) {
  size_t body = femu_storage_entry_length(size, prefix, slash);
  assert(body <= size);
  assert(size - body == (size != 0 && prefix && slash ? 1U : 0U));
}
