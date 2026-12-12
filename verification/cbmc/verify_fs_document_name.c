#include "../../native/services/femu_fs_document_name.h"
#include <assert.h>

uint64_t nondet_u64(void);

void proof_fs_document_name(void) {
  uint64_t bytes = nondet_u64(), index = nondet_u64();
  assert(femu_fs_document_name_quotable(bytes) == (bytes < 8193U));
  assert(femu_fs_document_segment_is_collection(index) == ((index & 1U) == 0U));
}
