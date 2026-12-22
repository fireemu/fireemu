#include "../../native/services/femu_fs_document_name.h"
#include <assert.h>

uint64_t nondet_u64(void);
bool nondet_bool(void);

void proof_fs_document_name(void) {
  uint64_t bytes = nondet_u64(), index = nondet_u64();
  uint64_t segments = nondet_u64();
  bool empty_tail = nondet_bool();
  assert(femu_fs_document_root_slash(segments, empty_tail) == (empty_tail && segments > 6U && segments < 8U));
  assert(femu_fs_document_name_quotable(bytes) == (bytes < 8193U));
  assert(femu_fs_document_segment_is_collection(index) == ((index & 1U) == 0U));
}
