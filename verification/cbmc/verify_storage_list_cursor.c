#include <assert.h>
#include "femu_storage_list_cursor.h"

void proof_storage_list_cursor(bool parsed, uint64_t value, size_t first, size_t candidate, bool exact, bool prefix) {
  uint64_t limit = femu_storage_page_limit(parsed, value);
  assert(limit <= 1000U);
  assert(limit == (parsed && value <= 1000U ? value : 1000U));
  size_t next = femu_storage_empty_cursor(first, candidate, exact, prefix);
  if (!exact || prefix) assert(next == first);
  else assert(next == candidate);
}
