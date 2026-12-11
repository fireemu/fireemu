#include "femu_services_internal.h"

void proof_auth_batchget_empty_number(void) {
  uint64_t value = 77U;
  const uint8_t byte = (uint8_t)'+';
  femu_slice_t empty = femu_slice_from_bytes(&byte, 0U);
  __CPROVER_assert(!femu_svc_parse_u64_strict(empty, &value), "empty page size is invalid");
  __CPROVER_assert(value == 77U, "empty page size leaves output unchanged");
}
