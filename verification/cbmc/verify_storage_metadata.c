#include <assert.h>
#include "femu_storage_upload_type.h"

uint8_t nondet_byte(void);
size_t nondet_size(void);

void proof_storage_metadata_header(void) {
  uint8_t value[8];
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(value));
  bool forwarded = true, has_tab = false;
  for (size_t i = 0U; i < length; i++) {
    uint8_t byte = nondet_byte();
    value[i] = byte;
    if (byte == 9U) has_tab = true;
    else if (byte <= 31U || byte >= 127U) forwarded = false;
  }
  assert(femu_storage_header_text(value, length, true) == forwarded);
  assert(femu_storage_header_text(value, length, false) == (forwarded && !has_tab));
}
