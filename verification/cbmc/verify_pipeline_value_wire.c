#include <assert.h>
#include "../../native/services/femu_pipeline_value_wire.h"

uint8_t nondet_byte(void);
size_t nondet_size(void);

void proof_pipeline_value_wire(void) {
  uint8_t bytes[6];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(bytes));
  bool standard = false, url = false, padding = false, valid = true;
  size_t digits = 0U;
  for (size_t i = 0U; i < len; ++i) {
    uint8_t c = bytes[i] = nondet_byte();
    if (c == '=') {
      padding = true;
      continue;
    }
    ++digits;
    bool plus = c == '+' || c == '/';
    bool dash = c == '-' || c == '_';
    standard |= plus;
    url |= dash;
    bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    valid &= !padding && (plus || dash || letter || (c >= '0' && c <= '9'));
  }
  valid &= !(standard && url) && digits % 4U != 1U;
  assert(femu_pipeline_digits_valid(bytes, femu_pipeline_unpadded(bytes, len)) == valid);
}
