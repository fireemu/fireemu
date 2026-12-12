#include "../../native/services/femu_fs_rest_mask.h"
#include <assert.h>

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_fs_rest_mask(void) {
  size_t decoded = nondet_size();
  assert(femu_fs_rest_mask_length_allowed(decoded) == (decoded <= 1499U));

  uint8_t first = nondet_byte();
  uint8_t next = nondet_byte();
  unsigned codepoint = first;
  if (first == 0xC2U && (next & 0xC0U) == 0x80U) codepoint = 0x80U + (next & 0x3FU);
  bool expected = codepoint < 32U || (codepoint >= 127U && codepoint < 160U &&
                                     (first < 128U || first == 0xC2U));
  assert(femu_fs_field_control_byte(first, next) == expected);
}
