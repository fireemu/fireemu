#include <assert.h>

#include "../../native/services/femu_fs_create_bytes.h"

uint8_t nondet_byte(void);
size_t nondet_size(void);

void proof_fs_create_bytes(void) {
  uint8_t text[6];
  const size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(text));
  for (size_t i = 0U; i < sizeof(text); i++) text[i] = nondet_byte();

  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";
  size_t sextets = 0U, equals = 0U;
  bool valid = true;
  for (size_t i = 0U; i < len; i++) {
    if (text[i] == '\n' || text[i] == '\r') continue;
    if (text[i] == '=') {
      equals++;
      continue;
    }
    bool digit = false;
    for (size_t j = 0U; j < sizeof(alphabet) - 1U; j++) {
      digit |= text[i] == (uint8_t)alphabet[j];
    }
    valid &= digit && equals == 0U;
    sextets++;
  }
  size_t remainder = sextets % 4U;
  valid &= remainder != 1U && (equals == 0U || (remainder >= 2U && equals == 4U - remainder));
  assert(femu_fs_create_bytes_valid(femu_slice_from_bytes(text, len)) == valid);
}
