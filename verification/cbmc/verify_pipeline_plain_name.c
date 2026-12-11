#include <assert.h>
#include <stdint.h>
#include "../../native/services/femu_pipeline_pal.h"
size_t nondet_size_t(void);
uint8_t nondet_uint8(void);
void proof_pipeline_plain_name(void) {
  uint8_t bytes[5];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();
  bool actual = femu_pipeline_plain_name(bytes, len);
  bool expected = len > 0U;
  if (len >= 4U && bytes[0] == '_' && bytes[1] == '_' && bytes[len - 1U] == '_' && bytes[len - 2U] == '_') expected = false;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = bytes[i];
    bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    if (!alpha && !(i > 0U && c >= '0' && c <= '9')) expected = false;
  }
  assert(actual == expected);
}
