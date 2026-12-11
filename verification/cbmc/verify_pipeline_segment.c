#include <assert.h>
#include "../../native/services/femu_pipeline_pal.h"
size_t nondet_size_t(void);
uint8_t nondet_uint8(void);
void proof_pipeline_segment(void) {
  uint8_t bytes[8];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();
  size_t expected = 0;
  for (size_t i = 0; i < len; i++) if (bytes[i] == '/') expected = i + 1;
  assert(femu_pipeline_last_segment(bytes, len) == expected);
}
