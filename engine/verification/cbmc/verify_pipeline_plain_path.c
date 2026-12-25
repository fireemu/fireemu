#include <assert.h>
#include "../../native/services/femu_services.c"
size_t nondet_size_t(void);
uint8_t nondet_uint8(void);
void proof_pipeline_plain_path(void) {
  uint8_t bytes[5];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();
  femu_slice_t path = femu_slice_from_bytes(bytes, len);
  bool actual = fs_pipeline_plain_path(path);
  bool expected = len > 0U;
  size_t begin = 0U;
  for (size_t i = 0U; i <= len; i++) {
    if (i == len || bytes[i] == '.') {
      if (!femu_pipeline_plain_name(bytes + begin, i - begin)) expected = false;
      begin = i + 1U;
    }
  }
  assert(actual == expected);
}
