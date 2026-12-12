#include <assert.h>
#include "../../native/services/femu_fs_segment.h"

void proof_fn_mask(size_t len) {
  uint8_t input[5], output[12];
  __CPROVER_assume(len <= 5U);
  size_t n = femu_fs_quote_segment(output, input, len);
  assert(n >= len + 2U && n <= 2U * len + 2U);
  assert(output[0] == '`' && output[n - 1U] == '`');
  size_t at = 1U;
  bool simple = len != 0U;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = input[i];
    if (c == '`' || c == '\\') assert(output[at++] == '\\');
    assert(output[at++] == c);
    bool letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (!letter && c != 95 && !(i && c >= 48 && c <= 57)) simple = false;
  }
  assert(at == n - 1U);
  assert(simple == femu_fs_segment_simple(input, len));
}
