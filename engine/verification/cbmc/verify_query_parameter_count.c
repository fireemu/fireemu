/* Count the same nonempty form spans as the iterator uses when filling dynamic query storage. */
#include <assert.h>

#include "../../native/services/femu_services_internal.h"

size_t nondet_size_t(void);
uint8_t nondet_uint8(void);

void proof_query_parameter_count(void) {
  uint8_t bytes[6];
  size_t length = nondet_size_t();
  __CPROVER_assume(length <= sizeof(bytes));
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_uint8();

  size_t expected = 0U;
  for (size_t i = 0U; i < length; i++) {
    if (bytes[i] != '&' && (i == 0U || bytes[i - 1U] == '&')) expected++;
  }
  femu_slice_t raw = femu_slice_from_bytes(bytes, length);
  assert(femu_svc_count_qparams(raw) == expected);

  size_t received = 0U;
  while (raw.len > 0U) {
    size_t before = raw.len;
    femu_slice_t pair;
    if (!femu_svc_take_qparam(&raw, &pair)) {
      assert(raw.len == 0U);
      break;
    }
    assert(raw.len < before && pair.len > 0U);
    assert(received < expected);
    for (size_t i = 0U; i < pair.len; i++) assert(pair.ptr[i] != '&');
    received++;
  }
  assert(received == expected);
}
