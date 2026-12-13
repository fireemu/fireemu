#include <assert.h>
#include <stdint.h>
#include "femu_auth_domain.h"

uint8_t nondet_u8(void);
size_t nondet_size(void);

void proof_auth_domain(void) {
  uint8_t buf[10];
  for (size_t i = 0U; i < sizeof(buf); i++) buf[i] = nondet_u8();
  size_t start = nondet_size();
  size_t end = nondet_size();
  __CPROVER_assume(start <= end && end <= sizeof(buf));
  bool got = femu_auth_domain_label_ok(buf, start, end);
  bool want = end > start && (end - start) <= 63U && buf[start] != (uint8_t)'-' && buf[end - 1U] != (uint8_t)'-';
  for (size_t k = 0U; k < sizeof(buf); k++) {
    if (k >= start && k < end) {
      uint8_t c = buf[k];
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
      if (!ok) want = false;
    }
  }
  assert(got == want);
}
