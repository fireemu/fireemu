#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_fs_bulk_delete.h"

size_t nondet_size(void);
uint8_t nondet_u8(void);

void proof_fs_bulk_delete(void) {
  size_t cc = nondet_size();
  size_t nc = nondet_size();
  assert(femu_fs_bulk_delete_filter_valid(cc, nc) == (cc > 0U || nc > 0U));

  uint8_t buf[6];
  for (size_t i = 0U; i < 6U; i++) buf[i] = nondet_u8();
  size_t len = nondet_size();
  __CPROVER_assume(len <= 6U);
  size_t s = 0U, e = 0U;
  bool ok = femu_fs_bulk_delete_last_collection(buf, len, &s, &e);
  if (ok) {
    assert(s < e && e < len);
    assert(buf[e] == (uint8_t)'/');
    for (size_t k = s; k < e; k++) {
      assert(buf[k] != (uint8_t)'/');
    }
  }
}
