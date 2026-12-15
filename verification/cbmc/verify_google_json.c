#include "../../native/json/femu_google_json.c"
#include <assert.h>

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_google_json_path(void) {
  char out[5] = {0};
  uint8_t name[2] = {nondet_byte(), nondet_byte()};
  size_t cap = nondet_size(), start = nondet_size(), n = nondet_size();
  __CPROVER_assume(cap <= sizeof(out) && start <= cap && n <= sizeof(name));
  femu_google_buf_t b = {out, cap, start};
  bool ok = femu_google_field(&b, femu_slice_from_bytes(name, n));
  size_t offset = start + (start != 0);
  assert(ok == (offset + n <= cap));
  assert(b.len >= start && b.len <= cap);
  if (ok) {
    assert(b.len == offset + n);
    if (start) assert(out[start] == '.');
    for (size_t i = 0; i < n; i++) assert((uint8_t)out[offset + i] == name[i]);
  }
}
