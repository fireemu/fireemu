/* A number stored in a tree record reads back as it was written: put_number and get_number on the 8 record bytes. */
#include <assert.h>
#include <math.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_tree.c"

bool nondet_bool(void);
int64_t nondet_i64(void);
double nondet_double(void);

void proof_rtdb_tree_number_roundtrip(void) {
  femu_rtdb_number_t n;
  n.is_double = nondet_bool();
  n.i = n.is_double ? 0 : nondet_i64();
  n.d = n.is_double ? nondet_double() : 0.0;
  uint8_t bytes[8];
  put_number(bytes, n);
  femu_rtdb_number_t back = get_number(bytes, n.is_double);
  assert(back.is_double == n.is_double);
  if (n.is_double) {
    assert(back.i == 0 && memcmp(&back.d, &n.d, sizeof(n.d)) == 0); /* bit for bit, NaN and -0.0 included */
  } else {
    assert(back.i == n.i && back.d == 0.0);
  }
  /* little-endian, as the record format fixes it */
  uint64_t bits = 0U;
  if (n.is_double) memcpy(&bits, &n.d, sizeof(bits)); else bits = (uint64_t)n.i;
  for (unsigned k = 0; k < 8U; k++) assert(bytes[k] == (uint8_t)(bits >> (8U * k)));
}
