#include <assert.h>
#include "../../native/io/femu_firestore_location.h"

uint8_t nondet_u8(void);

void proof_firestore_location(void) {
  uint8_t c = nondet_u8();
  bool ok = femu_firestore_location_ascii_ok(c);
  if (c <= 0x20U || c == 0x7FU) {
    assert(!ok);
  } else {
    assert(ok);
  }
}
