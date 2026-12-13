#include <assert.h>
#include "../../native/io/femu_firestore_location.h"

uint32_t nondet_u32(void);

void proof_firestore_location(void) {
  uint32_t cp = nondet_u32();
  bool ok = femu_firestore_location_cp_ok(cp);
  bool bad = (cp <= 0x20U || cp == 0x7FU || (cp >= 0x80U && cp <= 0x9FU) || cp == 0xA0U || cp == 0x1680U ||
              (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U || cp == 0x2029U || cp == 0x202FU || cp == 0x205FU ||
              cp == 0x3000U);
  assert(ok == !bad);
  /* Verify specific boundary scalars: U+200B (ZWSP) and U+FEFF (BOM) are not Unicode White_Space or Cc. */
  assert(femu_firestore_location_cp_ok(0x200BU));
  assert(femu_firestore_location_cp_ok(0xFEFFU));
  assert(!femu_firestore_location_cp_ok(0x2003U));
  assert(!femu_firestore_location_cp_ok(0x202FU));
}
