#ifndef FEMU_FIRESTORE_LOCATION_H
#define FEMU_FIRESTORE_LOCATION_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* `firestore.location` ASCII byte check (reference `config.rs` 6524): rejects ASCII whitespace and ASCII control chars.
 * Non-ASCII UTF-8 code points are checked separately for Unicode whitespace and Cc control characters. */
static inline bool femu_firestore_location_ascii_ok(uint8_t c)
  _ensures(return == (c >= 0x21 && c != 0x7F))
{
  return c >= 0x21U && c != 0x7FU;
}

#endif
