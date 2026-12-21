#ifndef FEMU_FIRESTORE_LOCATION_H
#define FEMU_FIRESTORE_LOCATION_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* `firestore.location` Unicode scalar check (reference `config.rs` 6524: `!(c.is_whitespace() || c.is_control())`).
 * Rejects ASCII control/whitespace (<= 0x20, 0x7F), C1 controls (0x80..=0x9F), and all Unicode White_Space scalars. */
static inline bool femu_firestore_location_cp_ok(uint32_t cp)
  _ensures(return == (cp >= 0x21 && cp != 0x7F && !(cp >= 0x80 && cp <= 0x9F) && cp != 0xA0 && cp != 0x1680 &&
                      !(cp >= 0x2000 && cp <= 0x200A) && cp != 0x2028 && cp != 0x2029 && cp != 0x202F &&
                      cp != 0x205F && cp != 0x3000))
{
  if (cp <= 0x20U || cp == 0x7FU) return false;
  if ((cp >= 0x80U && cp <= 0x9FU) || cp == 0xA0U || cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) ||
      cp == 0x2028U || cp == 0x2029U || cp == 0x202FU || cp == 0x205FU || cp == 0x3000U) {
    return false;
  }
  return true;
}

#endif
