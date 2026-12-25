#ifndef FEMU_CLI_ONLY_H
#define FEMU_CLI_ONLY_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_ONLY_VALID 0U
#define FEMU_ONLY_FORBIDDEN 1U
#define FEMU_ONLY_MISSING 2U

/* The first colon introduces a qualifier. Check eligibility even for an empty qualifier on an unknown service. */
static inline uint32_t femu_only_qualifier(bool eligible, bool colon, bool nonempty)
  _ensures(return == (colon ? (eligible ? (nonempty ? 0 : 2) : 1) : 0))
{
  if (!colon) return FEMU_ONLY_VALID;
  if (!eligible) return FEMU_ONLY_FORBIDDEN;
  return nonempty ? FEMU_ONLY_VALID : FEMU_ONLY_MISSING;
}

/* Rust str::trim uses Unicode White_Space. Missing lookahead bytes are zero. */
static inline uint32_t femu_only_space_width(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return <= 3)
  _ensures((return == 1) == ((a >= 9 && a <= 13) || a == 32))
  _ensures((return == 2) == (a == 194 && (b == 133 || b == 160)))
  _ensures((return == 3) == ((a == 225 && b == 154 && c == 128) ||
                             (a == 226 && b == 128 && ((c >= 128 && c <= 138) || c == 168 || c == 169 || c == 175)) ||
                             (a == 226 && b == 129 && c == 159) || (a == 227 && b == 128 && c == 128)))
  _ensures(return >= 2 ==> b > 0)
  _ensures(return == 3 ==> c > 0)
{
  if ((a >= 9U && a <= 13U) || a == 32U) return 1U;
  if (a == 0xC2U && (b == 0x85U || b == 0xA0U)) return 2U;
  if (a == 0xE1U && b == 0x9AU && c == 0x80U) return 3U;
  if (a == 0xE2U && b == 0x80U && ((c >= 0x80U && c <= 0x8AU) || c == 0xA8U || c == 0xA9U || c == 0xAFU)) return 3U;
  if (a == 0xE2U && b == 0x81U && c == 0x9FU) return 3U;
  if (a == 0xE3U && b == 0x80U && c == 0x80U) return 3U;
  return 0U;
}

/* A support emulator needs configuration to stand alone. */
static inline bool femu_only_startable(bool primary, bool support, bool configured)
  _ensures(return == (primary || (support && configured)))
{
  return primary || (support && configured);
}

#endif
