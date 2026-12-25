#ifndef FEMU_PROFILE_LABELS_H
#define FEMU_PROFILE_LABELS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The profile's tables from a number to a fixed text, proved with PAL: each contract names the bytes of the
 * text returned for each input. The C files that use them check the numbers against the enums. */

/* The string literal with these bytes (its closing 0 included), written with ::, since a `;` ends a declaration for
 * scripts/check-proved-c.py. */
#define FEMU_PROFILE_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

/* The profile's name (`femu_profile_kind_t`). */
static inline const char *femu_profile_name(uint8_t kind)
  /* strict */
  _ensures(kind == 1 ==> return == FEMU_PROFILE_LITERAL(115y :: 116y :: 114y :: 105y :: 99y :: 116y :: 0y :: []))
  /* emulator */
  _ensures((kind != 1) ==>
           return == FEMU_PROFILE_LITERAL(101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 111y :: 114y :: 0y :: []))
{
  if (kind == 1U) return "strict";
  return "emulator";
}


/* The profile's line in the start-up banner. */
static inline const char *femu_profile_banner_line(uint8_t kind)
  /*   profile: strict (behaves like production Firebase where the official emulators do not) */
  _ensures(kind == 1 ==> return == FEMU_PROFILE_LITERAL(32y :: 32y :: 112y :: 114y :: 111y :: 102y :: 105y :: 108y :: 101y :: 58y :: 32y :: 115y :: 116y :: 114y :: 105y :: 99y :: 116y :: 32y :: 40y :: 98y :: 101y :: 104y :: 97y :: 118y :: 101y :: 115y :: 32y :: 108y :: 105y :: 107y :: 101y :: 32y :: 112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 32y :: 70y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 32y :: 119y :: 104y :: 101y :: 114y :: 101y :: 32y :: 116y :: 104y :: 101y :: 32y :: 111y :: 102y :: 102y :: 105y :: 99y :: 105y :: 97y :: 108y :: 32y :: 101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 111y :: 114y :: 115y :: 32y :: 100y :: 111y :: 32y :: 110y :: 111y :: 116y :: 41y :: 0y :: []))
  /*   profile: emulator (reproduces the official emulators, including their documented limitations) */
  _ensures((kind != 1) ==>
           return == FEMU_PROFILE_LITERAL(32y :: 32y :: 112y :: 114y :: 111y :: 102y :: 105y :: 108y :: 101y :: 58y :: 32y :: 101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 111y :: 114y :: 32y :: 40y :: 114y :: 101y :: 112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 101y :: 115y :: 32y :: 116y :: 104y :: 101y :: 32y :: 111y :: 102y :: 102y :: 105y :: 99y :: 105y :: 97y :: 108y :: 32y :: 101y :: 109y :: 117y :: 108y :: 97y :: 116y :: 111y :: 114y :: 115y :: 44y :: 32y :: 105y :: 110y :: 99y :: 108y :: 117y :: 100y :: 105y :: 110y :: 103y :: 32y :: 116y :: 104y :: 101y :: 105y :: 114y :: 32y :: 100y :: 111y :: 99y :: 117y :: 109y :: 101y :: 110y :: 116y :: 101y :: 100y :: 32y :: 108y :: 105y :: 109y :: 105y :: 116y :: 97y :: 116y :: 105y :: 111y :: 110y :: 115y :: 41y :: 0y :: []))
{
  if (kind == 1U) return "  profile: strict (behaves like production Firebase where the official emulators do not)";
  return "  profile: emulator (reproduces the official emulators, including their documented limitations)";
}


/* A development default that is on (1) or off (0). */
static inline const char *femu_profile_switch_text(uint8_t on)
  /* false */
  _ensures(on == 0 ==> return == FEMU_PROFILE_LITERAL(102y :: 97y :: 108y :: 115y :: 101y :: 0y :: []))
  /* true */
  _ensures((on != 0) ==>
           return == FEMU_PROFILE_LITERAL(116y :: 114y :: 117y :: 101y :: 0y :: []))
{
  if (on == 0U) return "false";
  return "true";
}


/* A setting with a development default (0 unset): what was configured, else `freed` under the strict profile unless
 * `productionExact` is on, else unset (`setup_free_project_enablement`). */
static inline uint8_t femu_profile_setup_default(uint8_t configured, bool strict, bool exact, uint8_t freed)
  _ensures(return == (configured != 0 ? configured : ((strict && !exact) ? freed : 0)))
{
  if (configured != 0U) return configured;
  return strict && !exact ? freed : 0U;
}

#endif
