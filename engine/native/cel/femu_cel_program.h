#ifndef FEMU_CEL_PROGRAM_H
#define FEMU_CEL_PROGRAM_H

#include "femu_cel.h"

/* A ruleset owns one program reference. Only the compiler and VM see the program layout.
 * Mirror the published version here so the verified accessor needs no nested pointer read. */
struct femu_cel_ruleset {
  femu_cel_program_t *program;
  uint8_t rules_version;
  femu_cel_coverage_t *coverage[2];
};

static inline bool femu_cel_program_can_share(bool has_program, bool same_strict, bool same_source)
  _ensures(return == (has_program && same_strict && same_source))
{
  return has_program && same_strict && same_source;
}

#endif
