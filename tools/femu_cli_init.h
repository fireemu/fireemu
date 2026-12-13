#ifndef FEMU_CLI_INIT_H
#define FEMU_CLI_INIT_H

#include <stdbool.h>
#include "pal.h"

static inline bool femu_init_reference_only(bool reference, bool profile, bool firebase, bool toml, bool json)
  _ensures(return == (reference && !profile && !firebase && (toml || json)))
{
  if (!reference || profile || firebase) return false;
  return toml || json;
}

#ifndef C2PULSE
int femu_cli_init(int argc, char **argv);
#endif
#endif
