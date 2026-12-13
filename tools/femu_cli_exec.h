#ifndef FEMU_CLI_EXEC_H
#define FEMU_CLI_EXEC_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_exec_refuse(bool deny, bool started, bool allowed)
  _ensures(return == (deny && !started && !allowed))
{
  return deny && !started && !allowed;
}

static inline uint32_t femu_exec_status(uint8_t code, uint8_t sig)
  _ensures(return == (sig == 0 ? code : 128 + sig))
{
  return sig == 0U ? code : 128U + sig;
}

#ifndef C2PULSE
#include <stddef.h>
#include <stdio.h>
FILE *femu_discover_firebase(char *path, char *base, size_t cap);
void discover_firebase_json_functions_dir(char *out_dir, size_t out_cap);
int femu_cli_exec(int argc, char **argv);
#endif
#endif
