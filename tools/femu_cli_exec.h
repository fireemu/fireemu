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

static inline bool femu_exec_seed_completed(bool interrupted, bool alive, uint32_t status)
  _ensures(return == (!interrupted && alive && status == 0))
{
  return !interrupted && alive && status == 0U;
}

static inline bool femu_inspector_port_valid(uint16_t port)
  _ensures(return == (port >= 1024))
{
  return port >= 1024U;
}

#ifndef C2PULSE
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "femu_clock.h"

static inline bool femu_cli_project_flag(const char *arg) {
  return !strcmp(arg, "--project") || !strcmp(arg, "-P");
}

static inline bool femu_cli_verbosity(const char *value, bool *quiet) {
  *quiet = !strcasecmp(value, "quiet") || !strcasecmp(value, "silent");
  return *quiet || !strcasecmp(value, "info") || !strcasecmp(value, "debug");
}

static inline bool femu_cli_clock_start(const char *value, femu_i128_t *start, size_t *at) {
  return femu_parse_rfc3339(femu_slice_from_cstr(value), start, at) == FEMU_CLOCK_OK;
}

int femu_inspect_port(const char *value, uint16_t *port);
int femu_inspect_runner(char *const *runner);
FILE *femu_discover_firebase(char *path, char *base, size_t cap);
void discover_firebase_json_functions_dir(char *out_dir, size_t out_cap);
int femu_cli_exec(int argc, char **argv);
#endif
#endif
