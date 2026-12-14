#ifndef FEMU_CLI_EXEC_H
#define FEMU_CLI_EXEC_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_exec_group_failed(bool denied, bool already_grouped)
  _ensures(return == (denied && !already_grouped))
{
  return denied && !already_grouped;
}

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
#include <signal.h>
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

static inline void femu_cli_port_error(const char *option, const char *value) {
  if (!value) {
    fprintf(stderr, "error: %s needs a value\n", option);
    return;
  }
  const char *digits = value + (*value == '+');
  const char *why = !*value ? "cannot parse integer from empty string" :
    !*digits || digits[strspn(digits, "0123456789")] ? "invalid digit found in string" :
    "number too large to fit in target type";
  fprintf(stderr, "error: %s: %s\n", option, why);
}

static inline void femu_cli_announce_stop(int sig) {
  if (!sig) return;
  if (sig == SIGINT) puts("shutting down (press Ctrl-C again to stop at once)");
#ifndef _WIN32
  else if (sig == SIGHUP) puts("shutting down (SIGHUP)");
  else if (sig == SIGQUIT) puts("shutting down (SIGQUIT)");
#endif
  else if (sig == SIGTERM) puts("shutting down (SIGTERM)");
  fflush(stdout);
}

int femu_inspect_port(const char *value, uint16_t *port);
int femu_inspect_runner(char *const *runner);
FILE *femu_discover_firebase(char *path, char *base, size_t cap);
int femu_cli_exec(int argc, char **argv);
#endif
#endif
