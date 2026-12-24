#ifndef FEMU_CLI_HUB_CLIENTS_H
#define FEMU_CLI_HUB_CLIENTS_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_hub_response_fits(uint64_t used, uint64_t incoming)
  _ensures(return == ((_specint)used + (_specint)incoming <= 1048576))
{
  if (used > 1048576ULL) return false;
  return incoming <= 1048576ULL - used;
}

#ifndef C2PULSE
int femu_cli_open_export_directory(const char *path);
int femu_cli_attach_environment(const char *project);
int femu_cli_hub_clients(int argc, char **argv);
/* Writes the diagnostic bundle of the suite this process started, which FIREEMU_CONTROL_URL and FIREEMU_CONTROL_TOKEN
 * name, and says on stderr what became of it. */
void femu_cli_write_diagnostics(const char *path);
#endif
#endif
