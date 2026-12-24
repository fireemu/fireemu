#ifndef FEMU_CONFIG_SHOW_H
#define FEMU_CONFIG_SHOW_H

#include <stdbool.h>
#include "femu_config.h"

bool femu_cli_apply_limits(femu_config_t *cfg);

extern const char femu_discovered_hint[];
void femu_config_discovery_error(const char *name, bool toml, const char *message);
bool femu_linked_firebase_trusted(const char *path);
int femu_cli_config_show(int argc, char **argv);

#endif
