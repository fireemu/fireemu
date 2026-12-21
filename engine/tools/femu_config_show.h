#ifndef FEMU_CONFIG_SHOW_H
#define FEMU_CONFIG_SHOW_H

#include <stdbool.h>

extern const char femu_discovered_hint[];
void femu_config_discovery_error(const char *name, bool toml, const char *message);
int femu_cli_config_show(int argc, char **argv);

#endif
