#ifndef FEMU_CLI_DISPLAY_H
#define FEMU_CLI_DISPLAY_H

#include "femu_appcheck.h"
#include "femu_cli_banner_policy.h"

_Static_assert(FEMU_APPCHECK_MODE_OFF == 0 && FEMU_APPCHECK_MODE_UNENFORCED == 1 && FEMU_APPCHECK_MODE_ENFORCED == 2,
               "Keep banner_mode and the service labels aligned with App Check.");
static const char *const cli_database_modes[3] = {"off", "metrics", "enforced"};
static const char *const cli_mode_names[3] = {"off", "unenforced", "enforced"};

#endif
