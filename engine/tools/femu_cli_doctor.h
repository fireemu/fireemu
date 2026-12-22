#ifndef FEMU_CLI_DOCTOR_H
#define FEMU_CLI_DOCTOR_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_doctor_ok(bool runner, bool support, bool node_problem)
  _ensures(return == (runner && support && !node_problem))
{
  return runner && support && !node_problem;
}

#ifndef C2PULSE
int femu_cli_doctor(int argc, char **argv);
#endif
#endif
