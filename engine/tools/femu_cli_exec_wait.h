#ifndef FEMU_CLI_EXEC_WAIT_H
#define FEMU_CLI_EXEC_WAIT_H

#include "femu_cli_exec.h"
#ifndef _WIN32
#include <sys/wait.h>
#endif

static inline int status_code(int status) {
  return (int)femu_exec_status(WIFEXITED(status) ? WEXITSTATUS(status) : 1,
                               WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

#endif
