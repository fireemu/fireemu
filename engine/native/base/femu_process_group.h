#ifndef FEMU_PROCESS_GROUP_H
#define FEMU_PROCESS_GROUP_H

#ifndef _WIN32
#include <errno.h>
#include <poll.h>
#include <sys/types.h>
#include <unistd.h>
#include "femu_process_group_decide.h"

/* Makes `pid` (0: the caller) the leader of its own process group. A parent and its new child both call this so that
 * neither depends on the other running first. On macOS two such calls at once can refuse one of them with EPERM, even
 * before the other has taken effect, so EPERM counts only when the group is still missing after a wait. Returns 0, or
 * -1 with errno. Safe between fork and exec. */
static inline int femu_process_group_lead(pid_t pid) {
  for (int tries = 0;; tries++) {
    if (setpgid(pid, pid) == 0) return 0;
    if (errno != EPERM) return -1;
    /* getpgrp, unlike getpgid, is on the POSIX list of calls that are safe after fork. */
    pid_t group = pid == 0 ? getpgrp() : getpgid(pid);
    switch (femu_pg_after_query(group, pid == 0 ? getpid() : pid, tries, 200)) {
      case 0U:
        return 0;
      case 1U:
        return -1;
      case 2U:
        errno = EPERM;
        return -1;
      default:
        break;
    }
    (void)poll(NULL, 0, 1);
  }
}
#endif

#endif
