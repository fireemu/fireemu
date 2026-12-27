#ifndef FEMU_SPAWN_H
#define FEMU_SPAWN_H

#include <sys/types.h>

/* Both ends are marked close-on-exec. Caller array is left untouched on failure. */
int femu_spawn_pipe(int fds[2]);

/* Child becomes leader of its own process group. Only stdio FDs are inherited; negative FDs map to /dev/null.
 * Ownership of input FDs is not transferred. Returns -1 and sets errno on failure. */
pid_t femu_spawn(const char *program, char *const argv[], char *const env[], const char *cwd,
                 int input, int output, int diagnostic);

#endif
