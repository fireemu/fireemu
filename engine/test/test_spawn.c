#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "femu_spawn.h"
#include "femu_spawn_rules.h"

#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc == 3) {
    sigset_t mask;
    struct sigaction action;
    assert(getpgrp() == getpid());
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &mask));
    assert(!sigismember(&mask, SIGTERM) && !sigismember(&mask, SIGHUP));
    assert(!sigaction(SIGPIPE, NULL, &action) && action.sa_handler == SIG_DFL);
    char cwd[PATH_MAX];
    assert(getcwd(cwd, sizeof cwd) && !strcmp(cwd, argv[1]));
    for (int fd = 3; fd <= atoi(argv[2]); fd++)
      assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    char c;
    assert(read(0, &c, 1) == 0);
    assert(write(1, "O", 1) == 1 && write(2, "E", 1) == 1);
    return 0;
  }
  assert(femu_spawn_fd_bound(32, 9) == 1024);
  assert(femu_spawn_fd_bound(1023, 0) == 1024);
  assert(femu_spawn_fd_bound(0, 1025) == 1025);
  assert(femu_spawn_fd_bound(1024, 1025) == 1025);
  assert(femu_spawn_fd_bound(1024, 2048) == 2048);
  assert(femu_spawn_fd_bound(2147483648ULL, 0) == INT32_MAX);
  assert(femu_spawn_fd_bound(4096, 4095) == 4096);
  assert(femu_spawn_fd_bound(UINT64_MAX, 0) == INT32_MAX);
  struct rlimit limits;
  assert(!getrlimit(RLIMIT_NOFILE, &limits));
  if (limits.rlim_cur < 1200 && limits.rlim_max >= 1200) {
    limits.rlim_cur = 1200;
    assert(!setrlimit(RLIMIT_NOFILE, &limits));
  }
  char program[PATH_MAX], here[PATH_MAX], header[80];
  assert(realpath(argv[0], program) && getcwd(here, sizeof here));
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  FILE *table = fopen("verification/pict/spawn.tsv", "r");
  assert(table && fgets(header, sizeof header, table));
  int count, change, block, rows = 0;
  while (fscanf(table, "%d%d%d", &count, &change, &block) == 3) {
    int fds[1100], capture[2];
    assert(count > 0 && count <= 1100);
    if ((rlim_t)count + 16 > limits.rlim_cur) {
      fprintf(stderr, "spawn: skipping %d descriptors (RLIMIT_NOFILE)\n", count);
      continue;
    }
    for (int i = 0; i < count; i++) {
      fds[i] = open("/dev/null", O_RDONLY);
      assert(fds[i] >= 3);
    }
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(sock >= count && !bind(sock, (struct sockaddr *)&address, sizeof address) && !listen(sock, 1));
    assert(!femu_spawn_pipe(capture));
    assert((fcntl(capture[0], F_GETFD) & FD_CLOEXEC) && (fcntl(capture[1], F_GETFD) & FD_CLOEXEC));
    sigset_t mask;
    sigemptyset(&mask);
    if (block) { sigaddset(&mask, SIGTERM); sigaddset(&mask, SIGHUP); }
    assert(!pthread_sigmask(SIG_SETMASK, &mask, NULL));
    char upper[32];
    snprintf(upper, sizeof upper, "%d", capture[1] + 16);
    char *args[] = {program, change ? "/" : here, upper, NULL}, *env[] = {NULL};
    /* dup2() onto stdin must not clobber a source FD needed for stdout. */
    int saved = dup(STDIN_FILENO);
    assert(saved >= 0);
    if (change) assert(dup2(capture[1], STDIN_FILENO) == STDIN_FILENO);
    /* Even if the soft limit is lowered while FDs are open, do not leak FDs above the limit to the child. */
    struct rlimit lowered = limits;
    if (count > 1024) {
      lowered.rlim_cur = 1024;
      for (int i = 0; i < 16; ++i) {
        close(fds[i]);
        fds[i] = -1;
      }
      assert(!setrlimit(RLIMIT_NOFILE, &lowered));
    }
    pid_t pid = femu_spawn(program, args, env, change ? "/" : NULL, -1, change ? STDIN_FILENO : capture[1], capture[1]);
    if (count > 1024) assert(!setrlimit(RLIMIT_NOFILE, &limits));
    assert(pid > 0);
    assert(dup2(saved, STDIN_FILENO) == STDIN_FILENO);
    close(saved);
    close(capture[1]);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    char message[3];
    assert(read(capture[0], message, sizeof message) == 2 && !memcmp(message, "OE", 2));
    close(capture[0]);
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &mask) && sigismember(&mask, SIGTERM) == block);
    assert(fcntl(sock, F_GETFD) >= 0);
    close(sock);
    for (int i = 0; i < count; i++) if (fds[i] >= 0) close(fds[i]);
    assert(femu_spawn(program, args, env, "/dev/null/no-dir", -1, -1, -1) == -1);
    rows++;
  }
  assert(feof(table) && rows);
  fclose(table);
  printf("spawn: %d rows passed\n", rows);
  return 0;
}
