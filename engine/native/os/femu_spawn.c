#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#include "femu_spawn.h"
#include "femu_spawn_rules.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#ifndef _WIN32
#include <spawn.h>
#if defined(__GLIBC__)
#if __GLIBC_PREREQ(2, 34)
#define FEMU_SPAWN_CLOSEFROM 1
#endif
#endif
#if defined(__linux__) && !defined(FEMU_SPAWN_CLOSEFROM)
#include <dirent.h>
#include <limits.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#endif
#endif

int femu_spawn_pipe(int fds[2]) {
#if defined(__linux__)
  return pipe2(fds, O_CLOEXEC);
#elif defined(_WIN32)
  return pipe(fds);
#else
  int pair[2];
  if (pipe(pair)) return -1;
  if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) || fcntl(pair[1], F_SETFD, FD_CLOEXEC)) {
    int error = errno;
    close(pair[0]);
    close(pair[1]);
    errno = error;
    return -1;
  }
  fds[0] = pair[0];
  fds[1] = pair[1];
  return 0;
#endif
}

#ifndef _WIN32
#if defined(__APPLE__) || defined(FEMU_SPAWN_CLOSEFROM)
static int spawn_chdir(posix_spawn_file_actions_t *actions, const char *cwd) {
#ifdef __APPLE__
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 260000
  if (__builtin_available(macOS 26.0, *)) return posix_spawn_file_actions_addchdir(actions, cwd);
#endif
#if __MAC_OS_X_VERSION_MIN_REQUIRED >= 260000
  return ENOTSUP;
#else
  return posix_spawn_file_actions_addchdir_np(actions, cwd);
#endif
#else
  return posix_spawn_file_actions_addchdir_np(actions, cwd);
#endif
}

static int spawn_posix(pid_t *pid, const char *program, char *const argv[], char *const env[],
                       const char *cwd, const int src[3]) {
  posix_spawnattr_t attr;
  posix_spawn_file_actions_t actions;
  sigset_t empty, defaults;
  sigemptyset(&empty);
  sigfillset(&defaults);
  sigdelset(&defaults, SIGKILL);
  sigdelset(&defaults, SIGSTOP);
#ifdef __APPLE__
  const uint32_t cloexec = POSIX_SPAWN_CLOEXEC_DEFAULT;
#else
  const uint32_t cloexec = 0U;
#endif
  short flags = (short)femu_spawn_flags(POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_SETSIGDEF, cloexec);
  int err = posix_spawnattr_init(&attr);
  if (err) return err;
  err = posix_spawn_file_actions_init(&actions);
  if (!err) {
    err = posix_spawnattr_setflags(&attr, flags);
    if (!err) err = posix_spawnattr_setpgroup(&attr, 0);
    if (!err) err = posix_spawnattr_setsigmask(&attr, &empty);
    if (!err) err = posix_spawnattr_setsigdefault(&attr, &defaults);
    if (!err && cwd) err = spawn_chdir(&actions, cwd);
    for (int i = 0; !err && i < 3; ++i) err = posix_spawn_file_actions_adddup2(&actions, src[i], i);
#ifdef FEMU_SPAWN_CLOSEFROM
    if (!err) err = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
    if (!err) err = posix_spawn(pid, program, &actions, &attr, argv, env);
    posix_spawn_file_actions_destroy(&actions);
  }
  posix_spawnattr_destroy(&attr);
  return err;
}
#elif defined(__linux__)
/* musl and older glibc lack addclosefrom_np. Keep only the exec-error report pipe and avoid
 * touching the heap or stdio after fork even when close_range is unavailable. */
static int spawn_linux_child(const int src[3], int report, const char *cwd, unsigned max_fd) {
  if (setpgid(0, 0)) return errno;
  for (int i = 0; i < 3; ++i) {
    if (dup2(src[i], i) < 0) return errno;
  }
#ifdef SYS_close_range
  if ((report > 3 && syscall(SYS_close_range, 3U, (unsigned)report - 1U, 0)) ||
      syscall(SYS_close_range, (unsigned)report + 1U, femu_spawn_close_last(), 0)) {
    if (errno != ENOSYS && errno != EPERM && errno != EINVAL) return errno;
#endif
    for (unsigned fd = 3; fd <= max_fd; ++fd)
      if (fd != (unsigned)report) close((int)fd);
#ifdef SYS_close_range
  }
#endif
  if (cwd && chdir(cwd)) return errno;
  struct sigaction action = {.sa_handler = SIG_DFL};
  sigemptyset(&action.sa_mask);
  for (int sig = 1; sig < NSIG; ++sig) {
    if (femu_spawn_reset_signal(sig, SIGKILL, SIGSTOP) && sigaction(sig, &action, NULL) && errno != EINVAL) return errno;
  }
  if (sigprocmask(SIG_SETMASK, &action.sa_mask, NULL)) return errno;
  return 0;
}

static int spawn_posix(pid_t *pid, const char *program, char *const argv[], char *const env[],
                       const char *cwd, const int src[3]) {
  int status[2];
  if (femu_spawn_pipe(status)) return errno;
  int report = status[1];
  int err = 0;
  if (femu_spawn_move_source(report)) {
    report = fcntl(status[1], F_DUPFD_CLOEXEC, 3);
    if (report < 0) err = errno;
    close(status[1]);
  }
  /* Cover FDs opened before the soft limit was lowered; the current limit covers FDs opened after scanning. */
  struct rlimit limit;
  uint64_t soft = getrlimit(RLIMIT_NOFILE, &limit) == 0 ? limit.rlim_cur : 0;
  unsigned highest = 0;
  DIR *dir = opendir("/proc/self/fd");
  if (dir) {
    const struct dirent *entry;
    while ((entry = readdir(dir))) {
      unsigned long fd = strtoul(entry->d_name, NULL, 10);
      if (fd <= INT_MAX && fd > highest) highest = (unsigned)fd;
    }
    closedir(dir);
  }
  unsigned max_fd = femu_spawn_fd_bound(soft, highest);
  sigset_t all, saved;
  sigfillset(&all);
  if (!err) err = pthread_sigmask(SIG_SETMASK, &all, &saved);
  if (!err) {
    *pid = fork();
    if (*pid == 0) {
      int code = spawn_linux_child(src, report, cwd, max_fd);
      if (!code) { execve(program, argv, env); code = errno; }
      ssize_t sent;
      do { sent = write(report, &code, sizeof code); } while (sent < 0 && errno == EINTR);
      _exit(127);
    }
    if (*pid < 0) err = errno;
    if (pthread_sigmask(SIG_SETMASK, &saved, NULL)) abort();
  }
  if (report >= 0) close(report);
  if (!err) {
    ssize_t n;
    do { n = read(status[0], &err, sizeof err); } while (n < 0 && errno == EINTR);
    if (n != 0) {
      if (n != sizeof err) { err = EIO; kill(*pid, SIGKILL); }
      while (waitpid(*pid, NULL, 0) < 0 && errno == EINTR) {}
    }
  }
  close(status[0]);
  return err;
}
#endif
#endif

pid_t femu_spawn(const char *program, char *const argv[], char *const env[], const char *cwd,
                 int input, int output, int diagnostic) {
#ifdef _WIN32
  return femu_win_spawn(program, argv, env, cwd, input, output, diagnostic);
#else
  const int original[] = {input, output, diagnostic};
  int src[] = {-1, -1, -1};
  int err = 0;
  for (int i = 0; i < 3; ++i) {
    int fd = original[i];
    if (fd < 0) fd = open("/dev/null", (i == 0 ? O_RDONLY : O_WRONLY) | O_CLOEXEC);
    if (fd < 0) { err = errno; break; }
    if (femu_spawn_move_source(fd)) {
      src[i] = fcntl(fd, F_DUPFD_CLOEXEC, 3);
      if (src[i] < 0) err = errno;
      if (original[i] < 0) close(fd);
      if (err) break;
    } else {
      src[i] = fd;
    }
  }
  pid_t pid = -1;
  if (!err) err = spawn_posix(&pid, program, argv, env, cwd, src);
  for (int i = 0; i < 3; ++i) {
    if (src[i] >= 0 && src[i] != original[i]) close(src[i]);
  }
  if (err) { errno = err; return -1; }
  return pid;
#endif
}
