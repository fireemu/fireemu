#pragma once
#define _FILE_OFFSET_BITS 64
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#undef ERROR
#undef DELETE
#undef interface
#define O_CLOEXEC _O_NOINHERIT
#define O_NOFOLLOW 0x10000000
#define O_NONBLOCK 0x20000000
#define O_DIRECTORY 0x40000000
#define AT_SYMLINK_NOFOLLOW 1
#define S_ISLNK(m) (((m) & S_IFMT) == 0120000)
#define fsync _commit
#define SIGKILL 9
#define SIGHUP 1
#define SIGQUIT 3
#define WNOHANG 1
#define WIFEXITED(s) ((s) >= 0)
#define WEXITSTATUS(s) (s)
#define WIFSIGNALED(s) ((s) < 0)
#define WTERMSIG(s) (-(s))
#define F_SETFD 1
#define FD_CLOEXEC 1
#define F_SETFL 2
#define F_GETFL 3
#define F_GETFD 4
typedef unsigned long nfds_t;
bool femu_win_random(void *, size_t);
#define gmtime_r(t, p) (gmtime_s(p, t) ? NULL : (p))
#include <dirent.h>
#include <signal.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#include <string.h>
#include <stdlib.h>
#define NAME_MAX 255
#define MSG_DONTWAIT 0
#define O_NOCTTY 0
#define AT_REMOVEDIR 2
#define AT_EACCESS 4
#define S_ISVTX 01000
#define F_DUPFD_CLOEXEC 5
typedef unsigned short uid_t;
bool femu_win_init(void);
bool femu_win_console(void (*handler)(int));
int femu_win_clock(int, struct timespec *);
bool femu_win_is_socket(int);
SOCKET femu_win_socket_handle(int);
int femu_win_socket(SOCKET);
int femu_win_result(int);
int femu_win_connect(int, const struct sockaddr *, int);
int femu_win_close(int);
ssize_t femu_win_read(int, void *, size_t);
ssize_t femu_win_write(int, const void *, size_t);
int femu_win_poll(struct pollfd *, nfds_t, int, int(WSAAPI *)(WSAPOLLFD *, ULONG, INT));
int fcntl(int, int, ...);
ssize_t pread(int, void *, size_t, off_t);
ssize_t pwrite(int, const void *, size_t, off_t);
int femu_win_open(const char *, int, ...);
int openat(int, const char *, int, ...);
int lstat(const char *, struct stat *);
int fstatat(int, const char *, struct stat *, int);
int mkdirat(int, const char *, int);
int unlinkat(int, const char *, int);
int renameat(int, const char *, int, const char *);
int faccessat(int, const char *, int, int);
int fchmod(int, int);
int link(const char *, const char *);
#define DIR struct femu_win_dir
#define opendir femu_win_opendir
#define readdir femu_win_readdir
#define closedir femu_win_closedir
DIR *fdopendir(int);
DIR *femu_win_opendir(const char *);
struct dirent *femu_win_readdir(DIR *);
int femu_win_closedir(DIR *);
ssize_t readlink(const char *, char *, size_t);
ssize_t readlinkat(int, const char *, char *, size_t);
ssize_t getline(char **, size_t *, FILE *);
int asprintf(char **, const char *, ...);
char *strndup(const char *, size_t);
pid_t getppid(void);
pid_t femu_win_spawn(const char *, char *const *, char *const *, const char *, int, int, int);
pid_t waitpid(pid_t, int *, int);
int kill(pid_t, int);
int femu_win_replace(const char *, const char *);
#define clock_gettime femu_win_clock
#define socket(a, b, c) femu_win_socket(socket(a, b, c))
#define accept(s, a, b) femu_win_socket(accept(femu_win_socket_handle(s), a, b))
#define connect femu_win_connect
#define bind(s, a, b) femu_win_result(bind(femu_win_socket_handle(s), a, b))
#define listen(s, n) femu_win_result(listen(femu_win_socket_handle(s), n))
#define getsockname(s, a, b) getsockname(femu_win_socket_handle(s), a, b)
#define getsockopt(s, a, b, c, d) getsockopt(femu_win_socket_handle(s), a, b, (char *)(c), d)
#define setsockopt(s, a, b, c, d) setsockopt(femu_win_socket_handle(s), a, b, (const char *)(c), d)
static inline int femu_win_send(int fd, const void *buf, size_t len, int flags) {
  return femu_win_result(send(femu_win_socket_handle(fd), buf, len > INT_MAX ? INT_MAX : (int)len, flags));
}
#define recv(s, b, n, f) femu_win_result(recv(femu_win_socket_handle(s), (char *)(b), (int)(n), f))
#define SHUT_WR SD_SEND
#define shutdown(s, h) femu_win_result(shutdown(femu_win_socket_handle(s), h))
#define poll(a, b, c) femu_win_poll(a, b, c, WSAPoll)
#define read femu_win_read
#define write femu_win_write
#define close femu_win_close
#define open femu_win_open
#define pipe(p) _pipe(p, 65536, _O_BINARY | _O_NOINHERIT)
#define mkdir(p, m) _mkdir(p)
#define rename femu_win_replace
char *realpath(const char *, char *);
#define setenv(k, v, o) ((o) || !getenv(k) ? _putenv_s(k, v) : 0)
/* MinGW/UCRT stat copies the owner's write bit into group and other, so clear 0022
 * to avoid false world-writable rejections on Windows. Undef before the wrappers so
 * both the wrapper parameters and callers agree on `struct stat` on MSVCRT and UCRT. */
#undef stat
#undef fstat
static inline int femu_win_stat(const char *path, struct stat *st) {
  int rc = stat(path, st);
  if (rc == 0 && st != NULL) st->st_mode &= ~(mode_t)0022;
  return rc;
}
static inline int femu_win_fstat(int fd, struct stat *st) {
  int rc = fstat(fd, st);
  if (rc == 0 && st != NULL) st->st_mode &= ~(mode_t)0022;
  return rc;
}
#define stat(p, s) femu_win_stat(p, s)
#define fstat(f, s) femu_win_fstat(f, s)
/* MinGW stat records do not carry POSIX user IDs. */
#define geteuid() ((uid_t)0)
#define timegm _mkgmtime
char *strptime(const char *, const char *, struct tm *);
bool femu_win_temp(char *, size_t);
bool femu_win_file_identity_fd(int fd, uint64_t *dev, uint64_t *ino);
bool femu_win_file_identity_path(const char *path, uint64_t *dev, uint64_t *ino);
