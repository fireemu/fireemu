#ifndef FEMU_REGULAR_FILE_H
#define FEMU_REGULAR_FILE_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static inline int femu_open_nonblocking(const char *path) {
  int fd;
  do {
    fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

/* The caller has checked the file type and retains the descriptor on failure. */
static inline FILE *femu_regular_stream(int fd) {
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) return NULL;
  return fdopen(fd, "rb");
}

static inline size_t femu_read_regular(void *buf, size_t cap, FILE *fp) {
  size_t n = 0;
  while (n < cap) {
    n += fread((unsigned char *)buf + n, 1, cap - n, fp);
    if (!ferror(fp) || errno != EINTR) break;
    clearerr(fp);
  }
  return n;
}

/* A pathname can change before open. Check the object we will actually read. */
/* A stream over `fd` when fstat says it is a regular file; NULL with errno (EINVAL for any other kind) otherwise. */
static inline FILE *femu_regular_fd_stream(int fd, struct stat *st) {
  if (fstat(fd, st) != 0) return NULL;
  if (!S_ISREG(st->st_mode)) {
    errno = EINVAL;
    return NULL;
  }
  return femu_regular_stream(fd);
}

static inline FILE *femu_open_regular(const char *path, struct stat *st) {
  int fd = femu_open_nonblocking(path);
  if (fd < 0) return NULL;
  FILE *fp = femu_regular_fd_stream(fd, st);
  if (fp) return fp;
  int error = errno;
  close(fd);
  errno = error;
  return NULL;
}

#endif
