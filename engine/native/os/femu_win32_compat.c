#include "femu_win32_compat.h"
#include "femu_win32_poll_policy.h"
#include "femu_win32_decide.h"
#include "femu_bytes_decide.h"
#include <bcrypt.h>
#include <tlhelp32.h>

static void cleanup(void) { WSACleanup(); }

bool femu_win_init(void) {
  WSADATA data;
  if (WSAStartup(MAKEWORD(2, 2), &data))
    return false;
  if (atexit(cleanup)) {
    WSACleanup();
    return false;
  }
#ifdef _UCRT
  _set_fmode(_O_BINARY);
#else
  _fmode = _O_BINARY;
#endif
  return true;
}

static void (*on_stop)(int);
static BOOL WINAPI control(DWORD event) {
  if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
    return FALSE;
  if (!on_stop)
    return FALSE;
  if (on_stop != SIG_IGN)
    on_stop(SIGINT);
  return TRUE;
}

bool femu_win_console(void (*handler)(int)) {
  if (on_stop)
    SetConsoleCtrlHandler(control, FALSE);
  on_stop = handler;
  return !handler || SetConsoleCtrlHandler(control, TRUE);
}

bool femu_win_random(void *buf, size_t len) {
  if (len <= ULONG_MAX && !BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG))
    return true;
  SecureZeroMemory(buf, len);
  return false;
}

int femu_win_clock(int id, struct timespec *t) {
  if (id == CLOCK_MONOTONIC) {
    LARGE_INTEGER ticks, hz;
    if (!QueryPerformanceFrequency(&hz) || !QueryPerformanceCounter(&ticks))
      return -1;
    t->tv_sec = ticks.QuadPart / hz.QuadPart;
    t->tv_nsec = (long)((ticks.QuadPart % hz.QuadPart) * 1000000000LL / hz.QuadPart);
  } else if (id == CLOCK_REALTIME) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL;
    t->tv_sec = ticks / 10000000;
    t->tv_nsec = (long)(ticks % 10000000) * 100;
  } else {
    errno = EINVAL;
    return -1;
  }
  return 0;
}

/* The reactor uses int keys. Reserve a range above the CRT descriptor limit. */
/* The table holds the largest configured connection pool (16384 per listener) and its listeners. */
enum { SOCKET_BASE = 65536, SOCKET_COUNT = 65536 };
static SOCKET sockets[SOCKET_COUNT];
static SRWLOCK socket_lock = SRWLOCK_INIT;

bool femu_win_is_socket(int fd) { return fd >= SOCKET_BASE && fd < SOCKET_BASE + SOCKET_COUNT; }

SOCKET femu_win_socket_handle(int fd) { return femu_win_is_socket(fd) ? sockets[fd - SOCKET_BASE] : INVALID_SOCKET; }

int femu_win_result(int rc) {
  static const uint32_t codes[] = {WSAEWOULDBLOCK, WSAEINTR, WSAECONNRESET, WSAECONNREFUSED, WSAEADDRINUSE, WSAETIMEDOUT};
  static const int errs[] = {EAGAIN, EINTR, ECONNRESET, ECONNREFUSED, EADDRINUSE, ETIMEDOUT, EIO};
  if (rc != SOCKET_ERROR)
    return rc;
  errno = errs[femu_win_code_index(codes, sizeof(codes) / sizeof(codes[0]), (uint32_t)WSAGetLastError())];
  return -1;
}

int femu_win_socket(SOCKET sock) {
  if (sock == INVALID_SOCKET)
    return femu_win_result(SOCKET_ERROR);
  AcquireSRWLockExclusive(&socket_lock);
  for (int i = 0; i < SOCKET_COUNT; ++i) {
    if (!sockets[i]) {
      sockets[i] = sock;
      ReleaseSRWLockExclusive(&socket_lock);
      return i + SOCKET_BASE;
    }
  }
  ReleaseSRWLockExclusive(&socket_lock);
  closesocket(sock);
  errno = EMFILE;
  return -1;
}

#undef connect
int femu_win_connect(int fd, const struct sockaddr *addr, int len) {
  int rc = femu_win_result(connect(femu_win_socket_handle(fd), addr, len));
  if (rc < 0 && errno == EAGAIN)
    errno = EINPROGRESS;
  return rc;
}

static HANDLE handle(int fd) { return (HANDLE)_get_osfhandle(fd); }

int femu_win_close(int fd) {
  if (!femu_win_is_socket(fd))
    return _close(fd);
  AcquireSRWLockExclusive(&socket_lock);
  SOCKET sock = sockets[fd - SOCKET_BASE];
  sockets[fd - SOCKET_BASE] = 0;
  ReleaseSRWLockExclusive(&socket_lock);
  return femu_win_result(closesocket(sock));
}

int fcntl(int fd, int op, ...) {
  HANDLE h = femu_win_is_socket(fd) ? (HANDLE)femu_win_socket_handle(fd) : handle(fd);
  uint8_t kind = femu_win_fcntl_kind(op, F_DUPFD_CLOEXEC, F_SETFD, F_GETFD, F_GETFL, F_SETFL);
  if (kind == 1U) {
    int copy = _dup(fd);
    if (copy < 0 || SetHandleInformation(handle(copy), HANDLE_FLAG_INHERIT, 0))
      return copy;
    _close(copy);
    return -1;
  }
  if (kind == 2U)
    return SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) ? 0 : -1;
  if (kind == 3U)
    return 0;
  if (kind != 4U) {
    errno = EINVAL;
    return -1;
  }
  va_list args;
  va_start(args, op);
  DWORD mode = (va_arg(args, int) & O_NONBLOCK) ? 1 : 0;
  va_end(args);
  if (femu_win_is_socket(fd))
    return femu_win_result(ioctlsocket((SOCKET)h, FIONBIO, &mode));
  if (GetFileType(h) != FILE_TYPE_PIPE)
    return 0;
  return SetNamedPipeHandleState(h, &mode, NULL, NULL) ? 0 : -1;
}

ssize_t femu_win_read(int fd, void *buf, size_t n) {
  if (femu_win_is_socket(fd))
    return recv(fd, buf, n, 0);
  HANDLE h = handle(fd);
  DWORD mode, available;
  if (n && GetFileType(h) == FILE_TYPE_PIPE && GetNamedPipeHandleStateA(h, &mode, NULL, NULL, NULL, NULL, 0) &&
      (mode & PIPE_NOWAIT)) {
    if (!PeekNamedPipe(h, NULL, 0, NULL, &available, NULL)) {
      if (GetLastError() == ERROR_BROKEN_PIPE)
        return 0;
      errno = EIO;
      return -1;
    }
    n = femu_win_pipe_take(n, available);
    if (n == 0U) {
      errno = EAGAIN;
      return -1;
    }
  }
  int rc = _read(fd, buf, (unsigned)n);
  if (rc < 0 && GetLastError() == ERROR_NO_DATA)
    errno = EAGAIN;
  return rc;
}

ssize_t femu_win_write(int fd, const void *buf, size_t n) {
  if (femu_win_is_socket(fd))
    return femu_win_send(fd, buf, n, 0);
  bool is_pipe = GetFileType(handle(fd)) == FILE_TYPE_PIPE;
  int rc = _write(fd, buf, n > INT_MAX ? INT_MAX : (unsigned)n);
  if (is_pipe && n && (!rc || (rc < 0 && GetLastError() == ERROR_NO_DATA))) {
    Sleep(1);
    errno = EAGAIN;
    return -1;
  }
  return rc;
}

/* WSAPoll accepts sockets only. Sample worker pipes between bounded waits. */
static int poll_with(struct pollfd *fds, nfds_t count, int timeout, int(WSAAPI *wait_sockets)(WSAPOLLFD *, ULONG, INT),
                     WSAPOLLFD *net, ULONG *index) {
  ULONG used = 0;
  ULONGLONG start = GetTickCount64();
  for (ULONG i = 0; i < count; ++i) {
    int fd = (int)fds[i].fd;
    fds[i].revents = 0;
    if (femu_win_is_socket(fd)) {
      index[used] = i;
      net[used++] = (WSAPOLLFD){femu_win_socket_handle(fd), fds[i].events, 0};
    }
  }
  for (;;) {
    int ready = 0;
    for (ULONG i = 0; i < count && used < count; ++i) {
      int fd = (int)fds[i].fd;
      if (fd < 0 || femu_win_is_socket(fd))
        continue;
      HANDLE h = handle(fd);
      DWORD bytes = 0;
      bool rd = (fds[i].events & POLLIN) != 0, wr = (fds[i].events & POLLOUT) != 0;
      bool pipe_handle = GetFileType(h) == FILE_TYPE_PIPE;
      bool closed = pipe_handle && rd && !wr && !PeekNamedPipe(h, NULL, 0, NULL, &bytes, NULL);
      switch (femu_win_pipe_events(pipe_handle, rd, wr, bytes != 0, closed)) {
      case 1:
        fds[i].revents = POLLIN;
        break;
      case 2:
        fds[i].revents = POLLOUT;
        break;
      case 4:
        fds[i].revents = POLLHUP;
        break;
      default:
        if (!pipe_handle && rd) {
          if (GetFileType(h) == FILE_TYPE_CHAR) {
            INPUT_RECORD recs[16];
            DWORD nrec = 0;
            if (PeekConsoleInputA(h, recs, 16, &nrec) && nrec > 0) {
              for (DWORD r = 0; r < nrec; ++r) {
                if (recs[r].EventType == KEY_EVENT && recs[r].Event.KeyEvent.bKeyDown) {
                  char ch = recs[r].Event.KeyEvent.uChar.AsciiChar;
                  if (ch == '\r' || ch == '\n' || ch == 0x1a) {
                    fds[i].revents = POLLIN;
                    break;
                  }
                }
              }
            }
          } else if (!WaitForSingleObject(h, 0)) {
            fds[i].revents = POLLIN;
          }
        }
      }
      if (fds[i].revents)
        ++ready;
    }
    ULONGLONG elapsed = GetTickCount64() - start;
    int delay = timeout < 0 ? -1 : elapsed >= (ULONG)timeout ? 0 : timeout - (int)elapsed;
    if (ready)
      delay = 0;
    if (used < count && (delay < 0 || delay > 5))
      delay = 5;
    if (used) {
      int n = femu_win_result(wait_sockets(net, used, delay));
      if (n < 0)
        return -1;
      for (ULONG i = 0; i < used; ++i)
        fds[index[i]].revents = net[i].revents;
      ready += n;
    } else
      Sleep((DWORD)delay);
    if (ready || !delay || used == count)
      return ready;
  }
}

int femu_win_poll(struct pollfd *fds, nfds_t count, int timeout, int(WSAAPI *wait_sockets)(WSAPOLLFD *, ULONG, INT)) {
  WSAPOLLFD few[64];
  ULONG few_index[64];
  if (count <= 64)
    return poll_with(fds, count, timeout, wait_sockets, few, few_index);
  WSAPOLLFD *net = calloc(count, sizeof(*net));
  ULONG *index = calloc(count, sizeof(*index));
  int rc = -1;
  if (net && index)
    rc = poll_with(fds, count, timeout, wait_sockets, net, index);
  else
    errno = ENOMEM;
  int failure = errno;
  free(net);
  free(index);
  errno = failure;
  return rc;
}

static int file_error(void) {
  static const uint32_t codes[] = {ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ALREADY_EXISTS,
                                   ERROR_FILE_EXISTS, ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
  static const int errs[] = {ENOENT, ENOENT, EEXIST, EEXIST, EACCES, EACCES, EIO};
  errno = errs[femu_win_code_index(codes, sizeof(codes) / sizeof(codes[0]), (uint32_t)GetLastError())];
  return -1;
}

static bool relative_path(int fd, const char *leaf, char path[PATH_MAX]) {
  DWORD len = GetFinalPathNameByHandleA(handle(fd), path, PATH_MAX, FILE_NAME_NORMALIZED);
  if (!len || len >= PATH_MAX) {
    errno = EBADF;
    return false;
  }
  if (femu_win_verbatim_drive((const uint8_t *)path, len)) {
    memmove(path, path + 4, len - 3);
    len -= 4;
  }
  if (leaf) {
    uint8_t leaf_issue = femu_win_leaf((const uint8_t *)leaf, strlen(leaf), len, PATH_MAX);
    if (leaf_issue != 0U) {
      errno = leaf_issue == 1U ? EINVAL : ENAMETOOLONG;
      return false;
    }
    path[len++] = '\\';
    strcpy(path + len, leaf);
  }
  return true;
}

int femu_win_open(const char *path, int flags, ...) {
  if (!strcmp(path, "/dev/null"))
    path = "NUL";
  static const DWORD accesses[] = {GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE};
  static const DWORD actions[] = {OPEN_EXISTING, OPEN_ALWAYS, CREATE_NEW};
  DWORD access = accesses[femu_win_open_access((flags & O_RDWR) != 0, (flags & O_WRONLY) != 0)];
  DWORD action = actions[femu_win_open_action((flags & O_CREAT) != 0, (flags & O_EXCL) != 0)];
  DWORD attr = FILE_FLAG_BACKUP_SEMANTICS;
  if (flags & O_NOFOLLOW)
    attr |= FILE_FLAG_OPEN_REPARSE_POINT;
  HANDLE h =
      CreateFileA(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, action, attr, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return file_error();
  BY_HANDLE_FILE_INFORMATION info = {0};
  bool nofollow = (flags & O_NOFOLLOW) != 0, directory = (flags & O_DIRECTORY) != 0;
  bool info_ok = (nofollow || directory) && GetFileInformationByHandle(h, &info);
  if (femu_win_open_refused(nofollow, directory, info_ok, (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
                            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
    CloseHandle(h);
    errno = EACCES;
    return -1;
  }
  if ((flags & O_TRUNC) && !SetEndOfFile(h)) {
    CloseHandle(h);
    errno = EIO;
    return -1;
  }
  int fd = _open_osfhandle((intptr_t)h, _O_BINARY | _O_NOINHERIT | (flags & (O_APPEND | O_RDONLY | O_WRONLY | O_RDWR)));
  if (fd < 0)
    CloseHandle(h);
  return fd;
}

int openat(int fd, const char *leaf, int flags, ...) {
  char path[PATH_MAX];
  return relative_path(fd, leaf, path) ? femu_win_open(path, flags) : -1;
}

int lstat(const char *path, struct stat *st) {
  DWORD attr = GetFileAttributesA(path);
  if (attr == INVALID_FILE_ATTRIBUTES)
    return file_error();
  if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
    memset(st, 0, sizeof(*st));
    st->st_mode = 0120000;
    return 0;
  }
  return stat(path, st);
}

int fstatat(int fd, const char *leaf, struct stat *st, int flags) {
  char path[PATH_MAX];
  if (!relative_path(fd, leaf, path))
    return -1;
  return flags & AT_SYMLINK_NOFOLLOW ? lstat(path, st) : stat(path, st);
}

int mkdirat(int fd, const char *leaf, int mode) {
  (void)mode;
  char path[PATH_MAX];
  return relative_path(fd, leaf, path) ? _mkdir(path) : -1;
}

int unlinkat(int fd, const char *leaf, int flags) {
  char path[PATH_MAX];
  if (!relative_path(fd, leaf, path))
    return -1;
  return flags & AT_REMOVEDIR ? _rmdir(path) : _unlink(path);
}

int femu_win_replace(const char *from, const char *to) {
  return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : file_error();
}

int renameat(int a, const char *src, int b, const char *dst) {
  char from[PATH_MAX], to[PATH_MAX];
  return relative_path(a, src, from) && relative_path(b, dst, to) ? femu_win_replace(from, to) : -1;
}

int faccessat(int fd, const char *leaf, int mode, int flags) {
  (void)flags;
  char path[PATH_MAX];
  return relative_path(fd, leaf, path) ? _access(path, mode & 6) : -1;
}

int fchmod(int fd, int mode) {
  char path[PATH_MAX];
  return relative_path(fd, NULL, path) ? _chmod(path, mode & 0600) : -1;
}

int link(const char *from, const char *to) { return CreateHardLinkA(to, from, NULL) ? 0 : file_error(); }

/* Keep the directory fd live until closedir: callers perform openat while enumerating. */
struct femu_win_dir {
  HANDLE search;
  WIN32_FIND_DATAA data;
  struct dirent current;
  int fd;
  bool first;
};

DIR *fdopendir(int fd) {
  char path[PATH_MAX];
  if (!relative_path(fd, "*", path))
    return NULL;
  DIR *dir = calloc(1, sizeof(*dir));
  if (!dir)
    return NULL;
  dir->fd = fd;
  dir->search = FindFirstFileA(path, &dir->data);
  if (dir->search == INVALID_HANDLE_VALUE && GetLastError() != ERROR_FILE_NOT_FOUND) {
    file_error();
    free(dir);
    return NULL;
  }
  dir->first = true;
  return dir;
}

DIR *femu_win_opendir(const char *path) {
  int fd = femu_win_open(path, O_RDONLY | O_DIRECTORY);
  if (fd < 0)
    return NULL;
  DIR *dir = fdopendir(fd);
  if (!dir)
    _close(fd);
  return dir;
}

struct dirent *femu_win_readdir(DIR *dir) {
  if (dir->search == INVALID_HANDLE_VALUE)
    return NULL;
  if (!dir->first && !FindNextFileA(dir->search, &dir->data)) {
    if (GetLastError() != ERROR_NO_MORE_FILES)
      file_error();
    return NULL;
  }
  dir->first = false;
  size_t n = strlen(dir->data.cFileName);
  if (!femu_u64_within(n, 0U, sizeof(dir->current.d_name) - 1U)) {
    errno = ENAMETOOLONG;
    return NULL;
  }
  memcpy(dir->current.d_name, dir->data.cFileName, n + 1);
  dir->current.d_namlen = (unsigned short)n;
  return &dir->current;
}

int femu_win_closedir(DIR *dir) {
  if (dir->search != INVALID_HANDLE_VALUE)
    FindClose(dir->search);
  int result = _close(dir->fd);
  free(dir);
  return result;
}

char *realpath(const char *path, char *out) {
  int fd = femu_win_open(path, O_RDONLY);
  if (fd < 0)
    return NULL;
  char buf[PATH_MAX];
  bool ok = relative_path(fd, NULL, buf);
  _close(fd);
  if (!ok)
    return NULL;
  femu_win_forward_slashes((uint8_t *)buf, strlen(buf));
  return out ? strcpy(out, buf) : strdup(buf);
}

ssize_t readlink(const char *path, char *out, size_t cap) {
  if (strcmp(path, "/proc/self/exe")) {
    errno = EINVAL;
    return -1;
  }
  DWORD n = GetModuleFileNameA(NULL, out, (DWORD)cap);
  if (!n || n >= cap)
    return file_error();
  return n;
}

ssize_t readlinkat(int fd, const char *leaf, char *out, size_t cap) {
  char path[PATH_MAX];
  if (!relative_path(fd, leaf, path))
    return -1;
  char resolved[PATH_MAX];
  if (!realpath(path, resolved))
    return -1;
  size_t len = strlen(resolved);
  if (len > cap)
    len = cap;
  memcpy(out, resolved, len);
  return (ssize_t)len;
}

static ssize_t positioned(int fd, void *buf, size_t len, off_t pos, bool writing) {
  OVERLAPPED ov = {0};
  ov.Offset = (DWORD)pos;
  ov.OffsetHigh = (DWORD)((uint64_t)pos >> 32);
  DWORD n;
  len = (size_t)femu_win_pipe_take(len, INT_MAX);
  if (writing ? WriteFile(handle(fd), buf, (DWORD)len, &n, &ov) : ReadFile(handle(fd), buf, (DWORD)len, &n, &ov))
    return n;
  if (!writing && GetLastError() == ERROR_HANDLE_EOF)
    return 0;
  return file_error();
}

ssize_t pread(int fd, void *buf, size_t len, off_t pos) { return positioned(fd, buf, len, pos, false); }
ssize_t pwrite(int fd, const void *buf, size_t len, off_t pos) { return positioned(fd, (void *)buf, len, pos, true); }

ssize_t getline(char **line, size_t *cap, FILE *in) {
  size_t n = 0;
  int ch;
  while ((ch = fgetc(in)) != EOF) {
    if (!*line || n + 1 >= *cap) {
      uint64_t next = 0U;
      if (!femu_win_line_next(n, &next))
        return -1;
      char *p = realloc(*line, next);
      if (!p)
        return -1;
      *line = p;
      *cap = next;
    }
    (*line)[n++] = (char)ch;
    if (ch == '\n')
      break;
  }
  if (!n)
    return -1;
  (*line)[n] = 0;
  return (ssize_t)n;
}

char *strndup(const char *s, size_t n) {
  size_t len = strnlen(s, n);
  char *out = malloc(len + 1);
  if (out) {
    memcpy(out, s, len);
    out[len] = 0;
  }
  return out;
}

int asprintf(char **out, const char *format, ...) {
  va_list ap;
  va_start(ap, format);
  int n = vsnprintf(NULL, 0, format, ap);
  va_end(ap);
  if (n < 0 || !(*out = malloc((size_t)n + 1)))
    return -1;
  va_start(ap, format);
  vsnprintf(*out, (size_t)n + 1, format, ap);
  va_end(ap);
  return n;
}

char *strptime(const char *text, const char *fmt, struct tm *t) {
  if (strcmp(fmt, "%a, %d %b %Y %H:%M:%S GMT"))
    return NULL;
  char month[4] = {0};
  int year, end = 0;
  if (sscanf(text, "%*3s, %2d %3s %4d %2d:%2d:%2d GMT%n", &t->tm_mday, month, &year, &t->tm_hour, &t->tm_min,
             &t->tm_sec, &end) != 6 ||
      !end)
    return NULL;
  uint32_t mon = femu_win_month((uint8_t)month[0], (uint8_t)month[1], (uint8_t)month[2]);
  if (mon == 12U)
    return NULL;
  t->tm_year = year - 1900;
  t->tm_mon = (int)mon;
  return (char *)text + end;
}

bool femu_win_temp(char *dir, size_t cap) {
  char root[MAX_PATH];
  DWORD n = GetTempPathA(sizeof root, root);
  uint64_t id;
  if (!n || n >= sizeof root || !femu_win_random(&id, sizeof id))
    return false;
  int len = snprintf(dir, cap, "%sfemu-%016llx", root, (unsigned long long)id);
  return len > 0 && (size_t)len < cap && !_mkdir(dir);
}

pid_t getppid(void) {
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE)
    return -1;
  PROCESSENTRY32 entry = {.dwSize = sizeof(entry)};
  pid_t parent = -1;
  for (BOOL ok = Process32First(snapshot, &entry); ok; ok = Process32Next(snapshot, &entry)) {
    if (entry.th32ProcessID == GetCurrentProcessId()) {
      parent = entry.th32ParentProcessID;
      break;
    }
  }
  CloseHandle(snapshot);
  return parent;
}

/* Only the supervisor thread owns these jobs. Closing a job reaps remaining descendants. */
typedef struct child {
  struct child *next;
  pid_t pid;
  HANDLE process, job;
} child;
static child *children;
static SRWLOCK children_lock = SRWLOCK_INIT;

static bool append_arg(char **cursor, char *end, const char *arg) {
  char *p = *cursor;
  if (end - p < 4)
    return false;
  *p++ = '"';
  while (true) {
    size_t slashes = strspn(arg, "\\");
    arg += slashes;
    if (slashes > 32768U || !femu_win_quote_run(slashes, !*arg, *arg == '"', (size_t)(end - p), &slashes))
      return false;
    memset(p, '\\', slashes);
    p += slashes;
    if (!*arg)
      break;
    *p++ = *arg++;
  }
  *p++ = '"';
  *p++ = ' ';
  *cursor = p;
  return true;
}

static char *environment(char *const *env) {
  size_t len = 2;
  for (size_t i = 0; env[i]; ++i) {
    uint64_t next = 0U;
    if (!femu_win_env_add(len, strlen(env[i]) + 1, &next))
      return NULL;
    len = (size_t)next;
  }
  char *block = calloc(1, len);
  if (!block)
    return NULL;
  char *p = block;
  for (size_t i = 0; env[i]; ++i) {
    size_t n = strlen(env[i]) + 1;
    memcpy(p, env[i], n);
    p += n;
  }
  return block;
}

pid_t femu_win_spawn(const char *program, char *const *args, char *const *env, const char *cwd, int input, int output,
                     int diagnostic) {
  char line[32768], *p = line;
  /* cmd.exe parses the /c tail itself, including embedded quotes. */
  if (femu_bytes_eq((const uint8_t *)program, strlen(program), (const uint8_t *)"cmd.exe", 7U) && args[1] &&
      femu_bytes_eq((const uint8_t *)args[1], strlen(args[1]), (const uint8_t *)"/d", 2U) && args[2] &&
      femu_bytes_eq((const uint8_t *)args[2], strlen(args[2]), (const uint8_t *)"/s", 2U) && args[3] &&
      femu_bytes_eq((const uint8_t *)args[3], strlen(args[3]), (const uint8_t *)"/c", 2U) && args[4] && !args[5]) {
    int n = snprintf(line, sizeof line, "cmd.exe /d /s /c \"%s\" ", args[4]);
    if (!femu_text_fits(n, sizeof line, false)) {
      errno = E2BIG;
      return -1;
    }
    p += n;
  } else
    for (size_t i = 0; args[i]; ++i) {
      if (!append_arg(&p, line + sizeof line, args[i])) {
        errno = E2BIG;
        return -1;
      }
    }
  if (p == line) {
    errno = EINVAL;
    return -1;
  }
  p[-1] = 0;
  char *block = env ? environment(env) : NULL;
  child *c = calloc(1, sizeof(*c));
  STARTUPINFOEXA si = {0};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  HANDLE stdio[3] = {0};
  int fds[] = {input, output, diagnostic};
  HANDLE self = GetCurrentProcess();
  SIZE_T bytes = 0;
  PROCESS_INFORMATION pi = {0};
  pid_t result = -1;
  bool initialized = false;
  if (!c || (env && !block))
    goto done;
  for (int i = 0; i < 3; ++i) {
    if (fds[i] < 0) {
      SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
      stdio[i] = CreateFileA("NUL", i ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, 0, NULL);
      if (stdio[i] == INVALID_HANDLE_VALUE)
        goto done;
    } else if (!DuplicateHandle(self, handle(fds[i]), self, &stdio[i], 0, TRUE, DUPLICATE_SAME_ACCESS))
      goto done;
  }
  si.StartupInfo.hStdInput = stdio[0];
  si.StartupInfo.hStdOutput = stdio[1];
  si.StartupInfo.hStdError = stdio[2];
  InitializeProcThreadAttributeList(NULL, 1, 0, &bytes);
  si.lpAttributeList = malloc(bytes);
  if (!si.lpAttributeList || !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &bytes))
    goto done;
  initialized = true;
  if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, stdio, sizeof(stdio), NULL,
                                 NULL))
    goto done;
  c->job = CreateJobObjectA(NULL, NULL);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit = {0};
  limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!c->job || !SetInformationJobObject(c->job, JobObjectExtendedLimitInformation, &limit, sizeof limit))
    goto done;
  const char *app = strpbrk(program, "/\\") ? program : NULL;
  if (!CreateProcessA(app, line, NULL, NULL, TRUE,
                      CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT, block, cwd,
                      &si.StartupInfo, &pi))
    goto done;
  if (!AssignProcessToJobObject(c->job, pi.hProcess) || ResumeThread(pi.hThread) == (DWORD)-1) {
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    goto done;
  }
  c->process = pi.hProcess;
  result = c->pid = pi.dwProcessId;
  AcquireSRWLockExclusive(&children_lock);
  c->next = children;
  children = c;
  ReleaseSRWLockExclusive(&children_lock);
done:
  if (pi.hThread)
    CloseHandle(pi.hThread);
  if (initialized)
    DeleteProcThreadAttributeList(si.lpAttributeList);
  free(si.lpAttributeList);
  for (int i = 0; i < 3; ++i)
    if (stdio[i] && stdio[i] != INVALID_HANDLE_VALUE)
      CloseHandle(stdio[i]);
  free(block);
  if (result < 0) {
    if (c && c->job)
      CloseHandle(c->job);
    free(c);
    errno = EIO;
  }
  return result;
}

pid_t waitpid(pid_t pid, int *status, int flags) {
  HANDLE proc = NULL;
  AcquireSRWLockShared(&children_lock);
  for (child *it = children; it; it = it->next) {
    if (it->pid == pid) {
      DuplicateHandle(GetCurrentProcess(), it->process, GetCurrentProcess(), &proc, 0, FALSE, DUPLICATE_SAME_ACCESS);
      break;
    }
  }
  ReleaseSRWLockShared(&children_lock);
  if (!proc) {
    errno = ECHILD;
    return -1;
  }
  DWORD rc = WaitForSingleObject(proc, flags & WNOHANG ? 0 : INFINITE), code;
  if (rc == WAIT_TIMEOUT) {
    CloseHandle(proc);
    return 0;
  }
  BOOL got_code = rc == WAIT_OBJECT_0 && GetExitCodeProcess(proc, &code);
  CloseHandle(proc);
  if (!got_code) {
    errno = EIO;
    return -1;
  }
  if (status)
    *status = femu_win_exit_status(code);
  AcquireSRWLockExclusive(&children_lock);
  child **slot = &children;
  while (*slot && (*slot)->pid != pid)
    slot = &(*slot)->next;
  child *c = *slot;
  if (c) *slot = c->next;
  ReleaseSRWLockExclusive(&children_lock);
  if (c) {
    CloseHandle(c->process);
    CloseHandle(c->job);
    free(c);
  }
  return pid;
}

int kill(pid_t pid, int sig) {
  if (!sig && pid > 0) {
    HANDLE proc = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
    if (proc) {
      DWORD rc = WaitForSingleObject(proc, 0);
      CloseHandle(proc);
      if (rc == WAIT_TIMEOUT)
        return 0;
    } else if (GetLastError() == ERROR_ACCESS_DENIED) {
      errno = EPERM;
      return -1;
    }
  }
  AcquireSRWLockShared(&children_lock);
  for (child *c = children; c; c = c->next) {
    if (!femu_win_child_matches(pid, c->pid))
      continue;
    int result = 0;
    if (sig) {
      BOOL ok = pid < 0 ? TerminateJobObject(c->job, 128 + sig) : TerminateProcess(c->process, 128 + sig);
      if (!ok) result = file_error();
    }
    ReleaseSRWLockShared(&children_lock);
    return result;
  }
  ReleaseSRWLockShared(&children_lock);
  errno = ESRCH;
  return -1;
}

bool femu_win_file_identity_fd(int fd, uint64_t *dev, uint64_t *ino) {
  HANDLE h = handle(fd);
  if (h == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle(h, &info)) return false;
  *dev = (uint64_t)info.dwVolumeSerialNumber;
  *ino = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
  return true;
}

bool femu_win_file_identity_path(const char *path, uint64_t *dev, uint64_t *ino) {
  if (!path || !*path) return false;
  HANDLE h = CreateFileA(path, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION info;
  BOOL ok = GetFileInformationByHandle(h, &info);
  CloseHandle(h);
  if (!ok || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
  *dev = (uint64_t)info.dwVolumeSerialNumber;
  *ino = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
  return true;
}
