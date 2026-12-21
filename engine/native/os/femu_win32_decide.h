#ifndef FEMU_WIN32_DECIDE_H
#define FEMU_WIN32_DECIDE_H
/* Decisions of the Windows POSIX shim (femu_win32_compat.c) over scalars and bytes. This header has no Windows API,
 * so it compiles and is proved with C-with-PAL (scripts/verify-pal.sh) on every host. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* CommandLineToArgvW quoting of one run of backslashes in an argument: they are doubled before the closing quote or
 * an embedded `"`, which then gets one more. The answer is whether they fit with room for 4 more bytes (the escaped
 * quote or next byte, the closing quote and the space); `*count` is how many backslashes to write. */
static inline bool femu_win_quote_run(size_t slashes, bool at_end, bool at_quote, size_t room, _out size_t *count)
  _requires(slashes <= 1073741824)
  _ensures(*count == ((at_end || at_quote) ? 2 * slashes : slashes) + (at_quote ? 1 : 0))
  _ensures(return == (*count + 4 <= room))
{
  size_t n = slashes;
  if (at_end || at_quote) n = 2U * slashes;
  if (at_quote) n = n + 1U;
  *count = n;
  if (room < 4U) return false;
  return n <= room - 4U;
}

/* fcntl operations the shim serves: 1 F_DUPFD_CLOEXEC, 2 F_SETFD, 3 F_GETFD or F_GETFL (always 0), 4 F_SETFL,
 * 0 any other (EINVAL). The platform values are parameters. */
static inline uint8_t femu_win_fcntl_kind(int32_t op, int32_t dupfd, int32_t setfd, int32_t getfd, int32_t getfl,
                                          int32_t setfl)
  _ensures(return <= 4)
  _ensures(op == dupfd ==> return == 1)
  _ensures((op != dupfd && op == setfd) ==> return == 2)
  _ensures((op != dupfd && op != setfd && (op == getfd || op == getfl)) ==> return == 3)
  _ensures((op != dupfd && op != setfd && op != getfd && op != getfl && op == setfl) ==> return == 4)
  _ensures((op != dupfd && op != setfd && op != getfd && op != getfl && op != setfl) ==> return == 0)
{
  if (op == dupfd) return 1U;
  if (op == setfd) return 2U;
  if (op == getfd || op == getfl) return 3U;
  if (op == setfl) return 4U;
  return 0U;
}

/* CreateFileA access for open flags: 2 read and write (O_RDWR), 1 write (O_WRONLY), 0 read. */
static inline uint8_t femu_win_open_access(bool rdwr, bool wronly)
  _ensures(return == (rdwr ? 2 : (wronly ? 1 : 0)))
{
  if (rdwr) return 2U;
  if (wronly) return 1U;
  return 0U;
}

/* CreateFileA disposition for open flags: 2 CREATE_NEW (O_CREAT|O_EXCL), 1 OPEN_ALWAYS (O_CREAT), 0 OPEN_EXISTING. */
static inline uint8_t femu_win_open_action(bool creat, bool excl)
  _ensures(return == (creat ? (excl ? 2 : 1) : 0))
{
  if (!creat) return 0U;
  if (excl) return 2U;
  return 1U;
}

/* Whether an opened handle breaks O_NOFOLLOW or O_DIRECTORY (EACCES): one of them was asked and the file information
 * could not be read, or the file is a reparse point under O_NOFOLLOW, or not a directory under O_DIRECTORY. */
static inline bool femu_win_open_refused(bool nofollow, bool directory, bool info_ok, bool reparse, bool is_dir)
  _ensures(return == ((nofollow || directory) && (!info_ok || (nofollow && reparse) || (directory && !is_dir))))
{
  if (!nofollow && !directory) return false;
  if (!info_ok) return true;
  return (nofollow && reparse) || (directory && !is_dir);
}

/* Whether `kill`/`waitpid` addresses a child: its process (`pid`) or its process group (`-pid`). */
static inline bool femu_win_child_matches(int64_t pid, int64_t child)
  _requires(child > 0)
  _ensures(return == (pid == child || pid == 0 - child))
{
  return pid == child || pid == -child;
}

/* A wait status from a Windows exit code: codes above INT_MAX (NTSTATUS failures) read as 1. */
static inline int32_t femu_win_exit_status(uint32_t code)
  _ensures(code <= 2147483647 ==> return == code)
  _ensures(code > 2147483647 ==> return == 1)
{
  if (code > 2147483647U) return 1;
  return (int32_t)code;
}

/* The smaller of `want` and `available`: how much a non-blocking pipe read asks for (0 means EAGAIN when `want` is nonzero), or a length clamped to a limit. */
static inline uint64_t femu_win_pipe_take(uint64_t want, uint64_t available)
  _ensures(return == (want > available ? available : want))
{
  if (want > available) return available;
  return want;
}

/* The next getline buffer size after `n` bytes: `2n + 128`; false when that would not fit (n above 2^63 - 65). */
static inline bool femu_win_line_next(uint64_t n, _out uint64_t *next)
  _ensures(return == (n <= 9223372036854775743))
  _ensures(return ==> *next == 2 * n + 128)
{
  *next = 0U;
  if (n > 9223372036854775743ULL) return false;
  *next = 2U * n + 128U;
  return true;
}

/* A final path that starts with the verbatim drive prefix `\\?\X:` (the prefix is dropped). */
static inline bool femu_win_verbatim_drive(_array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(return == (len >= 6 && p[0] == 92 && p[1] == 92 && p[2] == 63 && p[3] == 92 && p[5] == 58))
{
  return len >= 6U && p[0] == 92U && p[1] == 92U && p[2] == 63U && p[3] == 92U && p[5] == 58U;
}

/* A leaf name joined to a directory path of `dir_len` bytes in a PATH_MAX (`max`) buffer: 1 it holds `/`, `\` or
 * `:` (EINVAL), 2 the result is too long (ENAMETOOLONG), 0 fine. */
static inline uint8_t femu_win_leaf(_array const uint8_t *leaf, size_t len, size_t dir_len, size_t max)
  _requires(leaf._length == len && dir_len <= 65536 && max <= 65536)
  _ensures(return <= 2)
  _ensures((return == 1) == _exists(size_t j, j < len && (leaf[j] == 47 || leaf[j] == 92 || leaf[j] == 58)))
  _ensures((return == 2) == (!_exists(size_t j, j < len && (leaf[j] == 47 || leaf[j] == 92 || leaf[j] == 58)) &&
                             (_specint)len + (_specint)dir_len + 2 > (_specint)max))
{
  size_t j = 0U;
  while (j < len)
    _invariant(leaf._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && (leaf[k] == 47 || leaf[k] == 92 || leaf[k] == 58)))
    _decreases(len - j)
  {
    if (leaf[j] == 47U || leaf[j] == 92U || leaf[j] == 58U) return 1U;
    j = j + 1U;
  }
  if (len > max || dir_len + 2U > max - len) return 2U;
  return 0U;
}

/* Windows separators to `/` in place. */
static inline void femu_win_forward_slashes(_array uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(p._length == len)
  _ensures(_forall(size_t j, j < len ==> p[j] == (_old(p[j]) == 92 ? 47 : _old(p[j]))))
{
  size_t j = 0U;
  while (j < len)
    _invariant(p._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> p[k] == (_old(p[k]) == 92 ? 47 : _old(p[k]))))
    _invariant(_forall(size_t k, (j <= k && k < len) ==> p[k] == _old(p[k])))
    _decreases(len - j)
  {
    if (p[j] == 92U) p[j] = 47U;
    j = j + 1U;
  }
}

/* The size of an environment block after one more `NAME=value` entry of `n` bytes with its NUL: false when the block
 * would exceed CreateProcess's 32767 bytes. */
static inline bool femu_win_env_add(uint64_t used, uint64_t n, _out uint64_t *next)
  _requires(used <= 32767)
  _ensures(return == (n <= 32767 - used))
  _ensures(*next == (return ? used + n : used))
{
  *next = used;
  if (n > 32767U - used) return false;
  *next = used + n;
  return true;
}

/* The row of an error code in a mapping table: the index of the first of `n` codes equal to `code`, or `n` for a code
 * the table does not name (the caller keeps its fallback at index `n`). */
static inline size_t femu_win_code_index(_array const uint32_t *codes, size_t n, uint32_t code)
  _requires(n <= codes._length)
  _ensures(return <= n)
  _ensures(return < n ==> codes[return] == code)
  _ensures(_forall(size_t k, k < return ==> codes[k] != code))
{
  size_t j = 0U;
  while (j < n)
    _invariant(j <= n && n <= codes._length)
    _invariant(_forall(size_t k, k < j ==> codes[k] != code))
    _decreases(n - j)
  {
    if (codes[j] == code) return j;
    j = j + 1U;
  }
  return n;
}

#define FEMU_WIN_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))
#define FEMU_WIN_MON_IS(a, b, c, x, y, z) (FEMU_WIN_LOWER(a) == (x) && FEMU_WIN_LOWER(b) == (y) && FEMU_WIN_LOWER(c) == (z))

/* The month of a three-letter English abbreviation, compared without case as _strnicmp does: 0 for Jan to 11 for
 * Dec, 12 for anything else. */
static inline uint32_t femu_win_month(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return <= 12)
  _ensures(return == (FEMU_WIN_MON_IS(a, b, c, 106, 97, 110) ? 0 : (FEMU_WIN_MON_IS(a, b, c, 102, 101, 98) ? 1 :
                     (FEMU_WIN_MON_IS(a, b, c, 109, 97, 114) ? 2 : (FEMU_WIN_MON_IS(a, b, c, 97, 112, 114) ? 3 :
                     (FEMU_WIN_MON_IS(a, b, c, 109, 97, 121) ? 4 : (FEMU_WIN_MON_IS(a, b, c, 106, 117, 110) ? 5 :
                     (FEMU_WIN_MON_IS(a, b, c, 106, 117, 108) ? 6 : (FEMU_WIN_MON_IS(a, b, c, 97, 117, 103) ? 7 :
                     (FEMU_WIN_MON_IS(a, b, c, 115, 101, 112) ? 8 : (FEMU_WIN_MON_IS(a, b, c, 111, 99, 116) ? 9 :
                     (FEMU_WIN_MON_IS(a, b, c, 110, 111, 118) ? 10 : (FEMU_WIN_MON_IS(a, b, c, 100, 101, 99) ? 11 : 12)))))))))))))
{
  if (FEMU_WIN_MON_IS(a, b, c, 106, 97, 110)) return 0U;
  if (FEMU_WIN_MON_IS(a, b, c, 102, 101, 98)) return 1U;
  if (FEMU_WIN_MON_IS(a, b, c, 109, 97, 114)) return 2U;
  if (FEMU_WIN_MON_IS(a, b, c, 97, 112, 114)) return 3U;
  if (FEMU_WIN_MON_IS(a, b, c, 109, 97, 121)) return 4U;
  if (FEMU_WIN_MON_IS(a, b, c, 106, 117, 110)) return 5U;
  if (FEMU_WIN_MON_IS(a, b, c, 106, 117, 108)) return 6U;
  if (FEMU_WIN_MON_IS(a, b, c, 97, 117, 103)) return 7U;
  if (FEMU_WIN_MON_IS(a, b, c, 115, 101, 112)) return 8U;
  if (FEMU_WIN_MON_IS(a, b, c, 111, 99, 116)) return 9U;
  if (FEMU_WIN_MON_IS(a, b, c, 110, 111, 118)) return 10U;
  if (FEMU_WIN_MON_IS(a, b, c, 100, 101, 99)) return 11U;
  return 12U;
}

#endif
