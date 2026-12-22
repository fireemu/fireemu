#ifndef FEMU_FS_RESOURCE_SCAN_H
#define FEMU_FS_RESOURCE_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The project after "projects/" must be nonempty, and at least one byte must follow "/databases/". */
static inline size_t femu_fs_database_start(size_t len, size_t project_end)
  _ensures(return == (project_end > 9 && (_specint)project_end + 11 < (_specint)len ? project_end + 11 : 0))
  _ensures(return > 0 ==> (project_end < return && return < len))
{
  if (project_end <= 9U || project_end >= len || len - project_end <= 11U) return 0U;
  return project_end + 11U;
}

/* The database resource must end at the ID. A parent requires room for "/documents" and may have a relative path after it. */
static inline size_t femu_fs_resource_bound(size_t n, size_t project, size_t database, bool parent)
  _ensures(return <= n)
  _ensures(!parent ==> return == (project != 0 && database != 0 && (_specint)project + (_specint)database + 20 == (_specint)n ? n : 0))
  _ensures(parent ==> (_specint)return == (project != 0 && database != 0 && (_specint)project + (_specint)database + 30 <= (_specint)n ?
                                           (_specint)project + (_specint)database + 30 : 0))
  _ensures(parent && return > 0 ==> return >= 32)
{
  size_t overhead = parent ? 30U : 20U;
  if (!project || !database || n < overhead || project > n - overhead || database > n - overhead - project) return 0U;
  size_t end = overhead + project + database;
  if (!parent && end != n) return 0U;
  return end;
}

_include_pulse(FemuFsResource,
  let rec slashes (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else slashes s (hi - 1) + (if FStar.UInt8.v (Seq.index s (hi - 1)) = 47 then 1 else 0)
)

#define FEMU_FS_RESOURCE_SLASHES(hi) ((_specint)_inline_pulse(FemuFsResource.slashes (reveal val_s) (SizeT.v $(hi))))

/* Count every separator, including consecutive separators on malformed input. */
static inline size_t femu_fs_resource_slashes(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n && (_specint)return == FEMU_FS_RESOURCE_SLASHES(n))
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(count <= i && i <= n && n <= s._length)
    _invariant((_specint)count == FEMU_FS_RESOURCE_SLASHES(i))
    _decreases(n - i)
  {
    if (s[i] == 47U) count++;
    i++;
  }
  return count;
}

/* A nonempty relative path has no leading, trailing or repeated slash. */
static inline bool femu_fs_nonempty_segments(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && s[0] != 47 && s[n - 1] != 47 &&
                      _forall(size_t j, (0 < j && j < n) ==> (s[j] != 47 || s[j - 1] != 47))))
{
  if (n == 0U || s[0] == 47U || s[n - 1U] == 47U) return false;
  size_t i = 1U;
  while (i < n)
    _invariant(1 <= i && i <= n && n <= s._length && s[0] != 47 && s[n - 1] != 47)
    _invariant(_forall(size_t j, (0 < j && j < i) ==> (s[j] != 47 || s[j - 1] != 47)))
    _decreases(n - i)
  {
    if (s[i] == 47U && s[i - 1U] == 47U) return false;
    i++;
  }
  return true;
}

#define FEMU_FS_ID_CONTROL(s, n, j) \
  ((s)[j] < 32 || (s)[j] == 127 || ((s)[j] == 194 && (j) + 1 < (n) && (s)[(j) + 1] >= 128 && (s)[(j) + 1] <= 159))

/* A C1 control is reported at its first UTF-8 byte. The other control characters take a single byte. */
static inline size_t femu_fs_first_control(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> FEMU_FS_ID_CONTROL(s, n, return))
  _ensures(_forall(size_t j, j < return ==> !FEMU_FS_ID_CONTROL(s, n, j)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_FS_ID_CONTROL(s, n, j)))
    _decreases(n - i)
  {
    if (s[i] < 32U || s[i] == 127U) return i;
    if (s[i] == 194U && i + 1U < n && s[i + 1U] >= 128U && s[i + 1U] <= 159U) return i;
    i++;
  }
  return n;
}

#define FEMU_FS_DOCS_AT(s, i) \
  ((s)[i] == 47 && (s)[(i) + 1] == 100 && (s)[(i) + 2] == 111 && (s)[(i) + 3] == 99 && (s)[(i) + 4] == 117 && \
   (s)[(i) + 5] == 109 && (s)[(i) + 6] == 101 && (s)[(i) + 7] == 110 && (s)[(i) + 8] == 116 && (s)[(i) + 9] == 115 && (s)[(i) + 10] == 47)

/* Find the first "/documents/" in a raw path. Zero signals that the marker is absent. */
static inline size_t femu_fs_documents_relative(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> (return >= 11 && FEMU_FS_DOCS_AT(s, return - 11)))
  _ensures(_forall(size_t j, (j + 11 <= n && (return == 0 || j + 11 < return)) ==> !FEMU_FS_DOCS_AT(s, j)))
{
  size_t i = 0U;
  while (n - i >= 11U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> (j + 11 <= n && !FEMU_FS_DOCS_AT(s, j))))
    _decreases(n - i)
  {
    if (s[i] == '/' && s[i + 1U] == 'd' && s[i + 2U] == 'o' && s[i + 3U] == 'c' && s[i + 4U] == 'u' &&
        s[i + 5U] == 'm' && s[i + 6U] == 'e' && s[i + 7U] == 'n' && s[i + 8U] == 't' && s[i + 9U] == 's' &&
        s[i + 10U] == '/') return i + 11U;
    i++;
  }
  return 0U;
}
#endif
