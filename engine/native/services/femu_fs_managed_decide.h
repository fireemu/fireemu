#ifndef FEMU_FS_MANAGED_DECIDE_H
#define FEMU_FS_MANAGED_DECIDE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_journal_plan */

/* Space until the next 32 KiB boundary. At the boundary a whole block is available. */
static inline size_t femu_fs_journal_room(size_t off)
  _ensures((_specint)return == 32768 - ((_specint)off % 32768))
  _ensures(1 <= return && return <= 32768)
{
  return 32768U - off % 32768U;
}

/* A trailer shorter than a header is padding. A zero header pads the rest of its block. */
static inline size_t femu_fs_journal_pad(size_t room, size_t left, bool zero_header)
  _ensures(return == ((room < 7 || zero_header) ? (room < left ? room : left) : 0))
  _ensures(return <= room && return <= left)
{
  if (room >= 7U && !zero_header) return 0U;
  return room < left ? room : left;
}

static inline bool femu_fs_journal_zeroes(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _forall(size_t j, j < len ==> s[j] == 0))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == 0))
    _decreases(len - i)
  {
    if (s[i] != 0U) return false;
    i++;
  }
  return true;
}

/* The largest payload that still leaves space for this record's seven-byte header. */
static inline size_t femu_fs_journal_payload(size_t room, size_t remaining)
  _requires(room >= 7 && room <= 32768)
  _ensures(return == (remaining < room - 7 ? remaining : room - 7))
  _ensures(return <= 32761 && return <= remaining && (_specint)return + 7 <= (_specint)room)
{
  size_t cap = room - 7U;
  return remaining < cap ? remaining : cap;
}

/* LevelDB assigns 1 to FULL, 2 to FIRST, 3 to MIDDLE and 4 to LAST. */
static inline uint8_t femu_fs_journal_kind(bool first, bool last)
  _ensures(return == (first ? (last ? 1 : 2) : (last ? 4 : 3)))
{
  if (first) return last ? 1U : 2U;
  return last ? 4U : 3U;
}

/* Check the type before the physical extent. Unknown records take precedence over a truncated payload. */
static inline uint32_t femu_fs_journal_problem(uint8_t kind, size_t n, size_t room, size_t left)
  _ensures(return == ((kind < 1 || kind > 4) ? 1 :
                      ((_specint)n + 7 > (_specint)room || (_specint)n + 7 > (_specint)left) ? 2 : 0))
  _ensures(return == 0 ==> (n <= left && n <= room && left - n >= 7 && room - n >= 7))
{
  if (kind < 1U || kind > 4U) return 1U;
  if (room < 7U || left < 7U) return 2U;
  return n > room - 7U || n > left - 7U ? 2U : 0U;
}

/* Advance the fragment protocol after the checksum matches. The first error is order (5), then the record limit (6).
 * A FIRST reserves its slot until LAST. No other record can be emitted while that slot is open. */
static inline uint32_t femu_fs_journal_step(uint8_t kind, bool open, bool limited, size_t count, size_t limit)
  _requires(1 <= kind && kind <= 4)
  _ensures(return == (((kind <= 2) == open) ? 5 : (kind <= 2 && limited && count >= limit) ? 6 : (uint32_t)kind))
{
  if ((kind <= 2U) == open) return 5U;
  if (kind <= 2U && limited && count >= limit) return 6U;
  return kind;
}

/* PAL group: femu_fs_managed_partition */

/* Namespace filters take precedence. A single unfiltered partition represents all documents. */
static inline size_t femu_fs_export_partitions(size_t namespaces, size_t collections)
  _ensures(return == (namespaces > 0 ? namespaces : collections > 0 ? collections : 1))
{
  if (namespaces > 0U) return namespaces;
  return collections > 0U ? collections : 1U;
}

/* One overall file and two files per partition. Zero refuses an export above the partition limit. */
static inline size_t femu_fs_export_files(size_t count)
  _ensures((_specint)return == (count > 10000 ? 0 : 1 + 2 * (_specint)count))
  _ensures(return <= 20001)
{
  if (count > 10000U) return 0U;
  return 1U + count + count;
}

/* A blank namespace requests ALL_KINDS, even when collection filters are present. */
static inline uint32_t femu_fs_export_kind(size_t namespaces, size_t namespace_bytes, size_t collections)
  _ensures(return == (namespaces > 0 ? (namespace_bytes == 0 ? 0 : 2) : collections > 0 ? 1 : 0))
{
  if (namespaces > 0U) return namespace_bytes == 0U ? 0U : 2U;
  return collections > 0U ? 1U : 0U;
}

/* Only the default namespace contains documents. The caller only looks up a collection for KIND partitions. */
static inline bool femu_fs_export_match(uint32_t kind, bool collection_matches)
  _ensures(return == (kind == 0 || (kind == 1 && collection_matches)))
{
  return kind == 0U || (kind == 1U && collection_matches);
}

/* On import, specific kinds outrank namespaces. A selector without a value is not specific. */
static inline uint32_t femu_fs_import_kind(uint64_t mode, size_t kind_bytes, uint64_t ns_mode, size_t ns_bytes)
  _ensures(return == ((mode == 1 && kind_bytes > 0) ? 1 : (ns_mode == 2 && ns_bytes > 0) ? 2 : 0))
{
  if (mode == 1U && kind_bytes > 0U) return 1U;
  return ns_mode == 2U && ns_bytes > 0U ? 2U : 0U;
}

/* The overall journal starts with the one-byte version record 0x33. */
static inline bool femu_fs_import_prefix(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 1 && s[0] == 51))
{
  return len == 1U && s[0] == 51U;
}

/* PAL group: femu_fs_managed_paths */

#define FEMU_FS_PARENT_AT(s, i, n) (n - i >= 2 && s[i] == 46 && s[i + 1] == 46 && (i == 0 || s[i - 1] == 47) && (n - i == 2 || s[i + 2] == 47))

/* Reject a whole ".." component anywhere in a relative metadata name, including at either edge. */
static inline bool femu_fs_import_parent(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == !_forall(size_t j, j < len ==> !FEMU_FS_PARENT_AT(s, j, len)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_FS_PARENT_AT(s, j, len)))
    _decreases(len - i)
  {
    if (FEMU_FS_PARENT_AT(s, i, len)) return true;
    i++;
  }
  return false;
}

/* Legacy App Engine identifiers may carry a partition prefix, provided a project follows it. */
static inline size_t femu_fs_import_project(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((len > 4 && s[0] == 100 && s[1] == 101 && s[2] == 118 && s[3] == 126) ? 4 :
                      (len > 2 && (s[0] == 115 || s[0] == 101) && s[1] == 126) ? 2 : 0))
  _ensures(return == 0 || return < len)
{
  if (len > 4U && s[0] == 100U && s[1] == 101U && s[2] == 118U && s[3] == 126U) return 4U;
  return len > 2U && (s[0] == 115U || s[0] == 101U) && s[1] == 126U ? 2U : 0U;
}

#endif
