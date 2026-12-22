#ifndef FEMU_FS_QUERY_PATHS_H
#define FEMU_FS_QUERY_PATHS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: path_faults */

/* REST validates the grammar before its deferred control fault. Other consumers reject the first control immediately. */
static inline uint32_t femu_fs_query_quote_fault(bool rest, bool control, bool backslash, bool end)
  _ensures(return == (control && !rest ? 5 : backslash ? 3 : end ? 4 : 0))
{
  if (!rest && control) return 5U;
  if (backslash) return 3U;
  return end ? 4U : 0U;
}

/* An empty decoded segment outranks a control, excessive length, and a reserved spelling, in that order. */
static inline uint32_t femu_fs_query_segment_fault(size_t decoded, bool control, bool reserved, bool key)
  _ensures(return == (decoded == 0 ? 2 : control ? 5 : decoded > 1500 ? 7 : reserved && !key ? 6 : 0))
{
  if (decoded == 0U) return 2U;
  if (control) return 5U;
  if (decoded > 1500U) return 7U;
  return reserved && !key ? 6U : 0U;
}

/* A REST segment fault waits for a possible syntax failure. Only the first deferred fault is retained. */
static inline uint32_t femu_fs_query_segment_action(uint32_t fault, bool rest, uint32_t deferred)
  _ensures(return == (fault == 0 ? 0 : !rest ? 1 : deferred == 0 ? 2 : 0))
{
  if (fault == 0U) return 0U;
  if (!rest) return 1U;
  return deferred == 0U ? 2U : 0U;
}

/* Stored paths allow exactly 1500 decoded bytes, unlike masks. The grammar and all other refusals still apply. */
static inline bool femu_fs_query_config_path(bool ok, uint32_t fault, size_t bytes)
  _ensures(return == (ok || (fault == 8 && bytes == 1500)))
{
  if (ok) return true;
  return fault == 8U && bytes == 1500U;
}

/* List masks defer length errors while looking for a syntax error in any path. Other methods report immediately. */
static inline uint32_t femu_fs_query_mask_action(bool list, uint32_t fault, uint32_t previous)
  _ensures(return == (!list ? 0 : fault == 7 || fault == 8 ? (previous == 0 ? 1 : 2) : fault == 1 ? 3 : 4))
{
  if (!list) return 0U;
  if (fault == 7U || fault == 8U) return previous == 0U ? 1U : 2U;
  return fault == 1U ? 3U : 4U;
}

/* Proof group: path_reports */

/* Empty segments in short REST paths use the grammar message. Longer paths quote only the failing segment number. */
static inline uint32_t femu_fs_query_mask_message(uint32_t fault, size_t bytes)
  _ensures(return == (fault == 2 && bytes <= 4096 ? 9 : fault))
{
  if (fault == 2U && bytes <= 4096U) return 9U;
  return fault;
}

/* The order of diagnostics for a property path. Square brackets get the shorter refusal only for grammar faults. */
static inline uint32_t femu_fs_query_path_message(uint32_t fault, bool bracket)
  _ensures(return == (fault == 1 ? 1 : fault == 7 || fault == 8 ? 2 : fault == 6 ? 3 :
                      (fault >= 2 && fault <= 5 && bracket) ? 4 : 0))
{
  if (fault == 1U) return 1U;
  if (fault == 7U || fault == 8U) return 2U;
  if (fault == 6U) return 3U;
  if (bracket && fault >= 2U && fault <= 5U) return 4U;
  return 0U;
}

/* A path segment is followed by more input (1), a valid final collection/document pair (2), or a refusal (0). */
static inline uint32_t femu_fs_query_parent_step(bool valid, bool last, bool document)
  _ensures(return == (!valid ? 0 : !last ? 1 : document ? 2 : 0))
{
  if (!valid) return 0U;
  if (!last) return 1U;
  return document ? 2U : 0U;
}

/* Descend only through stored arrays and maps. The two levels of decoder slack remain available for timestamp checks. */
static inline uint32_t femu_fs_query_timestamp_action(uint32_t kind, uint32_t depth)
  _ensures(return == (depth > 22 ? 0 : kind == 4 ? 1 : kind == 9 ? 2 : kind == 11 ? 3 : 0))
{
  if (depth > 22U) return 0U;
  if (kind == 4U) return 1U;
  if (kind == 9U) return 2U;
  if (kind == 11U) return 3U;
  return 0U;
}

/* How much of a segment names something in a key a query compares with. The Admin SDK ends the range over one collection
 * at `<collection>` NUL, the first key after every path below it, so one NUL there is not part of the collection ID. */
static inline size_t femu_fs_query_key_bytes(_array const uint8_t *s, size_t n, bool collection)
  _requires(n <= s._length)
  _ensures(return == (collection && n > 0 && s[n - 1] == 0 ? n - 1 : n))
{
  if (collection && n > 0U && s[n - 1U] == 0U) return n - 1U;
  return n;
}

/* Whether a segment with this fault (`femu_path_err_t`) can stand in such a key. The SDK also bounds the range with the
 * first numeric document ID, `__id-9223372036854775808__`: reserved (7), and still a position in the order of keys. */
static inline bool femu_fs_query_key_segment(uint32_t fault, bool collection, bool numeric)
  _ensures(return == (fault == 0 || (fault == 7 && !collection && numeric)))
{
  return fault == 0U || (fault == 7U && !collection && numeric);
}

/* Reference filter errors, in order. A wrong type takes precedence over a foreign database and a malformed document. */
static inline uint32_t femu_fs_query_reference_action(bool is_reference, bool same_database, bool production, bool parsed)
  _ensures(return == (!is_reference ? 1 : !same_database ? 2 : production && !parsed ? 3 : 0))
{
  if (!is_reference) return 1U;
  if (!same_database) return 2U;
  return production && !parsed ? 3U : 0U;
}

/* Proof group: reference_part */

/* Each element of the required resource prefix must match at the current offset. */
static inline bool femu_fs_query_reference_piece(_array const uint8_t *name, size_t n, size_t at,
                                                  _array const uint8_t *piece, size_t count)
  _requires(n <= name._length && count <= piece._length && at <= n)
  _ensures(return ==> count <= n - at)
  _ensures(return ==> _forall(size_t j, j < count ==> name[at + j] == piece[j]))
  _ensures(count <= n - at && _forall(size_t j, j < count ==> name[at + j] == piece[j]) ==> return)
{
  if (count > n - at) return false;
  size_t i = 0U;
  while (i < count)
    _invariant(at <= n && n <= name._length && count <= piece._length && count <= n - at && i <= count)
    _invariant(_forall(size_t j, j < i ==> name[at + j] == piece[j]))
    _decreases(count - i)
  {
    if (name[at + i] != piece[i]) return false;
    i++;
  }
  return true;
}

#endif
