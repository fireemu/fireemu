#ifndef FEMU_FS_ADMIN_BATCH_H
#define FEMU_FS_ADMIN_BATCH_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_batch_alloc */

_include_pulse(FemuFsAdminBatch,
  let batch_array_fits (count: nat) (width limit: pos)
    : Lemma (ensures (count <= limit / width) == (count * width <= limit)) =
    FStar.Math.Lemmas.lemma_div_mod limit width;
    if count > limit / width then FStar.Math.Lemmas.lemma_mult_le_right width (limit / width + 1) count
    else FStar.Math.Lemmas.lemma_mult_le_right width count (limit / width)
)

/* Allocate only complete arrays. A nonempty request that would overflow reports zero. */
static inline size_t femu_fs_batch_bytes(size_t count, size_t width, size_t most)
  _requires(width > 0 && most > 0)
  _ensures((_specint)return == ((_specint)count * (_specint)width <= (_specint)most ? (_specint)count * (_specint)width : 0))
  _ensures(return <= most)
{
  _ghost_stmt(FemuFsAdminBatch.batch_array_fits (SizeT.v $(count)) (SizeT.v $(width)) (SizeT.v $(most)));
  if (count > most / width) return 0U;
  return count * width;
}

/* A full destination or a reached sweep budget ends collection. The last accepted record is counted exactly once. */
static inline uint32_t femu_fs_batch_append(size_t *count, size_t capacity, size_t budget, _out size_t *slot)
  _ensures(*slot == _old(*count))
  _ensures(return == ((*slot >= capacity || (budget > 0 && *slot >= budget)) ? 0 :
                      (budget > 0 && (_specint)*slot + 1 == (_specint)budget) ? 2 : 1))
  _ensures((_specint)*count == (_specint)*slot + (return == 0 ? 0 : 1))
  _ensures(return != 0 ==> (*slot < capacity && *count <= capacity && (budget == 0 || *count <= budget)))
{
  *slot = *count;
  if (*count >= capacity || (budget && *count >= budget)) return 0U;
  *count = *count + 1U;
  return budget && *count == budget ? 2U : 1U;
}

/* A bucket managed by Storage needs no local owner. A custom bucket needs room for both terminating bytes. */
static inline uint32_t femu_fs_batch_bucket(bool default_bucket, size_t bucket, size_t project)
  _ensures(return == (default_bucket ? 1 : (bucket >= 256 || project >= 64) ? 0 : 2))
  _ensures(return == 2 ==> (bucket < 256 && project < 64))
{
  if (default_bucket) return 1U;
  if (bucket >= 256U || project >= 64U) return 0U;
  return 2U;
}

/* The joined object name always has exactly one inserted slash and a trailing NUL. */
static inline size_t femu_fs_batch_join(_array uint8_t *dst, _array const uint8_t *prefix, size_t n, _array const uint8_t *rel, size_t m)
  _requires(n <= prefix._length && m <= rel._length)
  _requires((_specint)n + (_specint)m + 1 < (_specint)dst._length)
  _ensures((_specint)return == (_specint)n + (_specint)m + 1)
  _ensures(dst._length == _old(dst._length) && return < dst._length && dst[return] == 0 && dst[n] == 47)
  _ensures(_forall(size_t k, k < n ==> dst[k] == prefix[k]))
  _ensures(_forall(size_t k, k < m ==> dst[n + 1 + k] == rel[k]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= prefix._length && m <= rel._length && dst._length == _old(dst._length))
    _invariant((_specint)n + (_specint)m + 1 < (_specint)dst._length)
    _invariant(_forall(size_t k, k < i ==> dst[k] == prefix[k]))
    _decreases(n - i)
  {
    dst[i] = prefix[i];
    i++;
  }
  dst[n] = 47U;
  size_t j = 0U;
  while (j < m)
    _invariant(j <= m && n <= prefix._length && m <= rel._length && dst._length == _old(dst._length))
    _invariant((_specint)n + (_specint)m + 1 < (_specint)dst._length && dst[n] == 47)
    _invariant(_forall(size_t k, k < n ==> dst[k] == prefix[k]))
    _invariant(_forall(size_t k, k < j ==> dst[n + 1 + k] == rel[k]))
    _decreases(m - j)
  {
    dst[n + 1U + j] = rel[j];
    j++;
  }
  dst[n + 1U + m] = 0U;
  return n + 1U + m;
}

/* PAL group: femu_fs_admin_batch_filters */

/* A bulk delete tolerates malformed filter types. Export and import distinguish a type error from an empty filter. */
static inline uint32_t femu_fs_batch_filter(bool strict, bool missing, bool array, size_t count)
  _ensures(return == (missing ? 0 : !array ? (strict ? 1 : 0) : count == 0 ? 0 : 2))
  _ensures(return == 2 ==> (array && count > 0))
{
  if (missing) return 0U;
  if (!array) return strict ? 1U : 0U;
  return count == 0U ? 0U : 2U;
}

/* Keep strings in input order. Skip other values for bulk deletion, and refuse them for export or import. */
static inline uint32_t femu_fs_batch_filter_item(bool strict, bool string, size_t at, size_t length, size_t *count, _out size_t *slot)
  _requires(*count <= at && at < length)
  _ensures(return == (string ? 2 : strict ? 1 : 0))
  _ensures(*slot == _old(*count) && *slot <= at && *slot < length)
  _ensures((_specint)*count == (_specint)*slot + (string ? 1 : 0))
{
  *slot = *count;
  (void)at;
  (void)length;
  if (!string) return strict ? 1U : 0U;
  *count = *count + 1U;
  return 2U;
}

/* Namespace filters take priority, and nonempty namespaces have no Firestore documents to scan. */
static inline bool femu_fs_batch_scan(size_t namespaces, size_t collections, size_t prefix, bool store)
  _ensures(return == (namespaces == 0 && collections > 0 && prefix > 0 && store))
{
  return namespaces == 0U && collections && prefix && store;
}

/* A request for the default namespace requires the all-kinds entry. A named namespace or collection needs its own matching partition. */
static inline bool femu_fs_batch_match(bool namespace_filter, size_t name_len, uint32_t kind, bool same_name)
  _ensures(return == (namespace_filter ? (name_len == 0 ? kind == 0 : (kind == 2 && same_name)) : (kind == 1 && same_name)))
{
  if (!namespace_filter) return kind == 1U && same_name;
  return name_len == 0U ? kind == 0U : kind == 2U && same_name;
}

/* Namespace metadata is validated but never contains document files in this emulator. */
static inline bool femu_fs_batch_load(size_t requested, bool matched, uint32_t kind)
  _ensures(return == (kind != 2 && (requested == 0 || matched)))
{
  return kind != 2U && (requested == 0U || matched);
}

/* PAL group: femu_fs_admin_batch_limits */

/* Storage interprets zero as unlimited. When the budget is exhausted request a one-byte probe so only an empty object can pass. */
static inline uint64_t femu_fs_batch_read_limit(uint64_t used)
  _ensures(return == (used < 1073741824 ? 1073741824 - used : 1) && return > 0 && return <= 1073741824)
{
  return used < 1073741824U ? 1073741824U - used : 1U;
}

/* An absent file takes priority over its size. Charge successful reads exactly once and leave the budget unchanged on failure. */
static inline uint32_t femu_fs_batch_read(uint64_t *used, bool found, bool too_large, uint64_t bytes)
  _ensures(return == (!found ? 1 : (too_large || (_specint)_old(*used) + (_specint)bytes > 1073741824) ? 2 : 0))
  _ensures((_specint)*used == (_specint)_old(*used) + (return == 0 ? (_specint)bytes : 0))
  _ensures(return == 0 ==> *used <= 1073741824)
{
  if (!found) return 1U;
  if (too_large || *used > 1073741824U || bytes > 1073741824U - *used) return 2U;
  *used = *used + bytes;
  return 0U;
}

/* Files share one document budget. The decoder receives exactly the unused portion, even for an empty final file. */
static inline size_t femu_fs_batch_document_room(size_t count, size_t limit)
  _ensures(return == (count < limit ? limit - count : 0))
  _ensures(return <= limit)
{
  return count >= limit ? 0U : limit - count;
}

/* Reserve the response before publication. An unsuccessful precommit must roll back a staged tree. */
static inline uint32_t femu_fs_batch_publish(bool reserved, bool has_hook, bool accepted, bool staged)
  _ensures(return == ((!reserved || (has_hook && !accepted)) ? (staged ? 1 : 0) : (staged ? 3 : 2)))
  _ensures(return >= 2 ==> (reserved && (!has_hook || accepted)))
  _ensures((return == 1 || return == 3) == staged)
{
  if (!reserved || (has_hook && !accepted)) return staged ? 1U : 0U;
  return staged ? 3U : 2U;
}

#endif
