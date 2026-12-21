#ifndef FEMU_STORAGE_LIST_PLAN_H
#define FEMU_STORAGE_LIST_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The bucket and object scans start with different capacities. A zero result refuses a size that cannot fit the arena's byte count. */
static inline size_t femu_storage_listing_growth(size_t current, size_t initial, size_t limit)
  _ensures(return <= limit)
  _ensures(current == 0 ==> return == (initial <= limit ? initial : 0))
  _ensures(current != 0 && (_specint)current * 2 > limit ==> return == 0)
  _ensures(current != 0 && (_specint)current * 2 <= limit ==> (_specint)return == (_specint)current * 2)
{
  if (current == 0U) return initial <= limit ? initial : 0U;
  if (current > limit || current > limit - current) return 0U;
  return current + current;
}

/* Only search for a delimiter when one full delimiter fits after the requested prefix. */
static inline size_t femu_storage_fold_span(size_t name, size_t prefix, size_t delimiter)
  _ensures(return == 0 || (return >= delimiter && (_specint)prefix + return == name))
  _ensures((return != 0) == (delimiter > 0 && (_specint)prefix + delimiter <= name))
{
  if (delimiter == 0U || prefix > name || delimiter > name - prefix) return 0U;
  return name - prefix;
}

/* A live key must contain a nonempty name beyond "obj/{bucket}/". */
static inline size_t femu_storage_live_head(size_t key, size_t bucket)
  _ensures((_specint)bucket + 5 < key ==> ((_specint)return == (_specint)bucket + 5 && return < key))
  _ensures((_specint)bucket + 5 >= key ==> return == 0)
{
  if (bucket >= key || key - bucket <= 5U) return 0U;
  return bucket + 5U;
}

/* Pick the least declared name strictly after the last emitted declaration. */
static inline bool femu_storage_declared_next(bool have_last, int last_order, bool have_best, int best_order)
  _ensures(return == ((!have_last || last_order > 0) && (!have_best || best_order < 0)))
{
  if (have_last && last_order <= 0) return false;
  return !have_best || best_order < 0;
}

/* A zero-size page still displays all the folded prefixes. The item interval always starts at from. */
static inline size_t femu_storage_page_window(size_t count, size_t from, size_t limit,
                                              _out size_t *prefix_from, _out size_t *prefix_to)
  _requires(from <= count)
  _ensures(from <= return && return <= count)
  _ensures((_specint)from + limit < count ==> (_specint)return == (_specint)from + limit)
  _ensures((_specint)from + limit >= count ==> return == count)
  _ensures(*prefix_from == (limit == 0 ? 0 : from))
  _ensures(*prefix_to == (limit == 0 ? count : return))
{
  size_t end = count;
  if (limit < count - from) end = from + limit;
  *prefix_from = limit == 0U ? 0U : from;
  *prefix_to = limit == 0U ? count : end;
  return end;
}

/* No token at the end. Otherwise return a raw first-unreturned name (1), or encode the last returned Firebase entry (2). */
static inline uint32_t femu_storage_page_token(size_t count, size_t from, size_t end, bool gcs, _out size_t *index)
  _requires(from <= end && end <= count)
  _ensures(return == (end == count ? 0 : gcs || end == from ? 1 : 2))
  _ensures(return == 2 ==> (_specint)*index + 1 == end)
  _ensures(return != 2 ==> *index == end)
  _ensures(return != 0 ==> (from <= *index && *index < count))
{
  if (end == count) {
    *index = end;
    return 0U;
  }
  if (gcs || end == from) {
    *index = end;
    return 1U;
  }
  *index = end - 1U;
  return 2U;
}

/* A zero-size JSON page must resume on an exact object. A positive page also accepts a prefix. */
static inline size_t femu_storage_page_restart(size_t count, size_t candidate, bool exact, bool zero, bool prefix)
  _ensures(return == (candidate < count && exact && (!zero || !prefix) ? candidate : 0))
  _ensures(count > 0 ==> return < count)
{
  if (candidate >= count || !exact || (zero && prefix)) return 0U;
  return candidate;
}

/* GCS cursors are inclusive and apply only within the prefix. Firebase cursors are exclusive. */
static inline bool femu_storage_cursor_skip(int comparison, bool gcs, bool in_prefix)
  _ensures(return == (gcs ? in_prefix && comparison < 0 : comparison <= 0))
{
  if (gcs) return in_prefix && comparison < 0;
  return comparison <= 0;
}

/* Cursor representations are absent (0), Base64 (1), an unencoded name (2), or a version cursor (3). */
static inline uint32_t femu_storage_cursor_kind(bool supplied, bool gcs, bool strict, bool versions, uint64_t limit)
  _ensures(return == (!supplied ? 0 : gcs ? (versions ? 3 : 2) : (strict || limit != 0 ? 1 : 2)))
{
  if (!supplied) return 0U;
  if (gcs) return versions ? 3U : 2U;
  return strict || limit != 0ULL ? 1U : 2U;
}

/* Under strict, an unreadable page size fails before rules (1), a valid zero after rules (2). */
static inline uint32_t femu_storage_list_limit_phase(bool strict, bool supplied, bool parsed, uint64_t limit)
  _ensures(return == (!strict || !supplied ? 0 : !parsed ? 1 : limit == 0 ? 2 : 0))
{
  if (!strict || !supplied) return 0U;
  if (!parsed) return 1U;
  return limit == 0ULL ? 2U : 0U;
}

/* includeTrailingDelimiter can be off (0), malformed (1), missing its delimiter (2) or on (3). */
static inline uint32_t femu_storage_trailing_mode(bool supplied, bool yes, bool no, size_t delimiter)
  _ensures(return == (!supplied || no ? 0 : !yes ? 1 : delimiter == 0 ? 2 : 3))
{
  if (!supplied || no) return 0U;
  if (!yes) return 1U;
  return delimiter == 0U ? 2U : 3U;
}

/* Pick the next generation from the live (1) or archived (2) scan. Equal names put archived generations first. */
static inline uint32_t femu_storage_merge_source(bool live, bool archived, int archived_order)
  _ensures(return == (archived && (!live || archived_order <= 0) ? 2 : live ? 1 : 0))
{
  if (archived && (!live || archived_order <= 0)) return 2U;
  return live ? 1U : 0U;
}

/* Reparse a potentially truncated query or one whose plus signs need form decoding. */
static inline bool femu_storage_cached_query(_array const uint8_t *raw, size_t len, size_t count, size_t capacity)
  _requires(len <= raw._length)
  _ensures(return == (count < capacity && _forall(size_t j, j < len ==> raw[j] != 43)))
{
  if (count >= capacity) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len)
    _invariant(_forall(size_t j, j < i ==> raw[j] != 43))
    _decreases(len - i)
  {
    if (raw[i] == 43U) return false;
    i++;
  }
  return true;
}

/* Undo form decoding before the legacy Base64 decoder. */
static inline void femu_storage_normalize_cursor(_array uint8_t *dst, _array const uint8_t *src, size_t len)
  _requires(len <= dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t j, j < len ==> dst[j] == (src[j] == 32 ? 43 : src[j])))
  _ensures(_forall(size_t j, (len <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= dst._length && len <= src._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t j, j < i ==> dst[j] == (src[j] == 32 ? 43 : src[j])))
    _invariant(_forall(size_t j, (i <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(len - i)
  {
    uint8_t byte = src[i];
    if (byte == 32U) byte = 43U;
    dst[i] = byte;
    i++;
  }
}

/* Stop at the next entry of the requested kind, or exactly at the end of the selected window. */
static inline size_t femu_storage_list_next(_array const bool *prefixes, size_t from, size_t to, bool wanted)
  _requires(from <= to && to <= prefixes._length)
  _ensures(from <= return && return <= to)
  _ensures(return < to ==> prefixes[return] == wanted)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> prefixes[j] != wanted))
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> prefixes[j] != wanted))
    _decreases(to - i)
  {
    if (prefixes[i] == wanted) return i;
    i++;
  }
  return to;
}

/* Separate a missing trailing slash (1) from a prefix containing only that slash (2). */
static inline uint32_t femu_storage_prefix_shape(_array const uint8_t *s, size_t len, _out size_t *path)
  _requires(len <= s._length)
  _ensures(*path == (len == 0 ? 0 : len - 1))
  _ensures(return == (len == 0 ? 0 : s[len - 1] != 47 ? 1 : len == 1 ? 2 : 0))
{
  if (len == 0U) {
    *path = 0U;
    return 0U;
  }
  *path = len - 1U;
  if (s[len - 1U] != 47U) return 1U;
  return len == 1U ? 2U : 0U;
}

#endif
