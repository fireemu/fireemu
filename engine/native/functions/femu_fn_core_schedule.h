#ifndef FEMU_FN_CORE_SCHEDULE_H
#define FEMU_FN_CORE_SCHEDULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Both TZif headers need the full count section, even though the signature itself is four bytes. */
static inline bool femu_fn_tzif_header_at(_array const uint8_t *bytes, size_t total, size_t at)
  _requires(total <= bytes._length)
  _ensures(return == ((_specint)at + 44 <= total && bytes[at] == 84 && bytes[at + 1] == 90 && bytes[at + 2] == 105 && bytes[at + 3] == 102))
{
  if (at > total || total - at < 44U) return false;
  return bytes[at] == 'T' && bytes[at + 1U] == 'Z' && bytes[at + 2U] == 'i' && bytes[at + 3U] == 'f';
}

/* The transition times, one type index per time, and six bytes per type must all lie in the selected data block. */
static inline bool femu_fn_tzif_sections(size_t start, size_t total, size_t block, bool wide, size_t times, size_t types,
                                           _out size_t *indices, _out size_t *records)
  _ensures(return == ((_specint)start + block <= total && (_specint)times * (wide ? 9 : 5) + (_specint)types * 6 <= block))
  _ensures(!return ==> (*indices == 0 && *records == 0))
  _ensures(return ==> ((_specint)*indices == (_specint)start + (_specint)times * (wide ? 8 : 4) &&
                       (_specint)*records == (_specint)*indices + times && (_specint)*records + (_specint)types * 6 <= total))
{
  *indices = 0U;
  *records = 0U;
  if (start > total || block > total - start) return false;
  size_t width = wide ? 9U : 5U;
  if (times > block / width) return false;
  size_t transition_bytes = times * width;
  if (types > (block - transition_bytes) / 6U) return false;
  *records = start + transition_bytes;
  *indices = *records - times;
  return true;
}

/* Return the first transition whose type index is outside the table, or the number of transitions. */
static inline size_t femu_fn_tzif_valid_indices(_array const uint8_t *indices, size_t count, uint32_t types)
  _requires(count <= indices._length)
  _ensures(return <= count && (return == count || indices[return] >= types))
  _ensures(_forall(size_t k, k < return ==> indices[k] < types))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= indices._length)
    _invariant(_forall(size_t k, k < i ==> indices[k] < types))
    _decreases(count - i)
  {
    if (indices[i] >= types) return i;
    i++;
  }
  return count;
}

/* Before the first transition use the first standard type. Fall back to type zero when every type observes DST. */
static inline size_t femu_fn_tzif_initial_type(_array const uint8_t *records, size_t count)
  _requires(count > 0 && (_specint)count * 6 <= records._length)
  _ensures(return < count)
  _ensures(_forall(size_t k, k < return ==> records[k * 6 + 4] != 0))
  _ensures(records[return * 6 + 4] == 0 || (return == 0 && _forall(size_t k, k < count ==> records[k * 6 + 4] != 0)))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count > 0 && (_specint)count * 6 <= records._length)
    _invariant(_forall(size_t k, k < i ==> records[k * 6 + 4] != 0))
    _decreases(count - i)
  {
    if (records[i * 6U + 4U] == 0U) return i;
    i++;
  }
  return 0U;
}

/* A footer is a line of at most 127 bytes between two line feeds. Its closing position includes the opening line feed. */
static inline size_t femu_fn_tzif_footer_end(_array const uint8_t *tail, size_t len)
  _requires(len <= tail._length)
  _ensures(return == 0 ==> (len < 2 || tail[0] != 10 || _forall(size_t k, (0 < k && k < len && k <= 128) ==> tail[k] != 10)))
  _ensures(return != 0 ==> (return <= 128 && return < len && tail[0] == 10 && tail[return] == 10))
  _ensures(_forall(size_t k, (0 < k && k < return) ==> tail[k] != 10))
{
  if (len < 2U || tail[0] != 10U) return 0U;
  size_t i = 1U;
  while (i < len && i <= 128U)
    _invariant(1 <= i && i <= len && len <= tail._length && tail[0] == 10)
    _invariant(_forall(size_t k, (0 < k && k < i) ==> tail[k] != 10))
    _decreases(len - i)
  {
    if (tail[i] == 10U) return i;
    i++;
  }
  return 0U;
}

/* A gap produces no round trip. On a fold the earlier of the matching UTC instants wins. */
static inline bool femu_fn_calendar_fold(int64_t local, int64_t mapped, int64_t utc, bool found, int64_t *best)
  _ensures(return == (found || mapped == local))
  _ensures(*best == (mapped == local && (!found || utc < _old(*best)) ? utc : _old(*best)))
{
  if (mapped != local) return found;
  if (!found || utc < *best) *best = utc;
  return true;
}

/* Select an hour within the current day or a minute within the current hour. With no later bit set, move to the next boundary. */
static inline int64_t femu_fn_cron_resume(int64_t base, bool minutes, bool found, uint32_t bit)
  _requires(bit < 64 && base <= 9223372036854775807LL - 226800)
  _ensures((_specint)return == (_specint)base + (minutes ? (found ? (_specint)bit * 60 : 3600) : (found ? (_specint)bit * 3600 : 86400)))
{
  if (minutes) return base + (found ? (int64_t)bit * 60LL : 3600LL);
  return base + (found ? (int64_t)bit * 3600LL : 86400LL);
}

/* Local minute in an inclusive daily window, anchored at its first minute. */
static inline bool femu_fn_window_match(uint32_t minute, uint32_t first, uint32_t last, uint64_t step)
  _requires(step > 0)
  _ensures(step > 0 ==> return == (minute >= first && minute <= last && ((_specint)minute - first) % step == 0))
{
  if (minute < first || minute > last) return false;
  return (uint64_t)(minute - first) % step == 0U;
}

#endif
