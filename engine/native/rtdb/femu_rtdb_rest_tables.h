#ifndef FEMU_RTDB_REST_TABLES_H
#define FEMU_RTDB_REST_TABLES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Apply the two independent configured limits, using the transport defaults for zero. */
static inline void rest_limits(size_t arena, size_t response, size_t arena_default, size_t response_default,
                               _out size_t *arena_bytes, _out size_t *response_bytes)
  _ensures(*arena_bytes == (arena == 0 ? arena_default : arena))
  _ensures(*response_bytes == (response == 0 ? response_default : response))
{
  *arena_bytes = arena == 0U ? arena_default : arena;
  *response_bytes = response == 0U ? response_default : response;
}

/* Both vectors start at eight slots. A zero result means the new allocation would overflow. */
static inline size_t rest_grow(size_t cap, size_t maximum)
  _ensures(return == 0 || (cap < return && return <= maximum))
  _ensures((_specint)return == (cap == 0 ? (maximum < 8 ? 0 : 8) :
           ((_specint)cap * 2 > maximum ? 0 : (_specint)cap * 2)))
{
  if (cap == 0U) return maximum < 8U ? 0U : 8U;
  if (cap > maximum / 2U) return 0U;
  return cap * 2U;
}

/* A namespace insert shifts precisely the suffix beginning at the lower bound. */
static inline size_t rest_shift_slots(size_t slot, size_t count, size_t capacity)
  _requires(slot <= count && count < capacity)
  _ensures(return == count - slot && slot + 1 + return <= capacity)
{
  (void)capacity;
  return count - slot;
}

/* Number of namespaces a snapshot captures: 1 when targeting a single present namespace, 0 if absent, else all. */
static inline size_t rest_snapshot_count(bool single, bool found, size_t total)
  _ensures(return == (single ? (found ? 1 : 0) : total))
{
  if (single) return found ? 1U : 0U;
  return total;
}

/* A small map is emitted in insertion order. Advance only after storing the index of the current item. */
static inline size_t rest_identity(size_t at, size_t count, _out size_t *entry)
  _requires(at < count)
  _ensures(*entry == at && *entry < count && return == at + 1 && return <= count)
{
  (void)count;
  *entry = at;
  return at + 1U;
}

/* A single allocation holds the items and a disjoint scratch range of the same size. */
static inline size_t rest_scala_workspace(size_t count, size_t max_items)
  _ensures(return <= max_items)
  _ensures((_specint)return == ((_specint)count * 2 <= max_items ? (_specint)count * 2 : 0))
{
  if (count > max_items / 2U) return 0U;
  return count * 2U;
}

/* After seven levels equal hashes retain their original order. */
static inline bool rest_scala_leaf(size_t count, uint32_t shift)
  _requires(shift <= 35 && shift % 5 == 0)
  _ensures(return == (count <= 1 || shift == 35))
  _ensures(!return ==> (shift < 32 && shift + 5 <= 35 && (shift + 5) % 5 == 0))
{
  return count <= 1U || shift >= 35U;
}

static inline uint32_t rest_scala_bucket(uint32_t hash, uint32_t shift)
  _requires(shift < 32)
  _ensures(return < 32 && return == (hash >> shift) % 32)
{
  return (hash >> shift) % 32U;
}

/* Form one half-open bucket and initialize its write cursor to the beginning. */
static inline void rest_scala_prefix(size_t begin, size_t width, size_t count, _out size_t *cursor, _out size_t *end)
  _requires(begin <= count && width <= count - begin)
  _ensures(*cursor == begin && *cursor <= *end && *end <= count && *end == begin + width)
{
  (void)count;
  *cursor = begin;
  *end = begin + width;
}

/* Scatter in encounter order, advancing just the selected bucket. */
static inline size_t rest_scala_take(size_t *cursor, size_t begin, size_t end)
  _requires(begin <= *cursor && *cursor < end)
  _ensures(begin <= return && return < end && return == _old(*cursor) && *cursor == return + 1 && *cursor <= end)
{
  (void)begin;
  (void)end;
  size_t at = *cursor;
  *cursor = at + 1U;
  return at;
}

#endif
