#ifndef FEMU_RTBDATA_UPDATE_H
#define FEMU_RTBDATA_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_rtbdata_storage.h"

/* Select an untaken entry and mark only that entry as taken. Out-of-map names never affect the order. */
static inline bool rtbdata_update_take(_array bool *taken, size_t count, size_t at)
  _requires(taken._length == count)
  _ensures(taken._length == count)
  _ensures(return == (at < count && !_old(taken[at])))
  _ensures(_forall(size_t i, i < count ==> taken[i] == (i == at || _old(taken[i]))))
{
  if (at >= count || taken[at]) return false;
  taken[at] = true;
  return true;
}

/* Preorder reserves a slot for a real leaf before visiting any children. */
static inline bool rtbdata_update_emit(size_t cap, size_t leaf, size_t none, size_t *pos, _out size_t *slot)
  _requires(*pos <= cap)
  _ensures(return == (leaf != none && _old(*pos) < cap))
  _ensures(*slot == _old(*pos) && (return ==> *slot < cap))
  _ensures(*pos == (return ? (_specint)_old(*pos) + 1 : _old(*pos)) && *pos <= cap)
{
  size_t n = *pos;
  *slot = n;
  if (leaf == none || n == cap) return false;
  *pos = n + 1U;
  return true;
}

/* Select the current slash-delimited segment for a PATCH echo and reserve its output slot, if any. */
static inline bool rtbdata_update_segment(size_t key, size_t skip, size_t cap, size_t *written, _out size_t *slot)
  _requires(*written <= cap)
  _ensures(return == (key >= skip && _old(*written) < cap))
  _ensures(*written == (return ? (_specint)_old(*written) + 1 : _old(*written)) && *written <= cap)
  _ensures(*slot == _old(*written) && (return ==> *slot < cap))
{
  size_t n = *written;
  *slot = n;
  if (key < skip || n == cap) return false;
  *written = n + 1U;
  return true;
}

/* The part of a joined path strictly below the base, and the storage for its key slices. */
static inline size_t rtbdata_update_below(uint16_t depth, size_t skip, size_t maximum, _out size_t *below)
  _ensures(*below == (depth > skip ? depth - skip : 0))
  _ensures(return == (*below < maximum ? (_specint)*below + 1 : 0))
{
  size_t count = depth > skip ? (size_t)depth - skip : 0U;
  *below = count;
  return rtbdata_spare_slots(count, maximum);
}

#endif
