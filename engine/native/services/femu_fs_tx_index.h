#ifndef FEMU_FS_TX_INDEX_H
#define FEMU_FS_TX_INDEX_H

#include <stdint.h>
#include <stddef.h>
#include "pal.h"

static inline size_t femu_tx_hint(uint64_t id)
  _ensures(return < 256 && return == id % 256ULL)
{
  return (size_t)(id % 256ULL);
}

static inline size_t femu_tx_append(_array uint64_t *slots, size_t count, uint64_t slot)
  _requires(count < slots._length && slot < slots._length)
  _ensures(return == count + 1 && slots[count] == slot)
  _ensures(_forall(size_t j, j < count ==> slots[j] == _old(slots[j])))
{
  slots[count] = slot;
  return count + 1U;
}

static inline size_t femu_tx_remove(_array uint64_t *slots, size_t count, size_t pos)
  _requires(pos < count && count <= slots._length)
  _ensures(return == count - 1 && slots[pos] == _old(slots[count - 1]))
  _ensures(_forall(size_t j, (j < count && j != pos) ==> slots[j] == _old(slots[j])))
{
  size_t last = count - 1U;
  slots[pos] = slots[last];
  return last;
}

#endif
