#ifndef FEMU_WC_TARGET_ORDER_H
#define FEMU_WC_TARGET_ORDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Insert one live target into a refresh plan. Keep the owning slots in place. */
static inline size_t femu_wc_insert_target(_array uint32_t *ids, _array uint32_t *slots,
                                           size_t count, uint32_t id, uint32_t slot)
  _requires(count < ids._length && count < slots._length)
  _ensures(return <= count && ids[return] == id && slots[return] == slot)
  _ensures(return > 0 ==> ids[return - 1] < id)
  _ensures(return < count ==> ids[return + 1] >= id)
{
  size_t pos = count;
  while (pos > 0U)
    _invariant(pos <= count && count < ids._length && count < slots._length)
    _invariant(pos < count ==> ids[pos + 1] >= id)
    _decreases(pos)
  {
    size_t previous = pos - 1U;
    if (ids[previous] < id) {
      ids[pos] = id;
      slots[pos] = slot;
      return pos;
    }
    ids[pos] = ids[previous];
    slots[pos] = slots[previous];
    pos = previous;
  }
  ids[pos] = id;
  slots[pos] = slot;
  return pos;
}

/* WebChannel closes every nonempty snapshot, including one without matching changes. */
static inline bool femu_wc_refresh_boundary(bool webchannel, bool has_targets, bool emitted)
  _ensures(webchannel ==> return == has_targets)
  _ensures(!webchannel ==> return == emitted)
{
  if (webchannel) return has_targets;
  return emitted;
}

#endif
