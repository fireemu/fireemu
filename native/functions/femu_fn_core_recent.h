#ifndef FEMU_FN_CORE_RECENT_H
#define FEMU_FN_CORE_RECENT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* One less, but not below zero. */
static inline uint32_t femu_fn_count_down(uint32_t count)
  _ensures(return == (count > 0 ? count - 1 : 0))
{
  return count > 0U ? count - 1U : 0U;
}

/* Whether more than `window` passed from `then` to `now`; a `then` in the future has not expired. */
static inline bool femu_fn_past_window(uint64_t now, uint64_t then, uint64_t window)
  _ensures(return == ((_specint)now - then > window))
{
  if (now < then) return false;
  return now - then > window;
}

/* Whether one more event on top of `recent` in the window reaches the loop warning threshold. */
static inline bool femu_fn_loop_warns(uint32_t recent, uint32_t threshold)
  _ensures(return == ((_specint)recent + 1 >= threshold))
{
  return recent >= threshold || threshold - recent <= 1U;
}

#define FEMU_FN_RECENT_INDEX(h, j, cap) (((_specint)h + j < cap) ? ((_specint)h + j) : ((_specint)h + j - cap))

/* A warning consumes the entire burst. Otherwise drop only the consecutive expired entries and append at the previous insertion slot. */
static inline bool fn_outbox_check_loop_rate(_array uint64_t *entries, uint32_t capacity,
                                             uint32_t *head, uint32_t *count, uint64_t now, uint64_t window)
  _requires(capacity <= entries._length && *head < capacity && *count < capacity)
  _ensures(entries._length == _old(entries._length) && *head < capacity && *count < capacity)
  _ensures(return == (_old(*count) + 1 == capacity && (_old(*count) == 0 || (_specint)now - _old(entries[*head]) <= window)))
  _ensures(return ==> (*head == 0 && *count == 0))
  _ensures(!return ==> (0 < *count && *count <= _old(*count) + 1 &&
                         (_specint)*head == FEMU_FN_RECENT_INDEX(_old(*head), (_specint)_old(*count) + 1 - *count, capacity)))
  _ensures(_forall(uint32_t j, (!return && (_specint)j + *count <= _old(*count)) ==>
                    (_specint)now - _old(entries[FEMU_FN_RECENT_INDEX(*head, j, capacity)]) > window))
  _ensures(!return && *count > 1 ==> (_specint)now - entries[*head] <= window)
  _ensures(!return ==> entries[FEMU_FN_RECENT_INDEX(_old(*head), _old(*count), capacity)] == now)
  _ensures(_forall(size_t k, (k < entries._length &&
                              (return || (_specint)k != FEMU_FN_RECENT_INDEX(_old(*head), _old(*count), capacity))) ==>
                              entries[k] == _old(entries[k])))
{
  uint32_t at = *head;
  uint32_t left = *count;
  bool expired = left != 0U && femu_fn_past_window(now, entries[at], window);
  while (expired)
    _invariant(capacity <= entries._length && entries._length == _old(entries._length))
    _invariant(*head == _old(*head) && *count == _old(*count) && *head < capacity && *count < capacity)
    _invariant(at < capacity && left <= *count)
    _invariant((_specint)at == FEMU_FN_RECENT_INDEX(*head, *count - left, capacity))
    _invariant(expired == (left != 0 && (_specint)now - entries[at] > window))
    _invariant(_forall(uint32_t j, j < *count - left ==>
                       (_specint)now - entries[FEMU_FN_RECENT_INDEX(*head, j, capacity)] > window))
    _invariant(_forall(size_t k, k < entries._length ==> entries[k] == _old(entries[k])))
    _decreases(left)
  {
    at = at + 1U == capacity ? 0U : at + 1U;
    left = femu_fn_count_down(left);
    expired = left != 0U && femu_fn_past_window(now, entries[at], window);
  }
  if (femu_fn_loop_warns(left, capacity)) {
    *head = 0U;
    *count = 0U;
    return true;
  }
  uint32_t end = capacity - *head;
  uint32_t slot = *count < end ? *head + *count : *count - end;
  entries[slot] = now;
  *head = at;
  *count = left + 1U;
  return false;
}

#undef FEMU_FN_RECENT_INDEX
#endif
