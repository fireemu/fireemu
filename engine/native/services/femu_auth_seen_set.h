#ifndef FEMU_AUTH_SEEN_SET_H
#define FEMU_AUTH_SEEN_SET_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A set of nonzero 64-bit keys (addresses of stored records) in an open-addressed table, so that an Admin lookup
 * naming many accounts reports each once in time linear in their number. Proved with PAL. */

/* Slots for a set that will hold up to `want` keys: twice as many and one more, so at least half stay empty, or 0
 * when that does not fit. */
static inline size_t femu_auth_seen_slots(size_t want)
  _ensures(want <= 1073741824 ==> return == 2 * want + 1)
  _ensures(want > 1073741824 ==> return == 0)
{
  if (want > 1073741824U) return 0U;
  return 2U * want + 1U;
}

#define FEMU_AUTH_SEEN_PRESENT 0U
#define FEMU_AUTH_SEEN_ADDED 1U
#define FEMU_AUTH_SEEN_FULL 2U

/* Looks for `key` from slot `start` to the end, then from the first slot to `start`, and stops at the key or at the
 * first empty slot. PRESENT: the key is at `*at` and nothing changed. ADDED: `*at` was empty and now holds the key,
 * and no other slot changed. FULL: no slot was empty or held the key, and nothing changed. */
static inline uint32_t femu_auth_seen_add(_array uint64_t *slots, size_t cap, size_t start, uint64_t key,
                                          _out size_t *at)
  _requires(slots._length == cap && start < cap && key != 0)
  _ensures(slots._length == cap)
  _ensures(return <= 2)
  _ensures(return != 2 ==> *at < cap)
  _ensures(return == 0 ==> (slots[*at] == key && _forall(size_t j, j < cap ==> slots[j] == _old(slots[j]))))
  _ensures(return == 1 ==> (slots[*at] == key && _forall(size_t j, j == *at ==> _old(slots[j]) == 0) &&
                            _forall(size_t j, (j < cap && j != *at) ==> slots[j] == _old(slots[j]))))
  _ensures(return == 2 ==> (_forall(size_t j, j < cap ==> (slots[j] == _old(slots[j]) && slots[j] != 0 &&
                                                            slots[j] != key))))
{
  *at = 0U;
  size_t i = start;
  while (i < cap)
    _invariant(start <= i && i <= cap && slots._length == cap && *at == 0)
    _invariant(_forall(size_t j, j < cap ==> slots[j] == _old(slots[j])))
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (slots[j] != 0 && slots[j] != key)))
    _decreases(cap - i)
  {
    if (slots[i] == key) {
      *at = i;
      return 0U;
    }
    if (slots[i] == 0U) {
      slots[i] = key;
      *at = i;
      return 1U;
    }
    i++;
  }
  i = 0U;
  while (i < start)
    _invariant(i <= start && start < cap && slots._length == cap && *at == 0)
    _invariant(_forall(size_t j, j < cap ==> slots[j] == _old(slots[j])))
    _invariant(_forall(size_t j, (start <= j && j < cap) ==> (slots[j] != 0 && slots[j] != key)))
    _invariant(_forall(size_t j, j < i ==> (slots[j] != 0 && slots[j] != key)))
    _decreases(start - i)
  {
    if (slots[i] == key) {
      *at = i;
      return 0U;
    }
    if (slots[i] == 0U) {
      slots[i] = key;
      *at = i;
      return 1U;
    }
    i++;
  }
  return 2U;
}

#endif
