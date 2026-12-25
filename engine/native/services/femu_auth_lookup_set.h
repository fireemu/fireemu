#ifndef FEMU_AUTH_LOOKUP_SET_H
#define FEMU_AUTH_LOOKUP_SET_H

#include "femu_auth_seen_set.h"

/* The caller converts the stored record address to a stable nonzero integer for this lookup. A full set still reports the record. */
static inline bool auth_lookup_first_time(_array uint64_t *slots, size_t cap, size_t *count, uint64_t key)
  _requires(slots._length == cap && cap > 0 && key != 0 && *count <= cap)
  _requires(*count == cap ==> _forall(size_t j, j < cap ==> slots[j] != 0))
  _ensures(slots._length == cap && *count <= cap)
  _ensures(*count == _old(*count) || (_specint)*count == (_specint)_old(*count) + 1)
  _ensures(!return ==> (*count == _old(*count) && _exists(size_t j, j < cap && slots[j] == key)))
  _ensures(*count == _old(*count) ==> _forall(size_t j, j < cap ==> slots[j] == _old(slots[j])))
  _ensures((return && *count == _old(*count)) ==> _forall(size_t j, j < cap ==> (slots[j] != 0 && slots[j] != key)))
  _ensures(*count != _old(*count) ==> _exists(size_t j, j < cap && _old(slots[j]) == 0 && slots[j] == key))
{
  size_t at = 0U;
  size_t start = (size_t)(key >> 4U) % cap;
  uint32_t verdict = femu_auth_seen_add(slots, cap, start, key, &at);
  if (verdict == FEMU_AUTH_SEEN_ADDED) (*count)++;
  return verdict != FEMU_AUTH_SEEN_PRESENT;
}

#endif
