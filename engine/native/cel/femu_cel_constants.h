#ifndef FEMU_CEL_CONSTANTS_H
#define FEMU_CEL_CONSTANTS_H

#include "femu_slice.h"
#include "femu_cel_index.h"

/* A number has len == SIZE_MAX. The bytecode selects the numeric field, and a string lookup never reads either as a pointer. */
typedef struct {
  union {
    int64_t i64;
    double f64;
    const uint8_t *ptr;
  } u;
  size_t len;
} cel_const_t;

#define CEL_CONST_MATCH(i) (items[i].len == key.len && items[i].u.ptr == key.ptr)
#define CEL_CONST_SLOT(j) (((_specint)hash % cap + j) % cap)
#define CEL_CONST_CANDIDATE(j) (slots[CEL_CONST_SLOT(j)].id1 != 0 && slots[CEL_CONST_SLOT(j)].hash == hash && CEL_CONST_MATCH(slots[CEL_CONST_SLOT(j)].id1 - 1))
#define CEL_CONST_SHAPE (n <= items._length && cap <= slots._length && cap <= FEMU_KEY_INDEX_MAX_SLOTS)
#define CEL_CONST_LINKS (_forall(size_t j, j < cap ==> slots[j].id1 <= n))
#define CEL_CONST_ACTIVE (_forall(uint32_t i, i < n && items[i].len == key.len ==> items[i].u.ptr._active))

/* Return the first identical slice in the linear fallback, or the first matching probe before an empty slot. */
static inline int64_t const_with_str(_array const cel_const_t *items, uint32_t n,
                                     _array const cel_index_slot_t *slots, size_t cap,
                                     bool off, femu_slice_t key, uint64_t hash)
  _requires(CEL_CONST_SHAPE && CEL_CONST_LINKS && CEL_CONST_ACTIVE)
  _ensures(return == -1 || (0 <= return && return < n && CEL_CONST_MATCH(return)))
  _ensures(off ==> _forall(uint32_t i, i < n && (return < 0 || i < return) ==> !CEL_CONST_MATCH(i)))
  _ensures(!off && return < 0 ==> _forall(size_t k, k < cap && CEL_CONST_CANDIDATE(k) ==> _exists(size_t j, j < k && slots[CEL_CONST_SLOT(j)].id1 == 0)))
  _ensures(!off && return >= 0 ==> _exists(size_t k, k < cap && CEL_CONST_CANDIDATE(k) && slots[CEL_CONST_SLOT(k)].id1 == return + 1 &&
      _forall(size_t j, j < k ==> slots[CEL_CONST_SLOT(j)].id1 != 0 && !CEL_CONST_CANDIDATE(j))))
{
  if (off) {
    for (uint32_t i = 0U; i < n; i++)
      _invariant(i <= n && CEL_CONST_SHAPE && CEL_CONST_ACTIVE)
      _invariant(_forall(uint32_t j, j < i ==> !CEL_CONST_MATCH(j)))
      _decreases(n - i)
    {
      if (items[i].len == key.len && items[i].u.ptr == key.ptr) return (int64_t)i;
    }
    return -1;
  }
  for (size_t step = 0U; step < cap; step++)
    _invariant(step <= cap && CEL_CONST_SHAPE && CEL_CONST_LINKS && CEL_CONST_ACTIVE)
    _invariant(_forall(size_t j, j < step ==> slots[CEL_CONST_SLOT(j)].id1 != 0 && !CEL_CONST_CANDIDATE(j)))
    _decreases(cap - step)
  {
    size_t slot = (size_t)femu_key_index_slot(hash, (uint64_t)step, (uint64_t)cap);
    _assert(slot == CEL_CONST_SLOT(step) && slot < cap);
    uint32_t id = slots[slot].id1;
    _assert(id <= n);
    if (id == 0U) return -1;
    uint32_t i = id - 1U;
    _assert(i < n && (size_t)i < items._length);
    if (slots[slot].hash == hash && items[i].len == key.len && items[i].u.ptr == key.ptr) return (int64_t)i;
    _assert(!CEL_CONST_CANDIDATE(step));
  }
  return -1;
}

#undef CEL_CONST_MATCH
#undef CEL_CONST_SLOT
#undef CEL_CONST_CANDIDATE
#undef CEL_CONST_SHAPE
#undef CEL_CONST_LINKS
#undef CEL_CONST_ACTIVE
#endif
