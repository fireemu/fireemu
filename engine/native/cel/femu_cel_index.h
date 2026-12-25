#ifndef FEMU_CEL_INDEX_H
#define FEMU_CEL_INDEX_H

#include "femu_key_index.h"

/* The compiler indexes functions by (scope, name) and string constants by (address, length). */
static inline uint64_t fn_key_hash(uint32_t scope_id, _array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures((_Bool)_inline_pulse($(return) == KeyIndex.fnv (reveal val_name) 0 (SizeT.v $(n))
      (UInt64.logxor 14695981039346656037uL (UInt64.mul_mod (FStar.Int.Cast.uint32_to_uint64 $(scope_id)) 11400714819323198485uL))))
{
  uint64_t seed = 14695981039346656037ULL ^ ((uint64_t)scope_id * 0x9E3779B97F4A7C15ULL);
  return femu_key_index_hash(seed, name, n);
}

static inline uint64_t str_key_hash(uint64_t address, uint64_t n)
  _ensures((_Bool)_inline_pulse(let h = UInt64.logxor (UInt64.mul_mod $(address) 11400714819323198485uL) (UInt64.mul_mod $(n) 14029467366897019727uL) in
      $(return) == UInt64.logxor h (UInt64.shift_right h 29ul)))
{
  uint64_t h = (address * 0x9E3779B97F4A7C15ULL) ^ (n * 0xC2B2AE3D27D4EB4FULL);
  return h ^ (h >> 29);
}

typedef struct {
  uint64_t hash;
  uint32_t id1; /* Entry id + 1, with 0 marking an empty slot. */
} cel_index_slot_t;

#define CEL_SAME_SLOT(j) (slots[j].hash == _old(slots[j].hash) && slots[j].id1 == _old(slots[j].id1))

/* Insert at the first empty slot in circular order from hash % cap. A full table is unchanged. */
static inline size_t cel_index_place(_array cel_index_slot_t *slots, size_t cap, cel_index_slot_t slot)
  _requires(slots._length == cap && 0 < cap && cap <= FEMU_KEY_INDEX_MAX_SLOTS && slot.id1 != 0)
  _ensures(slots._length == cap && return <= cap)
  _ensures(return < cap ==> (slots[return].hash == slot.hash && slots[return].id1 == slot.id1))
  _ensures(_forall(size_t j, j < cap && j == return ==> _old(slots[j].id1) == 0))
  _ensures(_forall(size_t j, j < cap && j != return ==> CEL_SAME_SLOT(j)))
  _ensures(_forall(size_t j, j < cap && return == cap ==> slots[j].id1 != 0))
  _ensures(_forall(size_t j, 0 < cap && j < cap && j >= (_specint)slot.hash % cap && (j < return || return < (_specint)slot.hash % cap) ==> slots[j].id1 != 0))
  _ensures(_forall(size_t j, 0 < cap && j < return && return < (_specint)slot.hash % cap ==> slots[j].id1 != 0))
{
  size_t start = (size_t)femu_key_index_slot(slot.hash, 0U, (uint64_t)cap);
  size_t i = start;
  while (i < cap)
    _invariant(0 < cap && start == (_specint)slot.hash % cap && start <= i && i <= cap && slots._length == cap)
    _invariant(_forall(size_t j, j < cap ==> CEL_SAME_SLOT(j)))
    _invariant(_forall(size_t j, start <= j && j < i ==> slots[j].id1 != 0))
    _decreases(cap - i)
  {
    if (slots[i].id1 == 0U) {
      slots[i].hash = slot.hash;
      slots[i].id1 = slot.id1;
      return i;
    }
    i++;
  }
  i = 0U;
  while (i < start)
    _invariant(0 < cap && start == (_specint)slot.hash % cap && i <= start && start < cap && slots._length == cap)
    _invariant(_forall(size_t j, j < cap ==> CEL_SAME_SLOT(j)))
    _invariant(_forall(size_t j, start <= j && j < cap ==> slots[j].id1 != 0))
    _invariant(_forall(size_t j, j < i ==> slots[j].id1 != 0))
    _decreases(start - i)
  {
    if (slots[i].id1 == 0U) {
      slots[i].hash = slot.hash;
      slots[i].id1 = slot.id1;
      return i;
    }
    i++;
  }
  return cap;
}

#undef CEL_SAME_SLOT
#endif
