#ifndef FEMU_AUTHCFG_AC_OBSERVATION_H
#define FEMU_AUTHCFG_AC_OBSERVATION_H

#include "femu_authcfg_ac_ids.h"

/* The first least recently used project among unregistered ones, or count when every project is protected. */
static inline size_t femu_authcfg_ac_lru(_array const uint64_t *touch, _array const uint8_t *known, size_t count)
  _requires(count <= touch._length && count <= known._length)
  _ensures(return <= count)
  _ensures(return == count ==> _forall(size_t k, k < count ==> known[k] != 0))
  _ensures(return < count ==> known[return] == 0)
  _ensures(return < count ==> _forall(size_t k, (k < count && known[k] == 0) ==>
                                  (k < return ? touch[return] < touch[k] : touch[return] <= touch[k])))
{
  size_t i = 0U;
  size_t best = count;
  while (i < count)
    _invariant(i <= count && count <= touch._length && count <= known._length)
    _invariant(best == count || (best < i && known[best] == 0))
    _invariant(best == count ==> _forall(size_t k, k < i ==> known[k] != 0))
    _invariant(best < count ==> _forall(size_t k, (k < i && known[k] == 0) ==>
                                    (k < best ? touch[best] < touch[k] : touch[best] <= touch[k])))
    _decreases(count - i)
  {
    if (known[i] == 0U && (best == count || touch[i] < touch[best])) best = i;
    i++;
  }
  return best;
}

/* Convert the logical position in a project's observation history to a physical ring index. */
static inline size_t femu_authcfg_ac_ring_at(size_t head, size_t rank)
  _requires(head < 256 && rank < 256)
  _ensures(return == (head + rank) % 256 && return < 256)
{
  return (head + rank) % 256U;
}

typedef struct {
  size_t slot;
  size_t head;
  size_t count;
  uint64_t touch;
} femu_authcfg_ac_ring_t;

/* A full ring overwrites the oldest entry, otherwise it appends after the live prefix. The touch clock wraps. */
static inline femu_authcfg_ac_ring_t femu_authcfg_ac_ring_append(size_t head, size_t count, uint64_t last)
  _requires(head < 256 && count <= 256)
  _ensures(return.slot < 256 && return.head < 256 && return.count <= 256)
  _ensures(return.slot == (head + count) % 256)
  _ensures(return.head == (count == 256 ? (head + 1) % 256 : head))
  _ensures(return.count == (count == 256 ? count : count + 1))
  _ensures(return.touch == (last == 18446744073709551615 ? 0 : last + 1))
{
  uint64_t touch = last == UINT64_MAX ? 0U : last + 1U;
  if (count == 256U) {
    femu_authcfg_ac_ring_t next = {head, femu_authcfg_ac_ring_at(head, 1U), count, touch};
    return next;
  }
  femu_authcfg_ac_ring_t next = {femu_authcfg_ac_ring_at(head, count), head, count + 1U, touch};
  return next;
}

/* Preserve each accepted app ID byte. Empty and overlong IDs share the unknown bucket. */
static inline void femu_authcfg_ac_app_label(_array uint8_t *out, _array const uint8_t *id, size_t len)
  _requires(out._length >= 257 && len <= id._length)
  _ensures(out._length == _old(out._length))
  _ensures((0 < len && len <= 256) ==> (out[len] == 0 && _forall(size_t k, k < len ==> out[k] == id[k])))
  _ensures((len == 0 || len > 256) ==> (out[0] == 117 && out[1] == 110 && out[2] == 107 && out[3] == 110 &&
                                        out[4] == 111 && out[5] == 119 && out[6] == 110 && out[7] == 0))
{
  if (len > 0U && len <= 256U) {
    femu_authcfg_ac_copy_id(out, id, len);
    return;
  }
  out[0] = 'u';
  out[1] = 'n';
  out[2] = 'k';
  out[3] = 'n';
  out[4] = 'o';
  out[5] = 'w';
  out[6] = 'n';
  out[7] = 0U;
}

#endif
