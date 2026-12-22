#ifndef FEMU_AUTH_OIDC_INDICES_H
#define FEMU_AUTH_OIDC_INDICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_token_scan.h"

/* Both the namespace and the credential must match the same record. */
static inline bool femu_oidc_same_entry(_array const uint8_t *scope, _array const uint8_t *key,
                                         _array const uint8_t *requested_scope, _array const uint8_t *requested_key)
  _requires(scope._length == 32 && key._length == 32 && requested_scope._length == 32 && requested_key._length == 32)
  _ensures(return == (_forall(size_t k, k < 32 ==> scope[k] == requested_scope[k]) &&
                      _forall(size_t k, k < 32 ==> key[k] == requested_key[k])))
{
  if (!femu_auth_text_is(scope, 32U, requested_scope, 32U)) return false;
  return femu_auth_text_is(key, 32U, requested_key, 32U);
}

/* Move the last live reservation into a released slot. A stale ticket keeps both the index and the length unchanged. */
static inline bool femu_oidc_release_at(size_t index, size_t count, uint64_t present, uint64_t ticket, _out size_t *last)
  _ensures(return == (index < count && ticket != 0 && present == ticket))
  _ensures(return ==> *last + 1 == count && index <= *last && *last < count)
  _ensures(!return ==> *last == count)
{
  *last = count;
  if (index >= count || ticket == 0U || ticket != present) return false;
  *last = count - 1U;
  return true;
}

/* Append one live serial to the snapshot. A full snapshot remains unchanged and cannot be used to prune entries. */
static inline bool femu_oidc_snapshot_serial(_array uint64_t *serials, size_t cap, uint64_t serial, size_t *count)
  _requires(cap == serials._length)
  _ensures(serials._length == cap && return == (_old(*count) < cap))
  _ensures(return ==> *count == _old(*count) + 1 && *count <= cap && serials[_old(*count)] == serial)
  _ensures(!return ==> *count == _old(*count))
  _ensures(_forall(size_t k, (k < cap && k != _old(*count)) ==> serials[k] == _old(serials[k])))
{
  size_t slot = *count;
  if (slot >= cap) return false;
  serials[slot] = serial;
  *count = slot + 1U;
  return true;
}

/* A successful cache insertion increments the live count and, for named sessions, its subset. No slot is reserved on failure. */
static inline bool femu_oidc_append_pending(size_t count, size_t named, size_t capacity, bool daemon,
                                            _out size_t *live, _out size_t *next_named)
  _ensures(return == (count < capacity && named <= count))
  _ensures(return ==> *live == count + 1 && *live <= capacity && *next_named == named + (daemon ? 0 : 1) && *next_named <= *live)
  _ensures(!return ==> *live == count && *next_named == named)
{
  *live = count;
  *next_named = named;
  if (count >= capacity || named > count) return false;
  *live = count + 1U;
  if (!daemon) *next_named = named + 1U;
  return true;
}

/* A reset only invalidates matching continuations. An earlier invalidation is permanent. */
static inline bool femu_oidc_invalidate(bool invalidated, bool continuation, _array const uint8_t *saved,
                                        _array const uint8_t *reset)
  _requires(saved._length == 32 && reset._length == 32)
  _ensures(return == (invalidated || (continuation && _forall(size_t k, k < 32 ==> saved[k] == reset[k]))))
{
  if (invalidated) return true;
  if (!continuation) return false;
  return femu_auth_text_is(saved, 32U, reset, 32U);
}

/* The input scan can discard a member or write one original member and at most one replacement. */
static inline bool femu_oidc_member_slots(size_t used, size_t capacity, bool replacement, bool original,
                                          _out size_t *copy, _out size_t *next)
  _ensures(return == ((_specint)used + (replacement ? 1 : 0) + (original ? 1 : 0) <= capacity))
  _ensures(return ==> *copy == used + (replacement ? 1 : 0) && *next == *copy + (original ? 1 : 0) && *next <= capacity)
  _ensures(return && replacement ==> used < capacity)
  _ensures(return && original ==> *copy < capacity)
  _ensures(!return ==> *copy == capacity && *next == capacity)
{
  *copy = capacity;
  *next = capacity;
  if (used > capacity || (replacement && used == capacity)) return false;
  size_t position = replacement ? used + 1U : used;
  if (original && position == capacity) return false;
  *copy = position;
  *next = original ? position + 1U : position;
  return true;
}

#endif
