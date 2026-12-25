#ifndef FEMU_AUTH_TENANT_STATE_H
#define FEMU_AUTH_TENANT_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_provider_scan.h"

/* The service retains the active ID independently of the request arena. Reject incomplete or oversized IDs without publishing any state. */
static inline bool femu_tn_install_identity(_array const uint8_t *id, size_t len, uint64_t incarnation, _array uint8_t *saved,
                                             size_t *used, uint64_t *current)
  _requires(len <= id._length && saved._length == 128)
  _ensures(saved._length == 128 && return == (len > 0 && len <= 128))
  _ensures(return ==> *current == incarnation && *used == len && _forall(size_t k, k < len ==> saved[k] == id[k]))
  _ensures(!return ==> *current == _old(*current) && *used == _old(*used))
  _ensures(_forall(size_t k, (k < 128 && (!return || k >= len)) ==> saved[k] == _old(saved[k])))
{
  if (len == 0U || len > 128U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len > 0 && len <= 128 && len <= id._length && saved._length == 128)
    _invariant(_forall(size_t k, k < i ==> saved[k] == id[k]))
    _invariant(_forall(size_t k, (i <= k && k < 128) ==> saved[k] == _old(saved[k])))
    _decreases(len - i)
  {
    saved[i] = id[i];
    i++;
  }
  *used = len;
  *current = incarnation;
  return true;
}

/* Reserve both endpoints of the half-open range in one allocation. */
static inline size_t femu_tn_range_width(size_t length, size_t limit)
  _ensures(return == (2 * ((_specint)length + 4) <= limit ? length + 4 : 0))
  _ensures(return > 0 ==> return >= 4 && return + return <= limit)
{
  size_t half = limit / 2U;
  if (half < 4U || length > half - 4U) return 0U;
  return length + 4U;
}

/* A tenant's keys have the prefix tn/<id>/. The upper endpoint ends in the byte immediately after slash. */
static inline void femu_tn_data_key(_array const uint8_t *id, size_t len, bool upper, _array uint8_t *key)
  _requires(len <= id._length && (_specint)len + 4 <= key._length)
  _ensures(key._length == _old(key._length) && key[0] == 116 && key[1] == 110 && key[2] == 47 && key[3 + len] == (upper ? 48 : 47))
  _ensures(_forall(size_t k, k < len ==> key[k + 3] == id[k]))
  _ensures(_forall(size_t k, (k >= len + 4 && k < key._length) ==> key[k] == _old(key[k])))
{
  key[0] = 116U;
  key[1] = 110U;
  key[2] = 47U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= id._length && (_specint)len + 4 <= key._length && key._length == _old(key._length))
    _invariant(key[0] == 116 && key[1] == 110 && key[2] == 47)
    _invariant(_forall(size_t k, k < i ==> key[k + 3] == id[k]))
    _invariant(_forall(size_t k, (k >= len + 4 && k < key._length) ==> key[k] == _old(key[k])))
    _decreases(len - i)
  {
    key[i + 3U] = id[i];
    i++;
  }
  key[len + 3U] = upper ? 48U : 47U;
}

#define FEMU_TN_SCAN_FAILED 0U
#define FEMU_TN_SCAN_APPEND 1U
#define FEMU_TN_SCAN_GROW 2U
/* Both arrays have the same capacity. A success guarantees that the next key and value have a shared slot. */
static inline uint32_t femu_tn_scan_slot(size_t used, size_t capacity, size_t limit, _out size_t *available, _out size_t *next)
  _ensures(return == (used > capacity || capacity > limit ? 0 : (used < capacity ? 1 :
                      (capacity == 0 ? (limit < 16 ? 0 : 2) : (2 * (_specint)capacity > limit ? 0 : 2)))))
  _ensures(return == 0 ==> *available == capacity && *next == used)
  _ensures(return > 0 ==> *next == used + 1 && *next <= *available && *available <= limit)
  _ensures(return == 1 ==> *available == capacity)
  _ensures(return == 2 ==> *available == (capacity == 0 ? 16 : capacity * 2))
{
  *available = capacity;
  *next = used;
  if (used > capacity || capacity > limit) return FEMU_TN_SCAN_FAILED;
  if (used < capacity) {
    *next = used + 1U;
    return FEMU_TN_SCAN_APPEND;
  }
  size_t grown = femu_idp_grow(capacity, limit);
  if (grown == 0U) return FEMU_TN_SCAN_FAILED;
  *available = grown;
  *next = used + 1U;
  return FEMU_TN_SCAN_GROW;
}

/* Current, deleted and retired IDs remain known. A project claim needs no registry entry and an ill-typed claim must never be accepted. */
static inline bool femu_tn_token_known(uint32_t claim, bool live, bool deleted, bool past)
  _ensures(return == (claim == 0 || (claim == 1 && (live || deleted || past))))
{
  if (claim == 0U) return true;
  if (claim != 1U) return false;
  return live || deleted || past;
}

#endif
